#include <fenc/async.hpp>

#include <algorithm>
#include <chrono>
#include <new>
#include <utility>

namespace fenc::async {

// ==================== ThreadPoolExecutor ====================

Status ThreadPoolExecutor::start(std::size_t worker_count) noexcept {
    if (worker_count_ > 0U) {
        return std::unexpected(Error::Usage);
    }
    std::size_t n = worker_count;
    if (n == 0U) {
        n = static_cast<std::size_t>(std::thread::hardware_concurrency());
    }
    n = std::clamp<std::size_t>(n, 1U, MaxWorkers);

    stopping_ = false;
    head_ = 0U;
    tail_ = 0U;
    count_ = 0U;
    worker_count_ = n;
    for (std::size_t i = 0U; i < n; ++i) {
        workers_[i] = std::thread([this]() noexcept { worker_loop(); });
    }
    return {};
}

void ThreadPoolExecutor::shutdown() noexcept {
    if (worker_count_ == 0U) {
        return;
    }
    {
        std::lock_guard<std::mutex> lk(mtx_);
        stopping_ = true;
    }
    cv_.notify_all();
    for (std::size_t i = 0U; i < worker_count_; ++i) {
        if (workers_[i].joinable()) {
            workers_[i].join();
        }
    }
    worker_count_ = 0U;
    head_ = 0U;
    tail_ = 0U;
    count_ = 0U;
    stopping_ = false;
}

ExecutorPort ThreadPoolExecutor::port() noexcept {
    return ExecutorPort{
        .parallel_for = &ThreadPoolExecutor::port_parallel_for,
        .ctx = this,
    };
}

void ThreadPoolExecutor::port_parallel_for(void* ctx, std::size_t count,
                                           void (*task)(void* task_ctx, std::size_t index) noexcept,
                                           void* task_ctx) noexcept {
    auto* self = static_cast<ThreadPoolExecutor*>(ctx);
    if (self == nullptr || task == nullptr || count == 0U) {
        return;
    }
    self->parallel_for(count, task, task_ctx);
}

Status ThreadPoolExecutor::submit(void (*work)(void* ctx) noexcept, void* ctx) noexcept {
    if (work == nullptr || worker_count_ == 0U) {
        return std::unexpected(Error::Usage);
    }
    {
        std::lock_guard<std::mutex> lk(mtx_);
        if (stopping_) {
            return std::unexpected(Error::Usage);
        }
        if (count_ == QueueCapacity) {
            return std::unexpected(Error::NoMem);
        }
        queue_[tail_] = WorkItem{work, ctx};
        tail_ = (tail_ + 1U) % QueueCapacity;
        ++count_;
    }
    cv_.notify_one();
    return {};
}

void ThreadPoolExecutor::parallel_for(std::size_t count,
                                      void (*task)(void* task_ctx, std::size_t index) noexcept,
                                      void* task_ctx) noexcept {
    if (task == nullptr || count == 0U) {
        return;
    }
    if (count == 1U || worker_count_ == 0U) {
        for (std::size_t i = 0U; i < count; ++i) {
            task(task_ctx, i);
        }
        return;
    }

    struct ParallelJob {
        std::size_t total = 0U;
        void (*task)(void*, std::size_t) noexcept = nullptr;
        void* task_ctx = nullptr;
        std::atomic<std::size_t> next_idx{0U};
        std::size_t remaining_helpers = 0U;
        std::mutex done_mtx{};
        std::condition_variable done_cv{};
    };

    ParallelJob job{};
    job.total = count;
    job.task = task;
    job.task_ctx = task_ctx;

    auto run_loop = [](void* raw) noexcept {
        auto* j = static_cast<ParallelJob*>(raw);
        for (;;) {
            const std::size_t idx = j->next_idx.fetch_add(1U, std::memory_order_relaxed);
            if (idx >= j->total) {
                break;
            }
            j->task(j->task_ctx, idx);
        }
        std::lock_guard<std::mutex> lk(j->done_mtx);
        if (--j->remaining_helpers == 0U) {
            j->done_cv.notify_one();
        }
    };

    // Submit up to min(worker_count_, count - 1) helper tasks; caller also participates so
    // nested parallel_for calls can never deadlock even if all pool workers are occupied.
    const std::size_t helpers = std::min<std::size_t>(worker_count_, count - 1U);
    std::size_t submitted = 0U;
    {
        std::lock_guard<std::mutex> lk(job.done_mtx);
        job.remaining_helpers = helpers;
    }
    for (std::size_t h = 0U; h < helpers; ++h) {
        if (submit(run_loop, &job).has_value()) {
            ++submitted;
        }
    }
    if (submitted < helpers) {
        std::lock_guard<std::mutex> lk(job.done_mtx);
        job.remaining_helpers -= (helpers - submitted);
    }

    // Calling thread steals work alongside pool workers.
    for (;;) {
        const std::size_t idx = job.next_idx.fetch_add(1U, std::memory_order_relaxed);
        if (idx >= job.total) {
            break;
        }
        job.task(job.task_ctx, idx);
    }

    if (submitted > 0U) {
        for (;;) {
            {
                std::lock_guard<std::mutex> lk(job.done_mtx);
                if (job.remaining_helpers == 0U) {
                    break;
                }
            }
            if (!try_run_one()) {
                std::unique_lock<std::mutex> lk(job.done_mtx);
                job.done_cv.wait_for(lk, std::chrono::microseconds(200),
                                     [&]() noexcept { return job.remaining_helpers == 0U; });
                if (job.remaining_helpers == 0U) {
                    break;
                }
            }
        }
    }
}

bool ThreadPoolExecutor::try_run_one() noexcept {
    WorkItem item{};
    {
        std::lock_guard<std::mutex> lk(mtx_);
        if (count_ == 0U) {
            return false;
        }
        item = queue_[head_];
        head_ = (head_ + 1U) % QueueCapacity;
        --count_;
    }
    if (item.fn != nullptr) {
        item.fn(item.ctx);
    }
    return true;
}

void ThreadPoolExecutor::worker_loop() noexcept {
    for (;;) {
        WorkItem item{};
        {
            std::unique_lock<std::mutex> lk(mtx_);
            cv_.wait(lk, [&]() noexcept { return count_ > 0U || stopping_; });
            if (count_ == 0U && stopping_) {
                return;
            }
            item = queue_[head_];
            head_ = (head_ + 1U) % QueueCapacity;
            --count_;
        }
        if (item.fn != nullptr) {
            item.fn(item.ctx);
        }
    }
}

// ==================== AsyncHandle ====================

struct AsyncHandle::ControlBlock {
    AllocatorPort alloc{};
    std::size_t block_size = 0U;
    std::atomic<std::uint32_t> refs{2U}; // 1 for AsyncHandle, 1 for worker
    std::atomic<bool> ready{false};
    std::mutex mtx{};
    std::condition_variable cv{};
    Status result{};
    Status (*work)(void* ctx) noexcept = nullptr;
    void* work_ctx = nullptr;
    OnCompleteFn on_complete = nullptr;
    void* on_complete_ctx = nullptr;
    void (*destroy_payload)(ControlBlock* cb) noexcept = nullptr;
};

namespace {
namespace async_detail {

void release_cb(AsyncHandle::ControlBlock* cb) noexcept {
    if (cb == nullptr) {
        return;
    }
    if (cb->refs.fetch_sub(1U, std::memory_order_acq_rel) == 1U) {
        const AllocatorPort alloc = cb->alloc;
        const std::size_t sz = cb->block_size;
        if (cb->destroy_payload != nullptr) {
            cb->destroy_payload(cb);
        }
        cb->~ControlBlock();
        alloc.free(alloc.ctx, cb, sz);
    }
}

void run_cb_worker(void* raw) noexcept {
    auto* cb = static_cast<AsyncHandle::ControlBlock*>(raw);
    Status st = cb->work(cb->work_ctx);
    {
        std::lock_guard<std::mutex> lk(cb->mtx);
        cb->result = st;
        cb->ready.store(true, std::memory_order_release);
    }
    cb->cv.notify_all();
    if (cb->on_complete != nullptr) {
        cb->on_complete(cb->on_complete_ctx, st);
    }
    release_cb(cb);
}

template <typename Payload> struct PayloadBlock {
    AsyncHandle::ControlBlock base{};
    Payload payload{};
};

template <typename Payload>
[[nodiscard]] Result<AsyncHandle>
submit_with_payload(ThreadPoolExecutor& pool, AllocatorPort alloc, Payload payload,
                    Status (*run_payload)(void* raw_payload) noexcept, OnCompleteFn on_complete,
                    void* on_complete_ctx) noexcept {
    if (!alloc.is_valid() || run_payload == nullptr) {
        return std::unexpected(Error::Usage);
    }
    void* raw = alloc.alloc(alloc.ctx, sizeof(PayloadBlock<Payload>));
    if (raw == nullptr) {
        return std::unexpected(Error::NoMem);
    }
    auto* blk = new (raw) PayloadBlock<Payload>{};
    blk->base.alloc = alloc;
    blk->base.block_size = sizeof(PayloadBlock<Payload>);
    blk->base.work = run_payload;
    blk->base.work_ctx = &blk->payload;
    blk->base.on_complete = on_complete;
    blk->base.on_complete_ctx = on_complete_ctx;
    blk->base.destroy_payload = [](AsyncHandle::ControlBlock* base) noexcept {
        auto* full = reinterpret_cast<PayloadBlock<Payload>*>(base);
        full->payload.~Payload();
    };
    blk->payload = std::move(payload);

    if (auto st = pool.submit(&run_cb_worker, &blk->base); !st.has_value()) {
        // Worker never took ownership; release both refs cleanly.
        blk->base.refs.store(1U, std::memory_order_relaxed);
        release_cb(&blk->base);
        return std::unexpected(st.error());
    }
    return AsyncHandle{&blk->base};
}

} // namespace async_detail
} // namespace

AsyncHandle::AsyncHandle(AsyncHandle&& other) noexcept : cb_(std::exchange(other.cb_, nullptr)) {}

AsyncHandle& AsyncHandle::operator=(AsyncHandle&& other) noexcept {
    if (this != &other) {
        release();
        cb_ = std::exchange(other.cb_, nullptr);
    }
    return *this;
}

AsyncHandle::~AsyncHandle() noexcept {
    release();
}

void AsyncHandle::release() noexcept {
    if (cb_ != nullptr) {
        async_detail::release_cb(cb_);
        cb_ = nullptr;
    }
}

bool AsyncHandle::is_ready() const noexcept {
    return cb_ != nullptr && cb_->ready.load(std::memory_order_acquire);
}

Status AsyncHandle::wait() noexcept {
    if (cb_ == nullptr) {
        return std::unexpected(Error::Usage);
    }
    std::unique_lock<std::mutex> lk(cb_->mtx);
    cb_->cv.wait(lk, [&]() noexcept { return cb_->ready.load(std::memory_order_acquire); });
    return cb_->result;
}

// ==================== High-Level Async Offload Helpers ====================

Result<AsyncHandle> submit_async(ThreadPoolExecutor& pool, AllocatorPort alloc,
                                 Status (*work)(void* ctx) noexcept, void* work_ctx,
                                 OnCompleteFn on_complete, void* on_complete_ctx) noexcept {
    if (!alloc.is_valid() || work == nullptr) {
        return std::unexpected(Error::Usage);
    }
    void* raw = alloc.alloc(alloc.ctx, sizeof(AsyncHandle::ControlBlock));
    if (raw == nullptr) {
        return std::unexpected(Error::NoMem);
    }
    auto* cb = new (raw) AsyncHandle::ControlBlock{};
    cb->alloc = alloc;
    cb->block_size = sizeof(AsyncHandle::ControlBlock);
    cb->work = work;
    cb->work_ctx = work_ctx;
    cb->on_complete = on_complete;
    cb->on_complete_ctx = on_complete_ctx;

    if (auto st = pool.submit(&async_detail::run_cb_worker, cb); !st.has_value()) {
        cb->refs.store(1U, std::memory_order_relaxed);
        async_detail::release_cb(cb);
        return std::unexpected(st.error());
    }
    return AsyncHandle{cb};
}

Result<AsyncHandle> derive_key_argon2id_async(
    ThreadPoolExecutor& pool, const Engine& engine, std::span<const std::uint8_t> password,
    std::span<const std::uint8_t> salt, const KdfParams& params, std::uint32_t max_mem_kib,
    std::span<std::uint8_t> out_key, OnCompleteFn on_complete, void* on_complete_ctx) noexcept {
    struct Payload {
        CryptoPort* crypto = nullptr;
        std::span<const std::uint8_t> password{};
        std::span<const std::uint8_t> salt{};
        KdfParams params{};
        std::uint32_t max_mem_kib = 0U;
        std::span<std::uint8_t> out_key{};
    };
    Payload p{&engine.crypto(), password, salt, params, max_mem_kib, out_key};
    return async_detail::submit_with_payload(
        pool, engine.allocator(), p,
        [](void* raw) noexcept -> Status {
            const auto* pl = static_cast<const Payload*>(raw);
            return pl->crypto->derive_key_argon2id(pl->password, pl->salt, pl->params,
                                                   pl->max_mem_kib, pl->out_key);
        },
        on_complete, on_complete_ctx);
}

Result<AsyncHandle> encrypt_buffer_async(ThreadPoolExecutor& pool, const Engine& engine,
                                         const EncryptOptions& opts,
                                         std::span<const std::uint8_t> plain,
                                         std::span<std::uint8_t> out_cipher,
                                         std::size_t* out_written, OnCompleteFn on_complete,
                                         void* on_complete_ctx) noexcept {
    if (out_written == nullptr) {
        return std::unexpected(Error::Usage);
    }
    struct Payload {
        const Engine* engine = nullptr;
        EncryptOptions opts{};
        std::span<const std::uint8_t> plain{};
        std::span<std::uint8_t> out_cipher{};
        std::size_t* out_written = nullptr;
    };
    Payload p{&engine, opts, plain, out_cipher, out_written};
    return async_detail::submit_with_payload(
        pool, engine.allocator(), p,
        [](void* raw) noexcept -> Status {
            const auto* pl = static_cast<const Payload*>(raw);
            auto res = pl->engine->encrypt_buffer(pl->opts, pl->plain, pl->out_cipher);
            if (!res.has_value()) {
                *pl->out_written = 0U;
                return std::unexpected(res.error());
            }
            *pl->out_written = *res;
            return {};
        },
        on_complete, on_complete_ctx);
}

Result<AsyncHandle> decrypt_buffer_async(ThreadPoolExecutor& pool, const Engine& engine,
                                         const DecryptOptions& opts,
                                         std::span<const std::uint8_t> cipher,
                                         std::span<std::uint8_t> out_plain,
                                         std::size_t* out_written, OnCompleteFn on_complete,
                                         void* on_complete_ctx) noexcept {
    if (out_written == nullptr) {
        return std::unexpected(Error::Usage);
    }
    struct Payload {
        const Engine* engine = nullptr;
        DecryptOptions opts{};
        std::span<const std::uint8_t> cipher{};
        std::span<std::uint8_t> out_plain{};
        std::size_t* out_written = nullptr;
    };
    Payload p{&engine, opts, cipher, out_plain, out_written};
    return async_detail::submit_with_payload(
        pool, engine.allocator(), p,
        [](void* raw) noexcept -> Status {
            const auto* pl = static_cast<const Payload*>(raw);
            auto res = pl->engine->decrypt_buffer(pl->opts, pl->cipher, pl->out_plain);
            if (!res.has_value()) {
                *pl->out_written = 0U;
                return std::unexpected(res.error());
            }
            *pl->out_written = *res;
            return {};
        },
        on_complete, on_complete_ctx);
}

} // namespace fenc::async
