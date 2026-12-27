/**
 * @file async.hpp
 * @brief Optional worker-pool executor and `-fno-exceptions` async offload module
 *        (`FENC_BUILD_ASYNC=ON`).
 *
 * Strictly outside `fenc_core`. Provides:
 * - @ref fenc::async::ThreadPoolExecutor: reusable fixed-capacity worker pool implementing
 *   @ref fenc::ExecutorPort (eliminating transient `std::thread` creation across
 *   `SeekableContainer`, `ReedSolomon`, and `Envelope`).
 * - @ref fenc::async::AsyncHandle: `-fno-exceptions`-safe completion handle with optional
 *   completion callback for offloading blocking operations (Argon2id, SLH-DSA, buffer/file
 *   encryption) off UI or event-loop threads.
 */
#ifndef FENC_ASYNC_HPP
#define FENC_ASYNC_HPP

#include <fenc/engine.hpp>
#include <fenc/error.hpp>
#include <fenc/ports.hpp>

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <span>
#include <thread>

namespace fenc::async {

/** @brief Maximum worker threads managed by @ref ThreadPoolExecutor (`64`). */
inline constexpr std::size_t MaxWorkers = 64U;

/** @brief Fixed bounded task queue capacity per @ref ThreadPoolExecutor (`1024`). */
inline constexpr std::size_t QueueCapacity = 1024U;

/** @brief Optional completion callback invoked immediately when an async operation finishes. */
using OnCompleteFn = void (*)(void* cb_ctx, Status status) noexcept;

/**
 * @brief Reusable, bounded, `-fno-exceptions` worker thread pool implementing @ref ExecutorPort.
 *
 * Call @ref start once, then pass @ref port() to `SeekableContainer`, `ReedSolomon`, or
 * `Envelope`, or submit non-blocking work via @ref submit / @ref submit_async.
 * Automatically drains and joins all worker threads on destruction.
 */
class ThreadPoolExecutor {
  public:
    ThreadPoolExecutor() noexcept = default;
    ThreadPoolExecutor(const ThreadPoolExecutor&) = delete;
    ThreadPoolExecutor& operator=(const ThreadPoolExecutor&) = delete;
    ThreadPoolExecutor(ThreadPoolExecutor&&) = delete;
    ThreadPoolExecutor& operator=(ThreadPoolExecutor&&) = delete;

    ~ThreadPoolExecutor() noexcept { shutdown(); }

    /**
     * @brief Starts @p worker_count background worker threads (`0` = `hardware_concurrency()`,
     *        clamped to `[1 .. MaxWorkers]`).
     */
    [[nodiscard]] Status start(std::size_t worker_count = 0U) noexcept;

    /** @brief Signals all workers to finish queued tasks and joins them cleanly. */
    void shutdown() noexcept;

    /** @brief Returns the number of active worker threads (`0` if stopped). */
    [[nodiscard]] std::size_t worker_count() const noexcept { return worker_count_; }

    /** @brief Returns an @ref ExecutorPort bound to this pool (must outlive any user of port). */
    [[nodiscard]] ExecutorPort port() noexcept;

    /**
     * @brief Executes `task(task_ctx, i)` for every `i` in `[0, count)` across pool workers and
     *        the calling thread, blocking until all invocations finish.
     * @note Deadlock-free even if invoked recursively from inside a pool worker because the
     *       calling thread also participates in work stealing.
     */
    void parallel_for(std::size_t count,
                      void (*task)(void* task_ctx, std::size_t index) noexcept,
                      void* task_ctx) noexcept;

    /**
     * @brief Enqueues a single non-blocking task onto the pool.
     * @return @ref Error::Usage if the pool is stopped or @p work is null, or @ref Error::NoMem
     *         if the bounded queue is full.
     */
    [[nodiscard]] Status submit(void (*work)(void* ctx) noexcept, void* ctx) noexcept;

  private:
    struct WorkItem {
        void (*fn)(void* ctx) noexcept = nullptr;
        void* ctx = nullptr;
    };

    void worker_loop() noexcept;
    bool try_run_one() noexcept;
    static void port_parallel_for(void* ctx, std::size_t count,
                                  void (*task)(void* task_ctx, std::size_t index) noexcept,
                                  void* task_ctx) noexcept;

    std::array<std::thread, MaxWorkers> workers_{};
    std::array<WorkItem, QueueCapacity> queue_{};
    std::size_t head_ = 0U;
    std::size_t tail_ = 0U;
    std::size_t count_ = 0U;
    std::size_t worker_count_ = 0U;
    bool stopping_ = false;
    std::mutex mtx_{};
    std::condition_variable cv_{};
};

/**
 * @brief Movable, non-copyable `-fno-exceptions` completion handle for async offloaded work.
 *
 * Dropping an unwaited handle is safe: the underlying reference-counted control block is freed
 * automatically once both the worker and the handle release their references.
 */
class AsyncHandle {
  public:
    struct ControlBlock;

    AsyncHandle() noexcept = default;
    explicit AsyncHandle(ControlBlock* cb) noexcept : cb_(cb) {}
    AsyncHandle(const AsyncHandle&) = delete;
    AsyncHandle& operator=(const AsyncHandle&) = delete;

    AsyncHandle(AsyncHandle&& other) noexcept;
    AsyncHandle& operator=(AsyncHandle&& other) noexcept;
    ~AsyncHandle() noexcept;

    /** @brief Returns true if this handle refers to a submitted operation. */
    [[nodiscard]] explicit operator bool() const noexcept { return cb_ != nullptr; }

    /** @brief Non-blocking check returning true once the worker has finished. */
    [[nodiscard]] bool is_ready() const noexcept;

    /**
     * @brief Blocks until the offloaded operation completes and returns its @ref Status.
     * @note May be called multiple times safely once completed.
     */
    [[nodiscard]] Status wait() noexcept;

  private:
    void release() noexcept;
    ControlBlock* cb_ = nullptr;
};

/**
 * @brief Submits arbitrary blocking work onto @p pool and returns a non-blocking @ref AsyncHandle.
 * @param pool Active @ref ThreadPoolExecutor.
 * @param alloc Allocator callbacks used for the reference-counted completion control block.
 * @param work Function executed on a worker thread.
 * @param work_ctx Caller context passed to @p work (must outlive execution).
 * @param on_complete Optional callback invoked on the worker thread immediately upon completion.
 * @param on_complete_ctx Context passed to @p on_complete.
 */
[[nodiscard]] Result<AsyncHandle>
submit_async(ThreadPoolExecutor& pool, AllocatorPort alloc,
             Status (*work)(void* ctx) noexcept, void* work_ctx,
             OnCompleteFn on_complete = nullptr, void* on_complete_ctx = nullptr) noexcept;

/**
 * @brief Offloads Argon2id key derivation onto @p pool without blocking the caller thread.
 * @warning All caller spans (`password`, `salt`, `out_key`) and @p engine must remain valid until
 *          the returned @ref AsyncHandle completes.
 */
[[nodiscard]] Result<AsyncHandle>
derive_key_argon2id_async(ThreadPoolExecutor& pool, const Engine& engine,
                          std::span<const std::uint8_t> password,
                          std::span<const std::uint8_t> salt, const KdfParams& params,
                          std::uint32_t max_mem_kib, std::span<std::uint8_t> out_key,
                          OnCompleteFn on_complete = nullptr,
                          void* on_complete_ctx = nullptr) noexcept;

/**
 * @brief Offloads @ref Engine::encrypt_buffer onto @p pool without blocking the caller thread.
 * @warning Caller buffers, @p opts spans, @p out_written, and @p engine must remain valid until
 *          the returned @ref AsyncHandle completes.
 */
[[nodiscard]] Result<AsyncHandle>
encrypt_buffer_async(ThreadPoolExecutor& pool, const Engine& engine, const EncryptOptions& opts,
                     std::span<const std::uint8_t> plain, std::span<std::uint8_t> out_cipher,
                     std::size_t* out_written, OnCompleteFn on_complete = nullptr,
                     void* on_complete_ctx = nullptr) noexcept;

/**
 * @brief Offloads @ref Engine::decrypt_buffer onto @p pool without blocking the caller thread.
 * @warning Caller buffers, @p opts spans, @p out_written, and @p engine must remain valid until
 *          the returned @ref AsyncHandle completes.
 */
[[nodiscard]] Result<AsyncHandle>
decrypt_buffer_async(ThreadPoolExecutor& pool, const Engine& engine, const DecryptOptions& opts,
                     std::span<const std::uint8_t> cipher, std::span<std::uint8_t> out_plain,
                     std::size_t* out_written, OnCompleteFn on_complete = nullptr,
                     void* on_complete_ctx = nullptr) noexcept;

} // namespace fenc::async

#endif // FENC_ASYNC_HPP
