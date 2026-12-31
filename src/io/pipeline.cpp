#include <fenc/io.hpp>
#include <fenc/secret.hpp>

#include <algorithm>
#include <array>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <span>
#include <thread>

namespace fenc::io {

namespace {
namespace pipeline_detail {

constexpr std::size_t DefaultPipeBufBytes = 256U * 1024U;

// Double-buffered background prefetch reader wrapping an underlying platform Reader.
// All buffered data lives in RAII SecretBuffer slots that auto-wipe on destruction.
class PipelinedReader final : public Reader {
  public:
    PipelinedReader(Reader& inner, AllocatorPort alloc, std::size_t slot_bytes) noexcept
        : inner_(inner), alloc_(alloc), slot_bytes_(slot_bytes) {}

    ~PipelinedReader() override { stop(); }

    PipelinedReader(const PipelinedReader&) = delete;
    PipelinedReader& operator=(const PipelinedReader&) = delete;

    [[nodiscard]] Status start() noexcept {
        for (auto& s : slots_) {
            auto buf = SecretBuffer::create(slot_bytes_, alloc_);
            if (!buf.has_value()) {
                return std::unexpected(buf.error());
            }
            s.buf = std::move(*buf);
            s.len = 0U;
            s.pos = 0U;
            s.ready = false;
            s.eof = false;
            s.err = Error::Ok;
        }
        active_ = true;
        worker_ = std::thread([this]() noexcept { producer_loop(); });
        return {};
    }

    Result<std::size_t> read(std::span<std::uint8_t> dst) noexcept override {
        if (dst.empty()) {
            return std::size_t{0U};
        }
        std::size_t copied = 0U;
        while (copied < dst.size()) {
            std::unique_lock<std::mutex> lk(mtx_);
            cv_.wait(lk, [&]() noexcept { return slots_[cur_].ready || abort_; });
            Slot& slot = slots_[cur_];
            if (slot.err != Error::Ok) {
                return std::unexpected(slot.err);
            }
            const std::size_t avail = slot.len - slot.pos;
            if (avail == 0U && slot.eof) {
                return copied;
            }
            const std::size_t take = std::min(avail, dst.size() - copied);
            const auto src = slot.buf.span().subspan(slot.pos, take);
            std::copy(src.begin(), src.end(), dst.begin() + static_cast<std::ptrdiff_t>(copied));
            slot.pos += take;
            copied += take;
            if (slot.pos == slot.len) {
                if (slot.eof) {
                    return copied;
                }
                slot.pos = 0U;
                slot.len = 0U;
                slot.ready = false;
                cur_ ^= 1U;
                lk.unlock();
                cv_.notify_one();
            }
        }
        return copied;
    }

    void stop() noexcept {
        if (!active_) {
            return;
        }
        {
            std::lock_guard<std::mutex> lk(mtx_);
            abort_ = true;
        }
        cv_.notify_all();
        if (worker_.joinable()) {
            worker_.join();
        }
        active_ = false;
    }

  private:
    struct Slot {
        SecretBuffer buf{};
        std::size_t len = 0U;
        std::size_t pos = 0U;
        bool ready = false;
        bool eof = false;
        Error err = Error::Ok;
    };

    void producer_loop() noexcept {
        std::size_t prod = 0U;
        for (;;) {
            {
                std::unique_lock<std::mutex> lk(mtx_);
                cv_.wait(lk, [&]() noexcept { return !slots_[prod].ready || abort_; });
                if (abort_) {
                    return;
                }
            }

            Slot& slot = slots_[prod];
            auto got = inner_.read(slot.buf.span());
            bool done = false;
            {
                std::lock_guard<std::mutex> lk(mtx_);
                if (!got.has_value()) {
                    slot.err = got.error();
                    slot.len = 0U;
                    slot.eof = true;
                    done = true;
                } else if (*got == 0U) {
                    slot.len = 0U;
                    slot.eof = true;
                    done = true;
                } else {
                    slot.len = *got;
                    slot.pos = 0U;
                    slot.eof = false;
                }
                slot.ready = true;
            }
            cv_.notify_one();
            if (done) {
                return;
            }
            prod ^= 1U;
        }
    }

    Reader& inner_;
    AllocatorPort alloc_;
    std::size_t slot_bytes_ = 0U;
    std::array<Slot, 2> slots_{};
    std::size_t cur_ = 0U;
    std::mutex mtx_{};
    std::condition_variable cv_{};
    std::thread worker_{};
    bool active_ = false;
    bool abort_ = false;
};

// Double-buffered background flush writer wrapping an underlying platform Writer.
// Overlaps disk writes with streaming AEAD/BLAKE2b computation.
class PipelinedWriter final : public Writer {
  public:
    PipelinedWriter(Writer& inner, AllocatorPort alloc, std::size_t slot_bytes) noexcept
        : inner_(inner), alloc_(alloc), slot_bytes_(slot_bytes) {}

    ~PipelinedWriter() override { abort_and_join(); }

    PipelinedWriter(const PipelinedWriter&) = delete;
    PipelinedWriter& operator=(const PipelinedWriter&) = delete;

    [[nodiscard]] Status start() noexcept {
        for (auto& s : slots_) {
            auto buf = SecretBuffer::create(slot_bytes_, alloc_);
            if (!buf.has_value()) {
                return std::unexpected(buf.error());
            }
            s.buf = std::move(*buf);
            s.len = 0U;
            s.pending = false;
        }
        active_ = true;
        worker_ = std::thread([this]() noexcept { consumer_loop(); });
        return {};
    }

    Status write(std::span<const std::uint8_t> src) noexcept override {
        std::size_t off = 0U;
        while (off < src.size()) {
            std::unique_lock<std::mutex> lk(mtx_);
            cv_.wait(lk,
                     [&]() noexcept { return !slots_[cur_].pending || write_err_ != Error::Ok; });
            if (write_err_ != Error::Ok) {
                return std::unexpected(write_err_);
            }
            Slot& slot = slots_[cur_];
            const std::size_t space = slot_bytes_ - slot.len;
            const std::size_t take = std::min(space, src.size() - off);
            std::copy_n(src.begin() + static_cast<std::ptrdiff_t>(off), take,
                        slot.buf.span().begin() + static_cast<std::ptrdiff_t>(slot.len));
            slot.len += take;
            off += take;
            if (slot.len == slot_bytes_) {
                slot.pending = true;
                cur_ ^= 1U;
                lk.unlock();
                cv_.notify_one();
            }
        }
        return {};
    }

    [[nodiscard]] Status flush_and_join() noexcept {
        if (!active_) {
            return {};
        }
        {
            std::unique_lock<std::mutex> lk(mtx_);
            cv_.wait(lk,
                     [&]() noexcept { return !slots_[cur_].pending || write_err_ != Error::Ok; });
            if (write_err_ == Error::Ok && slots_[cur_].len > 0U) {
                slots_[cur_].pending = true;
                cur_ ^= 1U;
            }
            eof_ = true;
        }
        cv_.notify_all();
        if (worker_.joinable()) {
            worker_.join();
        }
        active_ = false;
        if (write_err_ != Error::Ok) {
            return std::unexpected(write_err_);
        }
        return {};
    }

    void abort_and_join() noexcept {
        if (!active_) {
            return;
        }
        {
            std::lock_guard<std::mutex> lk(mtx_);
            abort_ = true;
        }
        cv_.notify_all();
        if (worker_.joinable()) {
            worker_.join();
        }
        active_ = false;
    }

  private:
    struct Slot {
        SecretBuffer buf{};
        std::size_t len = 0U;
        bool pending = false;
    };

    void consumer_loop() noexcept {
        std::size_t cons = 0U;
        for (;;) {
            std::size_t to_write = 0U;
            {
                std::unique_lock<std::mutex> lk(mtx_);
                cv_.wait(lk, [&]() noexcept { return slots_[cons].pending || eof_ || abort_; });
                if (abort_) {
                    return;
                }
                if (!slots_[cons].pending) {
                    if (eof_) {
                        return;
                    }
                    continue;
                }
                to_write = slots_[cons].len;
            }

            auto st = inner_.write(slots_[cons].buf.span().first(to_write));
            {
                std::lock_guard<std::mutex> lk(mtx_);
                slots_[cons].len = 0U;
                slots_[cons].pending = false;
                if (!st.has_value()) {
                    write_err_ = st.error();
                    cv_.notify_all();
                    return;
                }
            }
            cv_.notify_one();
            cons ^= 1U;
        }
    }

    Writer& inner_;
    AllocatorPort alloc_;
    std::size_t slot_bytes_ = 0U;
    std::array<Slot, 2> slots_{};
    std::size_t cur_ = 0U;
    std::mutex mtx_{};
    std::condition_variable cv_{};
    std::thread worker_{};
    Error write_err_ = Error::Ok;
    bool active_ = false;
    bool eof_ = false;
    bool abort_ = false;
};

} // namespace pipeline_detail
} // namespace

Status FileEngine::encrypt_pipelined(const EncryptOptions& opts, std::string_view src_path,
                                     std::string_view dst_path) const noexcept {
    struct Ctx {
        const Engine* engine;
        const EncryptOptions* opts;
    } ctx{&engine_, &opts};

    return transform(
        src_path, dst_path,
        [](void* raw, Reader& reader, Writer& writer) noexcept -> Status {
            const auto* c = static_cast<const Ctx*>(raw);
            const std::size_t slot_bytes = std::max<std::size_t>(
                pipeline_detail::DefaultPipeBufBytes,
                std::min<std::size_t>(c->opts->chunk_size, limits::MaxChunkSize));

            pipeline_detail::PipelinedReader preader{reader, c->engine->allocator(), slot_bytes};
            if (auto st = preader.start(); !st.has_value()) {
                return st;
            }
            pipeline_detail::PipelinedWriter pwriter{writer, c->engine->allocator(), slot_bytes};
            if (auto st = pwriter.start(); !st.has_value()) {
                preader.stop();
                return st;
            }

            auto st = c->engine->encrypt_stream(*c->opts, preader, pwriter);
            preader.stop();
            if (!st.has_value()) {
                pwriter.abort_and_join();
                return st;
            }
            return pwriter.flush_and_join();
        },
        &ctx);
}

Status FileEngine::decrypt_pipelined(const DecryptOptions& opts, std::string_view src_path,
                                     std::string_view dst_path) const noexcept {
    struct Ctx {
        const Engine* engine;
        const DecryptOptions* opts;
    } ctx{&engine_, &opts};

    return transform(
        src_path, dst_path,
        [](void* raw, Reader& reader, Writer& writer) noexcept -> Status {
            const auto* c = static_cast<const Ctx*>(raw);
            constexpr std::size_t SlotBytes = pipeline_detail::DefaultPipeBufBytes;

            pipeline_detail::PipelinedReader preader{reader, c->engine->allocator(), SlotBytes};
            if (auto st = preader.start(); !st.has_value()) {
                return st;
            }
            pipeline_detail::PipelinedWriter pwriter{writer, c->engine->allocator(), SlotBytes};
            if (auto st = pwriter.start(); !st.has_value()) {
                preader.stop();
                return st;
            }

            auto st = c->engine->decrypt_stream(*c->opts, preader, pwriter);
            preader.stop();
            if (!st.has_value()) {
                pwriter.abort_and_join();
                return st;
            }
            return pwriter.flush_and_join();
        },
        &ctx);
}

} // namespace fenc::io
