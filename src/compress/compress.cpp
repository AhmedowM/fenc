#include <fenc/compress.hpp>
#include <fenc/secret.hpp>

#include "../common/wire.hpp"

#include <zstd.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace fenc::compress {

namespace {

using wire::IoChunkBytes;

constexpr int MaxZstdWindowLog = 23; // 8 MiB max decompression window (anti-DoS cap)

struct CCtxGuard {
    ZSTD_CCtx* ctx = nullptr;
    ~CCtxGuard() noexcept {
        if (ctx != nullptr) {
            ZSTD_freeCCtx(ctx);
        }
    }
};

struct DCtxGuard {
    ZSTD_DCtx* ctx = nullptr;
    ~DCtxGuard() noexcept {
        if (ctx != nullptr) {
            ZSTD_freeDCtx(ctx);
        }
    }
};

struct StackWiper {
    std::span<std::uint8_t> a;
    std::span<std::uint8_t> b;
    ~StackWiper() noexcept {
        detail::fallback_secure_zero(a);
        detail::fallback_secure_zero(b);
    }
};

} // namespace

Status compress_stream(Reader& reader, Writer& writer, int level, int workers) noexcept {
    if (workers < 0) {
        return std::unexpected(Error::Usage);
    }
    CCtxGuard guard{ZSTD_createCCtx()};
    if (guard.ctx == nullptr) {
        return std::unexpected(Error::NoMem);
    }
    if (ZSTD_isError(ZSTD_CCtx_setParameter(guard.ctx, ZSTD_c_compressionLevel, level)) != 0U) {
        return std::unexpected(Error::Usage);
    }
    if (workers > 0) {
        const int clamped = workers > MaxWorkers ? MaxWorkers : workers;
        // Gracefully fall back to single-threaded if libzstd lacks ZSTD_MULTITHREAD.
        (void)ZSTD_CCtx_setParameter(guard.ctx, ZSTD_c_nbWorkers, clamped);
    }
    if (level > 19 &&
        ZSTD_isError(ZSTD_CCtx_setParameter(guard.ctx, ZSTD_c_windowLog, MaxZstdWindowLog)) != 0U) {
        return std::unexpected(Error::Usage);
    }

    std::array<std::uint8_t, IoChunkBytes> in_buf{};
    std::array<std::uint8_t, IoChunkBytes> out_buf{};
    StackWiper wiper{in_buf, out_buf};

    for (;;) {
        auto got = reader.read(in_buf);
        if (!got.has_value()) {
            return std::unexpected(got.error());
        }
        if (*got > in_buf.size()) {
            return std::unexpected(Error::Io);
        }
        const bool eof = (*got == 0U);
        const ZSTD_EndDirective mode = eof ? ZSTD_e_end : ZSTD_e_continue;
        ZSTD_inBuffer input = {in_buf.data(), *got, 0U};

        bool finished = false;
        do {
            ZSTD_outBuffer output = {out_buf.data(), out_buf.size(), 0U};
            const std::size_t rem = ZSTD_compressStream2(guard.ctx, &output, &input, mode);
            if (ZSTD_isError(rem) != 0U) {
                return std::unexpected(Error::Internal);
            }
            if (output.pos > 0U) {
                if (auto st =
                        writer.write(std::span<const std::uint8_t>{out_buf.data(), output.pos});
                    !st.has_value()) {
                    return st;
                }
            }
            finished = eof ? (rem == 0U) : (input.pos == input.size);
        } while (!finished);

        if (eof) {
            return {};
        }
    }
}

Status decompress_stream(Reader& reader, Writer& writer,
                         std::uint64_t max_decompressed_bytes) noexcept {
    DCtxGuard guard{ZSTD_createDCtx()};
    if (guard.ctx == nullptr) {
        return std::unexpected(Error::NoMem);
    }
    if (ZSTD_isError(ZSTD_DCtx_setParameter(guard.ctx, ZSTD_d_windowLogMax, MaxZstdWindowLog)) !=
        0U) {
        return std::unexpected(Error::Internal);
    }

    std::array<std::uint8_t, IoChunkBytes> in_buf{};
    std::array<std::uint8_t, IoChunkBytes> out_buf{};
    StackWiper wiper{in_buf, out_buf};
    std::uint64_t total_out = 0U;
    std::size_t last_ret = 0U;
    bool seen_any_input = false;

    for (;;) {
        auto got = reader.read(in_buf);
        if (!got.has_value()) {
            return std::unexpected(got.error());
        }
        if (*got > in_buf.size()) {
            return std::unexpected(Error::Io);
        }
        if (*got == 0U) {
            if (!seen_any_input || last_ret != 0U) {
                return std::unexpected(Error::Format);
            }
            return {};
        }
        seen_any_input = true;

        ZSTD_inBuffer input = {in_buf.data(), *got, 0U};
        while (input.pos < input.size) {
            ZSTD_outBuffer output = {out_buf.data(), out_buf.size(), 0U};
            const std::size_t ret = ZSTD_decompressStream(guard.ctx, &output, &input);
            if (ZSTD_isError(ret) != 0U) {
                return std::unexpected(Error::Format);
            }
            last_ret = ret;
            if (output.pos > 0U) {
                if (output.pos > max_decompressed_bytes ||
                    total_out > max_decompressed_bytes - output.pos) {
                    return std::unexpected(Error::NoMem);
                }
                total_out += output.pos;
                if (auto st =
                        writer.write(std::span<const std::uint8_t>{out_buf.data(), output.pos});
                    !st.has_value()) {
                    return st;
                }
            }
        }
    }
}

namespace {

class ZstdCompressingReader final : public Reader {
  public:
    explicit ZstdCompressingReader(Reader& src, int level, int workers) noexcept
        : src_(src), ctx_(ZSTD_createCCtx()) {
        if (ctx_ != nullptr &&
            ZSTD_isError(ZSTD_CCtx_setParameter(ctx_, ZSTD_c_compressionLevel, level)) != 0U) {
            ZSTD_freeCCtx(ctx_);
            ctx_ = nullptr;
        }
        if (ctx_ != nullptr && workers > 0) {
            const int clamped = workers > MaxWorkers ? MaxWorkers : workers;
            (void)ZSTD_CCtx_setParameter(ctx_, ZSTD_c_nbWorkers, clamped);
        }
    }
    ZstdCompressingReader(const ZstdCompressingReader&) = delete;
    ZstdCompressingReader& operator=(const ZstdCompressingReader&) = delete;
    ~ZstdCompressingReader() noexcept override {
        if (ctx_ != nullptr) {
            ZSTD_freeCCtx(ctx_);
        }
        detail::fallback_secure_zero(in_buf_);
    }

    Result<std::size_t> read(std::span<std::uint8_t> dst) noexcept override {
        if (ctx_ == nullptr) {
            return std::unexpected(Error::NoMem);
        }
        if (dst.empty() || done_) {
            return std::size_t{0};
        }
        ZSTD_outBuffer out{dst.data(), dst.size(), 0U};
        while (out.pos == 0U && !done_) {
            if (in_pos_ == in_len_ && !src_eof_) {
                auto got = src_.read(in_buf_);
                if (!got.has_value()) {
                    return std::unexpected(got.error());
                }
                if (*got > in_buf_.size()) {
                    return std::unexpected(Error::Io);
                }
                in_pos_ = 0U;
                in_len_ = *got;
                src_eof_ = (*got == 0U);
            }
            ZSTD_inBuffer in{in_buf_.data(), in_len_, in_pos_};
            const ZSTD_EndDirective mode = src_eof_ ? ZSTD_e_end : ZSTD_e_continue;
            const std::size_t rem = ZSTD_compressStream2(ctx_, &out, &in, mode);
            if (ZSTD_isError(rem) != 0U) {
                return std::unexpected(Error::Internal);
            }
            in_pos_ = in.pos;
            if (src_eof_ && rem == 0U) {
                done_ = true;
                break;
            }
        }
        return out.pos;
    }

  private:
    Reader& src_;
    ZSTD_CCtx* ctx_ = nullptr;
    std::array<std::uint8_t, IoChunkBytes> in_buf_{};
    std::size_t in_pos_ = 0U;
    std::size_t in_len_ = 0U;
    bool src_eof_ = false;
    bool done_ = false;
};

class ZstdDecompressingWriter final : public Writer {
  public:
    explicit ZstdDecompressingWriter(Writer& dst, std::uint64_t max_bytes) noexcept
        : dst_(dst), max_bytes_(max_bytes), ctx_(ZSTD_createDCtx()) {
        if (ctx_ != nullptr && ZSTD_isError(ZSTD_DCtx_setParameter(ctx_, ZSTD_d_windowLogMax,
                                                                   MaxZstdWindowLog)) != 0U) {
            ZSTD_freeDCtx(ctx_);
            ctx_ = nullptr;
        }
    }
    ZstdDecompressingWriter(const ZstdDecompressingWriter&) = delete;
    ZstdDecompressingWriter& operator=(const ZstdDecompressingWriter&) = delete;
    ~ZstdDecompressingWriter() noexcept override {
        if (ctx_ != nullptr) {
            ZSTD_freeDCtx(ctx_);
        }
        detail::fallback_secure_zero(out_buf_);
    }

    Status write(std::span<const std::uint8_t> src) noexcept override {
        if (ctx_ == nullptr) {
            return std::unexpected(Error::NoMem);
        }
        if (src.empty()) {
            return {};
        }
        seen_any_ = true;
        ZSTD_inBuffer in{src.data(), src.size(), 0U};
        while (in.pos < in.size) {
            ZSTD_outBuffer out{out_buf_.data(), out_buf_.size(), 0U};
            const std::size_t ret = ZSTD_decompressStream(ctx_, &out, &in);
            if (ZSTD_isError(ret) != 0U) {
                return std::unexpected(Error::Format);
            }
            last_ret_ = ret;
            if (out.pos > 0U) {
                if (out.pos > max_bytes_ || total_out_ > max_bytes_ - out.pos) {
                    return std::unexpected(Error::NoMem);
                }
                total_out_ += out.pos;
                if (auto st = dst_.write(std::span<const std::uint8_t>{out_buf_.data(), out.pos});
                    !st.has_value()) {
                    return st;
                }
            }
        }
        return {};
    }

    [[nodiscard]] Status finish() const noexcept {
        if (!seen_any_ || last_ret_ != 0U) {
            return std::unexpected(Error::Format);
        }
        return {};
    }

  private:
    Writer& dst_;
    std::uint64_t max_bytes_ = 0U;
    std::uint64_t total_out_ = 0U;
    ZSTD_DCtx* ctx_ = nullptr;
    std::array<std::uint8_t, IoChunkBytes> out_buf_{};
    std::size_t last_ret_ = 0U;
    bool seen_any_ = false;
};

} // namespace

Status with_compressing_reader(Reader& source,
                               Status (*fn)(void* ctx, Reader& compressed_reader) noexcept,
                               void* ctx, int level, int workers) noexcept {
    if (fn == nullptr || workers < 0) {
        return std::unexpected(Error::Usage);
    }
    ZstdCompressingReader z_in{source, level, workers};
    return fn(ctx, z_in);
}

Status with_decompressing_writer(Writer& destination,
                                 Status (*fn)(void* ctx, Writer& compressed_writer) noexcept,
                                 void* ctx, std::uint64_t max_decompressed_bytes) noexcept {
    if (fn == nullptr) {
        return std::unexpected(Error::Usage);
    }
    ZstdDecompressingWriter z_out{destination, max_decompressed_bytes};
    auto st = fn(ctx, z_out);
    return st.has_value() ? z_out.finish() : st;
}

} // namespace fenc::compress
