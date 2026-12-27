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
                if (auto st = writer.write(std::span<const std::uint8_t>{out_buf.data(), output.pos});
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

Status decompress_stream(
    Reader& reader,
    Writer& writer,
    std::uint64_t max_decompressed_bytes
) noexcept {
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
                if (auto st = writer.write(std::span<const std::uint8_t>{out_buf.data(), output.pos});
                    !st.has_value()) {
                    return st;
                }
            }
        }
    }
}

struct StackWiper {
    std::span<std::uint8_t> a;
    std::span<std::uint8_t> b;
    ~StackWiper() noexcept {
        detail::fallback_secure_zero(a);
        detail::fallback_secure_zero(b);
    }
};

} // namespace fenc::compress
