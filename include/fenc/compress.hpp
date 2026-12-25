/**
 * @file compress.hpp
 * @brief Optional single-pass streaming `zstd` compression layer (`FENC_WITH_ZSTD=ON`).
 *
 * Strictly outside `fenc_core`: operates purely over @ref fenc::Reader and @ref fenc::Writer
 * in constant memory so callers can compose `archive -> compress -> encrypt` in one pass.
 */
#ifndef FENC_COMPRESS_HPP
#define FENC_COMPRESS_HPP

#include <fenc/error.hpp>
#include <fenc/ports.hpp>

#include <cstdint>

namespace fenc::compress {

/** @brief Default `zstd` compression level (`3`, balanced speed/ratio). */
inline constexpr int DefaultLevel = 3;

/** @brief Default decompression bomb cap (64 GiB). */
inline constexpr std::uint64_t DefaultMaxDecompressedBytes = 64ULL * 1024ULL * 1024ULL * 1024ULL;

/**
 * @brief Compresses @p reader into @p writer using single-pass `ZSTD_compressStream2`.
 * @param reader Uncompressed input stream.
 * @param writer Compressed output stream.
 * @param level `zstd` compression level (e.g. `1..19`; default @ref DefaultLevel).
 */
[[nodiscard]] Status compress_stream(
    Reader& reader,
    Writer& writer,
    int level = DefaultLevel
) noexcept;

/**
 * @brief Decompresses @p reader into @p writer using single-pass `ZSTD_decompressStream`.
 * @param reader Compressed input stream.
 * @param writer Decompressed output stream.
 * @param max_decompressed_bytes Hard cap on emitted output bytes (returns @ref Error::NoMem
 *                               immediately if exceeded, preventing decompression bombs).
 */
[[nodiscard]] Status decompress_stream(
    Reader& reader,
    Writer& writer,
    std::uint64_t max_decompressed_bytes = DefaultMaxDecompressedBytes
) noexcept;

} // namespace fenc::compress

#endif // FENC_COMPRESS_HPP
