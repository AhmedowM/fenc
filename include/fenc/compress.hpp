/**
 * @file compress.hpp
 * @brief Optional single-pass streaming compression layer.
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

/** @brief Default compression level (`3`, balanced speed and ratio). */
inline constexpr int DefaultLevel = 3;

/** @brief Maximum zstd compression worker threads (`64`). */
inline constexpr int MaxWorkers = 64;

/** @brief Default decompression bomb cap (64 GiB). */
inline constexpr std::uint64_t DefaultMaxDecompressedBytes = 64ULL * 1024ULL * 1024ULL * 1024ULL;

/**
 * @brief Compresses @p reader into @p writer in a single pass with constant memory.
 * @param reader Uncompressed input stream.
 * @param writer Compressed output stream.
 * @param level Compression level (e.g. `1..19`; default @ref DefaultLevel).
 * @param workers Number of zstd background worker threads (`0` = single-threaded default;
 *                positive values are clamped to @ref MaxWorkers and fall back cleanly to
 *                single-threaded if `libzstd` was built without multi-threading).
 */
[[nodiscard]] Status compress_stream(Reader& reader, Writer& writer, int level = DefaultLevel,
                                     int workers = 0) noexcept;

/**
 * @brief Decompresses @p reader into @p writer in a single pass with constant memory.
 * @param reader Compressed input stream.
 * @param writer Decompressed output stream.
 * @param max_decompressed_bytes Hard cap on emitted output bytes (returns @ref Error::NoMem
 *                               immediately if exceeded, preventing decompression bombs).
 */
[[nodiscard]] Status
decompress_stream(Reader& reader, Writer& writer,
                  std::uint64_t max_decompressed_bytes = DefaultMaxDecompressedBytes) noexcept;

/**
 * @brief Wraps @p source in a single-pass streaming zstd compressing @ref Reader and invokes @p fn.
 *
 * Allows callers (such as `fenc_cli`) to stream `source -> zstd -> encrypt_stream` in one pass
 * without writing temp files or including `<zstd.h>`.
 */
[[nodiscard]] Status
with_compressing_reader(Reader& source, Status (*fn)(void* ctx, Reader& compressed_reader) noexcept,
                        void* ctx, int level = DefaultLevel, int workers = 0) noexcept;

/**
 * @brief Wraps @p destination in a single-pass streaming zstd decompressing @ref Writer with
 *        a hard bomb cap and invokes @p fn.
 */
[[nodiscard]] Status with_decompressing_writer(
    Writer& destination, Status (*fn)(void* ctx, Writer& compressed_writer) noexcept, void* ctx,
    std::uint64_t max_decompressed_bytes = DefaultMaxDecompressedBytes) noexcept;

} // namespace fenc::compress

#endif // FENC_COMPRESS_HPP
