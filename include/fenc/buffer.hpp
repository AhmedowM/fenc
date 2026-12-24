/**
 * @file buffer.hpp
 * @brief Non-owning in-memory @ref fenc::Reader and @ref fenc::Writer adapters.
 */
#ifndef FENC_BUFFER_HPP
#define FENC_BUFFER_HPP

#include <fenc/error.hpp>
#include <fenc/ports.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

namespace fenc {

/**
 * @brief Sequential @ref Reader adapter backed by an immutable byte span.
 */
class SpanReader final : public Reader {
  public:
    /**
     * @brief Constructs a reader over @p data.
     * @param data Caller-owned buffer that must outlive this reader.
     */
    explicit SpanReader(std::span<const std::uint8_t> data) noexcept : data_(data) {}

    /**
     * @brief Copies up to `dst.size()` unread bytes into @p dst.
     * @param dst Destination span.
     * @return Number of bytes read, or `0` at end-of-input.
     */
    [[nodiscard]] Result<std::size_t> read(std::span<std::uint8_t> dst) noexcept override;

  private:
    std::span<const std::uint8_t> data_;
    std::size_t pos_ = 0;
};

/**
 * @brief Sequential @ref Writer adapter backed by a bounded mutable byte span.
 */
class SpanWriter final : public Writer {
  public:
    /**
     * @brief Constructs a writer targeting @p dst.
     * @param dst Caller-owned output buffer that must outlive this writer.
     */
    explicit SpanWriter(std::span<std::uint8_t> dst) noexcept : dst_(dst) {}

    /**
     * @brief Appends @p src into the remaining capacity of the destination span.
     * @param src Bytes to write.
     * @return Empty @ref Status on success, or @ref Error::NoMem if capacity is exceeded.
     */
    [[nodiscard]] Status write(std::span<const std::uint8_t> src) noexcept override;

    /** @brief Returns the total number of bytes written so far. */
    [[nodiscard]] std::size_t bytes_written() const noexcept { return pos_; }

  private:
    std::span<std::uint8_t> dst_;
    std::size_t pos_ = 0;
};

} // namespace fenc

#endif // FENC_BUFFER_HPP
