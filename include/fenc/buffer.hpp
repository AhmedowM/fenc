#ifndef FENC_BUFFER_HPP
#define FENC_BUFFER_HPP

#include <fenc/error.hpp>
#include <fenc/ports.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

namespace fenc {

// Adapter reading sequentially from an immutable byte span.
class SpanReader final : public Reader {
public:
    explicit SpanReader(std::span<const std::uint8_t> data) noexcept : data_(data) {}
    [[nodiscard]] Result<std::size_t> read(std::span<std::uint8_t> dst) noexcept override;

private:
    std::span<const std::uint8_t> data_;
    std::size_t pos_ = 0;
};

// Adapter writing sequentially into a bounded caller-owned byte span.
class SpanWriter final : public Writer {
public:
    explicit SpanWriter(std::span<std::uint8_t> dst) noexcept : dst_(dst) {}
    [[nodiscard]] Status write(std::span<const std::uint8_t> src) noexcept override;
    [[nodiscard]] std::size_t bytes_written() const noexcept { return pos_; }

private:
    std::span<std::uint8_t> dst_;
    std::size_t pos_ = 0;
};

} // namespace fenc

#endif // FENC_BUFFER_HPP
