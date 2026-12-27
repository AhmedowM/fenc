/**
 * @file secret.hpp
 * @brief RAII memory buffer that zeroes sensitive bytes automatically on drop.
 */
#ifndef FENC_SECRET_HPP
#define FENC_SECRET_HPP

#include <fenc/error.hpp>
#include <fenc/ports.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>

namespace fenc {

namespace detail {

/**
 * @brief Volatile word/byte memory wipe used when no backend `secure_zero` callback is supplied.
 * @param buf Buffer to overwrite with zeroes.
 */
void fallback_secure_zero(std::span<std::uint8_t> buf) noexcept;

/**
 * @brief Constant-time byte-span comparison (never short-circuits on mismatch).
 */
[[nodiscard]] bool constant_time_equal(std::span<const std::uint8_t> a,
                                       std::span<const std::uint8_t> b) noexcept;

} // namespace detail

/**
 * @brief Non-copyable, movable RAII byte buffer that securely wipes memory on destruction.
 *
 * Allocates exclusively through an @ref AllocatorPort (no raw `new`/`delete`, no exceptions).
 * Use this instead of `std::string` or `std::vector` for passwords, keys, and scratch plaintext.
 */
class SecretBuffer {
  public:
    SecretBuffer() noexcept = default;

    SecretBuffer(const SecretBuffer&) = delete;
    SecretBuffer& operator=(const SecretBuffer&) = delete;

    SecretBuffer(SecretBuffer&& other) noexcept
        : data_(std::exchange(other.data_, nullptr)), size_(std::exchange(other.size_, 0U)),
          alloc_(std::exchange(other.alloc_, AllocatorPort{})),
          zero_fn_(std::exchange(other.zero_fn_, nullptr)) {}

    SecretBuffer& operator=(SecretBuffer&& other) noexcept {
        if (this != &other) {
            release();
            data_ = std::exchange(other.data_, nullptr);
            size_ = std::exchange(other.size_, 0U);
            alloc_ = std::exchange(other.alloc_, AllocatorPort{});
            zero_fn_ = std::exchange(other.zero_fn_, nullptr);
        }
        return *this;
    }

    ~SecretBuffer() noexcept { release(); }

    /**
     * @brief Allocates a zero-initialized @ref SecretBuffer of @p size bytes.
     * @param size Number of bytes to allocate (`0` returns an empty buffer with no allocation).
     * @param alloc Allocator callbacks to use for allocation and release.
     * @param zero_fn Optional backend wipe callback (defaults to @ref fallback_secure_zero).
     * @return Allocated @ref SecretBuffer, @ref Error::Usage if @p alloc is invalid,
     *         or @ref Error::NoMem if allocation fails.
     */
    [[nodiscard]] static Result<SecretBuffer>
    create(std::size_t size, AllocatorPort alloc,
           void (*zero_fn)(std::span<std::uint8_t>) noexcept = nullptr) noexcept {
        if (size == 0U) {
            return SecretBuffer{};
        }
        if (!alloc.is_valid()) {
            return std::unexpected(Error::Usage);
        }
        void* raw = alloc.alloc(alloc.ctx, size);
        if (raw == nullptr) {
            return std::unexpected(Error::NoMem);
        }
        auto* bytes = static_cast<std::uint8_t*>(raw);
        SecretBuffer buf;
        buf.data_ = bytes;
        buf.size_ = size;
        buf.alloc_ = alloc;
        buf.zero_fn_ = zero_fn;
        buf.wipe();
        return buf;
    }

    /** @brief Overwrites the buffer contents with zeroes without releasing the allocation. */
    void wipe() noexcept {
        if (data_ == nullptr || size_ == 0U) {
            return;
        }
        const std::span<std::uint8_t> view{data_, size_};
        if (zero_fn_ != nullptr) {
            zero_fn_(view);
        } else {
            detail::fallback_secure_zero(view);
        }
    }

    /** @brief Wipes and frees the owned buffer, resetting this object to empty. */
    void release() noexcept {
        if (data_ != nullptr) {
            wipe();
            if (alloc_.free != nullptr) {
                alloc_.free(alloc_.ctx, data_, size_);
            }
            data_ = nullptr;
            size_ = 0U;
            alloc_ = AllocatorPort{};
            zero_fn_ = nullptr;
        }
    }

    [[nodiscard]] std::span<std::uint8_t> span() noexcept { return {data_, size_}; }
    [[nodiscard]] std::span<const std::uint8_t> span() const noexcept { return {data_, size_}; }
    [[nodiscard]] std::uint8_t* data() noexcept { return data_; }
    [[nodiscard]] const std::uint8_t* data() const noexcept { return data_; }
    [[nodiscard]] std::size_t size() const noexcept { return size_; }
    [[nodiscard]] bool empty() const noexcept { return size_ == 0U; }

  private:
    std::uint8_t* data_ = nullptr;
    std::size_t size_ = 0U;
    AllocatorPort alloc_{};
    void (*zero_fn_)(std::span<std::uint8_t>) noexcept = nullptr;
};

/**
 * @brief Fixed-size, zero-heap-overhead RAII byte array that wipes itself on destruction.
 *
 * Non-copyable and movable to prevent accidental un-wiped secret copies; use @ref copy
 * when an explicit duplicate is required.
 * @tparam N Number of secret bytes.
 */
template <std::size_t N> class SecretArray {
  public:
    SecretArray() noexcept = default;

    SecretArray(const SecretArray&) = delete;
    SecretArray& operator=(const SecretArray&) = delete;

    SecretArray(SecretArray&& other) noexcept : data_(other.data_) { other.wipe(); }

    SecretArray& operator=(SecretArray&& other) noexcept {
        if (this != &other) {
            wipe();
            data_ = other.data_;
            other.wipe();
        }
        return *this;
    }

    ~SecretArray() noexcept { wipe(); }

    /** @brief Returns an explicit copy of this secret array. */
    [[nodiscard]] SecretArray copy() const noexcept {
        SecretArray out;
        out.data_ = data_;
        return out;
    }

    /** @brief Overwrites all bytes with zeroes in a way the compiler cannot optimize away. */
    void wipe() noexcept { detail::fallback_secure_zero(data_); }

    [[nodiscard]] std::span<std::uint8_t, N> span() noexcept { return data_; }
    [[nodiscard]] std::span<const std::uint8_t, N> span() const noexcept { return data_; }
    [[nodiscard]] operator std::span<std::uint8_t>() noexcept { return data_; }
    [[nodiscard]] operator std::span<const std::uint8_t>() const noexcept { return data_; }
    [[nodiscard]] operator std::span<std::uint8_t, N>() noexcept { return data_; }
    [[nodiscard]] operator std::span<const std::uint8_t, N>() const noexcept { return data_; }
    [[nodiscard]] std::uint8_t* data() noexcept { return data_.data(); }
    [[nodiscard]] const std::uint8_t* data() const noexcept { return data_.data(); }
    [[nodiscard]] static constexpr std::size_t size() noexcept { return N; }
    [[nodiscard]] static constexpr bool empty() noexcept { return N == 0U; }
    [[nodiscard]] std::uint8_t& operator[](std::size_t i) noexcept { return data_[i]; }
    [[nodiscard]] const std::uint8_t& operator[](std::size_t i) const noexcept { return data_[i]; }
    [[nodiscard]] bool operator==(const SecretArray& other) const noexcept {
        return detail::constant_time_equal(data_, other.data_);
    }

  private:
    std::array<std::uint8_t, N> data_{};
};

} // namespace fenc

#endif // FENC_SECRET_HPP
