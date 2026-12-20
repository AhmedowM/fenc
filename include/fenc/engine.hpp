#ifndef FENC_ENGINE_HPP
#define FENC_ENGINE_HPP

#include <fenc/buffer.hpp>
#include <fenc/error.hpp>
#include <fenc/ports.hpp>
#include <fenc/stream.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

namespace fenc {

// Ergonomic C++23 facade binding a stateless CryptoPort and AllocatorPort.
// Delegates directly to the zero-overhead free functions in stream.hpp/buffer.hpp.
class Engine {
public:
    Engine(CryptoPort& crypto, AllocatorPort alloc) noexcept
        : crypto_(crypto), alloc_(alloc) {}

    [[nodiscard]] Result<HeaderInfo> inspect_header(Reader& reader) const noexcept {
        return fenc::inspect_header(reader);
    }

    [[nodiscard]] Status encrypt_stream(
        const EncryptOptions& opts,
        Reader& reader,
        Writer& writer
    ) const noexcept {
        return fenc::encrypt_stream(crypto_, alloc_, opts, reader, writer);
    }

    [[nodiscard]] Status decrypt_stream(
        const DecryptOptions& opts,
        Reader& reader,
        Writer& writer
    ) const noexcept {
        return fenc::decrypt_stream(crypto_, alloc_, opts, reader, writer);
    }

    [[nodiscard]] Result<std::size_t> encrypt_buffer(
        const EncryptOptions& opts,
        std::span<const std::uint8_t> plain,
        std::span<std::uint8_t> out_cipher
    ) const noexcept {
        return fenc::encrypt_buffer(crypto_, alloc_, opts, plain, out_cipher);
    }

    [[nodiscard]] Result<std::size_t> decrypt_buffer(
        const DecryptOptions& opts,
        std::span<const std::uint8_t> cipher,
        std::span<std::uint8_t> out_plain
    ) const noexcept {
        return fenc::decrypt_buffer(crypto_, alloc_, opts, cipher, out_plain);
    }

    [[nodiscard]] Status verify_stream(
        const DecryptOptions& opts,
        Reader& reader
    ) const noexcept {
        NullWriter sink{};
        return fenc::decrypt_stream(crypto_, alloc_, opts, reader, sink);
    }

    [[nodiscard]] CryptoPort& crypto() const noexcept { return crypto_; }
    [[nodiscard]] AllocatorPort allocator() const noexcept { return alloc_; }

private:
    class NullWriter final : public Writer {
    public:
        Status write(std::span<const std::uint8_t>) noexcept override { return {}; }
    };

    CryptoPort& crypto_;
    AllocatorPort alloc_;
};

} // namespace fenc

#endif // FENC_ENGINE_HPP
