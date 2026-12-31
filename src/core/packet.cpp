#include <fenc/packet.hpp>

#include "codec.hpp"

#include <cstddef>

namespace fenc::packet {

Result<std::size_t> seal(CryptoPort& crypto, AeadId aead,
                         std::span<const std::uint8_t, limits::KeyBytes> key,
                         std::span<const std::uint8_t> nonce, std::span<const std::uint8_t> aad,
                         std::span<const std::uint8_t> plaintext,
                         std::span<std::uint8_t> out_ciphertext) noexcept {
    const std::size_t expected_nonce = nonce_bytes(aead);
    if (expected_nonce == 0U) {
        return std::unexpected(Error::Unsupported);
    }
    if (nonce.size() != expected_nonce) {
        return std::unexpected(Error::Usage);
    }
    std::size_t needed = 0U;
    if (!codec::checked_add(plaintext.size(), limits::PacketTagBytes, needed)) {
        return std::unexpected(Error::Format);
    }
    if (out_ciphertext.size() < needed) {
        return std::unexpected(Error::NoMem);
    }
    return crypto.aead_seal(aead, key, nonce, aad, plaintext, out_ciphertext);
}

Result<std::size_t> open(CryptoPort& crypto, AeadId aead,
                         std::span<const std::uint8_t, limits::KeyBytes> key,
                         std::span<const std::uint8_t> nonce, std::span<const std::uint8_t> aad,
                         std::span<const std::uint8_t> ciphertext,
                         std::span<std::uint8_t> out_plaintext) noexcept {
    const std::size_t expected_nonce = nonce_bytes(aead);
    if (expected_nonce == 0U) {
        return std::unexpected(Error::Unsupported);
    }
    if (nonce.size() != expected_nonce) {
        return std::unexpected(Error::Usage);
    }
    if (ciphertext.size() < limits::PacketTagBytes) {
        return std::unexpected(Error::Auth);
    }
    const std::size_t pt_len = ciphertext.size() - limits::PacketTagBytes;
    if (out_plaintext.size() < pt_len) {
        return std::unexpected(Error::NoMem);
    }
    auto res = crypto.aead_open(aead, key, nonce, aad, ciphertext, out_plaintext);
    if (!res.has_value() && pt_len > 0U) {
        crypto.secure_zero(out_plaintext.subspan(0U, pt_len));
    }
    return res;
}

} // namespace fenc::packet
