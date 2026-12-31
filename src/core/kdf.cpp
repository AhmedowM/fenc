#include <fenc/kdf.hpp>

#include "codec.hpp"
#include <fenc/secret.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>

namespace fenc::kdf {

namespace {

constexpr std::size_t Blake2bBlockBytes = 128U;
constexpr std::uint8_t IpadByte = 0x36U;
constexpr std::uint8_t OpadByte = 0x5CU;

// Precomputed RFC 2104 HMAC-BLAKE2b-256 pads (avoids re-hashing key & rebuilding pads in loops).
struct PreparedHmacKey {
    CryptoPort* crypto = nullptr;
    std::array<std::uint8_t, Blake2bBlockBytes> ipad{};
    std::array<std::uint8_t, Blake2bBlockBytes> opad{};

    PreparedHmacKey() noexcept = default;
    PreparedHmacKey(const PreparedHmacKey&) = delete;
    PreparedHmacKey& operator=(const PreparedHmacKey&) = delete;
    PreparedHmacKey(PreparedHmacKey&&) = delete;
    PreparedHmacKey& operator=(PreparedHmacKey&&) = delete;
    ~PreparedHmacKey() noexcept {
        if (crypto != nullptr) {
            crypto->secure_zero(ipad);
            crypto->secure_zero(opad);
        }
    }

    [[nodiscard]] Status init(CryptoPort& c, AllocatorPort alloc,
                              std::span<const std::uint8_t> key) noexcept {
        crypto = &c;
        std::array<std::uint8_t, Blake2bBlockBytes> k_block{};
        struct BlockWiper {
            CryptoPort& cp;
            std::span<std::uint8_t> b;
            BlockWiper(CryptoPort& c_in, std::span<std::uint8_t> b_in) noexcept
                : cp(c_in), b(b_in) {}
            BlockWiper(const BlockWiper&) = delete;
            BlockWiper& operator=(const BlockWiper&) = delete;
            BlockWiper(BlockWiper&&) = delete;
            BlockWiper& operator=(BlockWiper&&) = delete;
            ~BlockWiper() noexcept { cp.secure_zero(b); }
        } bw{c, k_block};

        if (key.size() > Blake2bBlockBytes) {
            auto kh = c.create_blake2b_256(alloc);
            if (!kh.has_value()) {
                return std::unexpected(kh.error());
            }
            if (auto st = (*kh)->update(key); !st.has_value()) {
                return st;
            }
            if (auto st = (*kh)->finalize(std::span<std::uint8_t, limits::DigestBytes>{
                    k_block.data(), limits::DigestBytes});
                !st.has_value()) {
                return st;
            }
        } else if (!key.empty()) {
            std::copy(key.begin(), key.end(), k_block.begin());
        }

        for (std::size_t i = 0U; i < Blake2bBlockBytes; ++i) {
            ipad[i] = static_cast<std::uint8_t>(k_block[i] ^ IpadByte);
            opad[i] = static_cast<std::uint8_t>(k_block[i] ^ OpadByte);
        }
        return {};
    }

    [[nodiscard]] Status mac(AllocatorPort alloc,
                             std::span<const std::span<const std::uint8_t>> parts,
                             std::span<std::uint8_t, limits::DigestBytes> out_mac) const noexcept {
        std::array<std::uint8_t, limits::DigestBytes> inner_digest{};
        struct DigestWiper {
            CryptoPort& cp;
            std::span<std::uint8_t> d;
            DigestWiper(CryptoPort& c_in, std::span<std::uint8_t> d_in) noexcept
                : cp(c_in), d(d_in) {}
            DigestWiper(const DigestWiper&) = delete;
            DigestWiper& operator=(const DigestWiper&) = delete;
            DigestWiper(DigestWiper&&) = delete;
            DigestWiper& operator=(DigestWiper&&) = delete;
            ~DigestWiper() noexcept { cp.secure_zero(d); }
        } dw{*crypto, inner_digest};

        auto ih = crypto->create_blake2b_256(alloc);
        if (!ih.has_value()) {
            return std::unexpected(ih.error());
        }
        if (auto st = (*ih)->update(ipad); !st.has_value()) {
            return st;
        }
        for (const auto part : parts) {
            if (!part.empty()) {
                if (auto st = (*ih)->update(part); !st.has_value()) {
                    return st;
                }
            }
        }
        if (auto st = (*ih)->finalize(inner_digest); !st.has_value()) {
            return st;
        }

        auto oh = crypto->create_blake2b_256(alloc);
        if (!oh.has_value()) {
            return std::unexpected(oh.error());
        }
        if (auto st = (*oh)->update(opad); !st.has_value()) {
            return st;
        }
        if (auto st = (*oh)->update(inner_digest); !st.has_value()) {
            return st;
        }
        return (*oh)->finalize(out_mac);
    }
};

// RFC 2104 HMAC instantiated with BLAKE2b-256 (B = 128, L = 32).
// Works with any CryptoPort implementing create_blake2b_256().
[[nodiscard]] Status
hmac_blake2b_256(CryptoPort& crypto, AllocatorPort alloc, std::span<const std::uint8_t> key,
                 std::span<const std::span<const std::uint8_t>> parts,
                 std::span<std::uint8_t, limits::DigestBytes> out_mac) noexcept {
    PreparedHmacKey prepared{};
    if (auto st = prepared.init(crypto, alloc, key); !st.has_value()) {
        return st;
    }
    return prepared.mac(alloc, parts, out_mac);
}

} // namespace

Status derive_subkey(CryptoPort& crypto, AllocatorPort alloc, std::span<const std::uint8_t> ikm,
                     std::span<const std::uint8_t> context, std::uint64_t id,
                     std::span<std::uint8_t, SubkeyBytes> out_key) noexcept {
    if (ikm.empty()) {
        return std::unexpected(Error::Usage);
    }

    constexpr std::array<std::uint8_t, 19> DomainTag = {'f', 'e', 'n', 'c', '-', 'k', 'd',
                                                        'f', '-', 's', 'u', 'b', 'k', 'e',
                                                        'y', '-', 'v', '1', '\0'};
    std::array<std::uint8_t, 8> ctx_len_le{};
    codec::write_u64_le(ctx_len_le, static_cast<std::uint64_t>(context.size()));
    std::array<std::uint8_t, 8> id_le{};
    codec::write_u64_le(id_le, id);

    const std::array<std::span<const std::uint8_t>, 4> parts = {
        DomainTag,
        ctx_len_le,
        context,
        id_le,
    };
    return hmac_blake2b_256(crypto, alloc, ikm, parts, out_key);
}

Status expand(CryptoPort& crypto, AllocatorPort alloc, std::span<const std::uint8_t> prk,
              std::span<const std::uint8_t> info, std::span<std::uint8_t> out_bytes) noexcept {
    if (prk.empty() || out_bytes.size() > MaxExpandBytes) {
        return std::unexpected(Error::Usage);
    }
    if (out_bytes.empty()) {
        return {};
    }

    PreparedHmacKey prepared{};
    if (auto st = prepared.init(crypto, alloc, prk); !st.has_value()) {
        return st;
    }

    std::array<std::uint8_t, limits::DigestBytes> prev_block{};
    struct Wiper {
        CryptoPort& c;
        std::span<std::uint8_t> b;
        ~Wiper() noexcept { c.secure_zero(b); }
    } wiper{crypto, prev_block};

    std::size_t written = 0U;
    std::uint8_t counter = 1U;
    while (written < out_bytes.size()) {
        const std::span<const std::uint8_t> prev_span =
            (counter == 1U) ? std::span<const std::uint8_t>{}
                            : std::span<const std::uint8_t>{prev_block};
        const std::span<const std::uint8_t> ctr_span{&counter, 1U};
        const std::array<std::span<const std::uint8_t>, 3> parts = {
            prev_span,
            info,
            ctr_span,
        };
        if (auto st = prepared.mac(alloc, parts, prev_block); !st.has_value()) {
            crypto.secure_zero(out_bytes);
            return st;
        }
        const std::size_t copy_n = std::min(limits::DigestBytes, out_bytes.size() - written);
        std::copy_n(prev_block.begin(), copy_n,
                    out_bytes.begin() + static_cast<std::ptrdiff_t>(written));
        written += copy_n;
        ++counter;
    }
    return {};
}

} // namespace fenc::kdf
