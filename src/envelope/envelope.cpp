#include <fenc/envelope.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace fenc::envelope {

namespace {

constexpr std::size_t PreambleBytes = 7U; // Magic(4) + Version(1) + Count(2)
constexpr std::size_t SlotBytes =
    limits::XWingCiphertextBytes + limits::StreamHeaderBytes + limits::KeyBytes +
    limits::AeadTagBytes;
constexpr std::size_t WrapAadBytes = PreambleBytes + 2U; // Preamble || recipient_index(u16 LE)

void put_u16_le(std::span<std::uint8_t, 2> dst, std::uint16_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>(v & 0xFFU);
    dst[1] = static_cast<std::uint8_t>((v >> 8U) & 0xFFU);
}

std::uint16_t get_u16_le(std::span<const std::uint8_t, 2> src) noexcept {
    return static_cast<std::uint16_t>(src[0]) |
           static_cast<std::uint16_t>(static_cast<std::uint16_t>(src[1]) << 8U);
}

Status read_exact(Reader& r, std::span<std::uint8_t> dst) noexcept {
    std::size_t off = 0U;
    while (off < dst.size()) {
        auto got = r.read(dst.subspan(off));
        if (!got.has_value()) {
            return std::unexpected(got.error());
        }
        if (*got == 0U) {
            return std::unexpected(Error::Format);
        }
        off += *got;
    }
    return {};
}

struct KeyWiper {
    CryptoPort& crypto;
    std::span<std::uint8_t> buf;
    ~KeyWiper() noexcept { crypto.secure_zero(buf); }
};

void build_wrap_aad(
    std::uint16_t recipient_count,
    std::uint16_t recipient_index,
    std::span<std::uint8_t, WrapAadBytes> out
) noexcept {
    std::copy(Magic.begin(), Magic.end(), out.begin());
    out[4] = FormatVersion;
    put_u16_le(std::span<std::uint8_t, 2>{out.data() + 5U, 2U}, recipient_count);
    put_u16_le(std::span<std::uint8_t, 2>{out.data() + 7U, 2U}, recipient_index);
}

} // namespace

Status encrypt_multi_recipient(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const EncryptOptions& opts,
    std::span<const PublicKey> recipients,
    Reader& reader,
    Writer& writer
) noexcept {
    if (recipients.empty() || recipients.size() > MaxRecipients) {
        return std::unexpected(Error::Usage);
    }

    std::array<std::uint8_t, limits::KeyBytes> dek{};
    KeyWiper dek_wiper{crypto, dek};
    if (auto st = crypto.random_bytes(dek); !st.has_value()) {
        return st;
    }

    const auto count = static_cast<std::uint16_t>(recipients.size());
    std::array<std::uint8_t, PreambleBytes> preamble{};
    std::copy(Magic.begin(), Magic.end(), preamble.begin());
    preamble[4] = FormatVersion;
    put_u16_le(std::span<std::uint8_t, 2>{preamble.data() + 5U, 2U}, count);
    if (auto st = writer.write(preamble); !st.has_value()) {
        return st;
    }

    std::array<std::uint8_t, SlotBytes> slot_buf{};
    std::array<std::uint8_t, limits::XWingSharedSecretBytes> wrap_key{};
    KeyWiper wk_wiper{crypto, wrap_key};
    std::array<std::uint8_t, WrapAadBytes> aad{};

    for (std::uint16_t i = 0U; i < count; ++i) {
        auto kem_ct = std::span<std::uint8_t, limits::XWingCiphertextBytes>{
            slot_buf.data(), limits::XWingCiphertextBytes};
        auto wrap_hdr = std::span<std::uint8_t, limits::StreamHeaderBytes>{
            slot_buf.data() + limits::XWingCiphertextBytes, limits::StreamHeaderBytes};
        auto wrapped_dek = std::span<std::uint8_t>{
            slot_buf.data() + limits::XWingCiphertextBytes + limits::StreamHeaderBytes,
            limits::KeyBytes + limits::AeadTagBytes};

        if (auto st = crypto.xwing_enc(kem_ct, wrap_key, recipients[i]); !st.has_value()) {
            return st;
        }
        auto enc = crypto.create_stream_encryptor(
            AeadId::XChaCha20Poly1305, wrap_key, wrap_hdr, alloc
        );
        if (!enc.has_value()) {
            return std::unexpected(enc.error());
        }
        build_wrap_aad(count, i, aad);
        auto written = (*enc)->push(dek, aad, true, wrapped_dek);
        crypto.secure_zero(wrap_key);
        if (!written.has_value()) {
            return std::unexpected(written.error());
        }
        if (*written != wrapped_dek.size()) {
            return std::unexpected(Error::Internal);
        }
        if (auto st = writer.write(slot_buf); !st.has_value()) {
            return st;
        }
    }

    fenc::EncryptOptions stream_opts{};
    stream_opts.key_mode = KeyMode::RawKey256;
    stream_opts.aead_id = AeadId::XChaCha20Poly1305;
    stream_opts.compression_id = opts.compression_id;
    stream_opts.chunk_size = opts.chunk_size;
    stream_opts.secret = dek;
    stream_opts.scratch = opts.scratch;

    const Engine engine{crypto, alloc};
    return engine.encrypt_stream(stream_opts, reader, writer);
}

Status decrypt_multi_recipient(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const DecryptOptions& opts,
    const SecretKey& recipient_sk,
    Reader& reader,
    Writer& writer
) noexcept {
    std::array<std::uint8_t, PreambleBytes> preamble{};
    if (auto st = read_exact(reader, preamble); !st.has_value()) {
        return st;
    }
    if (!std::equal(Magic.begin(), Magic.end(), preamble.begin())) {
        return std::unexpected(Error::Format);
    }
    if (preamble[4] != FormatVersion) {
        return std::unexpected(Error::Unsupported);
    }

    const std::uint16_t count =
        get_u16_le(std::span<const std::uint8_t, 2>{preamble.data() + 5U, 2U});
    if (count == 0U || count > MaxRecipients) {
        return std::unexpected(Error::Format);
    }

    std::array<std::uint8_t, limits::KeyBytes> dek{};
    KeyWiper dek_wiper{crypto, dek};
    std::array<std::uint8_t, limits::XWingSharedSecretBytes> wrap_key{};
    KeyWiper wk_wiper{crypto, wrap_key};
    std::array<std::uint8_t, SlotBytes> slot_buf{};
    std::array<std::uint8_t, WrapAadBytes> aad{};
    bool found = false;

    for (std::uint16_t i = 0U; i < count; ++i) {
        if (auto st = read_exact(reader, slot_buf); !st.has_value()) {
            return st;
        }
        if (found) {
            continue;
        }

        const auto kem_ct = std::span<const std::uint8_t, limits::XWingCiphertextBytes>{
            slot_buf.data(), limits::XWingCiphertextBytes};
        const auto wrap_hdr = std::span<const std::uint8_t, limits::StreamHeaderBytes>{
            slot_buf.data() + limits::XWingCiphertextBytes, limits::StreamHeaderBytes};
        const auto wrapped_dek = std::span<const std::uint8_t>{
            slot_buf.data() + limits::XWingCiphertextBytes + limits::StreamHeaderBytes,
            limits::KeyBytes + limits::AeadTagBytes};

        auto dec_st = crypto.xwing_dec(wrap_key, kem_ct, recipient_sk);
        if (!dec_st.has_value()) {
            crypto.secure_zero(wrap_key);
            continue;
        }
        auto dec = crypto.create_stream_decryptor(
            AeadId::XChaCha20Poly1305, wrap_key, wrap_hdr, alloc
        );
        if (!dec.has_value()) {
            crypto.secure_zero(wrap_key);
            continue;
        }
        build_wrap_aad(count, i, aad);
        bool is_final = false;
        auto pt_len = (*dec)->pull(wrapped_dek, aad, dek, is_final);
        crypto.secure_zero(wrap_key);
        if (pt_len.has_value() && is_final && *pt_len == limits::KeyBytes) {
            found = true;
        } else {
            crypto.secure_zero(dek);
        }
    }

    if (!found) {
        return std::unexpected(Error::Auth);
    }

    fenc::DecryptOptions stream_opts{};
    stream_opts.key_mode = KeyMode::RawKey256;
    stream_opts.secret = dek;
    stream_opts.scratch = opts.scratch;

    const Engine engine{crypto, alloc};
    return engine.decrypt_stream(stream_opts, reader, writer);
}

} // namespace fenc::envelope
