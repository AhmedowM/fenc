#include <fenc/envelope.hpp>

#include "../common/wire.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace fenc::envelope {

namespace {

using wire::get_u16_le;
using wire::KeyWiper;
using wire::put_u16_le;
using wire::read_exact;

constexpr std::size_t PreambleBytes = 7U; // Magic(4) + Version(1) + Count(2)
constexpr std::size_t SlotBytes = limits::XWingCiphertextBytes + limits::StreamHeaderBytes +
                                  limits::KeyBytes + limits::AeadTagBytes;
constexpr std::size_t WrapAadBytes = PreambleBytes + 2U; // Preamble || recipient_index(u16 LE)

void build_wrap_aad(std::uint16_t recipient_count, std::uint16_t recipient_index,
                    std::span<std::uint8_t, WrapAadBytes> out) noexcept {
    std::copy(Magic.begin(), Magic.end(), out.begin());
    out[4] = FormatVersion;
    put_u16_le(std::span<std::uint8_t, 2>{out.data() + 5U, 2U}, recipient_count);
    put_u16_le(std::span<std::uint8_t, 2>{out.data() + 7U, 2U}, recipient_index);
}

} // namespace

Status Envelope::encrypt(const EncryptOptions& opts, std::span<const PublicKey> recipients,
                         Reader& reader, Writer& writer) const noexcept {
    auto& crypto = engine_.crypto();
    const auto alloc = engine_.allocator();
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

    auto wrap_one_slot = [&](std::uint16_t i, std::span<std::uint8_t> out_slot) noexcept -> Status {
        std::array<std::uint8_t, limits::XWingSharedSecretBytes> wrap_key{};
        KeyWiper wk_wiper{crypto, wrap_key};
        std::array<std::uint8_t, WrapAadBytes> aad{};

        auto kem_ct = std::span<std::uint8_t, limits::XWingCiphertextBytes>{
            out_slot.data(), limits::XWingCiphertextBytes};
        auto wrap_hdr = std::span<std::uint8_t, limits::StreamHeaderBytes>{
            out_slot.data() + limits::XWingCiphertextBytes, limits::StreamHeaderBytes};
        auto wrapped_dek = std::span<std::uint8_t>{out_slot.data() + limits::XWingCiphertextBytes +
                                                       limits::StreamHeaderBytes,
                                                   limits::KeyBytes + limits::AeadTagBytes};

        if (auto st = crypto.xwing_enc(kem_ct, wrap_key, recipients[i]); !st.has_value()) {
            return st;
        }
        auto enc =
            crypto.create_stream_encryptor(AeadId::XChaCha20Poly1305, wrap_key, wrap_hdr, alloc);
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
        return {};
    };

    if (opts.executor.is_valid() && count >= 2U) {
        auto slots_buf = SecretBuffer::create(static_cast<std::size_t>(count) * SlotBytes, alloc);
        if (!slots_buf.has_value()) {
            return std::unexpected(slots_buf.error());
        }
        auto all_slots = slots_buf->span();
        std::atomic<int> first_err{0};

        struct DispatchCtx {
            decltype(wrap_one_slot)* fn;
            std::span<std::uint8_t> all;
            std::atomic<int>* err;
        } dctx{&wrap_one_slot, all_slots, &first_err};

        opts.executor.parallel_for(
            opts.executor.ctx, count,
            [](void* raw, std::size_t idx) noexcept {
                auto* c = static_cast<DispatchCtx*>(raw);
                if (c->err->load(std::memory_order_relaxed) != 0) {
                    return;
                }
                auto st = (*c->fn)(static_cast<std::uint16_t>(idx),
                                   c->all.subspan(idx * SlotBytes, SlotBytes));
                if (!st.has_value()) {
                    int expected = 0;
                    c->err->compare_exchange_strong(expected, static_cast<int>(st.error()),
                                                    std::memory_order_relaxed);
                }
            },
            &dctx);

        const int err_code = first_err.load(std::memory_order_relaxed);
        if (err_code != 0) {
            return std::unexpected(static_cast<Error>(err_code));
        }
        if (auto st = writer.write(all_slots); !st.has_value()) {
            return st;
        }
    } else {
        std::array<std::uint8_t, SlotBytes> slot_buf{};
        for (std::uint16_t i = 0U; i < count; ++i) {
            if (auto st = wrap_one_slot(i, slot_buf); !st.has_value()) {
                return st;
            }
            if (auto st = writer.write(slot_buf); !st.has_value()) {
                return st;
            }
        }
    }

    fenc::EncryptOptions stream_opts{};
    stream_opts.key_mode = KeyMode::RawKey256;
    stream_opts.aead_id = opts.aead_id;
    stream_opts.compression_id = opts.compression_id;
    stream_opts.chunk_size = opts.chunk_size;
    stream_opts.secret = dek;
    stream_opts.scratch = opts.scratch;

    const Engine engine{crypto, alloc};
    return engine.encrypt_stream(stream_opts, reader, writer);
}

Status Envelope::decrypt(const DecryptOptions& opts, const SecretKey& recipient_sk, Reader& reader,
                         Writer& writer) const noexcept {
    auto& crypto = engine_.crypto();
    const auto alloc = engine_.allocator();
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
    std::array<std::uint8_t, limits::KeyBytes> candidate_dek{};
    KeyWiper cand_wiper{crypto, candidate_dek};
    std::array<std::uint8_t, SlotBytes> slot_buf{};
    std::array<std::uint8_t, WrapAadBytes> aad{};
    bool found = false;

    for (std::uint16_t i = 0U; i < count; ++i) {
        if (auto st = read_exact(reader, slot_buf); !st.has_value()) {
            return st;
        }

        const auto kem_ct = std::span<const std::uint8_t, limits::XWingCiphertextBytes>{
            slot_buf.data(), limits::XWingCiphertextBytes};
        const auto wrap_hdr = std::span<const std::uint8_t, limits::StreamHeaderBytes>{
            slot_buf.data() + limits::XWingCiphertextBytes, limits::StreamHeaderBytes};
        const auto wrapped_dek = std::span<const std::uint8_t>{
            slot_buf.data() + limits::XWingCiphertextBytes + limits::StreamHeaderBytes,
            limits::KeyBytes + limits::AeadTagBytes};

        // Always execute decapsulation across all slots to avoid leaking recipient slot index.
        auto dec_st = crypto.xwing_dec(wrap_key, kem_ct, recipient_sk);
        if (!dec_st.has_value()) {
            crypto.secure_zero(wrap_key);
            continue;
        }
        auto dec =
            crypto.create_stream_decryptor(AeadId::XChaCha20Poly1305, wrap_key, wrap_hdr, alloc);
        if (!dec.has_value()) {
            crypto.secure_zero(wrap_key);
            continue;
        }
        build_wrap_aad(count, i, aad);
        bool is_final = false;
        auto pt_len = (*dec)->pull(wrapped_dek, aad, candidate_dek, is_final);
        crypto.secure_zero(wrap_key);
        if (!found && pt_len.has_value() && is_final && *pt_len == limits::KeyBytes) {
            std::copy(candidate_dek.begin(), candidate_dek.end(), dek.begin());
            found = true;
        }
        crypto.secure_zero(candidate_dek);
    }

    if (!found) {
        return std::unexpected(Error::Auth);
    }

    fenc::DecryptOptions stream_opts{};
    stream_opts.key_mode = KeyMode::RawKey256;
    stream_opts.secret = dek;
    stream_opts.scratch = opts.scratch;

    return engine_.decrypt_stream(stream_opts, reader, writer);
}

} // namespace fenc::envelope
