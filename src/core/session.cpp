#include <fenc/session.hpp>

#include "codec.hpp"
#include "framing.hpp"
#include "header.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <utility>

namespace fenc {

namespace {
namespace session_detail {

constexpr std::size_t RecordLenBytes = 4U;

[[nodiscard]] Status derive_or_copy_session_key(
    CryptoPort& crypto,
    AllocatorPort alloc,
    KeyMode key_mode,
    std::span<const std::uint8_t> secret,
    std::span<const std::uint8_t> keyfile,
    std::span<const std::uint8_t, limits::SaltBytes> salt,
    const KdfParams& kdf,
    std::uint32_t max_mem_kib,
    std::span<std::uint8_t, limits::KeyBytes> out_key
) noexcept {
    if (key_mode == KeyMode::RawKey256) {
        if (!keyfile.empty() || secret.size() != limits::KeyBytes) {
            return std::unexpected(Error::Usage);
        }
        std::copy(secret.begin(), secret.end(), out_key.begin());
        return {};
    }
    if (key_mode == KeyMode::Password) {
        if (max_mem_kib > 0U && kdf.mem_kib > max_mem_kib) {
            return std::unexpected(Error::NoMem);
        }
        if (auto st = crypto.derive_key_argon2id(secret, salt, kdf, max_mem_kib, out_key);
            !st.has_value()) {
            return st;
        }
        if (keyfile.empty()) {
            return {};
        }

        constexpr std::array<std::uint8_t, 16> KeyfileDomain = {
            'f', 'e', 'n', 'c', '-', 'k', 'e', 'y', 'f', 'i', 'l', 'e', '-', 'v', '1', '\0'
        };
        constexpr std::array<std::uint8_t, 12> MfaDomain = {
            'f', 'e', 'n', 'c', '-', 'm', 'f', 'a', '-', 'v', '1', '\0'
        };

        std::array<std::uint8_t, limits::DigestBytes> kf_digest{};
        std::array<std::uint8_t, limits::KeyBytes> kdf_key{};
        std::copy(out_key.begin(), out_key.end(), kdf_key.begin());

        struct Wiper {
            CryptoPort& c;
            std::span<std::uint8_t> a;
            std::span<std::uint8_t> b;
            ~Wiper() noexcept {
                c.secure_zero(a);
                c.secure_zero(b);
            }
        } wiper{crypto, kf_digest, kdf_key};

        auto kf_hasher = crypto.create_blake2b_256(alloc);
        if (!kf_hasher.has_value()) {
            return std::unexpected(kf_hasher.error());
        }
        if (auto st = (*kf_hasher)->update(KeyfileDomain); !st.has_value()) {
            return st;
        }
        if (auto st = (*kf_hasher)->update(keyfile); !st.has_value()) {
            return st;
        }
        if (auto st = (*kf_hasher)->finalize(kf_digest); !st.has_value()) {
            return st;
        }

        auto mix_hasher = crypto.create_blake2b_256(alloc);
        if (!mix_hasher.has_value()) {
            return std::unexpected(mix_hasher.error());
        }
        if (auto st = (*mix_hasher)->update(MfaDomain); !st.has_value()) {
            return st;
        }
        if (auto st = (*mix_hasher)->update(kdf_key); !st.has_value()) {
            return st;
        }
        if (auto st = (*mix_hasher)->update(kf_digest); !st.has_value()) {
            return st;
        }
        return (*mix_hasher)->finalize(out_key);
    }
    return std::unexpected(Error::Unsupported);
}

} // namespace session_detail
} // namespace

// ==================== EncryptSession ====================

EncryptSession::EncryptSession(EncryptSession&& other) noexcept
    : crypto_(std::exchange(other.crypto_, nullptr)),
      enc_(std::move(other.enc_)),
      hasher_(std::move(other.hasher_)),
      plain_buf_(std::move(other.plain_buf_)),
      out_buf_(std::move(other.out_buf_)),
      full_header_(other.full_header_),
      chunk_size_(std::exchange(other.chunk_size_, 0U)),
      plain_len_(std::exchange(other.plain_len_, 0U)),
      out_pos_(std::exchange(other.out_pos_, 0U)),
      out_len_(std::exchange(other.out_len_, 0U)),
      total_plain_(std::exchange(other.total_plain_, 0U)),
      state_(std::exchange(other.state_, State::Uninitialized)) {}

EncryptSession& EncryptSession::operator=(EncryptSession&& other) noexcept {
    if (this != &other) {
        fail_and_wipe();
        crypto_ = std::exchange(other.crypto_, nullptr);
        enc_ = std::move(other.enc_);
        hasher_ = std::move(other.hasher_);
        plain_buf_ = std::move(other.plain_buf_);
        out_buf_ = std::move(other.out_buf_);
        full_header_ = other.full_header_;
        chunk_size_ = std::exchange(other.chunk_size_, 0U);
        plain_len_ = std::exchange(other.plain_len_, 0U);
        out_pos_ = std::exchange(other.out_pos_, 0U);
        out_len_ = std::exchange(other.out_len_, 0U);
        total_plain_ = std::exchange(other.total_plain_, 0U);
        state_ = std::exchange(other.state_, State::Uninitialized);
    }
    return *this;
}

EncryptSession::~EncryptSession() noexcept {
    fail_and_wipe();
}

void EncryptSession::fail_and_wipe() noexcept {
    enc_.reset();
    hasher_.reset();
    plain_buf_ = SecretBuffer{};
    out_buf_ = SecretBuffer{};
    plain_len_ = 0U;
    out_pos_ = 0U;
    out_len_ = 0U;
    state_ = State::Failed;
}

std::size_t EncryptSession::drain_output(std::span<std::uint8_t> out_cipher) noexcept {
    if (out_pos_ >= out_len_ || out_cipher.empty()) {
        return 0U;
    }
    const std::size_t avail = out_len_ - out_pos_;
    const std::size_t take = std::min(avail, out_cipher.size());
    const auto src = out_buf_.span().subspan(out_pos_, take);
    std::copy(src.begin(), src.end(), out_cipher.begin());
    out_pos_ += take;
    if (out_pos_ == out_len_) {
        out_pos_ = 0U;
        out_len_ = 0U;
    }
    return take;
}

Status EncryptSession::seal_current_plain_chunk() noexcept {
    const auto chunk = plain_buf_.span().first(plain_len_);
    if (auto st = hasher_->update(chunk); !st.has_value()) {
        return st;
    }
    if (total_plain_ > std::numeric_limits<std::uint64_t>::max() - plain_len_) {
        return std::unexpected(Error::Format);
    }
    total_plain_ += plain_len_;

    auto ct_dst = out_buf_.span().subspan(session_detail::RecordLenBytes);
    auto ct_len = enc_->push(chunk, full_header_, false, ct_dst);
    if (!ct_len.has_value()) {
        return std::unexpected(ct_len.error());
    }
    if (*ct_len == 0U || *ct_len > static_cast<std::size_t>(chunk_size_) + limits::AeadTagBytes) {
        return std::unexpected(Error::Format);
    }
    codec::write_u32_le(out_buf_.span().first<session_detail::RecordLenBytes>(),
                        static_cast<std::uint32_t>(*ct_len));
    plain_len_ = 0U;
    out_pos_ = 0U;
    out_len_ = session_detail::RecordLenBytes + *ct_len;
    return {};
}

Status EncryptSession::seal_trailer() noexcept {
    StreamTrailer trailer{};
    trailer.total_plaintext_bytes = total_plain_;
    if (auto st = hasher_->finalize(trailer.digest); !st.has_value()) {
        return st;
    }
    std::array<std::uint8_t, limits::TrailerBytes> tr_plain{};
    encode_trailer(trailer, tr_plain);

    auto ct_dst = out_buf_.span().subspan(session_detail::RecordLenBytes);
    auto tr_ct_len = enc_->push(tr_plain, full_header_, true, ct_dst);
    crypto_->secure_zero(tr_plain);
    if (!tr_ct_len.has_value()) {
        return std::unexpected(tr_ct_len.error());
    }
    codec::write_u32_le(out_buf_.span().first<session_detail::RecordLenBytes>(),
                        static_cast<std::uint32_t>(*tr_ct_len));
    out_pos_ = 0U;
    out_len_ = session_detail::RecordLenBytes + *tr_ct_len;
    return {};
}

Result<EncryptSession> EncryptSession::create(const Engine& engine,
                                              const EncryptOptions& opts) noexcept {
    CryptoPort& crypto = engine.crypto();
    const AllocatorPort alloc = engine.allocator();

    HeaderInfo info{};
    info.version = limits::FormatVersion;
    info.payload_mode = PayloadMode::RawBlob;
    info.key_mode = opts.key_mode;
    info.aead_id = opts.aead_id;
    info.compression_id = opts.compression_id;
    info.signature_id = SignatureId::None;
    info.chunk_size = opts.chunk_size;

    std::array<std::uint8_t, limits::SaltBytes> salt{};
    if (opts.key_mode == KeyMode::Password) {
        info.kdf = opts.kdf;
        if (auto st = crypto.random_bytes(salt); !st.has_value()) {
            return std::unexpected(st.error());
        }
    } else if (opts.key_mode == KeyMode::RawKey256 || opts.key_mode == KeyMode::HybridXWing) {
        info.kdf = KdfParams::none();
    } else {
        return std::unexpected(Error::Unsupported);
    }

    EncryptSession sess{};
    sess.crypto_ = &crypto;
    sess.chunk_size_ = info.chunk_size;

    const auto hdr_span = std::span{sess.full_header_};
    const auto meta_span = hdr_span.subspan<0, limits::MetadataHeaderBytes>();
    const auto stream_hdr_span =
        hdr_span.subspan<limits::MetadataHeaderBytes, limits::StreamHeaderBytes>();
    if (auto st = encode_metadata_header(info, salt, meta_span); !st.has_value()) {
        return std::unexpected(st.error());
    }

    std::array<std::uint8_t, limits::KeyBytes> key{};
    struct KeyWiper {
        CryptoPort& c;
        std::span<std::uint8_t> k;
        ~KeyWiper() noexcept { c.secure_zero(k); }
    } key_wiper{crypto, key};

    std::array<std::uint8_t, limits::XWingCiphertextBytes> kem_ct{};
    if (opts.key_mode == KeyMode::HybridXWing) {
        if (!opts.keyfile.empty() || opts.secret.size() != limits::XWingPublicKeyBytes) {
            return std::unexpected(Error::Usage);
        }
        const auto pk_span = std::span<const std::uint8_t, limits::XWingPublicKeyBytes>{
            opts.secret.data(), limits::XWingPublicKeyBytes};
        if (auto st = crypto.xwing_enc(kem_ct, key, pk_span); !st.has_value()) {
            return std::unexpected(st.error());
        }
    } else if (auto st = session_detail::derive_or_copy_session_key(
                   crypto, alloc, opts.key_mode, opts.secret, opts.keyfile, salt, info.kdf,
                   opts.max_mem_kib, key);
               !st.has_value()) {
        return std::unexpected(st.error());
    }

    auto enc = crypto.create_stream_encryptor(info.aead_id, key, stream_hdr_span, alloc);
    if (!enc.has_value()) {
        return std::unexpected(enc.error());
    }
    auto hasher = crypto.create_blake2b_256(alloc);
    if (!hasher.has_value()) {
        return std::unexpected(hasher.error());
    }

    const std::size_t max_record = session_detail::RecordLenBytes +
                                   static_cast<std::size_t>(info.chunk_size) +
                                   limits::AeadTagBytes;
    const std::size_t hdr_total =
        limits::FullHeaderBytes +
        (opts.key_mode == KeyMode::HybridXWing ? limits::XWingCiphertextBytes : 0U);
    const std::size_t out_cap = std::max(max_record, hdr_total);

    auto plain_buf = SecretBuffer::create(info.chunk_size, alloc);
    if (!plain_buf.has_value()) {
        return std::unexpected(plain_buf.error());
    }
    auto out_buf = SecretBuffer::create(out_cap, alloc);
    if (!out_buf.has_value()) {
        return std::unexpected(out_buf.error());
    }

    // Stage the authenticated 88-byte header (+ 1120-byte X-Wing ciphertext if HybridXWing).
    std::copy(sess.full_header_.begin(), sess.full_header_.end(), out_buf->span().begin());
    if (opts.key_mode == KeyMode::HybridXWing) {
        std::copy(kem_ct.begin(), kem_ct.end(),
                  out_buf->span().begin() + static_cast<std::ptrdiff_t>(limits::FullHeaderBytes));
    }

    sess.enc_ = std::move(*enc);
    sess.hasher_ = std::move(*hasher);
    sess.plain_buf_ = std::move(*plain_buf);
    sess.out_buf_ = std::move(*out_buf);
    sess.out_pos_ = 0U;
    sess.out_len_ = hdr_total;
    sess.state_ = State::Streaming;
    return sess;
}

Result<SessionProgress> EncryptSession::update(std::span<const std::uint8_t> in_plain,
                                               std::span<std::uint8_t> out_cipher) noexcept {
    if (state_ != State::Streaming) {
        return std::unexpected(Error::Usage);
    }

    SessionProgress prog{};
    for (;;) {
        if (out_pos_ < out_len_) {
            const std::size_t wrote = drain_output(out_cipher.subspan(prog.produced));
            prog.produced += wrote;
            if (out_pos_ < out_len_) {
                prog.needs_more_output = true;
                return prog;
            }
        }

        if (prog.consumed == in_plain.size()) {
            return prog;
        }

        const std::size_t avail_in = in_plain.size() - prog.consumed;
        const std::size_t space_plain = static_cast<std::size_t>(chunk_size_) - plain_len_;
        const std::size_t take = std::min(avail_in, space_plain);
        const auto src = in_plain.subspan(prog.consumed, take);
        std::copy(src.begin(), src.end(),
                  plain_buf_.span().begin() + static_cast<std::ptrdiff_t>(plain_len_));
        plain_len_ += take;
        prog.consumed += take;

        if (plain_len_ == static_cast<std::size_t>(chunk_size_)) {
            if (auto st = seal_current_plain_chunk(); !st.has_value()) {
                fail_and_wipe();
                return std::unexpected(st.error());
            }
        }
    }
}

Result<SessionProgress> EncryptSession::finish(std::span<std::uint8_t> out_cipher) noexcept {
    if (state_ == State::Uninitialized || state_ == State::Failed) {
        return std::unexpected(Error::Usage);
    }
    if (state_ == State::Done) {
        return SessionProgress{.consumed = 0U, .produced = 0U, .needs_more_output = false, .done = true};
    }

    SessionProgress prog{};
    for (;;) {
        if (out_pos_ < out_len_) {
            const std::size_t wrote = drain_output(out_cipher.subspan(prog.produced));
            prog.produced += wrote;
            if (out_pos_ < out_len_) {
                prog.needs_more_output = true;
                return prog;
            }
        }

        if (state_ == State::Streaming) {
            if (plain_len_ > 0U) {
                if (auto st = seal_current_plain_chunk(); !st.has_value()) {
                    fail_and_wipe();
                    return std::unexpected(st.error());
                }
                state_ = State::FlushingLastChunk;
                continue;
            }
            state_ = State::EmittingTrailer;
        }

        if (state_ == State::FlushingLastChunk) {
            state_ = State::EmittingTrailer;
        }

        if (state_ == State::EmittingTrailer) {
            if (auto st = seal_trailer(); !st.has_value()) {
                fail_and_wipe();
                return std::unexpected(st.error());
            }
            state_ = State::DrainingTrailer;
            continue;
        }

        if (state_ == State::DrainingTrailer) {
            enc_.reset();
            hasher_.reset();
            plain_buf_ = SecretBuffer{};
            out_buf_ = SecretBuffer{};
            state_ = State::Done;
            prog.done = true;
            return prog;
        }
    }
}

// ==================== DecryptSession ====================

DecryptSession::DecryptSession(DecryptSession&& other) noexcept
    : crypto_(std::exchange(other.crypto_, nullptr)),
      alloc_(std::exchange(other.alloc_, AllocatorPort{})),
      expected_key_mode_(other.expected_key_mode_),
      max_mem_kib_(other.max_mem_kib_),
      secret_buf_(std::move(other.secret_buf_)),
      keyfile_buf_(std::move(other.keyfile_buf_)),
      dec_(std::move(other.dec_)),
      hasher_(std::move(other.hasher_)),
      record_buf_(std::move(other.record_buf_)),
      plain_buf_(std::move(other.plain_buf_)),
      kem_buf_(std::move(other.kem_buf_)),
      full_header_(other.full_header_),
      len_buf_(other.len_buf_),
      info_(other.info_),
      has_header_info_(std::exchange(other.has_header_info_, false)),
      header_got_(std::exchange(other.header_got_, 0U)),
      kem_got_(std::exchange(other.kem_got_, 0U)),
      len_got_(std::exchange(other.len_got_, 0U)),
      record_expected_(std::exchange(other.record_expected_, 0U)),
      record_got_(std::exchange(other.record_got_, 0U)),
      plain_pos_(std::exchange(other.plain_pos_, 0U)),
      plain_len_(std::exchange(other.plain_len_, 0U)),
      total_plain_(std::exchange(other.total_plain_, 0U)),
      state_(std::exchange(other.state_, State::Uninitialized)) {}

DecryptSession& DecryptSession::operator=(DecryptSession&& other) noexcept {
    if (this != &other) {
        fail_and_wipe();
        crypto_ = std::exchange(other.crypto_, nullptr);
        alloc_ = std::exchange(other.alloc_, AllocatorPort{});
        expected_key_mode_ = other.expected_key_mode_;
        max_mem_kib_ = other.max_mem_kib_;
        secret_buf_ = std::move(other.secret_buf_);
        keyfile_buf_ = std::move(other.keyfile_buf_);
        dec_ = std::move(other.dec_);
        hasher_ = std::move(other.hasher_);
        record_buf_ = std::move(other.record_buf_);
        plain_buf_ = std::move(other.plain_buf_);
        kem_buf_ = std::move(other.kem_buf_);
        full_header_ = other.full_header_;
        len_buf_ = other.len_buf_;
        info_ = other.info_;
        has_header_info_ = std::exchange(other.has_header_info_, false);
        header_got_ = std::exchange(other.header_got_, 0U);
        kem_got_ = std::exchange(other.kem_got_, 0U);
        len_got_ = std::exchange(other.len_got_, 0U);
        record_expected_ = std::exchange(other.record_expected_, 0U);
        record_got_ = std::exchange(other.record_got_, 0U);
        plain_pos_ = std::exchange(other.plain_pos_, 0U);
        plain_len_ = std::exchange(other.plain_len_, 0U);
        total_plain_ = std::exchange(other.total_plain_, 0U);
        state_ = std::exchange(other.state_, State::Uninitialized);
    }
    return *this;
}

DecryptSession::~DecryptSession() noexcept {
    fail_and_wipe();
}

void DecryptSession::wipe_credentials() noexcept {
    secret_buf_ = SecretBuffer{};
    keyfile_buf_ = SecretBuffer{};
    kem_buf_ = SecretBuffer{};
}

void DecryptSession::fail_and_wipe() noexcept {
    wipe_credentials();
    dec_.reset();
    hasher_.reset();
    record_buf_ = SecretBuffer{};
    plain_buf_ = SecretBuffer{};
    plain_pos_ = 0U;
    plain_len_ = 0U;
    state_ = State::Failed;
}

Status DecryptSession::init_crypto_from_key(
    std::span<const std::uint8_t, limits::KeyBytes> key,
    std::span<const std::uint8_t, limits::StreamHeaderBytes> stream_hdr) noexcept {
    auto dec = crypto_->create_stream_decryptor(info_.aead_id, key, stream_hdr, alloc_);
    if (!dec.has_value()) {
        return std::unexpected(dec.error());
    }
    auto hasher = crypto_->create_blake2b_256(alloc_);
    if (!hasher.has_value()) {
        return std::unexpected(hasher.error());
    }
    const std::size_t max_ct = static_cast<std::size_t>(info_.chunk_size) + limits::AeadTagBytes;
    auto rec_buf = SecretBuffer::create(max_ct, alloc_);
    if (!rec_buf.has_value()) {
        return std::unexpected(rec_buf.error());
    }
    auto pl_buf = SecretBuffer::create(info_.chunk_size, alloc_);
    if (!pl_buf.has_value()) {
        return std::unexpected(pl_buf.error());
    }
    dec_ = std::move(*dec);
    hasher_ = std::move(*hasher);
    record_buf_ = std::move(*rec_buf);
    plain_buf_ = std::move(*pl_buf);
    len_got_ = 0U;
    state_ = State::ReadingRecordLen;
    return {};
}

Status DecryptSession::process_header() noexcept {
    const auto meta_span = std::span<const std::uint8_t, limits::MetadataHeaderBytes>{
        full_header_.data(), limits::MetadataHeaderBytes};
    const auto stream_hdr_span = std::span<const std::uint8_t, limits::StreamHeaderBytes>{
        full_header_.data() + limits::MetadataHeaderBytes, limits::StreamHeaderBytes};

    auto parsed = decode_metadata_header(meta_span);
    if (!parsed.has_value()) {
        return std::unexpected(parsed.error());
    }
    if (parsed->info.key_mode != expected_key_mode_) {
        return std::unexpected(Error::Auth);
    }
    info_ = parsed->info;
    has_header_info_ = true;

    if (info_.key_mode == KeyMode::HybridXWing) {
        if (!keyfile_buf_.empty() || secret_buf_.size() != limits::XWingSecretKeyBytes) {
            return std::unexpected(Error::Usage);
        }
        auto kem = SecretBuffer::create(limits::XWingCiphertextBytes, alloc_);
        if (!kem.has_value()) {
            return std::unexpected(kem.error());
        }
        kem_buf_ = std::move(*kem);
        kem_got_ = 0U;
        state_ = State::ReadingKemCt;
        return {};
    }

    std::array<std::uint8_t, limits::KeyBytes> key{};
    struct KeyWiper {
        CryptoPort& c;
        std::span<std::uint8_t> k;
        ~KeyWiper() noexcept { c.secure_zero(k); }
    } key_wiper{*crypto_, key};

    if (auto st = session_detail::derive_or_copy_session_key(
            *crypto_, alloc_, info_.key_mode, secret_buf_.span(), keyfile_buf_.span(), parsed->salt,
            info_.kdf, max_mem_kib_, key);
        !st.has_value()) {
        return st;
    }
    wipe_credentials();
    return init_crypto_from_key(key, stream_hdr_span);
}

Status DecryptSession::process_kem_ct() noexcept {
    const auto stream_hdr_span = std::span<const std::uint8_t, limits::StreamHeaderBytes>{
        full_header_.data() + limits::MetadataHeaderBytes, limits::StreamHeaderBytes};
    const auto ct_span = std::span<const std::uint8_t, limits::XWingCiphertextBytes>{
        kem_buf_.data(), limits::XWingCiphertextBytes};
    const auto sk_span = std::span<const std::uint8_t, limits::XWingSecretKeyBytes>{
        secret_buf_.data(), limits::XWingSecretKeyBytes};

    std::array<std::uint8_t, limits::KeyBytes> key{};
    struct KeyWiper {
        CryptoPort& c;
        std::span<std::uint8_t> k;
        ~KeyWiper() noexcept { c.secure_zero(k); }
    } key_wiper{*crypto_, key};

    if (auto st = crypto_->xwing_dec(key, ct_span, sk_span); !st.has_value()) {
        return st;
    }
    wipe_credentials();
    return init_crypto_from_key(key, stream_hdr_span);
}

Status DecryptSession::process_record_body() noexcept {
    bool is_final = false;
    auto pt_len = dec_->pull(record_buf_.span().first(record_expected_), full_header_,
                             plain_buf_.span(), is_final);
    if (!pt_len.has_value()) {
        return std::unexpected(pt_len.error());
    }

    const auto plain_slice = plain_buf_.span().first(*pt_len);
    if (is_final) {
        if (*pt_len != limits::TrailerBytes) {
            return std::unexpected(Error::Format);
        }
        const auto tr_span = std::span<const std::uint8_t, limits::TrailerBytes>{
            plain_slice.data(), limits::TrailerBytes};
        const StreamTrailer expected_tr = decode_trailer(tr_span);

        std::array<std::uint8_t, limits::DigestBytes> actual_digest{};
        if (auto st = hasher_->finalize(actual_digest); !st.has_value()) {
            return st;
        }
        if (!crypto_->constant_time_equal(actual_digest, expected_tr.digest) ||
            total_plain_ != expected_tr.total_plaintext_bytes) {
            return std::unexpected(Error::Auth);
        }

        dec_.reset();
        hasher_.reset();
        record_buf_ = SecretBuffer{};
        plain_buf_ = SecretBuffer{};
        state_ = State::Done;
        return {};
    }

    if (auto st = hasher_->update(plain_slice); !st.has_value()) {
        return st;
    }
    if (total_plain_ > std::numeric_limits<std::uint64_t>::max() - *pt_len) {
        return std::unexpected(Error::Format);
    }
    total_plain_ += *pt_len;
    plain_pos_ = 0U;
    plain_len_ = *pt_len;
    state_ = State::DrainingPlain;
    return {};
}

std::size_t DecryptSession::drain_plain(std::span<std::uint8_t> out_plain) noexcept {
    if (plain_pos_ >= plain_len_ || out_plain.empty()) {
        return 0U;
    }
    const std::size_t avail = plain_len_ - plain_pos_;
    const std::size_t take = std::min(avail, out_plain.size());
    const auto src = plain_buf_.span().subspan(plain_pos_, take);
    std::copy(src.begin(), src.end(), out_plain.begin());
    plain_pos_ += take;
    if (plain_pos_ == plain_len_) {
        plain_pos_ = 0U;
        plain_len_ = 0U;
        len_got_ = 0U;
        state_ = State::ReadingRecordLen;
    }
    return take;
}

Result<DecryptSession> DecryptSession::create(const Engine& engine,
                                              const DecryptOptions& opts) noexcept {
    DecryptSession sess{};
    sess.crypto_ = &engine.crypto();
    sess.alloc_ = engine.allocator();
    sess.expected_key_mode_ = opts.key_mode;
    sess.max_mem_kib_ = opts.max_mem_kib;

    if (!opts.secret.empty()) {
        auto sbuf = SecretBuffer::create(opts.secret.size(), sess.alloc_);
        if (!sbuf.has_value()) {
            return std::unexpected(sbuf.error());
        }
        std::copy(opts.secret.begin(), opts.secret.end(), sbuf->span().begin());
        sess.secret_buf_ = std::move(*sbuf);
    }
    if (!opts.keyfile.empty()) {
        auto kbuf = SecretBuffer::create(opts.keyfile.size(), sess.alloc_);
        if (!kbuf.has_value()) {
            return std::unexpected(kbuf.error());
        }
        std::copy(opts.keyfile.begin(), opts.keyfile.end(), kbuf->span().begin());
        sess.keyfile_buf_ = std::move(*kbuf);
    }
    sess.state_ = State::ReadingHeader;
    return sess;
}

Result<SessionProgress> DecryptSession::update(std::span<const std::uint8_t> in_cipher,
                                               std::span<std::uint8_t> out_plain) noexcept {
    if (state_ == State::Uninitialized || state_ == State::Failed) {
        return std::unexpected(Error::Usage);
    }

    SessionProgress prog{};
    for (;;) {
        if (state_ == State::Done) {
            if (prog.consumed < in_cipher.size()) {
                fail_and_wipe();
                return std::unexpected(Error::Format);
            }
            prog.done = true;
            return prog;
        }

        if (state_ == State::DrainingPlain) {
            const std::size_t wrote = drain_plain(out_plain.subspan(prog.produced));
            prog.produced += wrote;
            if (state_ == State::DrainingPlain) {
                prog.needs_more_output = true;
                return prog;
            }
            continue;
        }

        if (prog.consumed == in_cipher.size()) {
            return prog;
        }

        const std::size_t avail = in_cipher.size() - prog.consumed;
        if (state_ == State::ReadingHeader) {
            const std::size_t need = limits::FullHeaderBytes - header_got_;
            const std::size_t take = std::min(avail, need);
            std::copy_n(in_cipher.begin() + static_cast<std::ptrdiff_t>(prog.consumed), take,
                        full_header_.begin() + static_cast<std::ptrdiff_t>(header_got_));
            header_got_ += take;
            prog.consumed += take;
            if (header_got_ == limits::FullHeaderBytes) {
                if (auto st = process_header(); !st.has_value()) {
                    fail_and_wipe();
                    return std::unexpected(st.error());
                }
            }
        } else if (state_ == State::ReadingKemCt) {
            const std::size_t need = limits::XWingCiphertextBytes - kem_got_;
            const std::size_t take = std::min(avail, need);
            std::copy_n(in_cipher.begin() + static_cast<std::ptrdiff_t>(prog.consumed), take,
                        kem_buf_.span().begin() + static_cast<std::ptrdiff_t>(kem_got_));
            kem_got_ += take;
            prog.consumed += take;
            if (kem_got_ == limits::XWingCiphertextBytes) {
                if (auto st = process_kem_ct(); !st.has_value()) {
                    fail_and_wipe();
                    return std::unexpected(st.error());
                }
            }
        } else if (state_ == State::ReadingRecordLen) {
            const std::size_t need = session_detail::RecordLenBytes - len_got_;
            const std::size_t take = std::min(avail, need);
            std::copy_n(in_cipher.begin() + static_cast<std::ptrdiff_t>(prog.consumed), take,
                        len_buf_.begin() + static_cast<std::ptrdiff_t>(len_got_));
            len_got_ += take;
            prog.consumed += take;
            if (len_got_ == session_detail::RecordLenBytes) {
                const std::size_t ct_len = codec::read_u32_le(len_buf_);
                const std::size_t max_ct =
                    static_cast<std::size_t>(info_.chunk_size) + limits::AeadTagBytes;
                if (ct_len < limits::AeadTagBytes || ct_len > max_ct) {
                    fail_and_wipe();
                    return std::unexpected(Error::Format);
                }
                record_expected_ = ct_len;
                record_got_ = 0U;
                state_ = State::ReadingRecordBody;
            }
        } else if (state_ == State::ReadingRecordBody) {
            const std::size_t need = record_expected_ - record_got_;
            const std::size_t take = std::min(avail, need);
            std::copy_n(in_cipher.begin() + static_cast<std::ptrdiff_t>(prog.consumed), take,
                        record_buf_.span().begin() + static_cast<std::ptrdiff_t>(record_got_));
            record_got_ += take;
            prog.consumed += take;
            if (record_got_ == record_expected_) {
                if (auto st = process_record_body(); !st.has_value()) {
                    fail_and_wipe();
                    return std::unexpected(st.error());
                }
            }
        }
    }
}

Status DecryptSession::finish() noexcept {
    if (state_ == State::Done) {
        return {};
    }
    fail_and_wipe();
    return std::unexpected(Error::Format);
}

Result<HeaderInfo> DecryptSession::header_info() const noexcept {
    if (!has_header_info_) {
        return std::unexpected(Error::Usage);
    }
    return info_;
}

} // namespace fenc
