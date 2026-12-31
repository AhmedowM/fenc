#include <fenc/sign.hpp>

#include "../common/wire.hpp"
#include "ossl_util.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/params.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "fenc_sign_openssl requires native OpenSSL 3.5+ for FIPS 204/205 PQ signature support"
#endif

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace fenc::sign {

namespace {

using ossl::MdCtxDeleter;
using ossl::PkeyCtxDeleter;
using ossl::PkeyDeleter;
using ossl::UniquePtr;
using wire::get_u64_le;
using wire::IoChunkBytes;
using wire::put_u64_le;
using wire::read_exact;

struct AlgSpec {
    const char* ossl_name = nullptr;
    std::span<const std::uint8_t> detached_domain{};
    std::span<const std::uint8_t> embedded_domain{};
    std::size_t digest_bytes = 0U;
    std::size_t pk_bytes = 0U;
    std::size_t sk_bytes = 0U;
    std::size_t sig_bytes = 0U;
};

constexpr std::size_t MaxPrehashDigestBytes = 64U;

struct CachedSignBlake2b {
    EVP_MD* ptr = nullptr;
    CachedSignBlake2b() noexcept : ptr(EVP_MD_fetch(nullptr, "BLAKE2b512", nullptr)) {}
    ~CachedSignBlake2b() noexcept {
        if (ptr != nullptr) {
            EVP_MD_free(ptr);
        }
    }
    CachedSignBlake2b(const CachedSignBlake2b&) = delete;
    CachedSignBlake2b& operator=(const CachedSignBlake2b&) = delete;
};

[[nodiscard]] const EVP_MD* cached_sign_blake2b() noexcept {
    static const CachedSignBlake2b inst{};
    return inst.ptr;
}

class Blake2bHasher {
  public:
    Blake2bHasher() noexcept = default;
    Blake2bHasher(const Blake2bHasher&) = delete;
    Blake2bHasher& operator=(const Blake2bHasher&) = delete;

    [[nodiscard]] Status init(std::size_t digest_bytes) noexcept {
        digest_bytes_ = digest_bytes;
        const EVP_MD* md = cached_sign_blake2b();
        if (md == nullptr) {
            return std::unexpected(Error::Internal);
        }
        ctx_ = UniquePtr<EVP_MD_CTX, MdCtxDeleter>{EVP_MD_CTX_new()};
        if (!ctx_) {
            return std::unexpected(Error::NoMem);
        }
        std::size_t out_len = digest_bytes_;
        const OSSL_PARAM params[] = {
            OSSL_PARAM_construct_size_t(OSSL_DIGEST_PARAM_SIZE, &out_len),
            OSSL_PARAM_construct_end(),
        };
        if (EVP_DigestInit_ex2(ctx_.get(), md, params) <= 0) {
            return std::unexpected(Error::Internal);
        }
        return {};
    }

    [[nodiscard]] Status update(std::span<const std::uint8_t> data) noexcept {
        if (data.empty()) {
            return {};
        }
        if (EVP_DigestUpdate(ctx_.get(), data.data(), data.size()) <= 0) {
            return std::unexpected(Error::Internal);
        }
        return {};
    }

    [[nodiscard]] Status finalize(std::span<std::uint8_t> out_digest) noexcept {
        if (out_digest.size() != digest_bytes_) {
            return std::unexpected(Error::Internal);
        }
        unsigned int out_len = 0U;
        if (EVP_DigestFinal_ex(ctx_.get(), out_digest.data(), &out_len) <= 0 ||
            out_len != digest_bytes_) {
            return std::unexpected(Error::Internal);
        }
        return {};
    }

  private:
    std::size_t digest_bytes_ = 0U;
    UniquePtr<EVP_MD_CTX, MdCtxDeleter> ctx_{};
};

struct CleanseGuard {
    std::span<std::uint8_t> buf;
    ~CleanseGuard() noexcept {
        if (!buf.empty()) {
            OPENSSL_cleanse(buf.data(), buf.size());
        }
    }
};

constexpr std::array<std::uint8_t, 16> MlDsaDetachedDomain = {
    'f', 'e', 'n', 'c', '-', 'm', 'l', 'd', 's', 'a', '6', '5', '-', 'v', '1', '\0'};
constexpr std::array<std::uint8_t, 25> MlDsaEmbeddedDomain = {
    'f', 'e', 'n', 'c', '-', 'm', 'l', 'd', 's', 'a', '6', '5', '-',
    'e', 'm', 'b', 'e', 'd', 'd', 'e', 'd', '-', 'v', '1', '\0'};
constexpr std::array<std::uint8_t, 20> SlhDsaDetachedDomain = {'f', 'e', 'n', 'c', '-', 's', 'l',
                                                               'h', 'd', 's', 'a', '-', '1', '2',
                                                               '8', 'f', '-', 'v', '1', '\0'};
constexpr std::array<std::uint8_t, 29> SlhDsaEmbeddedDomain = {
    'f', 'e', 'n', 'c', '-', 's', 'l', 'h', 'd', 's', 'a', '-', '1', '2', '8',
    'f', '-', 'e', 'm', 'b', 'e', 'd', 'd', 'e', 'd', '-', 'v', '1', '\0'};

constexpr std::array<std::uint8_t, 16> MlDsa44DetachedDomain = {
    'f', 'e', 'n', 'c', '-', 'm', 'l', 'd', 's', 'a', '4', '4', '-', 'v', '1', '\0'};
constexpr std::array<std::uint8_t, 25> MlDsa44EmbeddedDomain = {
    'f', 'e', 'n', 'c', '-', 'm', 'l', 'd', 's', 'a', '4', '4', '-',
    'e', 'm', 'b', 'e', 'd', 'd', 'e', 'd', '-', 'v', '1', '\0'};
constexpr std::array<std::uint8_t, 16> MlDsa87DetachedDomain = {
    'f', 'e', 'n', 'c', '-', 'm', 'l', 'd', 's', 'a', '8', '7', '-', 'v', '1', '\0'};
constexpr std::array<std::uint8_t, 25> MlDsa87EmbeddedDomain = {
    'f', 'e', 'n', 'c', '-', 'm', 'l', 'd', 's', 'a', '8', '7', '-',
    'e', 'm', 'b', 'e', 'd', 'd', 'e', 'd', '-', 'v', '1', '\0'};
constexpr std::array<std::uint8_t, 20> SlhDsa128sDetachedDomain = {
    'f', 'e', 'n', 'c', '-', 's', 'l', 'h', 'd', 's',
    'a', '-', '1', '2', '8', 's', '-', 'v', '1', '\0'};
constexpr std::array<std::uint8_t, 29> SlhDsa128sEmbeddedDomain = {
    'f', 'e', 'n', 'c', '-', 's', 'l', 'h', 'd', 's', 'a', '-', '1', '2', '8',
    's', '-', 'e', 'm', 'b', 'e', 'd', 'd', 'e', 'd', '-', 'v', '1', '\0'};

[[nodiscard]] Result<AlgSpec> lookup_alg(SignatureId alg) noexcept {
    switch (alg) {
    case SignatureId::MlDsa44:
        return AlgSpec{
            .ossl_name = "ML-DSA-44",
            .detached_domain = MlDsa44DetachedDomain,
            .embedded_domain = MlDsa44EmbeddedDomain,
            .digest_bytes = 32U,
            .pk_bytes = MlDsa44PublicKeyBytes,
            .sk_bytes = MlDsa44SecretKeyBytes,
            .sig_bytes = MlDsa44SignatureBytes,
        };
    case SignatureId::MlDsa65:
        return AlgSpec{
            .ossl_name = "ML-DSA-65",
            .detached_domain = MlDsaDetachedDomain,
            .embedded_domain = MlDsaEmbeddedDomain,
            .digest_bytes = 48U,
            .pk_bytes = MlDsa65PublicKeyBytes,
            .sk_bytes = MlDsa65SecretKeyBytes,
            .sig_bytes = MlDsa65SignatureBytes,
        };
    case SignatureId::MlDsa87:
        return AlgSpec{
            .ossl_name = "ML-DSA-87",
            .detached_domain = MlDsa87DetachedDomain,
            .embedded_domain = MlDsa87EmbeddedDomain,
            .digest_bytes = 64U,
            .pk_bytes = MlDsa87PublicKeyBytes,
            .sk_bytes = MlDsa87SecretKeyBytes,
            .sig_bytes = MlDsa87SignatureBytes,
        };
    case SignatureId::SlhDsaSha2_128f:
        return AlgSpec{
            .ossl_name = "SLH-DSA-SHA2-128f",
            .detached_domain = SlhDsaDetachedDomain,
            .embedded_domain = SlhDsaEmbeddedDomain,
            .digest_bytes = 32U,
            .pk_bytes = SlhDsa128fPublicKeyBytes,
            .sk_bytes = SlhDsa128fSecretKeyBytes,
            .sig_bytes = SlhDsa128fSignatureBytes,
        };
    case SignatureId::SlhDsaSha2_128s:
        return AlgSpec{
            .ossl_name = "SLH-DSA-SHA2-128s",
            .detached_domain = SlhDsa128sDetachedDomain,
            .embedded_domain = SlhDsa128sEmbeddedDomain,
            .digest_bytes = 32U,
            .pk_bytes = SlhDsa128sPublicKeyBytes,
            .sk_bytes = SlhDsa128sSecretKeyBytes,
            .sig_bytes = SlhDsa128sSignatureBytes,
        };
    default:
        return std::unexpected(Error::Unsupported);
    }
}

[[nodiscard]] Status hash_stream_with_domain(std::span<const std::uint8_t> domain, Reader& reader,
                                             std::span<std::uint8_t> out_digest) noexcept {
    Blake2bHasher hasher;
    if (auto st = hasher.init(out_digest.size()); !st.has_value()) {
        return st;
    }
    if (auto st = hasher.update(domain); !st.has_value()) {
        return st;
    }
    std::array<std::uint8_t, IoChunkBytes> buf{};
    CleanseGuard buf_guard{buf};
    for (;;) {
        auto got = reader.read(buf);
        if (!got.has_value()) {
            return std::unexpected(got.error());
        }
        if (*got == 0U) {
            break;
        }
        if (*got > buf.size()) {
            return std::unexpected(Error::Io);
        }
        if (auto st = hasher.update(std::span<const std::uint8_t>{buf.data(), *got});
            !st.has_value()) {
            return st;
        }
    }
    return hasher.finalize(out_digest);
}

[[nodiscard]] Status sign_digest(const AlgSpec& spec, std::span<const std::uint8_t> sk,
                                 std::span<const std::uint8_t> digest,
                                 std::span<std::uint8_t> out_sig) noexcept {
    if (sk.size() != spec.sk_bytes || out_sig.size() != spec.sig_bytes) {
        return std::unexpected(Error::Usage);
    }
    UniquePtr<EVP_PKEY, PkeyDeleter> pkey{
        EVP_PKEY_new_raw_private_key_ex(nullptr, spec.ossl_name, nullptr, sk.data(), sk.size())};
    if (!pkey) {
        return std::unexpected(Error::Usage);
    }
    UniquePtr<EVP_MD_CTX, MdCtxDeleter> md_ctx{EVP_MD_CTX_new()};
    if (!md_ctx) {
        return std::unexpected(Error::NoMem);
    }
    if (EVP_DigestSignInit_ex(md_ctx.get(), nullptr, nullptr, nullptr, nullptr, pkey.get(),
                              nullptr) <= 0) {
        return std::unexpected(Error::Internal);
    }
    std::size_t sig_len = out_sig.size();
    if (EVP_DigestSign(md_ctx.get(), out_sig.data(), &sig_len, digest.data(), digest.size()) <= 0 ||
        sig_len != spec.sig_bytes) {
        return std::unexpected(Error::Internal);
    }
    return {};
}

[[nodiscard]] Status verify_digest(const AlgSpec& spec, std::span<const std::uint8_t> pk,
                                   std::span<const std::uint8_t> digest,
                                   std::span<const std::uint8_t> sig) noexcept {
    if (pk.size() != spec.pk_bytes || sig.size() != spec.sig_bytes) {
        return std::unexpected(Error::Usage);
    }
    UniquePtr<EVP_PKEY, PkeyDeleter> pkey{
        EVP_PKEY_new_raw_public_key_ex(nullptr, spec.ossl_name, nullptr, pk.data(), pk.size())};
    if (!pkey) {
        return std::unexpected(Error::Usage);
    }
    UniquePtr<EVP_MD_CTX, MdCtxDeleter> md_ctx{EVP_MD_CTX_new()};
    if (!md_ctx) {
        return std::unexpected(Error::NoMem);
    }
    if (EVP_DigestVerifyInit_ex(md_ctx.get(), nullptr, nullptr, nullptr, nullptr, pkey.get(),
                                nullptr) <= 0) {
        return std::unexpected(Error::Internal);
    }
    const int rc =
        EVP_DigestVerify(md_ctx.get(), sig.data(), sig.size(), digest.data(), digest.size());
    if (rc != 1) {
        return std::unexpected(Error::Auth);
    }
    return {};
}

} // namespace

Status Signer::generate_keypair(std::span<std::uint8_t> out_pk,
                                std::span<std::uint8_t> out_sk) const noexcept {
    auto spec = lookup_alg(alg_);
    if (!spec.has_value()) {
        return std::unexpected(spec.error());
    }
    if (out_pk.size() != spec->pk_bytes || out_sk.size() != spec->sk_bytes) {
        return std::unexpected(Error::Usage);
    }

    UniquePtr<EVP_PKEY_CTX, PkeyCtxDeleter> ctx{
        EVP_PKEY_CTX_new_from_name(nullptr, spec->ossl_name, nullptr)};
    if (!ctx) {
        return std::unexpected(Error::Internal);
    }
    if (EVP_PKEY_keygen_init(ctx.get()) <= 0) {
        return std::unexpected(Error::Internal);
    }
    EVP_PKEY* raw_pkey = nullptr;
    if (EVP_PKEY_generate(ctx.get(), &raw_pkey) <= 0 || raw_pkey == nullptr) {
        return std::unexpected(Error::Internal);
    }
    UniquePtr<EVP_PKEY, PkeyDeleter> pkey{raw_pkey};

    std::size_t pk_len = out_pk.size();
    std::size_t sk_len = out_sk.size();
    if (EVP_PKEY_get_raw_public_key(pkey.get(), out_pk.data(), &pk_len) <= 0 ||
        pk_len != spec->pk_bytes) {
        return std::unexpected(Error::Internal);
    }
    if (EVP_PKEY_get_raw_private_key(pkey.get(), out_sk.data(), &sk_len) <= 0 ||
        sk_len != spec->sk_bytes) {
        return std::unexpected(Error::Internal);
    }
    return {};
}

Status Signer::sign(std::span<const std::uint8_t> sk, Reader& reader,
                    Writer& sig_writer) const noexcept {
    const auto alloc = engine_.allocator();
    auto spec = lookup_alg(alg_);
    if (!spec.has_value()) {
        return std::unexpected(spec.error());
    }
    if (sk.size() != spec->sk_bytes) {
        return std::unexpected(Error::Usage);
    }

    std::array<std::uint8_t, MaxPrehashDigestBytes> digest_buf{};
    auto digest = std::span<std::uint8_t>{digest_buf.data(), spec->digest_bytes};
    if (auto st = hash_stream_with_domain(spec->detached_domain, reader, digest); !st.has_value()) {
        return st;
    }

    auto out_buf = SecretBuffer::create(DetachedHeaderBytes + spec->sig_bytes, alloc);
    if (!out_buf.has_value()) {
        return std::unexpected(out_buf.error());
    }
    auto out = out_buf->span();
    std::copy(Magic.begin(), Magic.end(), out.begin());
    out[4] = FormatVersion;
    out[5] = static_cast<std::uint8_t>(alg_);
    out[6] = static_cast<std::uint8_t>(SigMode::Detached);
    if (auto st = sign_digest(*spec, sk, digest, out.subspan(DetachedHeaderBytes, spec->sig_bytes));
        !st.has_value()) {
        return st;
    }
    return sig_writer.write(out);
}

Status Signer::verify(std::span<const std::uint8_t> pk, Reader& data_reader,
                      Reader& sig_reader) const noexcept {
    const auto alloc = engine_.allocator();
    auto spec = lookup_alg(alg_);
    if (!spec.has_value()) {
        return std::unexpected(spec.error());
    }
    if (pk.size() != spec->pk_bytes) {
        return std::unexpected(Error::Usage);
    }

    auto sig_file_buf = SecretBuffer::create(DetachedHeaderBytes + spec->sig_bytes, alloc);
    if (!sig_file_buf.has_value()) {
        return std::unexpected(sig_file_buf.error());
    }
    auto sig_file = sig_file_buf->span();
    if (auto st = read_exact(sig_reader, sig_file); !st.has_value()) {
        return st;
    }
    std::array<std::uint8_t, 1> extra{};
    auto trailing = sig_reader.read(extra);
    if (!trailing.has_value()) {
        return std::unexpected(trailing.error());
    }
    if (*trailing != 0U) {
        return std::unexpected(Error::Format);
    }
    if (!std::equal(Magic.begin(), Magic.end(), sig_file.begin())) {
        return std::unexpected(Error::Format);
    }
    if (sig_file[4] != FormatVersion || sig_file[5] != static_cast<std::uint8_t>(alg_)) {
        return std::unexpected(Error::Unsupported);
    }
    if (sig_file[6] != static_cast<std::uint8_t>(SigMode::Detached)) {
        return std::unexpected(Error::Format);
    }

    std::array<std::uint8_t, MaxPrehashDigestBytes> digest_buf{};
    auto digest = std::span<std::uint8_t>{digest_buf.data(), spec->digest_bytes};
    if (auto st = hash_stream_with_domain(spec->detached_domain, data_reader, digest);
        !st.has_value()) {
        return st;
    }
    return verify_digest(*spec, pk, digest, sig_file.subspan(DetachedHeaderBytes, spec->sig_bytes));
}

Status Signer::wrap(std::span<const std::uint8_t> sk, std::uint64_t payload_len,
                    Reader& payload_reader, Writer& out_writer) const noexcept {
    const auto alloc = engine_.allocator();
    auto spec = lookup_alg(alg_);
    if (!spec.has_value()) {
        return std::unexpected(spec.error());
    }
    if (sk.size() != spec->sk_bytes) {
        return std::unexpected(Error::Usage);
    }

    std::array<std::uint8_t, EmbeddedHeaderBytes> hdr{};
    std::copy(Magic.begin(), Magic.end(), hdr.begin());
    hdr[4] = FormatVersion;
    hdr[5] = static_cast<std::uint8_t>(alg_);
    hdr[6] = static_cast<std::uint8_t>(SigMode::Embedded);
    put_u64_le(std::span<std::uint8_t, 8>{hdr.data() + 7U, 8U}, payload_len);

    Blake2bHasher hasher;
    if (auto st = hasher.init(spec->digest_bytes); !st.has_value()) {
        return st;
    }
    if (auto st = hasher.update(spec->embedded_domain); !st.has_value()) {
        return st;
    }
    if (auto st = hasher.update(hdr); !st.has_value()) {
        return st;
    }
    if (auto st = out_writer.write(hdr); !st.has_value()) {
        return st;
    }

    std::array<std::uint8_t, IoChunkBytes> buf{};
    CleanseGuard buf_guard{buf};
    std::uint64_t remaining = payload_len;
    while (remaining > 0U) {
        const std::size_t want =
            static_cast<std::size_t>(std::min<std::uint64_t>(remaining, buf.size()));
        auto got = payload_reader.read(std::span<std::uint8_t>{buf.data(), want});
        if (!got.has_value()) {
            return std::unexpected(got.error());
        }
        if (*got == 0U || *got > want) {
            return std::unexpected(Error::Format);
        }
        const auto slice = std::span<const std::uint8_t>{buf.data(), *got};
        if (auto st = hasher.update(slice); !st.has_value()) {
            return st;
        }
        if (auto st = out_writer.write(slice); !st.has_value()) {
            return st;
        }
        remaining -= *got;
    }

    std::array<std::uint8_t, MaxPrehashDigestBytes> digest_buf{};
    auto digest = std::span<std::uint8_t>{digest_buf.data(), spec->digest_bytes};
    if (auto st = hasher.finalize(digest); !st.has_value()) {
        return st;
    }

    auto sig_buf = SecretBuffer::create(spec->sig_bytes, alloc);
    if (!sig_buf.has_value()) {
        return std::unexpected(sig_buf.error());
    }
    if (auto st = sign_digest(*spec, sk, digest, sig_buf->span()); !st.has_value()) {
        return st;
    }
    return out_writer.write(sig_buf->span());
}

Status Signer::unwrap(std::span<const std::uint8_t> pk, Reader& signed_reader,
                      Writer& out_writer) const noexcept {
    const auto alloc = engine_.allocator();
    auto spec = lookup_alg(alg_);
    if (!spec.has_value()) {
        return std::unexpected(spec.error());
    }
    if (pk.size() != spec->pk_bytes) {
        return std::unexpected(Error::Usage);
    }

    std::array<std::uint8_t, EmbeddedHeaderBytes> hdr{};
    if (auto st = read_exact(signed_reader, hdr); !st.has_value()) {
        return st;
    }
    if (!std::equal(Magic.begin(), Magic.end(), hdr.begin())) {
        return std::unexpected(Error::Format);
    }
    if (hdr[4] != FormatVersion || hdr[5] != static_cast<std::uint8_t>(alg_)) {
        return std::unexpected(Error::Unsupported);
    }
    if (hdr[6] != static_cast<std::uint8_t>(SigMode::Embedded)) {
        return std::unexpected(Error::Format);
    }
    const std::uint64_t payload_len =
        get_u64_le(std::span<const std::uint8_t, 8>{hdr.data() + 7U, 8U});

    Blake2bHasher hasher;
    if (auto st = hasher.init(spec->digest_bytes); !st.has_value()) {
        return st;
    }
    if (auto st = hasher.update(spec->embedded_domain); !st.has_value()) {
        return st;
    }
    if (auto st = hasher.update(hdr); !st.has_value()) {
        return st;
    }

    std::array<std::uint8_t, IoChunkBytes> buf{};
    CleanseGuard buf_guard{buf};
    std::uint64_t remaining = payload_len;
    while (remaining > 0U) {
        const std::size_t want =
            static_cast<std::size_t>(std::min<std::uint64_t>(remaining, buf.size()));
        auto got = signed_reader.read(std::span<std::uint8_t>{buf.data(), want});
        if (!got.has_value()) {
            return std::unexpected(got.error());
        }
        if (*got == 0U || *got > want) {
            return std::unexpected(Error::Format);
        }
        const auto slice = std::span<const std::uint8_t>{buf.data(), *got};
        if (auto st = hasher.update(slice); !st.has_value()) {
            return st;
        }
        if (auto st = out_writer.write(slice); !st.has_value()) {
            return st;
        }
        remaining -= *got;
    }

    auto sig_buf = SecretBuffer::create(spec->sig_bytes, alloc);
    if (!sig_buf.has_value()) {
        return std::unexpected(sig_buf.error());
    }
    if (auto st = read_exact(signed_reader, sig_buf->span()); !st.has_value()) {
        return st;
    }
    std::array<std::uint8_t, 1> extra{};
    auto trailing = signed_reader.read(extra);
    if (!trailing.has_value()) {
        return std::unexpected(trailing.error());
    }
    if (*trailing != 0U) {
        return std::unexpected(Error::Format);
    }

    std::array<std::uint8_t, MaxPrehashDigestBytes> digest_buf{};
    auto digest = std::span<std::uint8_t>{digest_buf.data(), spec->digest_bytes};
    if (auto st = hasher.finalize(digest); !st.has_value()) {
        return st;
    }
    return verify_digest(*spec, pk, digest, sig_buf->span());
}

Status Signer::verify_embedded(std::span<const std::uint8_t> pk,
                               Reader& signed_reader) const noexcept {
    class NullWriter final : public Writer {
      public:
        Status write(std::span<const std::uint8_t>) noexcept override { return {}; }
    } sink;
    return unwrap(pk, signed_reader, sink);
}

} // namespace fenc::sign
