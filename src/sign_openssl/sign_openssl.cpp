#include <fenc/sign.hpp>

#include <openssl/evp.h>
#include <openssl/opensslv.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "fenc_sign_openssl requires native OpenSSL 3.5+ for FIPS 204 ML-DSA-65 support"
#endif

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace fenc::sign {

namespace {

constexpr std::array<std::uint8_t, 16> SigDomain = {
    'f', 'e', 'n', 'c', '-', 'm', 'l', 'd', 's', 'a', '6', '5', '-', 'v', '1', '\0'
};
constexpr std::array<std::uint8_t, 25> EmbeddedSigDomain = {
    'f', 'e', 'n', 'c', '-', 'm', 'l', 'd', 's', 'a', '6', '5', '-',
    'e', 'm', 'b', 'e', 'd', 'd', 'e', 'd', '-', 'v', '1', '\0'
};
constexpr std::size_t IoChunkBytes = 16384U;

void put_u64_le(std::span<std::uint8_t, 8> dst, std::uint64_t v) noexcept {
    for (std::size_t i = 0; i < 8U; ++i) {
        dst[i] = static_cast<std::uint8_t>((v >> (i * 8U)) & 0xFFU);
    }
}

std::uint64_t get_u64_le(std::span<const std::uint8_t, 8> src) noexcept {
    std::uint64_t v = 0U;
    for (std::size_t i = 0; i < 8U; ++i) {
        v |= static_cast<std::uint64_t>(src[i]) << (i * 8U);
    }
    return v;
}

struct PkeyDeleter {
    void operator()(EVP_PKEY* p) const noexcept {
        if (p != nullptr) {
            EVP_PKEY_free(p);
        }
    }
};

struct PkeyCtxDeleter {
    void operator()(EVP_PKEY_CTX* p) const noexcept {
        if (p != nullptr) {
            EVP_PKEY_CTX_free(p);
        }
    }
};

struct MdCtxDeleter {
    void operator()(EVP_MD_CTX* p) const noexcept {
        if (p != nullptr) {
            EVP_MD_CTX_free(p);
        }
    }
};

template <typename T, typename D>
class UniquePtr {
  public:
    explicit UniquePtr(T* p = nullptr) noexcept : p_(p) {}
    UniquePtr(const UniquePtr&) = delete;
    UniquePtr& operator=(const UniquePtr&) = delete;
    ~UniquePtr() noexcept { D{}(p_); }
    T* get() const noexcept { return p_; }
    explicit operator bool() const noexcept { return p_ != nullptr; }

  private:
    T* p_;
};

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

Status hash_stream_with_domain(
    CryptoPort& crypto,
    AllocatorPort alloc,
    Reader& reader,
    std::span<std::uint8_t, limits::DigestBytes> out_digest
) noexcept {
    auto hasher = crypto.create_blake2b_256(alloc);
    if (!hasher.has_value()) {
        return std::unexpected(hasher.error());
    }
    if (auto st = (*hasher)->update(SigDomain); !st.has_value()) {
        return st;
    }
    std::array<std::uint8_t, IoChunkBytes> buf{};
    for (;;) {
        auto got = reader.read(buf);
        if (!got.has_value()) {
            return std::unexpected(got.error());
        }
        if (*got == 0U) {
            break;
        }
        if (auto st = (*hasher)->update(std::span<const std::uint8_t>{buf.data(), *got});
            !st.has_value()) {
            return st;
        }
    }
    return (*hasher)->finalize(out_digest);
}

} // namespace

Status generate_mldsa65_keypair(PublicKey& out_pk, SecretKey& out_sk) noexcept {
    UniquePtr<EVP_PKEY_CTX, PkeyCtxDeleter> ctx{
        EVP_PKEY_CTX_new_from_name(nullptr, "ML-DSA-65", nullptr)
    };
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
        pk_len != out_pk.size()) {
        return std::unexpected(Error::Internal);
    }
    if (EVP_PKEY_get_raw_private_key(pkey.get(), out_sk.data(), &sk_len) <= 0 ||
        sk_len != out_sk.size()) {
        return std::unexpected(Error::Internal);
    }
    return {};
}

Status sign_stream(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const SecretKey& sk,
    Reader& reader,
    Writer& sig_writer
) noexcept {
    std::array<std::uint8_t, limits::DigestBytes> digest{};
    if (auto st = hash_stream_with_domain(crypto, alloc, reader, digest); !st.has_value()) {
        return st;
    }

    UniquePtr<EVP_PKEY, PkeyDeleter> pkey{
        EVP_PKEY_new_raw_private_key_ex(nullptr, "ML-DSA-65", nullptr, sk.data(), sk.size())
    };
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

    DetachedSignature out{};
    std::copy(Magic.begin(), Magic.end(), out.begin());
    out[4] = FormatVersion;
    std::size_t sig_len = MlDsa65SignatureBytes;
    if (EVP_DigestSign(md_ctx.get(), out.data() + 5U, &sig_len, digest.data(), digest.size()) <=
            0 ||
        sig_len != MlDsa65SignatureBytes) {
        return std::unexpected(Error::Internal);
    }
    return sig_writer.write(out);
}

Status verify_stream(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const PublicKey& pk,
    Reader& data_reader,
    Reader& sig_reader
) noexcept {
    DetachedSignature sig_buf{};
    if (auto st = read_exact(sig_reader, sig_buf); !st.has_value()) {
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
    if (!std::equal(Magic.begin(), Magic.end(), sig_buf.begin())) {
        return std::unexpected(Error::Format);
    }
    if (sig_buf[4] != FormatVersion) {
        return std::unexpected(Error::Unsupported);
    }

    std::array<std::uint8_t, limits::DigestBytes> digest{};
    if (auto st = hash_stream_with_domain(crypto, alloc, data_reader, digest); !st.has_value()) {
        return st;
    }

    UniquePtr<EVP_PKEY, PkeyDeleter> pkey{
        EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-DSA-65", nullptr, pk.data(), pk.size())
    };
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
    const int rc = EVP_DigestVerify(md_ctx.get(), sig_buf.data() + 5U, MlDsa65SignatureBytes,
                                    digest.data(), digest.size());
    if (rc != 1) {
        return std::unexpected(Error::Auth);
    }
    return {};
}

Status wrap_signed_stream(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const SecretKey& sk,
    std::uint64_t payload_len,
    Reader& payload_reader,
    Writer& out_writer
) noexcept {
    std::array<std::uint8_t, EmbeddedHeaderBytes> hdr{};
    std::copy(EmbeddedMagic.begin(), EmbeddedMagic.end(), hdr.begin());
    hdr[4] = FormatVersion;
    hdr[5] = static_cast<std::uint8_t>(SignatureId::MlDsa65);
    put_u64_le(std::span<std::uint8_t, 8>{hdr.data() + 6U, 8U}, payload_len);

    auto hasher = crypto.create_blake2b_256(alloc);
    if (!hasher.has_value()) {
        return std::unexpected(hasher.error());
    }
    if (auto st = (*hasher)->update(EmbeddedSigDomain); !st.has_value()) {
        return st;
    }
    if (auto st = (*hasher)->update(hdr); !st.has_value()) {
        return st;
    }
    if (auto st = out_writer.write(hdr); !st.has_value()) {
        return st;
    }

    std::array<std::uint8_t, IoChunkBytes> buf{};
    std::uint64_t remaining = payload_len;
    while (remaining > 0U) {
        const std::size_t want = static_cast<std::size_t>(
            std::min<std::uint64_t>(remaining, buf.size())
        );
        auto got = payload_reader.read(std::span<std::uint8_t>{buf.data(), want});
        if (!got.has_value()) {
            return std::unexpected(got.error());
        }
        if (*got == 0U || *got > want) {
            return std::unexpected(Error::Format);
        }
        const auto slice = std::span<const std::uint8_t>{buf.data(), *got};
        if (auto st = (*hasher)->update(slice); !st.has_value()) {
            return st;
        }
        if (auto st = out_writer.write(slice); !st.has_value()) {
            return st;
        }
        remaining -= *got;
    }

    std::array<std::uint8_t, limits::DigestBytes> digest{};
    if (auto st = (*hasher)->finalize(digest); !st.has_value()) {
        return st;
    }

    UniquePtr<EVP_PKEY, PkeyDeleter> pkey{
        EVP_PKEY_new_raw_private_key_ex(nullptr, "ML-DSA-65", nullptr, sk.data(), sk.size())
    };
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

    std::array<std::uint8_t, MlDsa65SignatureBytes> sig{};
    std::size_t sig_len = sig.size();
    if (EVP_DigestSign(md_ctx.get(), sig.data(), &sig_len, digest.data(), digest.size()) <= 0 ||
        sig_len != sig.size()) {
        return std::unexpected(Error::Internal);
    }
    return out_writer.write(sig);
}

Status verify_and_unwrap_signed_stream(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const PublicKey& pk,
    Reader& signed_reader,
    Writer& out_writer
) noexcept {
    std::array<std::uint8_t, EmbeddedHeaderBytes> hdr{};
    if (auto st = read_exact(signed_reader, hdr); !st.has_value()) {
        return st;
    }
    if (!std::equal(EmbeddedMagic.begin(), EmbeddedMagic.end(), hdr.begin())) {
        return std::unexpected(Error::Format);
    }
    if (hdr[4] != FormatVersion || hdr[5] != static_cast<std::uint8_t>(SignatureId::MlDsa65)) {
        return std::unexpected(Error::Unsupported);
    }
    const std::uint64_t payload_len =
        get_u64_le(std::span<const std::uint8_t, 8>{hdr.data() + 6U, 8U});

    auto hasher = crypto.create_blake2b_256(alloc);
    if (!hasher.has_value()) {
        return std::unexpected(hasher.error());
    }
    if (auto st = (*hasher)->update(EmbeddedSigDomain); !st.has_value()) {
        return st;
    }
    if (auto st = (*hasher)->update(hdr); !st.has_value()) {
        return st;
    }

    std::array<std::uint8_t, IoChunkBytes> buf{};
    std::uint64_t remaining = payload_len;
    while (remaining > 0U) {
        const std::size_t want = static_cast<std::size_t>(
            std::min<std::uint64_t>(remaining, buf.size())
        );
        auto got = signed_reader.read(std::span<std::uint8_t>{buf.data(), want});
        if (!got.has_value()) {
            return std::unexpected(got.error());
        }
        if (*got == 0U || *got > want) {
            return std::unexpected(Error::Format);
        }
        const auto slice = std::span<const std::uint8_t>{buf.data(), *got};
        if (auto st = (*hasher)->update(slice); !st.has_value()) {
            return st;
        }
        if (auto st = out_writer.write(slice); !st.has_value()) {
            return st;
        }
        remaining -= *got;
    }

    std::array<std::uint8_t, MlDsa65SignatureBytes> sig{};
    if (auto st = read_exact(signed_reader, sig); !st.has_value()) {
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

    std::array<std::uint8_t, limits::DigestBytes> digest{};
    if (auto st = (*hasher)->finalize(digest); !st.has_value()) {
        return st;
    }

    UniquePtr<EVP_PKEY, PkeyDeleter> pkey{
        EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-DSA-65", nullptr, pk.data(), pk.size())
    };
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

namespace {

constexpr std::array<std::uint8_t, 20> SlhDsaDomain = {
    'f', 'e', 'n', 'c', '-', 's', 'l', 'h', 'd', 's',
    'a', '-', '1', '2', '8', 'f', '-', 'v', '1', '\0'
};

Status hash_stream_slhdsa(
    CryptoPort& crypto,
    AllocatorPort alloc,
    Reader& reader,
    std::span<std::uint8_t, limits::DigestBytes> out_digest
) noexcept {
    auto hasher = crypto.create_blake2b_256(alloc);
    if (!hasher.has_value()) {
        return std::unexpected(hasher.error());
    }
    if (auto st = (*hasher)->update(SlhDsaDomain); !st.has_value()) {
        return st;
    }
    std::array<std::uint8_t, IoChunkBytes> buf{};
    for (;;) {
        auto got = reader.read(buf);
        if (!got.has_value()) {
            return std::unexpected(got.error());
        }
        if (*got == 0U) {
            break;
        }
        if (auto st = (*hasher)->update(std::span<const std::uint8_t>{buf.data(), *got});
            !st.has_value()) {
            return st;
        }
    }
    return (*hasher)->finalize(out_digest);
}

} // namespace

Status generate_slhdsa128f_keypair(SlhDsaPublicKey& out_pk, SlhDsaSecretKey& out_sk) noexcept {
    UniquePtr<EVP_PKEY_CTX, PkeyCtxDeleter> ctx{
        EVP_PKEY_CTX_new_from_name(nullptr, "SLH-DSA-SHA2-128f", nullptr)
    };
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
        pk_len != out_pk.size()) {
        return std::unexpected(Error::Internal);
    }
    if (EVP_PKEY_get_raw_private_key(pkey.get(), out_sk.data(), &sk_len) <= 0 ||
        sk_len != out_sk.size()) {
        return std::unexpected(Error::Internal);
    }
    return {};
}

Status sign_stream_slhdsa128f(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const SlhDsaSecretKey& sk,
    Reader& reader,
    Writer& sig_writer
) noexcept {
    std::array<std::uint8_t, limits::DigestBytes> digest{};
    if (auto st = hash_stream_slhdsa(crypto, alloc, reader, digest); !st.has_value()) {
        return st;
    }

    UniquePtr<EVP_PKEY, PkeyDeleter> pkey{
        EVP_PKEY_new_raw_private_key_ex(nullptr, "SLH-DSA-SHA2-128f", nullptr, sk.data(), sk.size())
    };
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

    SlhDsaDetachedSignature out{};
    std::copy(SlhDsaMagic.begin(), SlhDsaMagic.end(), out.begin());
    out[4] = FormatVersion;
    std::size_t sig_len = SlhDsa128fSignatureBytes;
    if (EVP_DigestSign(md_ctx.get(), out.data() + 5U, &sig_len, digest.data(), digest.size()) <=
            0 ||
        sig_len != SlhDsa128fSignatureBytes) {
        return std::unexpected(Error::Internal);
    }
    return sig_writer.write(out);
}

Status verify_stream_slhdsa128f(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const SlhDsaPublicKey& pk,
    Reader& data_reader,
    Reader& sig_reader
) noexcept {
    SlhDsaDetachedSignature sig_buf{};
    if (auto st = read_exact(sig_reader, sig_buf); !st.has_value()) {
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
    if (!std::equal(SlhDsaMagic.begin(), SlhDsaMagic.end(), sig_buf.begin())) {
        return std::unexpected(Error::Format);
    }
    if (sig_buf[4] != FormatVersion) {
        return std::unexpected(Error::Unsupported);
    }

    std::array<std::uint8_t, limits::DigestBytes> digest{};
    if (auto st = hash_stream_slhdsa(crypto, alloc, data_reader, digest); !st.has_value()) {
        return st;
    }

    UniquePtr<EVP_PKEY, PkeyDeleter> pkey{
        EVP_PKEY_new_raw_public_key_ex(nullptr, "SLH-DSA-SHA2-128f", nullptr, pk.data(), pk.size())
    };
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
    const int rc = EVP_DigestVerify(md_ctx.get(), sig_buf.data() + 5U, SlhDsa128fSignatureBytes,
                                    digest.data(), digest.size());
    if (rc != 1) {
        return std::unexpected(Error::Auth);
    }
    return {};
}

} // namespace fenc::sign
