#include <fenc/mlkem.hpp>

#include "../sign_openssl/ossl_util.hpp"

#include <openssl/evp.h>
#include <openssl/opensslv.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "fenc_mlkem_openssl requires native OpenSSL 3.5+ for FIPS 203 ML-KEM support"
#endif

#include <cstddef>

namespace fenc::mlkem {

namespace {

using ossl::PkeyCtxDeleter;
using ossl::PkeyDeleter;
using ossl::UniquePtr;

[[nodiscard]] const char* kem_name(KemId id) noexcept {
    switch (id) {
    case KemId::MlKem512:
        return "ML-KEM-512";
    case KemId::MlKem768:
        return "ML-KEM-768";
    case KemId::MlKem1024:
        return "ML-KEM-1024";
    default:
        return nullptr;
    }
}

} // namespace

Status generate_keypair(KemId id, std::span<std::uint8_t> out_pk,
                        std::span<std::uint8_t> out_sk) noexcept {
    const char* name = kem_name(id);
    if (name == nullptr) {
        return std::unexpected(Error::Unsupported);
    }
    const std::size_t exp_pk = public_key_bytes(id);
    const std::size_t exp_sk = secret_key_bytes(id);
    if (out_pk.size() != exp_pk || out_sk.size() != exp_sk) {
        return std::unexpected(Error::Usage);
    }

    UniquePtr<EVP_PKEY_CTX, PkeyCtxDeleter> ctx{
        EVP_PKEY_CTX_new_from_name(nullptr, name, nullptr)
    };
    if (!ctx || EVP_PKEY_keygen_init(ctx.get()) <= 0) {
        return std::unexpected(Error::Internal);
    }
    EVP_PKEY* raw_pkey = nullptr;
    if (EVP_PKEY_generate(ctx.get(), &raw_pkey) <= 0 || raw_pkey == nullptr) {
        return std::unexpected(Error::Internal);
    }
    UniquePtr<EVP_PKEY, PkeyDeleter> pkey{raw_pkey};

    std::size_t pk_len = exp_pk;
    std::size_t sk_len = exp_sk;
    if (EVP_PKEY_get_raw_public_key(pkey.get(), out_pk.data(), &pk_len) <= 0 || pk_len != exp_pk) {
        return std::unexpected(Error::Internal);
    }
    if (EVP_PKEY_get_raw_private_key(pkey.get(), out_sk.data(), &sk_len) <= 0 || sk_len != exp_sk) {
        return std::unexpected(Error::Internal);
    }
    return {};
}

Status encapsulate(KemId id, std::span<const std::uint8_t> pk,
                   std::span<std::uint8_t> out_ct,
                   std::span<std::uint8_t> out_ss) noexcept {
    const char* name = kem_name(id);
    if (name == nullptr) {
        return std::unexpected(Error::Unsupported);
    }
    const std::size_t exp_pk = public_key_bytes(id);
    const std::size_t exp_ct = ciphertext_bytes(id);
    const std::size_t exp_ss = shared_secret_bytes(id);
    if (pk.size() != exp_pk || out_ct.size() != exp_ct || out_ss.size() != exp_ss) {
        return std::unexpected(Error::Usage);
    }

    UniquePtr<EVP_PKEY, PkeyDeleter> pkey{
        EVP_PKEY_new_raw_public_key_ex(nullptr, name, nullptr, pk.data(), pk.size())
    };
    if (!pkey) {
        return std::unexpected(Error::Usage);
    }
    UniquePtr<EVP_PKEY_CTX, PkeyCtxDeleter> ctx{
        EVP_PKEY_CTX_new_from_pkey(nullptr, pkey.get(), nullptr)
    };
    if (!ctx || EVP_PKEY_encapsulate_init(ctx.get(), nullptr) <= 0) {
        return std::unexpected(Error::Internal);
    }
    std::size_t ct_len = exp_ct;
    std::size_t ss_len = exp_ss;
    if (EVP_PKEY_encapsulate(ctx.get(), out_ct.data(), &ct_len, out_ss.data(), &ss_len) <= 0 ||
        ct_len != exp_ct || ss_len != exp_ss) {
        return std::unexpected(Error::Internal);
    }
    return {};
}

Status decapsulate(KemId id, std::span<const std::uint8_t> sk,
                   std::span<const std::uint8_t> ct,
                   std::span<std::uint8_t> out_ss) noexcept {
    const char* name = kem_name(id);
    if (name == nullptr) {
        return std::unexpected(Error::Unsupported);
    }
    const std::size_t exp_sk = secret_key_bytes(id);
    const std::size_t exp_ct = ciphertext_bytes(id);
    const std::size_t exp_ss = shared_secret_bytes(id);
    if (sk.size() != exp_sk || ct.size() != exp_ct || out_ss.size() != exp_ss) {
        return std::unexpected(Error::Usage);
    }

    UniquePtr<EVP_PKEY, PkeyDeleter> pkey{
        EVP_PKEY_new_raw_private_key_ex(nullptr, name, nullptr, sk.data(), sk.size())
    };
    if (!pkey) {
        return std::unexpected(Error::Usage);
    }
    UniquePtr<EVP_PKEY_CTX, PkeyCtxDeleter> ctx{
        EVP_PKEY_CTX_new_from_pkey(nullptr, pkey.get(), nullptr)
    };
    if (!ctx || EVP_PKEY_decapsulate_init(ctx.get(), nullptr) <= 0) {
        return std::unexpected(Error::Internal);
    }
    std::size_t ss_len = exp_ss;
    if (EVP_PKEY_decapsulate(ctx.get(), out_ss.data(), &ss_len, ct.data(), ct.size()) <= 0 ||
        ss_len != exp_ss) {
        return std::unexpected(Error::Internal);
    }
    return {};
}

Status generate_keypair(PublicKey& out_pk, SecretKey& out_sk) noexcept {
    return generate_keypair(KemId::MlKem1024, out_pk, out_sk);
}

Status encapsulate(const PublicKey& pk, Ciphertext& out_ct, SharedSecret& out_ss) noexcept {
    return encapsulate(KemId::MlKem1024, pk, out_ct, out_ss);
}

Status decapsulate(const SecretKey& sk, const Ciphertext& ct, SharedSecret& out_ss) noexcept {
    return decapsulate(KemId::MlKem1024, sk, ct, out_ss);
}

} // namespace fenc::mlkem
