#include <fenc/mlkem.hpp>

#include <openssl/evp.h>
#include <openssl/opensslv.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "fenc_sign_openssl requires native OpenSSL 3.5+ for FIPS 203 ML-KEM-1024 support"
#endif

#include <cstddef>

namespace fenc::mlkem {

namespace {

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

} // namespace

Status generate_keypair(PublicKey& out_pk, SecretKey& out_sk) noexcept {
    UniquePtr<EVP_PKEY_CTX, PkeyCtxDeleter> ctx{
        EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-1024", nullptr)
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

Status encapsulate(const PublicKey& pk, Ciphertext& out_ct, SharedSecret& out_ss) noexcept {
    UniquePtr<EVP_PKEY, PkeyDeleter> pkey{
        EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-KEM-1024", nullptr, pk.data(), pk.size())
    };
    if (!pkey) {
        return std::unexpected(Error::Usage);
    }
    UniquePtr<EVP_PKEY_CTX, PkeyCtxDeleter> ctx{
        EVP_PKEY_CTX_new_from_pkey(nullptr, pkey.get(), nullptr)
    };
    if (!ctx) {
        return std::unexpected(Error::Internal);
    }
    if (EVP_PKEY_encapsulate_init(ctx.get(), nullptr) <= 0) {
        return std::unexpected(Error::Internal);
    }
    std::size_t ct_len = out_ct.size();
    std::size_t ss_len = out_ss.size();
    if (EVP_PKEY_encapsulate(ctx.get(), out_ct.data(), &ct_len, out_ss.data(), &ss_len) <= 0 ||
        ct_len != out_ct.size() || ss_len != out_ss.size()) {
        return std::unexpected(Error::Internal);
    }
    return {};
}

Status decapsulate(const SecretKey& sk, const Ciphertext& ct, SharedSecret& out_ss) noexcept {
    UniquePtr<EVP_PKEY, PkeyDeleter> pkey{
        EVP_PKEY_new_raw_private_key_ex(nullptr, "ML-KEM-1024", nullptr, sk.data(), sk.size())
    };
    if (!pkey) {
        return std::unexpected(Error::Usage);
    }
    UniquePtr<EVP_PKEY_CTX, PkeyCtxDeleter> ctx{
        EVP_PKEY_CTX_new_from_pkey(nullptr, pkey.get(), nullptr)
    };
    if (!ctx) {
        return std::unexpected(Error::Internal);
    }
    if (EVP_PKEY_decapsulate_init(ctx.get(), nullptr) <= 0) {
        return std::unexpected(Error::Internal);
    }
    std::size_t ss_len = out_ss.size();
    if (EVP_PKEY_decapsulate(ctx.get(), out_ss.data(), &ss_len, ct.data(), ct.size()) <= 0 ||
        ss_len != out_ss.size()) {
        return std::unexpected(Error::Internal);
    }
    return {};
}

} // namespace fenc::mlkem
