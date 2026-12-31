#ifndef FENC_SIGN_OPENSSL_OSSL_UTIL_HPP
#define FENC_SIGN_OPENSSL_OSSL_UTIL_HPP

#include <openssl/evp.h>

#include <utility>

namespace fenc::ossl {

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

template <typename T, typename D> class UniquePtr {
  public:
    explicit UniquePtr(T* p = nullptr) noexcept : p_(p) {}
    UniquePtr(const UniquePtr&) = delete;
    UniquePtr& operator=(const UniquePtr&) = delete;
    UniquePtr(UniquePtr&& other) noexcept : p_(std::exchange(other.p_, nullptr)) {}
    UniquePtr& operator=(UniquePtr&& other) noexcept {
        if (this != &other) {
            reset(std::exchange(other.p_, nullptr));
        }
        return *this;
    }
    ~UniquePtr() noexcept { D{}(p_); }
    void reset(T* p = nullptr) noexcept {
        if (p_ != p) {
            D{}(p_);
            p_ = p;
        }
    }
    T* get() const noexcept { return p_; }
    explicit operator bool() const noexcept { return p_ != nullptr; }

  private:
    T* p_;
};

} // namespace fenc::ossl

#endif // FENC_SIGN_OPENSSL_OSSL_UTIL_HPP
