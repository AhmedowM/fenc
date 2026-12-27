#include "openssl_backend.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/opensslv.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/thread.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "fenc_crypto_openssl requires native OpenSSL 3.5+"
#endif

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <new>
#include <span>
#include <utility>

namespace fenc {

namespace {
namespace openssl_detail {

constexpr std::size_t GcmNonceBytes = 12U;
constexpr std::size_t GcmTagBytes = 16U;

class CachedAes256Gcm {
  public:
    CachedAes256Gcm() noexcept : ptr_(EVP_CIPHER_fetch(nullptr, "AES-256-GCM", nullptr)) {}
    ~CachedAes256Gcm() noexcept {
        if (ptr_ != nullptr) {
            EVP_CIPHER_free(ptr_);
        }
    }
    CachedAes256Gcm(const CachedAes256Gcm&) = delete;
    CachedAes256Gcm& operator=(const CachedAes256Gcm&) = delete;
    [[nodiscard]] const EVP_CIPHER* get() const noexcept { return ptr_; }

  private:
    EVP_CIPHER* ptr_ = nullptr;
};

class CachedBlake2b512 {
  public:
    CachedBlake2b512() noexcept : ptr_(EVP_MD_fetch(nullptr, "BLAKE2b512", nullptr)) {}
    ~CachedBlake2b512() noexcept {
        if (ptr_ != nullptr) {
            EVP_MD_free(ptr_);
        }
    }
    CachedBlake2b512(const CachedBlake2b512&) = delete;
    CachedBlake2b512& operator=(const CachedBlake2b512&) = delete;
    [[nodiscard]] const EVP_MD* get() const noexcept { return ptr_; }

  private:
    EVP_MD* ptr_ = nullptr;
};

class ReusableCipherCtx {
  public:
    ReusableCipherCtx() noexcept = default;
    ~ReusableCipherCtx() noexcept {
        if (ctx_ != nullptr) {
            EVP_CIPHER_CTX_free(ctx_);
        }
    }
    ReusableCipherCtx(const ReusableCipherCtx&) = delete;
    ReusableCipherCtx& operator=(const ReusableCipherCtx&) = delete;

    [[nodiscard]] EVP_CIPHER_CTX* acquire() noexcept {
        if (ctx_ == nullptr) {
            ctx_ = EVP_CIPHER_CTX_new();
        } else {
            EVP_CIPHER_CTX_reset(ctx_);
        }
        return ctx_;
    }

  private:
    EVP_CIPHER_CTX* ctx_ = nullptr;
};

[[nodiscard]] const EVP_CIPHER* cached_aes256_gcm() noexcept {
    static const CachedAes256Gcm instance{};
    return instance.get();
}

class CachedArgon2id {
  public:
    CachedArgon2id() noexcept : ptr_(EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr)) {}
    ~CachedArgon2id() noexcept {
        if (ptr_ != nullptr) {
            EVP_KDF_free(ptr_);
        }
    }
    CachedArgon2id(const CachedArgon2id&) = delete;
    CachedArgon2id& operator=(const CachedArgon2id&) = delete;
    [[nodiscard]] EVP_KDF* get() const noexcept { return ptr_; }

  private:
    EVP_KDF* ptr_ = nullptr;
};

[[nodiscard]] const EVP_MD* cached_blake2b_512() noexcept {
    static const CachedBlake2b512 instance{};
    return instance.get();
}

[[nodiscard]] EVP_KDF* cached_argon2id() noexcept {
    static const CachedArgon2id instance{};
    return instance.get();
}

[[nodiscard]] std::uint64_t ensure_argon2_thread_pool() noexcept {
    static const std::uint64_t max_threads = []() noexcept -> std::uint64_t {
        const std::uint64_t existing = OSSL_get_max_threads(nullptr);
        if (existing >= limits::MaxKdfParallelism) {
            return existing;
        }
        if (OSSL_set_max_threads(nullptr, limits::MaxKdfParallelism) == 1) {
            return OSSL_get_max_threads(nullptr);
        }
        return existing;
    }();
    return max_threads;
}

struct HandleDeleterCtx {
    AllocatorPort alloc{};
    void* base_ptr = nullptr;
    std::size_t alloc_size = 0U;
};

template <typename Impl, typename Base>
void destroy_handle(void* raw_ctx, Base* obj) noexcept {
    auto* del_ctx = static_cast<HandleDeleterCtx*>(raw_ctx);
    const AllocatorPort alloc = del_ctx->alloc;
    void* base_ptr = del_ctx->base_ptr;
    const std::size_t alloc_size = del_ctx->alloc_size;
    auto* impl = static_cast<Impl*>(obj);
    impl->~Impl();
    OPENSSL_cleanse(impl, sizeof(Impl));
    del_ctx->~HandleDeleterCtx();
    if (alloc.free != nullptr) {
        alloc.free(alloc.ctx, base_ptr, alloc_size);
    }
}

template <typename Impl, typename Base, typename... Args>
Result<OwnedHandle<Base>> make_handle(AllocatorPort alloc, Args&&... args) noexcept {
    if (!alloc.is_valid()) {
        return std::unexpected(Error::Usage);
    }
    constexpr std::size_t CtxAlign = alignof(HandleDeleterCtx);
    constexpr std::size_t ObjAlign = alignof(Impl);
    const std::size_t total = sizeof(HandleDeleterCtx) + CtxAlign + sizeof(Impl) + ObjAlign;
    void* raw = alloc.alloc(alloc.ctx, total);
    if (raw == nullptr) {
        return std::unexpected(Error::NoMem);
    }
    void* cur = raw;
    std::size_t space = total;
    void* ctx_mem = std::align(CtxAlign, sizeof(HandleDeleterCtx), cur, space);
    if (ctx_mem == nullptr) {
        alloc.free(alloc.ctx, raw, total);
        return std::unexpected(Error::Internal);
    }
    cur = static_cast<std::uint8_t*>(ctx_mem) + sizeof(HandleDeleterCtx);
    space -= sizeof(HandleDeleterCtx);
    void* obj_mem = std::align(ObjAlign, sizeof(Impl), cur, space);
    if (obj_mem == nullptr) {
        alloc.free(alloc.ctx, raw, total);
        return std::unexpected(Error::Internal);
    }
    auto* del_ctx = new (ctx_mem) HandleDeleterCtx{alloc, raw, total};
    auto* impl = new (obj_mem) Impl(std::forward<Args>(args)...);
    return OwnedHandle<Base>{static_cast<Base*>(impl), &destroy_handle<Impl, Base>, del_ctx};
}

void compute_record_nonce(std::span<const std::uint8_t, GcmNonceBytes> base_nonce,
                          std::uint64_t counter,
                          std::span<std::uint8_t, GcmNonceBytes> out_nonce) noexcept {
    std::copy(base_nonce.begin(), base_nonce.end(), out_nonce.begin());
    for (std::size_t i = 0U; i < 8U; ++i) {
        out_nonce[4U + i] ^= static_cast<std::uint8_t>((counter >> (i * 8U)) & 0xFFU);
    }
}

class OpenSslBlake2b256 final : public HashState {
  public:
    OpenSslBlake2b256() noexcept = default;
    ~OpenSslBlake2b256() override {
        if (ctx_ != nullptr) {
            EVP_MD_CTX_free(ctx_);
        }
    }

    Status init() noexcept {
        const EVP_MD* md = cached_blake2b_512();
        if (md == nullptr) {
            return std::unexpected(Error::Internal);
        }
        ctx_ = EVP_MD_CTX_new();
        if (ctx_ == nullptr) {
            return std::unexpected(Error::NoMem);
        }
        std::size_t out_bytes = limits::DigestBytes;
        const OSSL_PARAM params[] = {
            OSSL_PARAM_construct_size_t(OSSL_DIGEST_PARAM_SIZE, &out_bytes),
            OSSL_PARAM_construct_end(),
        };
        if (EVP_DigestInit_ex2(ctx_, md, params) <= 0) {
            return std::unexpected(Error::Internal);
        }
        return {};
    }

    Status update(std::span<const std::uint8_t> data) noexcept override {
        if (data.empty()) {
            return {};
        }
        if (EVP_DigestUpdate(ctx_, data.data(), data.size()) <= 0) {
            return std::unexpected(Error::Internal);
        }
        return {};
    }

    Status finalize(std::span<std::uint8_t, limits::DigestBytes> out_digest) noexcept override {
        unsigned int out_len = 0U;
        if (EVP_DigestFinal_ex(ctx_, out_digest.data(), &out_len) <= 0 ||
            out_len != limits::DigestBytes) {
            return std::unexpected(Error::Internal);
        }
        return {};
    }

  private:
    EVP_MD_CTX* ctx_ = nullptr;
};

class OpenSslGcmEncryptor final : public StreamEncryptor {
  public:
    OpenSslGcmEncryptor() noexcept = default;
    ~OpenSslGcmEncryptor() override {
        OPENSSL_cleanse(key_.data(), key_.size());
        OPENSSL_cleanse(base_nonce_.data(), base_nonce_.size());
        if (ctx_ != nullptr) {
            EVP_CIPHER_CTX_free(ctx_);
        }
    }

    Status init(std::span<const std::uint8_t, limits::KeyBytes> key,
                std::span<std::uint8_t, limits::StreamHeaderBytes> out_stream_header) noexcept {
        std::copy(key.begin(), key.end(), key_.begin());
        std::fill(out_stream_header.begin(), out_stream_header.end(), std::uint8_t{0});
        if (RAND_bytes(base_nonce_.data(), static_cast<int>(GcmNonceBytes)) <= 0) {
            return std::unexpected(Error::Internal);
        }
        std::copy(base_nonce_.begin(), base_nonce_.end(), out_stream_header.begin());
        ctx_ = EVP_CIPHER_CTX_new();
        if (ctx_ == nullptr) {
            return std::unexpected(Error::NoMem);
        }
        const EVP_CIPHER* cipher = cached_aes256_gcm();
        if (cipher == nullptr ||
            EVP_EncryptInit_ex(ctx_, cipher, nullptr, nullptr, nullptr) <= 0 ||
            EVP_CIPHER_CTX_ctrl(ctx_, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(GcmNonceBytes),
                                nullptr) <= 0 ||
            EVP_EncryptInit_ex(ctx_, nullptr, nullptr, key_.data(), nullptr) <= 0) {
            return std::unexpected(Error::Internal);
        }
        return {};
    }

    Result<std::size_t> push(std::span<const std::uint8_t> plaintext,
                             std::span<const std::uint8_t> aad,
                             bool is_final,
                             std::span<std::uint8_t> out_ciphertext) noexcept override {
        if (finalized_ || counter_ == std::numeric_limits<std::uint64_t>::max()) {
            return std::unexpected(Error::Internal);
        }
        if (plaintext.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
            aad.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
            return std::unexpected(Error::Usage);
        }
        if (out_ciphertext.size() < plaintext.size() + limits::AeadTagBytes) {
            return std::unexpected(Error::Usage);
        }

        std::array<std::uint8_t, GcmNonceBytes> nonce{};
        compute_record_nonce(base_nonce_, counter_, nonce);
        ++counter_;

        // Reuse the expanded AES-256 key schedule and GHASH tables initialized in init().
        if (EVP_EncryptInit_ex(ctx_, nullptr, nullptr, nullptr, nonce.data()) <= 0) {
            return std::unexpected(Error::Internal);
        }

        int out_len = 0;
        if (!aad.empty() &&
            EVP_EncryptUpdate(ctx_, nullptr, &out_len, aad.data(), static_cast<int>(aad.size())) <=
                0) {
            return std::unexpected(Error::Internal);
        }
        const std::uint8_t flag = is_final ? 0x01U : 0x00U;
        if (EVP_EncryptUpdate(ctx_, nullptr, &out_len, &flag, 1) <= 0) {
            return std::unexpected(Error::Internal);
        }

        std::size_t ct_written = 0U;
        if (!plaintext.empty()) {
            if (EVP_EncryptUpdate(ctx_, out_ciphertext.data(), &out_len, plaintext.data(),
                                  static_cast<int>(plaintext.size())) <= 0) {
                return std::unexpected(Error::Internal);
            }
            ct_written = static_cast<std::size_t>(out_len);
        }
        if (EVP_EncryptFinal_ex(ctx_, out_ciphertext.data() + ct_written, &out_len) <= 0) {
            return std::unexpected(Error::Internal);
        }
        ct_written += static_cast<std::size_t>(out_len);

        // Emit flag(1) || gcm_tag(16) == limits::AeadTagBytes(17).
        out_ciphertext[ct_written] = flag;
        if (EVP_CIPHER_CTX_ctrl(ctx_, EVP_CTRL_GCM_GET_TAG, static_cast<int>(GcmTagBytes),
                                out_ciphertext.data() + ct_written + 1U) <= 0) {
            return std::unexpected(Error::Internal);
        }
        if (is_final) {
            finalized_ = true;
        }
        return ct_written + limits::AeadTagBytes;
    }

  private:
    std::array<std::uint8_t, limits::KeyBytes> key_{};
    std::array<std::uint8_t, GcmNonceBytes> base_nonce_{};
    EVP_CIPHER_CTX* ctx_ = nullptr;
    std::uint64_t counter_ = 0U;
    bool finalized_ = false;
};

class OpenSslGcmDecryptor final : public StreamDecryptor {
  public:
    OpenSslGcmDecryptor() noexcept = default;
    ~OpenSslGcmDecryptor() override {
        OPENSSL_cleanse(key_.data(), key_.size());
        OPENSSL_cleanse(base_nonce_.data(), base_nonce_.size());
        if (ctx_ != nullptr) {
            EVP_CIPHER_CTX_free(ctx_);
        }
    }

    Status init(std::span<const std::uint8_t, limits::KeyBytes> key,
                std::span<const std::uint8_t, limits::StreamHeaderBytes> stream_header) noexcept {
        for (std::size_t i = GcmNonceBytes; i < limits::StreamHeaderBytes; ++i) {
            if (stream_header[i] != 0U) {
                return std::unexpected(Error::Format);
            }
        }
        std::copy(key.begin(), key.end(), key_.begin());
        std::copy_n(stream_header.begin(), GcmNonceBytes, base_nonce_.begin());
        ctx_ = EVP_CIPHER_CTX_new();
        if (ctx_ == nullptr) {
            return std::unexpected(Error::NoMem);
        }
        const EVP_CIPHER* cipher = cached_aes256_gcm();
        if (cipher == nullptr ||
            EVP_DecryptInit_ex(ctx_, cipher, nullptr, nullptr, nullptr) <= 0 ||
            EVP_CIPHER_CTX_ctrl(ctx_, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(GcmNonceBytes),
                                nullptr) <= 0 ||
            EVP_DecryptInit_ex(ctx_, nullptr, nullptr, key_.data(), nullptr) <= 0) {
            return std::unexpected(Error::Internal);
        }
        return {};
    }

    Result<std::size_t> pull(std::span<const std::uint8_t> ciphertext,
                             std::span<const std::uint8_t> aad,
                             std::span<std::uint8_t> out_plaintext,
                             bool& out_is_final) noexcept override {
        if (finalized_ || counter_ == std::numeric_limits<std::uint64_t>::max()) {
            return std::unexpected(Error::Format);
        }
        if (ciphertext.size() < limits::AeadTagBytes) {
            return std::unexpected(Error::Format);
        }
        const std::size_t pt_len = ciphertext.size() - limits::AeadTagBytes;
        if (out_plaintext.size() < pt_len) {
            return std::unexpected(Error::Usage);
        }
        if (pt_len > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
            aad.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
            return std::unexpected(Error::Usage);
        }

        const std::uint8_t flag = ciphertext[pt_len];
        if (flag != 0x00U && flag != 0x01U) {
            return std::unexpected(Error::Auth);
        }
        std::array<std::uint8_t, GcmTagBytes> tag{};
        std::copy_n(ciphertext.data() + pt_len + 1U, GcmTagBytes, tag.begin());

        std::array<std::uint8_t, GcmNonceBytes> nonce{};
        compute_record_nonce(base_nonce_, counter_, nonce);
        ++counter_;

        // Reuse the expanded AES-256 key schedule and GHASH tables initialized in init().
        if (EVP_DecryptInit_ex(ctx_, nullptr, nullptr, nullptr, nonce.data()) <= 0) {
            return std::unexpected(Error::Internal);
        }

        int out_len = 0;
        if (!aad.empty() &&
            EVP_DecryptUpdate(ctx_, nullptr, &out_len, aad.data(), static_cast<int>(aad.size())) <=
                0) {
            return std::unexpected(Error::Internal);
        }
        if (EVP_DecryptUpdate(ctx_, nullptr, &out_len, &flag, 1) <= 0) {
            return std::unexpected(Error::Internal);
        }

        std::size_t written = 0U;
        if (pt_len > 0U) {
            if (EVP_DecryptUpdate(ctx_, out_plaintext.data(), &out_len, ciphertext.data(),
                                  static_cast<int>(pt_len)) <= 0) {
                OPENSSL_cleanse(out_plaintext.data(), pt_len);
                return std::unexpected(Error::Auth);
            }
            written = static_cast<std::size_t>(out_len);
        }
        if (EVP_CIPHER_CTX_ctrl(ctx_, EVP_CTRL_GCM_SET_TAG, static_cast<int>(GcmTagBytes),
                                tag.data()) <= 0) {
            OPENSSL_cleanse(out_plaintext.data(), pt_len);
            return std::unexpected(Error::Internal);
        }
        if (EVP_DecryptFinal_ex(ctx_, out_plaintext.data() + written, &out_len) <= 0) {
            if (pt_len > 0U) {
                OPENSSL_cleanse(out_plaintext.data(), pt_len);
            }
            return std::unexpected(Error::Auth);
        }
        written += static_cast<std::size_t>(out_len);
        out_is_final = (flag == 0x01U);
        if (out_is_final) {
            finalized_ = true;
        }
        return written;
    }

  private:
    std::array<std::uint8_t, limits::KeyBytes> key_{};
    std::array<std::uint8_t, GcmNonceBytes> base_nonce_{};
    EVP_CIPHER_CTX* ctx_ = nullptr;
    std::uint64_t counter_ = 0U;
    bool finalized_ = false;
};

class OpenSslCryptoPort final : public CryptoPort {
  public:
    void secure_zero(std::span<std::uint8_t> buf) noexcept override {
        if (!buf.empty()) {
            OPENSSL_cleanse(buf.data(), buf.size());
        }
    }

    Status random_bytes(std::span<std::uint8_t> out) noexcept override {
        if (out.empty()) {
            return {};
        }
        if (out.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
            return std::unexpected(Error::Usage);
        }
        if (RAND_bytes(out.data(), static_cast<int>(out.size())) <= 0) {
            return std::unexpected(Error::Internal);
        }
        return {};
    }

    Status derive_key_argon2id(std::span<const std::uint8_t> password,
                               std::span<const std::uint8_t> salt,
                               const KdfParams& params,
                               std::uint32_t max_mem_kib,
                               std::span<std::uint8_t> out_key) noexcept override {
        if (salt.size() != limits::SaltBytes || out_key.size() != limits::KeyBytes) {
            return std::unexpected(Error::Usage);
        }
        if (params.mem_kib < limits::MinKdfMemKiB || params.mem_kib > limits::MaxKdfMemKiB ||
            params.iterations == 0U || params.iterations > limits::MaxKdfIterations ||
            params.parallelism == 0U || params.parallelism > limits::MaxKdfParallelism) {
            return std::unexpected(Error::Format);
        }
        if (max_mem_kib > 0U && params.mem_kib > max_mem_kib) {
            return std::unexpected(Error::NoMem);
        }

        EVP_KDF* kdf = cached_argon2id();
        if (kdf == nullptr) {
            return std::unexpected(Error::Unsupported);
        }
        EVP_KDF_CTX* kctx = EVP_KDF_CTX_new(kdf);
        if (kctx == nullptr) {
            return std::unexpected(Error::NoMem);
        }

        std::uint32_t iter = params.iterations;
        std::uint32_t memcost = params.mem_kib;
        std::uint32_t lanes = params.parallelism;
        std::uint32_t threads = 1U;
        if (lanes > 1U) {
            const std::uint64_t avail = ensure_argon2_thread_pool();
            if (avail > 1U) {
                threads = static_cast<std::uint32_t>(std::min<std::uint64_t>(lanes, avail));
            }
        }
        const char* pw_ptr =
            password.empty() ? "" : reinterpret_cast<const char*>(password.data());
        OSSL_PARAM ossl_params[] = {
            OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_PASSWORD, const_cast<char*>(pw_ptr), password.size()),
            OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_SALT, const_cast<std::uint8_t*>(salt.data()), salt.size()),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &iter),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memcost),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_THREADS, &threads),
            OSSL_PARAM_construct_end(),
        };
        const int rc = EVP_KDF_derive(kctx, out_key.data(), out_key.size(), ossl_params);
        EVP_KDF_CTX_free(kctx);
        if (rc <= 0) {
            OPENSSL_cleanse(out_key.data(), out_key.size());
            return std::unexpected(Error::Internal);
        }
        return {};
    }

    bool constant_time_equal(std::span<const std::uint8_t> a,
                             std::span<const std::uint8_t> b) noexcept override {
        if (a.size() != b.size()) {
            return false;
        }
        if (a.empty()) {
            return true;
        }
        return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
    }

    Result<OwnedHandle<HashState>> create_blake2b_256(AllocatorPort alloc) noexcept override {
        auto handle = make_handle<OpenSslBlake2b256, HashState>(alloc);
        if (!handle.has_value()) {
            return std::unexpected(handle.error());
        }
        auto* impl = static_cast<OpenSslBlake2b256*>(handle->get());
        if (auto st = impl->init(); !st.has_value()) {
            return std::unexpected(st.error());
        }
        return handle;
    }

    Result<OwnedHandle<StreamEncryptor>>
    create_stream_encryptor(AeadId aead,
                            std::span<const std::uint8_t, limits::KeyBytes> key,
                            std::span<std::uint8_t, limits::StreamHeaderBytes> out_stream_header,
                            AllocatorPort alloc) noexcept override {
        if (aead != AeadId::Aes256Gcm) {
            return std::unexpected(Error::Unsupported);
        }
        auto handle = make_handle<OpenSslGcmEncryptor, StreamEncryptor>(alloc);
        if (!handle.has_value()) {
            return std::unexpected(handle.error());
        }
        auto* impl = static_cast<OpenSslGcmEncryptor*>(handle->get());
        if (auto st = impl->init(key, out_stream_header); !st.has_value()) {
            return std::unexpected(st.error());
        }
        return handle;
    }

    Result<OwnedHandle<StreamDecryptor>>
    create_stream_decryptor(AeadId aead,
                            std::span<const std::uint8_t, limits::KeyBytes> key,
                            std::span<const std::uint8_t, limits::StreamHeaderBytes> stream_header,
                            AllocatorPort alloc) noexcept override {
        if (aead != AeadId::Aes256Gcm) {
            return std::unexpected(Error::Unsupported);
        }
        auto handle = make_handle<OpenSslGcmDecryptor, StreamDecryptor>(alloc);
        if (!handle.has_value()) {
            return std::unexpected(handle.error());
        }
        auto* impl = static_cast<OpenSslGcmDecryptor*>(handle->get());
        if (auto st = impl->init(key, stream_header); !st.has_value()) {
            return std::unexpected(st.error());
        }
        return handle;
    }

    Result<std::size_t> aead_seal(AeadId aead,
                                  std::span<const std::uint8_t, limits::KeyBytes> key,
                                  std::span<const std::uint8_t> nonce,
                                  std::span<const std::uint8_t> aad,
                                  std::span<const std::uint8_t> plaintext,
                                  std::span<std::uint8_t> out_ciphertext) noexcept override {
        if (aead != AeadId::Aes256Gcm) {
            return std::unexpected(Error::Unsupported);
        }
        if (nonce.size() != limits::Aes256GcmNonceBytes) {
            return std::unexpected(Error::Usage);
        }
        if (plaintext.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
            aad.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
            return std::unexpected(Error::Usage);
        }
        if (out_ciphertext.size() < plaintext.size() + limits::PacketTagBytes) {
            return std::unexpected(Error::NoMem);
        }

        const EVP_CIPHER* cipher = cached_aes256_gcm();
        if (cipher == nullptr) {
            return std::unexpected(Error::Internal);
        }
        thread_local ReusableCipherCtx tl_ctx{};
        EVP_CIPHER_CTX* ctx = tl_ctx.acquire();
        if (ctx == nullptr) {
            return std::unexpected(Error::NoMem);
        }

        if (EVP_EncryptInit_ex(ctx, cipher, nullptr, nullptr, nullptr) <= 0 ||
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                                static_cast<int>(limits::Aes256GcmNonceBytes), nullptr) <= 0 ||
            EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) <= 0) {
            return std::unexpected(Error::Internal);
        }

        int out_len = 0;
        if (!aad.empty() &&
            EVP_EncryptUpdate(ctx, nullptr, &out_len, aad.data(), static_cast<int>(aad.size())) <=
                0) {
            return std::unexpected(Error::Internal);
        }

        std::size_t ct_written = 0U;
        if (!plaintext.empty()) {
            if (EVP_EncryptUpdate(ctx, out_ciphertext.data(), &out_len, plaintext.data(),
                                  static_cast<int>(plaintext.size())) <= 0) {
                return std::unexpected(Error::Internal);
            }
            ct_written = static_cast<std::size_t>(out_len);
        }
        if (EVP_EncryptFinal_ex(ctx, out_ciphertext.data() + ct_written, &out_len) <= 0) {
            return std::unexpected(Error::Internal);
        }
        ct_written += static_cast<std::size_t>(out_len);
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, static_cast<int>(limits::PacketTagBytes),
                                out_ciphertext.data() + ct_written) <= 0) {
            return std::unexpected(Error::Internal);
        }
        return ct_written + limits::PacketTagBytes;
    }

    Result<std::size_t> aead_open(AeadId aead,
                                  std::span<const std::uint8_t, limits::KeyBytes> key,
                                  std::span<const std::uint8_t> nonce,
                                  std::span<const std::uint8_t> aad,
                                  std::span<const std::uint8_t> ciphertext,
                                  std::span<std::uint8_t> out_plaintext) noexcept override {
        if (aead != AeadId::Aes256Gcm) {
            return std::unexpected(Error::Unsupported);
        }
        if (nonce.size() != limits::Aes256GcmNonceBytes) {
            return std::unexpected(Error::Usage);
        }
        if (ciphertext.size() < limits::PacketTagBytes) {
            return std::unexpected(Error::Auth);
        }
        const std::size_t pt_len = ciphertext.size() - limits::PacketTagBytes;
        if (pt_len > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
            aad.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
            return std::unexpected(Error::Usage);
        }
        if (out_plaintext.size() < pt_len) {
            return std::unexpected(Error::NoMem);
        }

        std::array<std::uint8_t, limits::PacketTagBytes> tag{};
        std::copy_n(ciphertext.data() + pt_len, limits::PacketTagBytes, tag.begin());

        const EVP_CIPHER* cipher = cached_aes256_gcm();
        if (cipher == nullptr) {
            return std::unexpected(Error::Internal);
        }
        thread_local ReusableCipherCtx tl_ctx{};
        EVP_CIPHER_CTX* ctx = tl_ctx.acquire();
        if (ctx == nullptr) {
            return std::unexpected(Error::NoMem);
        }

        if (EVP_DecryptInit_ex(ctx, cipher, nullptr, nullptr, nullptr) <= 0 ||
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                                static_cast<int>(limits::Aes256GcmNonceBytes), nullptr) <= 0 ||
            EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) <= 0) {
            return std::unexpected(Error::Internal);
        }

        int out_len = 0;
        if (!aad.empty() &&
            EVP_DecryptUpdate(ctx, nullptr, &out_len, aad.data(), static_cast<int>(aad.size())) <=
                0) {
            return std::unexpected(Error::Internal);
        }

        std::size_t written = 0U;
        if (pt_len > 0U) {
            if (EVP_DecryptUpdate(ctx, out_plaintext.data(), &out_len, ciphertext.data(),
                                  static_cast<int>(pt_len)) <= 0) {
                OPENSSL_cleanse(out_plaintext.data(), pt_len);
                return std::unexpected(Error::Auth);
            }
            written = static_cast<std::size_t>(out_len);
        }
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, static_cast<int>(limits::PacketTagBytes),
                                tag.data()) <= 0) {
            if (pt_len > 0U) {
                OPENSSL_cleanse(out_plaintext.data(), pt_len);
            }
            return std::unexpected(Error::Internal);
        }
        if (EVP_DecryptFinal_ex(ctx, out_plaintext.data() + written, &out_len) <= 0) {
            if (pt_len > 0U) {
                OPENSSL_cleanse(out_plaintext.data(), pt_len);
            }
            return std::unexpected(Error::Auth);
        }
        return written + static_cast<std::size_t>(out_len);
    }
};

} // namespace openssl_detail
} // namespace

Result<CryptoPort*> OpenSslBackend::get() noexcept {
    static openssl_detail::OpenSslCryptoPort instance{};
    return &instance;
}

} // namespace fenc
