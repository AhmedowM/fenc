#include <fenc/backend.hpp>

#if defined(FENC_WITH_OPENSSL)
#include "openssl_backend.hpp"
#endif

#include <sodium.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <memory>
#include <new>

namespace fenc {

namespace {
namespace sodium_detail {

static_assert(crypto_secretstream_xchacha20poly1305_KEYBYTES == limits::KeyBytes,
              "libsodium secretstream key size mismatch");
static_assert(crypto_secretstream_xchacha20poly1305_HEADERBYTES == limits::StreamHeaderBytes,
              "libsodium secretstream header size mismatch");
static_assert(crypto_secretstream_xchacha20poly1305_ABYTES == limits::AeadTagBytes,
              "libsodium secretstream tag size mismatch");
static_assert(crypto_generichash_BYTES == limits::DigestBytes,
              "libsodium BLAKE2b-256 digest size mismatch");
static_assert(crypto_pwhash_SALTBYTES == limits::SaltBytes,
              "libsodium Argon2id salt size mismatch");
static_assert(crypto_kem_xwing_PUBLICKEYBYTES == limits::XWingPublicKeyBytes,
              "libsodium X-Wing public key size mismatch");
static_assert(crypto_kem_xwing_SECRETKEYBYTES == limits::XWingSecretKeyBytes,
              "libsodium X-Wing secret key size mismatch");
static_assert(crypto_kem_xwing_CIPHERTEXTBYTES == limits::XWingCiphertextBytes,
              "libsodium X-Wing ciphertext size mismatch");
static_assert(crypto_kem_xwing_SHAREDSECRETBYTES == limits::XWingSharedSecretBytes,
              "libsodium X-Wing shared secret size mismatch");
static_assert(crypto_aead_xchacha20poly1305_ietf_ABYTES == limits::PacketTagBytes,
              "libsodium XChaCha20-Poly1305 tag size mismatch");
static_assert(crypto_aead_xchacha20poly1305_ietf_NPUBBYTES == limits::XChaCha20NonceBytes,
              "libsodium XChaCha20-Poly1305 nonce size mismatch");
static_assert(crypto_aead_xchacha20poly1305_ietf_KEYBYTES == limits::KeyBytes,
              "libsodium XChaCha20-Poly1305 key size mismatch");

void* std_alloc(void*, std::size_t size) noexcept {
    return std::malloc(size);
}

void std_free(void*, void* ptr, std::size_t) noexcept {
    std::free(ptr);
}

struct HandleDeleterCtx {
    AllocatorPort alloc{};
    void* base_ptr = nullptr;
    std::size_t alloc_size = 0U;
};

constexpr unsigned char EmptyByte = 0U;

[[nodiscard]] const unsigned char* nonnull_ro(std::span<const std::uint8_t> s) noexcept {
    return s.empty() ? &EmptyByte : s.data();
}

template <typename T, typename Base> void destroy_with_alloc(void* ctx, Base* obj) noexcept {
    auto* del_ctx = static_cast<HandleDeleterCtx*>(ctx);
    const AllocatorPort alloc = del_ctx->alloc;
    void* base_ptr = del_ctx->base_ptr;
    const std::size_t alloc_size = del_ctx->alloc_size;
    auto* typed = static_cast<T*>(obj);
    typed->~T();
    // Best-effort wipe before freeing backend object memory.
    sodium_memzero(typed, sizeof(T));
    del_ctx->~HandleDeleterCtx();
    alloc.free(alloc.ctx, base_ptr, alloc_size);
}

template <typename T, typename Base, typename... Args>
[[nodiscard]] Result<OwnedHandle<Base>> make_handle(AllocatorPort alloc, Args&&... args) noexcept {
    if (!alloc.is_valid()) {
        return std::unexpected(Error::Usage);
    }
    constexpr std::size_t CtxAlign = alignof(HandleDeleterCtx);
    constexpr std::size_t ObjAlign = alignof(T);
    const std::size_t total = sizeof(HandleDeleterCtx) + CtxAlign + sizeof(T) + ObjAlign;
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
    void* obj_mem = std::align(ObjAlign, sizeof(T), cur, space);
    if (obj_mem == nullptr) {
        alloc.free(alloc.ctx, raw, total);
        return std::unexpected(Error::Internal);
    }
    auto* del_ctx = new (ctx_mem) HandleDeleterCtx{alloc, raw, total};
    auto* obj = new (obj_mem) T(std::forward<Args>(args)...);
    return OwnedHandle<Base>(obj, &destroy_with_alloc<T, Base>, del_ctx);
}

#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4324) // crypto_generichash_blake2b_state is intentionally 64-byte aligned
#endif
class SodiumHashState final : public HashState {
  public:
    SodiumHashState() noexcept {
        crypto_generichash_blake2b_init(&state_, nullptr, 0U, limits::DigestBytes);
    }

    ~SodiumHashState() noexcept override { sodium_memzero(&state_, sizeof(state_)); }

    Status update(std::span<const std::uint8_t> data) noexcept override {
        if (data.empty()) {
            return {};
        }
        if (crypto_generichash_blake2b_update(&state_, data.data(), data.size()) != 0) {
            return std::unexpected(Error::Internal);
        }
        return {};
    }

    Status finalize(std::span<std::uint8_t, limits::DigestBytes> out_digest) noexcept override {
        if (crypto_generichash_blake2b_final(&state_, out_digest.data(), out_digest.size()) != 0) {
            return std::unexpected(Error::Internal);
        }
        return {};
    }

  private:
    crypto_generichash_blake2b_state state_{};
};
#ifdef _MSC_VER
#pragma warning(pop)
#endif

class SodiumStreamEncryptor final : public StreamEncryptor {
  public:
    SodiumStreamEncryptor() noexcept = default;
    ~SodiumStreamEncryptor() noexcept override { sodium_memzero(&state_, sizeof(state_)); }

    [[nodiscard]] Status
    init(std::span<const std::uint8_t, limits::KeyBytes> key,
         std::span<std::uint8_t, limits::StreamHeaderBytes> out_stream_header) noexcept {
        if (crypto_secretstream_xchacha20poly1305_init_push(&state_, out_stream_header.data(),
                                                            key.data()) != 0) {
            return std::unexpected(Error::Internal);
        }
        return {};
    }

    Result<std::size_t> push(std::span<const std::uint8_t> plaintext,
                             std::span<const std::uint8_t> aad, bool is_final,
                             std::span<std::uint8_t> out_ciphertext) noexcept override {
        if (finalized_) {
            return std::unexpected(Error::Usage);
        }
        if (plaintext.size() > std::numeric_limits<std::size_t>::max() - limits::AeadTagBytes) {
            return std::unexpected(Error::Format);
        }
        const std::size_t needed = plaintext.size() + limits::AeadTagBytes;
        if (out_ciphertext.size() < needed) {
            return std::unexpected(Error::NoMem);
        }
        const unsigned char tag = is_final ? crypto_secretstream_xchacha20poly1305_TAG_FINAL
                                           : crypto_secretstream_xchacha20poly1305_TAG_MESSAGE;
        unsigned long long ct_len = 0;
        if (crypto_secretstream_xchacha20poly1305_push(
                &state_, out_ciphertext.data(), &ct_len, nonnull_ro(plaintext), plaintext.size(),
                aad.empty() ? nullptr : aad.data(), aad.size(), tag) != 0) {
            return std::unexpected(Error::Internal);
        }
        if (is_final) {
            finalized_ = true;
        }
        return static_cast<std::size_t>(ct_len);
    }

  private:
    crypto_secretstream_xchacha20poly1305_state state_{};
    bool finalized_ = false;
};

class SodiumStreamDecryptor final : public StreamDecryptor {
  public:
    SodiumStreamDecryptor() noexcept = default;
    ~SodiumStreamDecryptor() noexcept override { sodium_memzero(&state_, sizeof(state_)); }

    [[nodiscard]] Status
    init(std::span<const std::uint8_t, limits::KeyBytes> key,
         std::span<const std::uint8_t, limits::StreamHeaderBytes> stream_header) noexcept {
        if (crypto_secretstream_xchacha20poly1305_init_pull(&state_, stream_header.data(),
                                                            key.data()) != 0) {
            return std::unexpected(Error::Format);
        }
        return {};
    }

    Result<std::size_t> pull(std::span<const std::uint8_t> ciphertext,
                             std::span<const std::uint8_t> aad,
                             std::span<std::uint8_t> out_plaintext,
                             bool& out_is_final) noexcept override {
        if (finalized_) {
            return std::unexpected(Error::Format);
        }
        if (ciphertext.size() < limits::AeadTagBytes) {
            return std::unexpected(Error::Auth);
        }
        const std::size_t max_pt = ciphertext.size() - limits::AeadTagBytes;
        if (out_plaintext.size() < max_pt) {
            return std::unexpected(Error::NoMem);
        }
        unsigned char dummy_out = 0U;
        unsigned char* pt_ptr = max_pt == 0U ? &dummy_out : out_plaintext.data();
        unsigned long long pt_len = 0;
        unsigned char tag = 0;
        if (crypto_secretstream_xchacha20poly1305_pull(
                &state_, pt_ptr, &pt_len, &tag, ciphertext.data(), ciphertext.size(),
                aad.empty() ? nullptr : aad.data(), aad.size()) != 0) {
            if (max_pt > 0U) {
                sodium_memzero(out_plaintext.data(), max_pt);
            }
            return std::unexpected(Error::Auth);
        }
        if (tag != crypto_secretstream_xchacha20poly1305_TAG_MESSAGE &&
            tag != crypto_secretstream_xchacha20poly1305_TAG_FINAL) {
            if (pt_len > 0ULL && max_pt > 0U) {
                sodium_memzero(out_plaintext.data(), static_cast<std::size_t>(pt_len));
            }
            return std::unexpected(Error::Format);
        }
        out_is_final = (tag == crypto_secretstream_xchacha20poly1305_TAG_FINAL);
        if (out_is_final) {
            finalized_ = true;
        }
        return static_cast<std::size_t>(pt_len);
    }

  private:
    crypto_secretstream_xchacha20poly1305_state state_{};
    bool finalized_ = false;
};

class SodiumCryptoPort final : public CryptoPort {
  public:
    void secure_zero(std::span<std::uint8_t> buf) noexcept override {
        if (!buf.empty()) {
            sodium_memzero(buf.data(), buf.size());
        }
    }

    Status random_bytes(std::span<std::uint8_t> out) noexcept override {
        if (!out.empty()) {
            randombytes_buf(out.data(), out.size());
        }
        return {};
    }

    Status derive_key_argon2id(std::span<const std::uint8_t> password,
                               std::span<const std::uint8_t> salt, const KdfParams& params,
                               std::uint32_t max_mem_kib,
                               std::span<std::uint8_t> out_key) noexcept override {
        if (salt.size() != crypto_pwhash_SALTBYTES || out_key.empty()) {
            return std::unexpected(Error::Usage);
        }
        if (params.parallelism == 0U || params.parallelism > limits::MaxKdfParallelism) {
            return std::unexpected(Error::Format);
        }
        if (params.parallelism != 1U) {
#if defined(FENC_WITH_OPENSSL)
            auto ossl = OpenSslBackend::get();
            if (!ossl.has_value()) {
                return std::unexpected(ossl.error());
            }
            return (*ossl)->derive_key_argon2id(password, salt, params, max_mem_kib, out_key);
#else
            // libsodium's crypto_pwhash uses p=1 (Argon2id13 standard interface).
            return std::unexpected(Error::Unsupported);
#endif
        }
        if (params.mem_kib > limits::MaxKdfMemKiB || params.iterations > limits::MaxKdfIterations) {
            return std::unexpected(Error::Format);
        }
        if (max_mem_kib > 0U && params.mem_kib > max_mem_kib) {
            return std::unexpected(Error::NoMem);
        }
        if constexpr (sizeof(std::size_t) < 8U) {
            if (static_cast<std::size_t>(params.mem_kib) >
                (std::numeric_limits<std::size_t>::max() / 1024U)) {
                return std::unexpected(Error::NoMem);
            }
        }
        const std::size_t mem_bytes = static_cast<std::size_t>(params.mem_kib) * 1024U;
        if (mem_bytes < crypto_pwhash_MEMLIMIT_MIN ||
            params.iterations < crypto_pwhash_OPSLIMIT_MIN) {
            return std::unexpected(Error::Format);
        }
        const char* pw_ptr = password.empty() ? "" : reinterpret_cast<const char*>(password.data());
        const int rc =
            crypto_pwhash(out_key.data(), out_key.size(), pw_ptr, password.size(), salt.data(),
                          static_cast<unsigned long long>(params.iterations), mem_bytes,
                          crypto_pwhash_ALG_ARGON2ID13);
        if (rc != 0) {
            return std::unexpected(Error::NoMem);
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
        return sodium_memcmp(a.data(), b.data(), a.size()) == 0;
    }

    Result<OwnedHandle<HashState>> create_blake2b_256(AllocatorPort alloc) noexcept override {
        return make_handle<SodiumHashState, HashState>(alloc);
    }

    Result<OwnedHandle<StreamEncryptor>>
    create_stream_encryptor(AeadId aead, std::span<const std::uint8_t, limits::KeyBytes> key,
                            std::span<std::uint8_t, limits::StreamHeaderBytes> out_stream_header,
                            AllocatorPort alloc) noexcept override {
        if (aead == AeadId::Aes256Gcm) {
#if defined(FENC_WITH_OPENSSL)
            auto ossl = OpenSslBackend::get();
            if (!ossl.has_value()) {
                return std::unexpected(ossl.error());
            }
            return (*ossl)->create_stream_encryptor(aead, key, out_stream_header, alloc);
#else
            return std::unexpected(Error::Unsupported);
#endif
        }
        if (aead != AeadId::XChaCha20Poly1305) {
            return std::unexpected(Error::Unsupported);
        }
        auto handle = make_handle<SodiumStreamEncryptor, StreamEncryptor>(alloc);
        if (!handle.has_value()) {
            return std::unexpected(handle.error());
        }
        auto* impl = static_cast<SodiumStreamEncryptor*>(handle->get());
        if (auto st = impl->init(key, out_stream_header); !st.has_value()) {
            return std::unexpected(st.error());
        }
        return handle;
    }

    Result<OwnedHandle<StreamDecryptor>>
    create_stream_decryptor(AeadId aead, std::span<const std::uint8_t, limits::KeyBytes> key,
                            std::span<const std::uint8_t, limits::StreamHeaderBytes> stream_header,
                            AllocatorPort alloc) noexcept override {
        if (aead == AeadId::Aes256Gcm) {
#if defined(FENC_WITH_OPENSSL)
            auto ossl = OpenSslBackend::get();
            if (!ossl.has_value()) {
                return std::unexpected(ossl.error());
            }
            return (*ossl)->create_stream_decryptor(aead, key, stream_header, alloc);
#else
            return std::unexpected(Error::Unsupported);
#endif
        }
        if (aead != AeadId::XChaCha20Poly1305) {
            return std::unexpected(Error::Unsupported);
        }
        auto handle = make_handle<SodiumStreamDecryptor, StreamDecryptor>(alloc);
        if (!handle.has_value()) {
            return std::unexpected(handle.error());
        }
        auto* impl = static_cast<SodiumStreamDecryptor*>(handle->get());
        if (auto st = impl->init(key, stream_header); !st.has_value()) {
            return std::unexpected(st.error());
        }
        return handle;
    }

    Status
    xwing_keypair(std::span<std::uint8_t, limits::XWingPublicKeyBytes> out_pk,
                  std::span<std::uint8_t, limits::XWingSecretKeyBytes> out_sk) noexcept override {
        if (crypto_kem_xwing_keypair(out_pk.data(), out_sk.data()) != 0) {
            return std::unexpected(Error::Internal);
        }
        return {};
    }

    Status
    xwing_enc(std::span<std::uint8_t, limits::XWingCiphertextBytes> out_ct,
              std::span<std::uint8_t, limits::XWingSharedSecretBytes> out_ss,
              std::span<const std::uint8_t, limits::XWingPublicKeyBytes> pk) noexcept override {
        if (crypto_kem_xwing_enc(out_ct.data(), out_ss.data(), pk.data()) != 0) {
            return std::unexpected(Error::Internal);
        }
        return {};
    }

    Status
    xwing_dec(std::span<std::uint8_t, limits::XWingSharedSecretBytes> out_ss,
              std::span<const std::uint8_t, limits::XWingCiphertextBytes> ct,
              std::span<const std::uint8_t, limits::XWingSecretKeyBytes> sk) noexcept override {
        if (crypto_kem_xwing_dec(out_ss.data(), ct.data(), sk.data()) != 0) {
            return std::unexpected(Error::Auth);
        }
        return {};
    }

    Result<std::size_t> aead_seal(AeadId aead, std::span<const std::uint8_t, limits::KeyBytes> key,
                                  std::span<const std::uint8_t> nonce,
                                  std::span<const std::uint8_t> aad,
                                  std::span<const std::uint8_t> plaintext,
                                  std::span<std::uint8_t> out_ciphertext) noexcept override {
        if (aead == AeadId::Aes256Gcm) {
#if defined(FENC_WITH_OPENSSL)
            auto ossl = OpenSslBackend::get();
            if (!ossl.has_value()) {
                return std::unexpected(ossl.error());
            }
            return (*ossl)->aead_seal(aead, key, nonce, aad, plaintext, out_ciphertext);
#else
            return std::unexpected(Error::Unsupported);
#endif
        }
        if (aead != AeadId::XChaCha20Poly1305) {
            return std::unexpected(Error::Unsupported);
        }
        if (nonce.size() != limits::XChaCha20NonceBytes) {
            return std::unexpected(Error::Usage);
        }
        if (plaintext.size() > std::numeric_limits<std::size_t>::max() - limits::PacketTagBytes) {
            return std::unexpected(Error::Format);
        }
        if (out_ciphertext.size() < plaintext.size() + limits::PacketTagBytes) {
            return std::unexpected(Error::NoMem);
        }
        unsigned long long ct_len = 0ULL;
        if (crypto_aead_xchacha20poly1305_ietf_encrypt(
                out_ciphertext.data(), &ct_len, nonnull_ro(plaintext), plaintext.size(),
                aad.empty() ? nullptr : aad.data(), aad.size(), nullptr, nonce.data(),
                key.data()) != 0) {
            return std::unexpected(Error::Internal);
        }
        return static_cast<std::size_t>(ct_len);
    }

    Result<std::size_t> aead_open(AeadId aead, std::span<const std::uint8_t, limits::KeyBytes> key,
                                  std::span<const std::uint8_t> nonce,
                                  std::span<const std::uint8_t> aad,
                                  std::span<const std::uint8_t> ciphertext,
                                  std::span<std::uint8_t> out_plaintext) noexcept override {
        if (aead == AeadId::Aes256Gcm) {
#if defined(FENC_WITH_OPENSSL)
            auto ossl = OpenSslBackend::get();
            if (!ossl.has_value()) {
                return std::unexpected(ossl.error());
            }
            return (*ossl)->aead_open(aead, key, nonce, aad, ciphertext, out_plaintext);
#else
            return std::unexpected(Error::Unsupported);
#endif
        }
        if (aead != AeadId::XChaCha20Poly1305) {
            return std::unexpected(Error::Unsupported);
        }
        if (nonce.size() != limits::XChaCha20NonceBytes) {
            return std::unexpected(Error::Usage);
        }
        if (ciphertext.size() < limits::PacketTagBytes) {
            return std::unexpected(Error::Auth);
        }
        const std::size_t pt_len = ciphertext.size() - limits::PacketTagBytes;
        if (out_plaintext.size() < pt_len) {
            return std::unexpected(Error::NoMem);
        }
        unsigned char dummy_out = 0U;
        unsigned char* pt_ptr = pt_len == 0U ? &dummy_out : out_plaintext.data();
        unsigned long long out_len = 0ULL;
        if (crypto_aead_xchacha20poly1305_ietf_decrypt(
                pt_ptr, &out_len, nullptr, ciphertext.data(), ciphertext.size(),
                aad.empty() ? nullptr : aad.data(), aad.size(), nonce.data(), key.data()) != 0) {
            if (pt_len > 0U) {
                sodium_memzero(out_plaintext.data(), pt_len);
            }
            return std::unexpected(Error::Auth);
        }
        return static_cast<std::size_t>(out_len);
    }
};

} // namespace sodium_detail
} // namespace

Result<CryptoPort*> Backend::get_default(const BackendConfig& cfg) noexcept {
    if (cfg.backend != BackendKind::Auto && cfg.backend != BackendKind::Default) {
        return std::unexpected(Error::Unsupported);
    }
    if (sodium_init() < 0) {
        return std::unexpected(Error::Internal);
    }
    static sodium_detail::SodiumCryptoPort instance{};
    return &instance;
}

AllocatorPort Allocator::system() noexcept {
    return AllocatorPort{
        .alloc = &sodium_detail::std_alloc,
        .free = &sodium_detail::std_free,
        .ctx = nullptr,
    };
}

Result<Engine> Engine::make_default(const BackendConfig& cfg, AllocatorPort alloc) noexcept {
    auto crypto = Backend::get_default(cfg);
    if (!crypto.has_value()) {
        return std::unexpected(crypto.error());
    }
    return Engine{**crypto, alloc};
}

Result<Engine> Engine::make_default(const BackendConfig& cfg) noexcept {
    return make_default(cfg, Allocator::system());
}

Result<Engine> Engine::make_default() noexcept {
    return make_default(BackendConfig{}, Allocator::system());
}

} // namespace fenc
