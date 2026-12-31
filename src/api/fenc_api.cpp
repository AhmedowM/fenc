#include <fenc.h>

#include <fenc.hpp>
#include <fenc/backend.hpp>

#if defined(FENC_C_API_HAS_SIGN)
#include <fenc/sign.hpp>
#endif
#if defined(FENC_C_API_HAS_MLKEM)
#include <fenc/mlkem.hpp>
#endif
#if defined(FENC_C_API_HAS_ENVELOPE)
#include <fenc/envelope.hpp>
#endif
#if defined(FENC_C_API_HAS_COMPRESS)
#include <fenc/compress.hpp>
#endif
#if defined(FENC_C_API_HAS_ECC)
#include <fenc/ecc.hpp>
#endif
#if defined(FENC_C_API_HAS_SEEKABLE)
#include <fenc/seekable.hpp>
#endif

#include <atomic>
#include <cstring>
#include <limits>
#include <new>

namespace {

fenc_error to_c_error(fenc::Error err) noexcept {
    switch (err) {
    case fenc::Error::Ok:
        return FENC_OK;
    case fenc::Error::Usage:
        return FENC_E_USAGE;
    case fenc::Error::Auth:
        return FENC_E_AUTH;
    case fenc::Error::Format:
        return FENC_E_FORMAT;
    case fenc::Error::Io:
        return FENC_E_IO;
    case fenc::Error::Unsupported:
        return FENC_E_UNSUPPORTED;
    case fenc::Error::NoMem:
        return FENC_E_NOMEM;
    case fenc::Error::Exists:
        return FENC_E_EXISTS;
    case fenc::Error::Cancelled:
        return FENC_E_CANCELLED;
    case fenc::Error::Internal:
        return FENC_E_INTERNAL;
    }
    return FENC_E_INTERNAL;
}

fenc::Error from_c_error(fenc_error err) noexcept {
    switch (err) {
    case FENC_OK:
        return fenc::Error::Ok;
    case FENC_E_USAGE:
        return fenc::Error::Usage;
    case FENC_E_AUTH:
        return fenc::Error::Auth;
    case FENC_E_FORMAT:
        return fenc::Error::Format;
    case FENC_E_IO:
        return fenc::Error::Io;
    case FENC_E_UNSUPPORTED:
        return fenc::Error::Unsupported;
    case FENC_E_NOMEM:
        return fenc::Error::NoMem;
    case FENC_E_EXISTS:
        return fenc::Error::Exists;
    case FENC_E_CANCELLED:
        return fenc::Error::Cancelled;
    case FENC_E_INTERNAL:
        return fenc::Error::Internal;
    }
    return fenc::Error::Internal;
}

class CReaderAdapter final : public fenc::Reader {
  public:
    explicit CReaderAdapter(fenc_reader r) noexcept : r_(r) {}

    fenc::Result<std::size_t> read(std::span<std::uint8_t> dst) noexcept override {
        if (r_.read == nullptr) {
            return std::unexpected(fenc::Error::Usage);
        }
        std::size_t out_read = 0;
        const fenc_error rc = r_.read(r_.ctx, dst.data(), dst.size(), &out_read);
        if (rc != FENC_OK) {
            return std::unexpected(from_c_error(rc));
        }
        return out_read;
    }

  private:
    fenc_reader r_;
};

class CWriterAdapter final : public fenc::Writer {
  public:
    explicit CWriterAdapter(fenc_writer w) noexcept : w_(w) {}

    fenc::Status write(std::span<const std::uint8_t> src) noexcept override {
        if (w_.write == nullptr) {
            return std::unexpected(fenc::Error::Usage);
        }
        const fenc_error rc = w_.write(w_.ctx, src.data(), src.size());
        if (rc != FENC_OK) {
            return std::unexpected(from_c_error(rc));
        }
        return {};
    }

  private:
    fenc_writer w_;
};

fenc::EncryptOptions to_cpp_encrypt_opts(const fenc_encrypt_opts& in) noexcept {
    fenc::EncryptOptions out{};
    out.key_mode = static_cast<fenc::KeyMode>(in.key_mode);
    out.aead_id =
        in.aead_id == 0 ? fenc::AeadId::XChaCha20Poly1305 : static_cast<fenc::AeadId>(in.aead_id);
    out.compression_id = static_cast<fenc::CompressionId>(in.compression_id);
    out.chunk_size = in.chunk_size == 0U ? fenc::limits::DefaultChunkSize : in.chunk_size;
    if (in.key_mode == FENC_KEY_PASSWORD) {
        out.kdf.mem_kib = in.kdf.mem_kib == 0U ? fenc::limits::DefaultKdfMemKiB : in.kdf.mem_kib;
        out.kdf.iterations =
            in.kdf.iterations == 0U ? fenc::limits::DefaultKdfIterations : in.kdf.iterations;
        out.kdf.parallelism =
            in.kdf.parallelism == 0U ? fenc::limits::DefaultKdfParallelism : in.kdf.parallelism;
    } else {
        out.kdf = fenc::KdfParams::none();
    }
    out.max_mem_kib = in.max_mem_kib;
    if (in.secret != nullptr && in.secret_len > 0U) {
        out.secret = {in.secret, in.secret_len};
    }
    if (in.keyfile != nullptr && in.keyfile_len > 0U) {
        out.keyfile = {in.keyfile, in.keyfile_len};
    }
    if (in.scratch != nullptr && in.scratch_len > 0U) {
        out.scratch = {in.scratch, in.scratch_len};
    }
    return out;
}

fenc::DecryptOptions to_cpp_decrypt_opts(const fenc_decrypt_opts& in) noexcept {
    fenc::DecryptOptions out{};
    out.key_mode = static_cast<fenc::KeyMode>(in.key_mode);
    out.max_mem_kib = in.max_mem_kib;
    if (in.secret != nullptr && in.secret_len > 0U) {
        out.secret = {in.secret, in.secret_len};
    }
    if (in.keyfile != nullptr && in.keyfile_len > 0U) {
        out.keyfile = {in.keyfile, in.keyfile_len};
    }
    if (in.scratch != nullptr && in.scratch_len > 0U) {
        out.scratch = {in.scratch, in.scratch_len};
    }
    return out;
}

fenc_error record_error(fenc_ctx* ctx, fenc::Error err) noexcept;

} // namespace

struct fenc_ctx {
    fenc::CryptoPort* crypto = nullptr;
    fenc_allocator c_alloc{};
    fenc::AllocatorPort alloc{};
    std::atomic<fenc::Error> last_error{fenc::Error::Ok};
};

struct fenc_encrypt_session {
    fenc::AllocatorPort alloc{};
    fenc::EncryptSession impl;
};

struct fenc_decrypt_session {
    fenc::AllocatorPort alloc{};
    fenc::DecryptSession impl;
};

namespace {

void* c_alloc_trampoline(void* ctx, std::size_t size) noexcept {
    const auto* a = static_cast<const fenc_allocator*>(ctx);
    return a->alloc(a->ctx, size);
}

void c_free_trampoline(void* ctx, void* ptr, std::size_t size) noexcept {
    const auto* a = static_cast<const fenc_allocator*>(ctx);
    a->free(a->ctx, ptr, size);
}

fenc_error record_error(fenc_ctx* ctx, fenc::Error err) noexcept {
    if (ctx != nullptr) {
        ctx->last_error.store(err, std::memory_order_relaxed);
    }
    return to_c_error(err);
}

} // namespace

extern "C" {

const char* fenc_strerror(fenc_error err) {
    return fenc::error_message(from_c_error(err)).data();
}

uint32_t fenc_version_number(void) {
    return fenc::version::Number;
}

const char* fenc_version_string(void) {
    return fenc::version::String.data();
}

const char* fenc_version_commit(void) {
    return fenc::version::Commit.data();
}

fenc_error fenc_ctx_create(const fenc_allocator* alloc, fenc_ctx** out_ctx) {
    if (out_ctx == nullptr) {
        return FENC_E_USAGE;
    }
    *out_ctx = nullptr;

    auto backend = fenc::Backend::get_default();
    if (!backend.has_value()) {
        return to_c_error(backend.error());
    }

    if (alloc == nullptr) {
        const fenc::AllocatorPort port = fenc::Allocator::system();
        void* mem = port.alloc(port.ctx, sizeof(fenc_ctx));
        if (mem == nullptr) {
            return FENC_E_NOMEM;
        }
        auto* ctx = new (mem) fenc_ctx{};
        ctx->crypto = *backend;
        ctx->alloc = port;
        *out_ctx = ctx;
        return FENC_OK;
    }

    if (alloc->alloc == nullptr || alloc->free == nullptr) {
        return FENC_E_USAGE;
    }
    void* mem = alloc->alloc(alloc->ctx, sizeof(fenc_ctx));
    if (mem == nullptr) {
        return FENC_E_NOMEM;
    }
    auto* ctx = new (mem) fenc_ctx{};
    ctx->crypto = *backend;
    ctx->c_alloc = *alloc;
    ctx->alloc = fenc::AllocatorPort{
        .alloc = &c_alloc_trampoline,
        .free = &c_free_trampoline,
        .ctx = &ctx->c_alloc,
    };
    *out_ctx = ctx;
    return FENC_OK;
}

void fenc_ctx_destroy(fenc_ctx* ctx) {
    if (ctx == nullptr) {
        return;
    }
    const fenc_allocator custom = ctx->c_alloc;
    const fenc::AllocatorPort fallback = ctx->alloc;
    ctx->~fenc_ctx();
    if (custom.free != nullptr) {
        custom.free(custom.ctx, ctx, sizeof(fenc_ctx));
    } else {
        fallback.free(fallback.ctx, ctx, sizeof(fenc_ctx));
    }
}

const char* fenc_ctx_last_error(const fenc_ctx* ctx) {
    if (ctx == nullptr) {
        return fenc_strerror(FENC_E_USAGE);
    }
    return fenc::error_message(ctx->last_error.load(std::memory_order_relaxed)).data();
}

fenc_error fenc_inspect_header(fenc_ctx* ctx, fenc_reader reader, fenc_header_info* out_info) {
    if (ctx == nullptr || out_info == nullptr || reader.read == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
    CReaderAdapter r{reader};
    auto info = fenc::Engine::inspect_header(r);
    if (!info.has_value()) {
        return record_error(ctx, info.error());
    }
    out_info->version = info->version;
    out_info->payload_mode = static_cast<fenc_payload_mode>(info->payload_mode);
    out_info->key_mode = static_cast<fenc_key_mode>(info->key_mode);
    out_info->aead_id = static_cast<fenc_aead_id>(info->aead_id);
    out_info->compression_id = static_cast<fenc_compression_id>(info->compression_id);
    out_info->sig_id = static_cast<uint8_t>(info->signature_id);
    out_info->chunk_size = info->chunk_size;
    out_info->kdf.mem_kib = info->kdf.mem_kib;
    out_info->kdf.iterations = info->kdf.iterations;
    out_info->kdf.parallelism = info->kdf.parallelism;
    return record_error(ctx, fenc::Error::Ok);
}

fenc_error fenc_encrypt_stream(fenc_ctx* ctx, const fenc_encrypt_opts* opts, fenc_reader reader,
                               fenc_writer writer) {
    if (ctx == nullptr || opts == nullptr || reader.read == nullptr || writer.write == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
    CReaderAdapter r{reader};
    CWriterAdapter w{writer};
    const auto cpp_opts = to_cpp_encrypt_opts(*opts);
    const fenc::Engine engine{*ctx->crypto, ctx->alloc};
    auto st = engine.encrypt_stream(cpp_opts, r, w);
    return record_error(ctx, st.has_value() ? fenc::Error::Ok : st.error());
}

fenc_error fenc_decrypt_stream(fenc_ctx* ctx, const fenc_decrypt_opts* opts, fenc_reader reader,
                               fenc_writer writer) {
    if (ctx == nullptr || opts == nullptr || reader.read == nullptr || writer.write == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
    CReaderAdapter r{reader};
    CWriterAdapter w{writer};
    const auto cpp_opts = to_cpp_decrypt_opts(*opts);
    const fenc::Engine engine{*ctx->crypto, ctx->alloc};
    auto st = engine.decrypt_stream(cpp_opts, r, w);
    return record_error(ctx, st.has_value() ? fenc::Error::Ok : st.error());
}

fenc_error fenc_verify_stream(fenc_ctx* ctx, const fenc_decrypt_opts* opts, fenc_reader reader) {
    if (ctx == nullptr || opts == nullptr || reader.read == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
    CReaderAdapter r{reader};
    const auto cpp_opts = to_cpp_decrypt_opts(*opts);
    const fenc::Engine engine{*ctx->crypto, ctx->alloc};
    auto st = engine.verify_stream(cpp_opts, r);
    return record_error(ctx, st.has_value() ? fenc::Error::Ok : st.error());
}

size_t fenc_encrypt_max_size(size_t plain_len, uint32_t chunk_size) {
    return fenc_encrypt_max_size_for_mode(plain_len, chunk_size, FENC_KEY_PASSWORD);
}

size_t fenc_encrypt_max_size_for_mode(size_t plain_len, uint32_t chunk_size,
                                      fenc_key_mode key_mode) {
    const uint32_t effective_chunk = chunk_size == 0U ? fenc::limits::DefaultChunkSize : chunk_size;
    auto sz = fenc::Engine::max_encrypted_size(plain_len, effective_chunk,
                                               static_cast<fenc::KeyMode>(key_mode));
    return sz.has_value() ? *sz : 0U;
}

fenc_error fenc_encrypt_buffer(fenc_ctx* ctx, const fenc_encrypt_opts* opts, const uint8_t* plain,
                               size_t plain_len, uint8_t* out_buf, size_t out_cap,
                               size_t* out_written) {
    if (ctx == nullptr || opts == nullptr || out_written == nullptr ||
        (plain_len > 0U && plain == nullptr) || (out_cap > 0U && out_buf == nullptr)) {
        return record_error(ctx, fenc::Error::Usage);
    }
    const auto cpp_opts = to_cpp_encrypt_opts(*opts);
    const fenc::Engine engine{*ctx->crypto, ctx->alloc};
    auto written = engine.encrypt_buffer(cpp_opts, std::span<const std::uint8_t>{plain, plain_len},
                                         std::span<std::uint8_t>{out_buf, out_cap});
    if (!written.has_value()) {
        *out_written = 0U;
        return record_error(ctx, written.error());
    }
    *out_written = *written;
    return record_error(ctx, fenc::Error::Ok);
}

fenc_error fenc_decrypt_buffer(fenc_ctx* ctx, const fenc_decrypt_opts* opts, const uint8_t* cipher,
                               size_t cipher_len, uint8_t* out_buf, size_t out_cap,
                               size_t* out_written) {
    if (ctx == nullptr || opts == nullptr || out_written == nullptr ||
        (cipher_len > 0U && cipher == nullptr) || (out_cap > 0U && out_buf == nullptr)) {
        return record_error(ctx, fenc::Error::Usage);
    }
    const auto cpp_opts = to_cpp_decrypt_opts(*opts);
    const fenc::Engine engine{*ctx->crypto, ctx->alloc};
    auto written =
        engine.decrypt_buffer(cpp_opts, std::span<const std::uint8_t>{cipher, cipher_len},
                              std::span<std::uint8_t>{out_buf, out_cap});
    if (!written.has_value()) {
        *out_written = 0U;
        return record_error(ctx, written.error());
    }
    *out_written = *written;
    return record_error(ctx, fenc::Error::Ok);
}

void fenc_memzero(void* ptr, size_t len) {
    if (ptr == nullptr || len == 0U) {
        return;
    }
    auto backend = fenc::Backend::get_default();
    const std::span<std::uint8_t> view{static_cast<std::uint8_t*>(ptr), len};
    if (backend.has_value()) {
        (*backend)->secure_zero(view);
    } else {
        fenc::detail::fallback_secure_zero(view);
    }
}

fenc_error fenc_xwing_keypair(fenc_ctx* ctx, uint8_t* out_pk, uint8_t* out_sk) {
    if (ctx == nullptr || out_pk == nullptr || out_sk == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
    const fenc::Engine engine{*ctx->crypto, ctx->alloc};
    auto st = engine.generate_xwing_keypair(
        std::span<std::uint8_t, fenc::limits::XWingPublicKeyBytes>{
            out_pk, fenc::limits::XWingPublicKeyBytes},
        std::span<std::uint8_t, fenc::limits::XWingSecretKeyBytes>{
            out_sk, fenc::limits::XWingSecretKeyBytes});
    return record_error(ctx, st.has_value() ? fenc::Error::Ok : st.error());
}

size_t fenc_sig_public_key_bytes(fenc_sig_id alg) {
#if defined(FENC_C_API_HAS_SIGN)
    return fenc::sign::public_key_bytes(static_cast<fenc::SignatureId>(alg));
#else
    (void)alg;
    return 0U;
#endif
}

size_t fenc_sig_secret_key_bytes(fenc_sig_id alg) {
#if defined(FENC_C_API_HAS_SIGN)
    return fenc::sign::secret_key_bytes(static_cast<fenc::SignatureId>(alg));
#else
    (void)alg;
    return 0U;
#endif
}

size_t fenc_sig_bytes(fenc_sig_id alg) {
#if defined(FENC_C_API_HAS_SIGN)
    return fenc::sign::signature_bytes(static_cast<fenc::SignatureId>(alg));
#else
    (void)alg;
    return 0U;
#endif
}

fenc_error fenc_sig_keypair(fenc_ctx* ctx, fenc_sig_id alg, uint8_t* out_pk, size_t pk_len,
                            uint8_t* out_sk, size_t sk_len) {
    if (ctx == nullptr || out_pk == nullptr || out_sk == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
#if defined(FENC_C_API_HAS_SIGN)
    const fenc::Engine engine{*ctx->crypto, ctx->alloc};
    const fenc::sign::Signer signer{static_cast<fenc::SignatureId>(alg), engine};
    auto st = signer.generate_keypair({out_pk, pk_len}, {out_sk, sk_len});
    return record_error(ctx, st.has_value() ? fenc::Error::Ok : st.error());
#else
    (void)alg;
    (void)pk_len;
    (void)sk_len;
    return record_error(ctx, fenc::Error::Unsupported);
#endif
}

fenc_error fenc_sign_stream(fenc_ctx* ctx, fenc_sig_id alg, const uint8_t* sk, size_t sk_len,
                            fenc_reader data, fenc_writer sig_out) {
    if (ctx == nullptr || sk == nullptr || data.read == nullptr || sig_out.write == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
#if defined(FENC_C_API_HAS_SIGN)
    const fenc::Engine engine{*ctx->crypto, ctx->alloc};
    const fenc::sign::Signer signer{static_cast<fenc::SignatureId>(alg), engine};
    CReaderAdapter r{data};
    CWriterAdapter w{sig_out};
    auto st = signer.sign({sk, sk_len}, r, w);
    return record_error(ctx, st.has_value() ? fenc::Error::Ok : st.error());
#else
    (void)alg;
    (void)sk_len;
    return record_error(ctx, fenc::Error::Unsupported);
#endif
}

fenc_error fenc_verify_sig_stream(fenc_ctx* ctx, fenc_sig_id alg, const uint8_t* pk, size_t pk_len,
                                  fenc_reader data, fenc_reader sig) {
    if (ctx == nullptr || pk == nullptr || data.read == nullptr || sig.read == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
#if defined(FENC_C_API_HAS_SIGN)
    const fenc::Engine engine{*ctx->crypto, ctx->alloc};
    const fenc::sign::Signer signer{static_cast<fenc::SignatureId>(alg), engine};
    CReaderAdapter r_data{data};
    CReaderAdapter r_sig{sig};
    auto st = signer.verify({pk, pk_len}, r_data, r_sig);
    return record_error(ctx, st.has_value() ? fenc::Error::Ok : st.error());
#else
    (void)alg;
    (void)pk_len;
    return record_error(ctx, fenc::Error::Unsupported);
#endif
}

fenc_error fenc_sign_embedded_stream(fenc_ctx* ctx, fenc_sig_id alg, const uint8_t* sk,
                                     size_t sk_len, uint64_t payload_len, fenc_reader data,
                                     fenc_writer signed_out) {
    if (ctx == nullptr || sk == nullptr || data.read == nullptr || signed_out.write == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
#if defined(FENC_C_API_HAS_SIGN)
    const fenc::Engine engine{*ctx->crypto, ctx->alloc};
    const fenc::sign::Signer signer{static_cast<fenc::SignatureId>(alg), engine};
    CReaderAdapter r{data};
    CWriterAdapter w{signed_out};
    auto st = signer.wrap({sk, sk_len}, payload_len, r, w);
    return record_error(ctx, st.has_value() ? fenc::Error::Ok : st.error());
#else
    (void)alg;
    (void)sk_len;
    (void)payload_len;
    return record_error(ctx, fenc::Error::Unsupported);
#endif
}

fenc_error fenc_unwrap_embedded_stream(fenc_ctx* ctx, fenc_sig_id alg, const uint8_t* pk,
                                       size_t pk_len, fenc_reader signed_stream,
                                       fenc_writer payload_out) {
    if (ctx == nullptr || pk == nullptr || signed_stream.read == nullptr ||
        payload_out.write == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
#if defined(FENC_C_API_HAS_SIGN)
    const fenc::Engine engine{*ctx->crypto, ctx->alloc};
    const fenc::sign::Signer signer{static_cast<fenc::SignatureId>(alg), engine};
    CReaderAdapter r{signed_stream};
    CWriterAdapter w{payload_out};
    auto st = signer.unwrap({pk, pk_len}, r, w);
    return record_error(ctx, st.has_value() ? fenc::Error::Ok : st.error());
#else
    (void)alg;
    (void)pk_len;
    return record_error(ctx, fenc::Error::Unsupported);
#endif
}

fenc_error fenc_verify_embedded_stream(fenc_ctx* ctx, fenc_sig_id alg, const uint8_t* pk,
                                       size_t pk_len, fenc_reader signed_stream) {
    if (ctx == nullptr || pk == nullptr || signed_stream.read == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
#if defined(FENC_C_API_HAS_SIGN)
    const fenc::Engine engine{*ctx->crypto, ctx->alloc};
    const fenc::sign::Signer signer{static_cast<fenc::SignatureId>(alg), engine};
    CReaderAdapter r_signed{signed_stream};
    auto st = signer.verify_embedded({pk, pk_len}, r_signed);
    return record_error(ctx, st.has_value() ? fenc::Error::Ok : st.error());
#else
    (void)alg;
    (void)pk_len;
    return record_error(ctx, fenc::Error::Unsupported);
#endif
}

size_t fenc_kem_public_key_bytes(fenc_kem_id id) {
#if defined(FENC_C_API_HAS_MLKEM)
    return fenc::mlkem::public_key_bytes(static_cast<fenc::mlkem::KemId>(id));
#else
    (void)id;
    return 0U;
#endif
}

size_t fenc_kem_secret_key_bytes(fenc_kem_id id) {
#if defined(FENC_C_API_HAS_MLKEM)
    return fenc::mlkem::secret_key_bytes(static_cast<fenc::mlkem::KemId>(id));
#else
    (void)id;
    return 0U;
#endif
}

size_t fenc_kem_ciphertext_bytes(fenc_kem_id id) {
#if defined(FENC_C_API_HAS_MLKEM)
    return fenc::mlkem::ciphertext_bytes(static_cast<fenc::mlkem::KemId>(id));
#else
    (void)id;
    return 0U;
#endif
}

fenc_error fenc_kem_keypair(fenc_ctx* ctx, fenc_kem_id id, uint8_t* out_pk, size_t pk_len,
                            uint8_t* out_sk, size_t sk_len) {
    if (ctx == nullptr || out_pk == nullptr || out_sk == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
#if defined(FENC_C_API_HAS_MLKEM)
    auto st = fenc::mlkem::generate_keypair(static_cast<fenc::mlkem::KemId>(id), {out_pk, pk_len},
                                            {out_sk, sk_len});
    return record_error(ctx, st.has_value() ? fenc::Error::Ok : st.error());
#else
    (void)id;
    (void)pk_len;
    (void)sk_len;
    return record_error(ctx, fenc::Error::Unsupported);
#endif
}

fenc_error fenc_kem_encapsulate(fenc_ctx* ctx, fenc_kem_id id, const uint8_t* pk, size_t pk_len,
                                uint8_t* out_ct, size_t ct_len, uint8_t* out_ss, size_t ss_len) {
    if (ctx == nullptr || pk == nullptr || out_ct == nullptr || out_ss == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
#if defined(FENC_C_API_HAS_MLKEM)
    auto st = fenc::mlkem::encapsulate(static_cast<fenc::mlkem::KemId>(id), {pk, pk_len},
                                       {out_ct, ct_len}, {out_ss, ss_len});
    return record_error(ctx, st.has_value() ? fenc::Error::Ok : st.error());
#else
    (void)id;
    (void)pk_len;
    (void)ct_len;
    (void)ss_len;
    return record_error(ctx, fenc::Error::Unsupported);
#endif
}

fenc_error fenc_kem_decapsulate(fenc_ctx* ctx, fenc_kem_id id, const uint8_t* sk, size_t sk_len,
                                const uint8_t* ct, size_t ct_len, uint8_t* out_ss, size_t ss_len) {
    if (ctx == nullptr || sk == nullptr || ct == nullptr || out_ss == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
#if defined(FENC_C_API_HAS_MLKEM)
    auto st = fenc::mlkem::decapsulate(static_cast<fenc::mlkem::KemId>(id), {sk, sk_len},
                                       {ct, ct_len}, {out_ss, ss_len});
    return record_error(ctx, st.has_value() ? fenc::Error::Ok : st.error());
#else
    (void)id;
    (void)sk_len;
    (void)ct_len;
    (void)ss_len;
    return record_error(ctx, fenc::Error::Unsupported);
#endif
}

fenc_error fenc_envelope_encrypt(fenc_ctx* ctx, uint32_t chunk_size, fenc_aead_id aead_id,
                                 fenc_compression_id compression_id, const uint8_t* recipient_pks,
                                 size_t recipient_count, fenc_reader reader, fenc_writer writer) {
    if (ctx == nullptr || recipient_pks == nullptr || recipient_count == 0U ||
        reader.read == nullptr || writer.write == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
#if defined(FENC_C_API_HAS_ENVELOPE)
    if (recipient_count > fenc::envelope::MaxRecipients) {
        return record_error(ctx, fenc::Error::Usage);
    }
    const std::size_t pks_bytes = recipient_count * sizeof(fenc::envelope::PublicKey);
    void* pks_mem = ctx->alloc.alloc(ctx->alloc.ctx, pks_bytes);
    if (pks_mem == nullptr) {
        return record_error(ctx, fenc::Error::NoMem);
    }
    struct PksGuard {
        fenc::AllocatorPort alloc;
        void* mem;
        std::size_t bytes;
        ~PksGuard() noexcept {
            if (mem != nullptr && alloc.free != nullptr) {
                alloc.free(alloc.ctx, mem, bytes);
            }
        }
    } pks_guard{ctx->alloc, pks_mem, pks_bytes};
    auto* pks_ptr = static_cast<fenc::envelope::PublicKey*>(pks_mem);
    for (std::size_t i = 0U; i < recipient_count; ++i) {
        std::memcpy(pks_ptr[i].data(), recipient_pks + i * fenc::limits::XWingPublicKeyBytes,
                    fenc::limits::XWingPublicKeyBytes);
    }
    fenc::envelope::EncryptOptions opts{};
    opts.chunk_size = chunk_size == 0U ? fenc::limits::DefaultChunkSize : chunk_size;
    opts.aead_id =
        aead_id == 0 ? fenc::AeadId::XChaCha20Poly1305 : static_cast<fenc::AeadId>(aead_id);
    opts.compression_id = static_cast<fenc::CompressionId>(compression_id);
    const fenc::Engine engine{*ctx->crypto, ctx->alloc};
    const fenc::envelope::Envelope env{engine};
    CReaderAdapter r{reader};
    CWriterAdapter w{writer};
    auto st = env.encrypt(
        opts, std::span<const fenc::envelope::PublicKey>{pks_ptr, recipient_count}, r, w);
    return record_error(ctx, st.has_value() ? fenc::Error::Ok : st.error());
#else
    (void)chunk_size;
    (void)aead_id;
    (void)compression_id;
    return record_error(ctx, fenc::Error::Unsupported);
#endif
}

fenc_error fenc_envelope_decrypt(fenc_ctx* ctx, const uint8_t* recipient_sk, fenc_reader reader,
                                 fenc_writer writer) {
    if (ctx == nullptr || recipient_sk == nullptr || reader.read == nullptr ||
        writer.write == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
#if defined(FENC_C_API_HAS_ENVELOPE)
    fenc::envelope::SecretKey sk{};
    std::memcpy(sk.data(), recipient_sk, fenc::limits::XWingSecretKeyBytes);
    const fenc::Engine engine{*ctx->crypto, ctx->alloc};
    const fenc::envelope::Envelope env{engine};
    CReaderAdapter r{reader};
    CWriterAdapter w{writer};
    auto st = env.decrypt({}, sk, r, w);
    return record_error(ctx, st.has_value() ? fenc::Error::Ok : st.error());
#else
    return record_error(ctx, fenc::Error::Unsupported);
#endif
}

fenc_error fenc_compress_stream(fenc_ctx* ctx, fenc_reader reader, fenc_writer writer, int level) {
    return fenc_compress_stream_mt(ctx, reader, writer, level, 0);
}

fenc_error fenc_compress_stream_mt(fenc_ctx* ctx, fenc_reader reader, fenc_writer writer, int level,
                                   int workers) {
    if (ctx == nullptr || reader.read == nullptr || writer.write == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
#if defined(FENC_C_API_HAS_COMPRESS)
    CReaderAdapter r{reader};
    CWriterAdapter w{writer};
    const int effective_level = level <= 0 ? fenc::compress::DefaultLevel : level;
    auto st = fenc::compress::compress_stream(r, w, effective_level, workers);
    return record_error(ctx, st.has_value() ? fenc::Error::Ok : st.error());
#else
    (void)level;
    (void)workers;
    return record_error(ctx, fenc::Error::Unsupported);
#endif
}

fenc_error fenc_decompress_stream(fenc_ctx* ctx, fenc_reader reader, fenc_writer writer,
                                  uint64_t max_decompressed_bytes) {
    if (ctx == nullptr || reader.read == nullptr || writer.write == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
#if defined(FENC_C_API_HAS_COMPRESS)
    CReaderAdapter r{reader};
    CWriterAdapter w{writer};
    const std::uint64_t cap = max_decompressed_bytes == 0U
                                  ? fenc::compress::DefaultMaxDecompressedBytes
                                  : max_decompressed_bytes;
    auto st = fenc::compress::decompress_stream(r, w, cap);
    return record_error(ctx, st.has_value() ? fenc::Error::Ok : st.error());
#else
    (void)max_decompressed_bytes;
    return record_error(ctx, fenc::Error::Unsupported);
#endif
}

fenc_error fenc_ecc_encode(fenc_ctx* ctx, size_t data_shards, size_t parity_shards,
                           size_t shard_size, const uint8_t* data, uint8_t* out_parity) {
    if (ctx == nullptr || data == nullptr || out_parity == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
#if defined(FENC_C_API_HAS_ECC)
    if (data_shards == 0U || parity_shards == 0U || shard_size == 0U ||
        shard_size > (std::numeric_limits<std::size_t>::max() / data_shards) ||
        shard_size > (std::numeric_limits<std::size_t>::max() / parity_shards)) {
        return record_error(ctx, fenc::Error::Usage);
    }
    const fenc::ecc::ReedSolomon rs{data_shards, parity_shards, ctx->alloc};
    auto st = rs.encode(shard_size, std::span<const std::uint8_t>{data, data_shards * shard_size},
                        std::span<std::uint8_t>{out_parity, parity_shards * shard_size});
    return record_error(ctx, st.has_value() ? fenc::Error::Ok : st.error());
#else
    (void)data_shards;
    (void)parity_shards;
    (void)shard_size;
    return record_error(ctx, fenc::Error::Unsupported);
#endif
}

fenc_error fenc_ecc_reconstruct(fenc_ctx* ctx, size_t data_shards, size_t parity_shards,
                                size_t shard_size, uint8_t* shards, const uint8_t* present) {
    if (ctx == nullptr || shards == nullptr || present == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
#if defined(FENC_C_API_HAS_ECC)
    if (data_shards == 0U || parity_shards == 0U || shard_size == 0U ||
        data_shards > fenc::ecc::MaxTotalShards || parity_shards > fenc::ecc::MaxTotalShards) {
        return record_error(ctx, fenc::Error::Usage);
    }
    const std::size_t total = data_shards + parity_shards;
    if (total > fenc::ecc::MaxTotalShards ||
        shard_size > (std::numeric_limits<std::size_t>::max() / total)) {
        return record_error(ctx, fenc::Error::Usage);
    }
    bool flags[fenc::ecc::MaxTotalShards]{};
    for (std::size_t i = 0U; i < total; ++i) {
        flags[i] = present[i] != 0U;
    }
    const fenc::ecc::ReedSolomon rs{data_shards, parity_shards, ctx->alloc};
    auto st = rs.reconstruct(shard_size, std::span<std::uint8_t>{shards, total * shard_size},
                             std::span<const bool>{flags, total});
    return record_error(ctx, st.has_value() ? fenc::Error::Ok : st.error());
#else
    (void)data_shards;
    (void)parity_shards;
    (void)shard_size;
    return record_error(ctx, fenc::Error::Unsupported);
#endif
}

struct fenc_ratchet {
    fenc::ratchet::SymmetricRatchet impl;
    fenc::AllocatorPort alloc{};
};

fenc_error fenc_kdf_derive_subkey(fenc_ctx* ctx, const uint8_t* ikm, size_t ikm_len,
                                  const uint8_t* context, size_t context_len, uint64_t id,
                                  uint8_t* out_key32) {
    if (ctx == nullptr || ikm == nullptr || ikm_len == 0U || out_key32 == nullptr ||
        (context == nullptr && context_len > 0U)) {
        return record_error(ctx, fenc::Error::Usage);
    }
    auto st = fenc::kdf::derive_subkey(
        *ctx->crypto, ctx->alloc, {ikm, ikm_len},
        context == nullptr ? std::span<const std::uint8_t>{}
                           : std::span<const std::uint8_t>{context, context_len},
        id, std::span<std::uint8_t, fenc::kdf::SubkeyBytes>{out_key32, fenc::kdf::SubkeyBytes});
    return record_error(ctx, st.has_value() ? fenc::Error::Ok : st.error());
}

fenc_error fenc_kdf_expand(fenc_ctx* ctx, const uint8_t* prk, size_t prk_len, const uint8_t* info,
                           size_t info_len, uint8_t* out_bytes, size_t out_len) {
    if (ctx == nullptr || prk == nullptr || prk_len == 0U || (info == nullptr && info_len > 0U) ||
        (out_bytes == nullptr && out_len > 0U)) {
        return record_error(ctx, fenc::Error::Usage);
    }
    auto st = fenc::kdf::expand(*ctx->crypto, ctx->alloc, {prk, prk_len},
                                info == nullptr ? std::span<const std::uint8_t>{}
                                                : std::span<const std::uint8_t>{info, info_len},
                                out_bytes == nullptr ? std::span<std::uint8_t>{}
                                                     : std::span<std::uint8_t>{out_bytes, out_len});
    return record_error(ctx, st.has_value() ? fenc::Error::Ok : st.error());
}

size_t fenc_aead_nonce_bytes(fenc_aead_id aead) {
    return fenc::packet::nonce_bytes(static_cast<fenc::AeadId>(aead));
}

fenc_error fenc_aead_seal(fenc_ctx* ctx, fenc_aead_id aead, const uint8_t* key32,
                          const uint8_t* nonce, size_t nonce_len, const uint8_t* aad,
                          size_t aad_len, const uint8_t* plaintext, size_t plaintext_len,
                          uint8_t* out_ciphertext, size_t out_cap, size_t* out_written) {
    if (ctx == nullptr || key32 == nullptr || nonce == nullptr || out_ciphertext == nullptr ||
        out_written == nullptr || (aad == nullptr && aad_len > 0U) ||
        (plaintext == nullptr && plaintext_len > 0U)) {
        return record_error(ctx, fenc::Error::Usage);
    }
    *out_written = 0U;
    auto res = fenc::packet::seal(
        *ctx->crypto, static_cast<fenc::AeadId>(aead),
        std::span<const std::uint8_t, fenc::limits::KeyBytes>{key32, fenc::limits::KeyBytes},
        {nonce, nonce_len},
        aad == nullptr ? std::span<const std::uint8_t>{}
                       : std::span<const std::uint8_t>{aad, aad_len},
        plaintext == nullptr ? std::span<const std::uint8_t>{}
                             : std::span<const std::uint8_t>{plaintext, plaintext_len},
        {out_ciphertext, out_cap});
    if (!res.has_value()) {
        return record_error(ctx, res.error());
    }
    *out_written = *res;
    return record_error(ctx, fenc::Error::Ok);
}

fenc_error fenc_aead_open(fenc_ctx* ctx, fenc_aead_id aead, const uint8_t* key32,
                          const uint8_t* nonce, size_t nonce_len, const uint8_t* aad,
                          size_t aad_len, const uint8_t* ciphertext, size_t ciphertext_len,
                          uint8_t* out_plaintext, size_t out_cap, size_t* out_written) {
    if (ctx == nullptr || key32 == nullptr || nonce == nullptr || ciphertext == nullptr ||
        out_written == nullptr || (aad == nullptr && aad_len > 0U) ||
        (out_plaintext == nullptr && out_cap > 0U)) {
        return record_error(ctx, fenc::Error::Usage);
    }
    *out_written = 0U;
    auto res = fenc::packet::open(
        *ctx->crypto, static_cast<fenc::AeadId>(aead),
        std::span<const std::uint8_t, fenc::limits::KeyBytes>{key32, fenc::limits::KeyBytes},
        {nonce, nonce_len},
        aad == nullptr ? std::span<const std::uint8_t>{}
                       : std::span<const std::uint8_t>{aad, aad_len},
        {ciphertext, ciphertext_len},
        out_plaintext == nullptr ? std::span<std::uint8_t>{}
                                 : std::span<std::uint8_t>{out_plaintext, out_cap});
    if (!res.has_value()) {
        return record_error(ctx, res.error());
    }
    *out_written = *res;
    return record_error(ctx, fenc::Error::Ok);
}

fenc_error fenc_ratchet_create(fenc_ctx* ctx, const uint8_t* initial_chain_key32,
                               fenc_ratchet** out_ratchet) {
    if (ctx == nullptr || initial_chain_key32 == nullptr || out_ratchet == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
    *out_ratchet = nullptr;
    void* mem = ctx->alloc.alloc(ctx->alloc.ctx, sizeof(fenc_ratchet));
    if (mem == nullptr) {
        return record_error(ctx, fenc::Error::NoMem);
    }
    auto* r = new (mem) fenc_ratchet{};
    r->alloc = ctx->alloc;
    r->impl =
        fenc::ratchet::SymmetricRatchet::init(std::span<const std::uint8_t, fenc::limits::KeyBytes>{
            initial_chain_key32, fenc::limits::KeyBytes});
    *out_ratchet = r;
    return record_error(ctx, fenc::Error::Ok);
}

fenc_error fenc_ratchet_next_message_key(fenc_ctx* ctx, fenc_ratchet* ratchet, uint8_t* out_key32) {
    if (ctx == nullptr || ratchet == nullptr || out_key32 == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
    auto mk = ratchet->impl.next_message_key(*ctx->crypto, ctx->alloc);
    if (!mk.has_value()) {
        return record_error(ctx, mk.error());
    }
    std::memcpy(out_key32, mk->data(), fenc::limits::KeyBytes);
    return record_error(ctx, fenc::Error::Ok);
}

uint64_t fenc_ratchet_step(const fenc_ratchet* ratchet) {
    return ratchet == nullptr ? 0U : ratchet->impl.step();
}

void fenc_ratchet_destroy(fenc_ratchet* ratchet) {
    if (ratchet == nullptr) {
        return;
    }
    const fenc::AllocatorPort alloc = ratchet->alloc;
    ratchet->~fenc_ratchet();
    if (alloc.free != nullptr) {
        alloc.free(alloc.ctx, ratchet, sizeof(fenc_ratchet));
    }
}

fenc_error fenc_encrypt_session_create(fenc_ctx* ctx, const fenc_encrypt_opts* opts,
                                       fenc_encrypt_session** out_session) {
    if (ctx == nullptr || opts == nullptr || out_session == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
    *out_session = nullptr;
    const fenc::Engine engine{*ctx->crypto, ctx->alloc};
    auto sess = fenc::EncryptSession::create(engine, to_cpp_encrypt_opts(*opts));
    if (!sess.has_value()) {
        return record_error(ctx, sess.error());
    }
    void* mem = ctx->alloc.alloc(ctx->alloc.ctx, sizeof(fenc_encrypt_session));
    if (mem == nullptr) {
        return record_error(ctx, fenc::Error::NoMem);
    }
    auto* wrap = new (mem) fenc_encrypt_session{};
    wrap->alloc = ctx->alloc;
    wrap->impl = std::move(*sess);
    *out_session = wrap;
    return record_error(ctx, fenc::Error::Ok);
}

fenc_error fenc_encrypt_session_update(fenc_ctx* ctx, fenc_encrypt_session* session,
                                       const uint8_t* in_plain, size_t in_len, uint8_t* out_cipher,
                                       size_t out_cap, fenc_session_progress* out_progress) {
    if (ctx == nullptr || session == nullptr || out_progress == nullptr ||
        (in_plain == nullptr && in_len > 0U) || (out_cipher == nullptr && out_cap > 0U)) {
        return record_error(ctx, fenc::Error::Usage);
    }
    const std::span<const std::uint8_t> in_sp =
        in_len == 0U ? std::span<const std::uint8_t>{}
                     : std::span<const std::uint8_t>{in_plain, in_len};
    const std::span<std::uint8_t> out_sp =
        out_cap == 0U ? std::span<std::uint8_t>{} : std::span<std::uint8_t>{out_cipher, out_cap};
    auto prog = session->impl.update(in_sp, out_sp);
    if (!prog.has_value()) {
        return record_error(ctx, prog.error());
    }
    out_progress->consumed = prog->consumed;
    out_progress->produced = prog->produced;
    out_progress->needs_more_output = prog->needs_more_output ? 1 : 0;
    out_progress->done = prog->done ? 1 : 0;
    return record_error(ctx, fenc::Error::Ok);
}

fenc_error fenc_encrypt_session_finish(fenc_ctx* ctx, fenc_encrypt_session* session,
                                       uint8_t* out_cipher, size_t out_cap,
                                       fenc_session_progress* out_progress) {
    if (ctx == nullptr || session == nullptr || out_progress == nullptr ||
        (out_cipher == nullptr && out_cap > 0U)) {
        return record_error(ctx, fenc::Error::Usage);
    }
    const std::span<std::uint8_t> out_sp =
        out_cap == 0U ? std::span<std::uint8_t>{} : std::span<std::uint8_t>{out_cipher, out_cap};
    auto prog = session->impl.finish(out_sp);
    if (!prog.has_value()) {
        return record_error(ctx, prog.error());
    }
    out_progress->consumed = prog->consumed;
    out_progress->produced = prog->produced;
    out_progress->needs_more_output = prog->needs_more_output ? 1 : 0;
    out_progress->done = prog->done ? 1 : 0;
    return record_error(ctx, fenc::Error::Ok);
}

void fenc_encrypt_session_destroy(fenc_encrypt_session* session) {
    if (session == nullptr) {
        return;
    }
    const fenc::AllocatorPort alloc = session->alloc;
    session->~fenc_encrypt_session();
    if (alloc.free != nullptr) {
        alloc.free(alloc.ctx, session, sizeof(fenc_encrypt_session));
    }
}

fenc_error fenc_decrypt_session_create(fenc_ctx* ctx, const fenc_decrypt_opts* opts,
                                       fenc_decrypt_session** out_session) {
    if (ctx == nullptr || opts == nullptr || out_session == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
    *out_session = nullptr;
    const fenc::Engine engine{*ctx->crypto, ctx->alloc};
    auto sess = fenc::DecryptSession::create(engine, to_cpp_decrypt_opts(*opts));
    if (!sess.has_value()) {
        return record_error(ctx, sess.error());
    }
    void* mem = ctx->alloc.alloc(ctx->alloc.ctx, sizeof(fenc_decrypt_session));
    if (mem == nullptr) {
        return record_error(ctx, fenc::Error::NoMem);
    }
    auto* wrap = new (mem) fenc_decrypt_session{};
    wrap->alloc = ctx->alloc;
    wrap->impl = std::move(*sess);
    *out_session = wrap;
    return record_error(ctx, fenc::Error::Ok);
}

fenc_error fenc_decrypt_session_update(fenc_ctx* ctx, fenc_decrypt_session* session,
                                       const uint8_t* in_cipher, size_t in_len, uint8_t* out_plain,
                                       size_t out_cap, fenc_session_progress* out_progress) {
    if (ctx == nullptr || session == nullptr || out_progress == nullptr ||
        (in_cipher == nullptr && in_len > 0U) || (out_plain == nullptr && out_cap > 0U)) {
        return record_error(ctx, fenc::Error::Usage);
    }
    const std::span<const std::uint8_t> in_sp =
        in_len == 0U ? std::span<const std::uint8_t>{}
                     : std::span<const std::uint8_t>{in_cipher, in_len};
    const std::span<std::uint8_t> out_sp =
        out_cap == 0U ? std::span<std::uint8_t>{} : std::span<std::uint8_t>{out_plain, out_cap};
    auto prog = session->impl.update(in_sp, out_sp);
    if (!prog.has_value()) {
        return record_error(ctx, prog.error());
    }
    out_progress->consumed = prog->consumed;
    out_progress->produced = prog->produced;
    out_progress->needs_more_output = prog->needs_more_output ? 1 : 0;
    out_progress->done = prog->done ? 1 : 0;
    return record_error(ctx, fenc::Error::Ok);
}

fenc_error fenc_decrypt_session_finish(fenc_ctx* ctx, fenc_decrypt_session* session) {
    if (ctx == nullptr || session == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
    auto st = session->impl.finish();
    if (!st.has_value()) {
        return record_error(ctx, st.error());
    }
    return record_error(ctx, fenc::Error::Ok);
}

fenc_error fenc_decrypt_session_header_info(fenc_ctx* ctx, const fenc_decrypt_session* session,
                                            fenc_header_info* out_info) {
    if (ctx == nullptr || session == nullptr || out_info == nullptr) {
        return record_error(ctx, fenc::Error::Usage);
    }
    auto info = session->impl.header_info();
    if (!info.has_value()) {
        return record_error(ctx, info.error());
    }
    out_info->version = info->version;
    out_info->payload_mode = static_cast<fenc_payload_mode>(info->payload_mode);
    out_info->key_mode = static_cast<fenc_key_mode>(info->key_mode);
    out_info->aead_id = static_cast<fenc_aead_id>(info->aead_id);
    out_info->compression_id = static_cast<fenc_compression_id>(info->compression_id);
    out_info->sig_id = static_cast<uint8_t>(info->signature_id);
    out_info->chunk_size = info->chunk_size;
    out_info->kdf.mem_kib = info->kdf.mem_kib;
    out_info->kdf.iterations = info->kdf.iterations;
    out_info->kdf.parallelism = info->kdf.parallelism;
    return record_error(ctx, fenc::Error::Ok);
}

void fenc_decrypt_session_destroy(fenc_decrypt_session* session) {
    if (session == nullptr) {
        return;
    }
    const fenc::AllocatorPort alloc = session->alloc;
    session->~fenc_decrypt_session();
    if (alloc.free != nullptr) {
        alloc.free(alloc.ctx, session, sizeof(fenc_decrypt_session));
    }
}

size_t fenc_base64_encoded_size(size_t raw_len) {
    return fenc::armor::base64_encoded_size(raw_len);
}

size_t fenc_base64_max_decoded_size(size_t b64_len) {
    return fenc::armor::base64_max_decoded_size(b64_len);
}

fenc_error fenc_base64_encode(fenc_ctx* ctx, const uint8_t* raw, size_t raw_len, char* out_b64,
                              size_t out_cap, size_t* out_written) {
    if (ctx == nullptr || out_written == nullptr || (raw_len > 0U && raw == nullptr) ||
        (out_cap > 0U && out_b64 == nullptr)) {
        return record_error(ctx, fenc::Error::Usage);
    }
    *out_written = 0U;
    const std::span<const std::uint8_t> in_sp = raw_len == 0U
                                                    ? std::span<const std::uint8_t>{}
                                                    : std::span<const std::uint8_t>{raw, raw_len};
    const std::span<char> out_sp =
        out_cap == 0U ? std::span<char>{} : std::span<char>{out_b64, out_cap};
    auto res = fenc::armor::encode_base64(in_sp, out_sp);
    if (!res.has_value()) {
        return record_error(ctx, res.error());
    }
    *out_written = *res;
    return record_error(ctx, fenc::Error::Ok);
}

fenc_error fenc_base64_decode(fenc_ctx* ctx, const char* b64, size_t b64_len, uint8_t* out_raw,
                              size_t out_cap, size_t* out_written) {
    if (ctx == nullptr || out_written == nullptr || (b64_len > 0U && b64 == nullptr) ||
        (out_cap > 0U && out_raw == nullptr)) {
        return record_error(ctx, fenc::Error::Usage);
    }
    *out_written = 0U;
    const std::string_view in_sv =
        b64_len == 0U ? std::string_view{} : std::string_view{b64, b64_len};
    const std::span<std::uint8_t> out_sp =
        out_cap == 0U ? std::span<std::uint8_t>{} : std::span<std::uint8_t>{out_raw, out_cap};
    auto res = fenc::armor::decode_base64(in_sv, out_sp);
    if (!res.has_value()) {
        return record_error(ctx, res.error());
    }
    *out_written = *res;
    return record_error(ctx, fenc::Error::Ok);
}

size_t fenc_armor_encoded_size(const char* label, size_t raw_len) {
    if (label == nullptr) {
        return 0U;
    }
    auto res = fenc::armor::armor_encoded_size(std::string_view{label}, raw_len);
    return res.has_value() ? *res : 0U;
}

fenc_error fenc_armor_encode(fenc_ctx* ctx, const char* label, const uint8_t* raw, size_t raw_len,
                             char* out_armor, size_t out_cap, size_t* out_written) {
    if (ctx == nullptr || label == nullptr || out_written == nullptr ||
        (raw_len > 0U && raw == nullptr) || (out_cap > 0U && out_armor == nullptr)) {
        return record_error(ctx, fenc::Error::Usage);
    }
    *out_written = 0U;
    const std::span<const std::uint8_t> in_sp = raw_len == 0U
                                                    ? std::span<const std::uint8_t>{}
                                                    : std::span<const std::uint8_t>{raw, raw_len};
    const std::span<char> out_sp =
        out_cap == 0U ? std::span<char>{} : std::span<char>{out_armor, out_cap};
    auto res = fenc::armor::encode_armor(std::string_view{label}, in_sp, out_sp);
    if (!res.has_value()) {
        return record_error(ctx, res.error());
    }
    *out_written = *res;
    return record_error(ctx, fenc::Error::Ok);
}

fenc_error fenc_armor_decode(fenc_ctx* ctx, const char* expected_label, const char* armor,
                             size_t armor_len, uint8_t* out_raw, size_t out_cap,
                             size_t* out_written) {
    if (ctx == nullptr || expected_label == nullptr || out_written == nullptr ||
        (armor_len > 0U && armor == nullptr) || (out_cap > 0U && out_raw == nullptr)) {
        return record_error(ctx, fenc::Error::Usage);
    }
    *out_written = 0U;
    const std::string_view in_sv =
        armor_len == 0U ? std::string_view{} : std::string_view{armor, armor_len};
    const std::span<std::uint8_t> out_sp =
        out_cap == 0U ? std::span<std::uint8_t>{} : std::span<std::uint8_t>{out_raw, out_cap};
    auto res = fenc::armor::decode_armor(std::string_view{expected_label}, in_sv, out_sp);
    if (!res.has_value()) {
        return record_error(ctx, res.error());
    }
    *out_written = *res;
    return record_error(ctx, fenc::Error::Ok);
}

size_t fenc_seekable_encrypted_size(size_t plain_len, uint32_t chunk_size) {
#if defined(FENC_C_API_HAS_SEEKABLE)
    const uint32_t effective_chunk = chunk_size == 0U ? fenc::limits::DefaultChunkSize : chunk_size;
    auto sz = fenc::seekable::SeekableContainer::encrypted_size(plain_len, effective_chunk);
    return sz.has_value() ? *sz : 0U;
#else
    (void)plain_len;
    (void)chunk_size;
    return 0U;
#endif
}

fenc_error fenc_seekable_encrypt_buffer(fenc_ctx* ctx, const uint8_t* key32, fenc_aead_id aead_id,
                                        uint32_t chunk_size, const uint8_t* plain, size_t plain_len,
                                        uint8_t* out_cipher, size_t out_cap, size_t threads,
                                        size_t* out_written) {
    if (ctx == nullptr || key32 == nullptr || out_written == nullptr ||
        (plain_len > 0U && plain == nullptr) || (out_cap > 0U && out_cipher == nullptr)) {
        return record_error(ctx, fenc::Error::Usage);
    }
    *out_written = 0U;
#if defined(FENC_C_API_HAS_SEEKABLE)
    const fenc::Engine engine{*ctx->crypto, ctx->alloc};
    const fenc::seekable::SeekableContainer sc{engine};
    const fenc::AeadId aead =
        aead_id == 0 ? fenc::AeadId::XChaCha20Poly1305 : static_cast<fenc::AeadId>(aead_id);
    const uint32_t effective_chunk = chunk_size == 0U ? fenc::limits::DefaultChunkSize : chunk_size;
    const std::span<const std::uint8_t> in_sp =
        plain_len == 0U ? std::span<const std::uint8_t>{}
                        : std::span<const std::uint8_t>{plain, plain_len};
    auto res = sc.encrypt_buffer(
        std::span<const std::uint8_t, fenc::limits::KeyBytes>{key32, fenc::limits::KeyBytes}, aead,
        effective_chunk, in_sp, std::span<std::uint8_t>{out_cipher, out_cap},
        threads == 0U ? 1U : threads);
    if (!res.has_value()) {
        return record_error(ctx, res.error());
    }
    *out_written = *res;
    return record_error(ctx, fenc::Error::Ok);
#else
    (void)aead_id;
    (void)chunk_size;
    (void)plain;
    (void)plain_len;
    (void)out_cipher;
    (void)out_cap;
    (void)threads;
    return record_error(ctx, fenc::Error::Unsupported);
#endif
}

fenc_error fenc_seekable_decrypt_buffer(fenc_ctx* ctx, const uint8_t* key32, const uint8_t* cipher,
                                        size_t cipher_len, uint8_t* out_plain, size_t out_cap,
                                        size_t threads, size_t* out_written) {
    if (ctx == nullptr || key32 == nullptr || out_written == nullptr ||
        (cipher_len > 0U && cipher == nullptr) || (out_cap > 0U && out_plain == nullptr)) {
        return record_error(ctx, fenc::Error::Usage);
    }
    *out_written = 0U;
#if defined(FENC_C_API_HAS_SEEKABLE)
    const fenc::Engine engine{*ctx->crypto, ctx->alloc};
    const fenc::seekable::SeekableContainer sc{engine};
    const std::span<std::uint8_t> out_sp =
        out_cap == 0U ? std::span<std::uint8_t>{} : std::span<std::uint8_t>{out_plain, out_cap};
    auto res = sc.decrypt_buffer(
        std::span<const std::uint8_t, fenc::limits::KeyBytes>{key32, fenc::limits::KeyBytes},
        std::span<const std::uint8_t>{cipher, cipher_len}, out_sp, threads == 0U ? 1U : threads);
    if (!res.has_value()) {
        return record_error(ctx, res.error());
    }
    *out_written = *res;
    return record_error(ctx, fenc::Error::Ok);
#else
    (void)cipher;
    (void)cipher_len;
    (void)out_plain;
    (void)out_cap;
    (void)threads;
    return record_error(ctx, fenc::Error::Unsupported);
#endif
}

fenc_error fenc_seekable_decrypt_chunk(fenc_ctx* ctx, const uint8_t* key32, const uint8_t* cipher,
                                       size_t cipher_len, uint64_t chunk_index, uint8_t* out_plain,
                                       size_t out_cap, size_t* out_written) {
    if (ctx == nullptr || key32 == nullptr || out_written == nullptr ||
        (cipher_len > 0U && cipher == nullptr) || (out_cap > 0U && out_plain == nullptr)) {
        return record_error(ctx, fenc::Error::Usage);
    }
    *out_written = 0U;
#if defined(FENC_C_API_HAS_SEEKABLE)
    const fenc::Engine engine{*ctx->crypto, ctx->alloc};
    const fenc::seekable::SeekableContainer sc{engine};
    const std::span<std::uint8_t> out_sp =
        out_cap == 0U ? std::span<std::uint8_t>{} : std::span<std::uint8_t>{out_plain, out_cap};
    auto res = sc.decrypt_chunk(
        std::span<const std::uint8_t, fenc::limits::KeyBytes>{key32, fenc::limits::KeyBytes},
        std::span<const std::uint8_t>{cipher, cipher_len}, chunk_index, out_sp);
    if (!res.has_value()) {
        return record_error(ctx, res.error());
    }
    *out_written = *res;
    return record_error(ctx, fenc::Error::Ok);
#else
    (void)cipher;
    (void)cipher_len;
    (void)chunk_index;
    (void)out_plain;
    (void)out_cap;
    return record_error(ctx, fenc::Error::Unsupported);
#endif
}

} // extern "C"
