#include <fenc/fenc.h>

#include <fenc/backend.hpp>
#include <fenc/fenc.hpp>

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
        out.kdf.mem_kib =
            in.kdf.mem_kib == 0U ? fenc::limits::DefaultKdfMemKiB : in.kdf.mem_kib;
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
    fenc::Error last_error = fenc::Error::Ok;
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
        ctx->last_error = err;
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
    return fenc::error_message(ctx->last_error).data();
}

fenc_error fenc_inspect_header(
    fenc_ctx* ctx,
    fenc_reader reader,
    fenc_header_info* out_info
) {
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

fenc_error fenc_encrypt_stream(
    fenc_ctx* ctx,
    const fenc_encrypt_opts* opts,
    fenc_reader reader,
    fenc_writer writer
) {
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

fenc_error fenc_decrypt_stream(
    fenc_ctx* ctx,
    const fenc_decrypt_opts* opts,
    fenc_reader reader,
    fenc_writer writer
) {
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

fenc_error fenc_verify_stream(
    fenc_ctx* ctx,
    const fenc_decrypt_opts* opts,
    fenc_reader reader
) {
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
    const uint32_t effective_chunk =
        chunk_size == 0U ? fenc::limits::DefaultChunkSize : chunk_size;
    auto sz = fenc::Engine::max_encrypted_size(plain_len, effective_chunk);
    return sz.has_value() ? *sz : 0U;
}

fenc_error fenc_encrypt_buffer(
    fenc_ctx* ctx,
    const fenc_encrypt_opts* opts,
    const uint8_t* plain,
    size_t plain_len,
    uint8_t* out_buf,
    size_t out_cap,
    size_t* out_written
) {
    if (ctx == nullptr || opts == nullptr || out_written == nullptr ||
        (plain_len > 0U && plain == nullptr) || (out_cap > 0U && out_buf == nullptr)) {
        return record_error(ctx, fenc::Error::Usage);
    }
    const auto cpp_opts = to_cpp_encrypt_opts(*opts);
    const fenc::Engine engine{*ctx->crypto, ctx->alloc};
    auto written = engine.encrypt_buffer(
        cpp_opts,
        std::span<const std::uint8_t>{plain, plain_len},
        std::span<std::uint8_t>{out_buf, out_cap}
    );
    if (!written.has_value()) {
        *out_written = 0U;
        return record_error(ctx, written.error());
    }
    *out_written = *written;
    return record_error(ctx, fenc::Error::Ok);
}

fenc_error fenc_decrypt_buffer(
    fenc_ctx* ctx,
    const fenc_decrypt_opts* opts,
    const uint8_t* cipher,
    size_t cipher_len,
    uint8_t* out_buf,
    size_t out_cap,
    size_t* out_written
) {
    if (ctx == nullptr || opts == nullptr || out_written == nullptr ||
        (cipher_len > 0U && cipher == nullptr) || (out_cap > 0U && out_buf == nullptr)) {
        return record_error(ctx, fenc::Error::Usage);
    }
    const auto cpp_opts = to_cpp_decrypt_opts(*opts);
    const fenc::Engine engine{*ctx->crypto, ctx->alloc};
    auto written = engine.decrypt_buffer(
        cpp_opts,
        std::span<const std::uint8_t>{cipher, cipher_len},
        std::span<std::uint8_t>{out_buf, out_cap}
    );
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
            out_sk, fenc::limits::XWingSecretKeyBytes}
    );
    return record_error(ctx, st.has_value() ? fenc::Error::Ok : st.error());
}

} // extern "C"
