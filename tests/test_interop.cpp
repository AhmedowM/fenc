#include <fenc.hpp>
#include <fenc/backend.hpp>

#if defined(FENC_INTEROP_HAS_FS)
#include <fenc/io.hpp>
#endif
#if defined(FENC_INTEROP_HAS_C_API)
#include <fenc.h>
#endif

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <vector>

namespace {

int g_failures = 0;

void check(bool cond, const char* expr, int line) noexcept {
    if (!cond) {
        std::fprintf(stderr, "FAIL [test_interop.cpp:%d]: %s\n", line, expr);
        ++g_failures;
    }
}

#define CHECK(expr) check((expr), #expr, __LINE__)

std::vector<std::uint8_t> session_encrypt_1byte(const fenc::Engine& engine,
                                                const fenc::EncryptOptions& opts,
                                                std::span<const std::uint8_t> plain) {
    auto es = fenc::EncryptSession::create(engine, opts);
    CHECK(es.has_value());
    if (!es.has_value()) {
        return {};
    }
    std::vector<std::uint8_t> out;
    std::array<std::uint8_t, 37> chunk{};
    std::size_t off = 0U;
    while (off < plain.size()) {
        const std::size_t step = std::min<std::size_t>(113U, plain.size() - off);
        auto prog = es->update(plain.subspan(off, step), chunk);
        CHECK(prog.has_value());
        if (!prog.has_value()) {
            return {};
        }
        off += prog->consumed;
        out.insert(out.end(), chunk.begin(),
                   chunk.begin() + static_cast<std::ptrdiff_t>(prog->produced));
        while (prog->needs_more_output) {
            prog = es->update({}, chunk);
            CHECK(prog.has_value());
            if (!prog.has_value()) {
                return {};
            }
            out.insert(out.end(), chunk.begin(),
                       chunk.begin() + static_cast<std::ptrdiff_t>(prog->produced));
        }
    }
    for (;;) {
        auto prog = es->finish(chunk);
        CHECK(prog.has_value());
        if (!prog.has_value()) {
            return {};
        }
        out.insert(out.end(), chunk.begin(),
                   chunk.begin() + static_cast<std::ptrdiff_t>(prog->produced));
        if (prog->done) {
            break;
        }
    }
    return out;
}

std::vector<std::uint8_t> session_decrypt(const fenc::Engine& engine,
                                          const fenc::DecryptOptions& opts,
                                          std::span<const std::uint8_t> cipher) {
    auto ds = fenc::DecryptSession::create(engine, opts);
    CHECK(ds.has_value());
    if (!ds.has_value()) {
        return {};
    }
    std::vector<std::uint8_t> out;
    std::array<std::uint8_t, 53> chunk{};
    std::size_t off = 0U;
    while (off < cipher.size()) {
        const std::size_t step = std::min<std::size_t>(97U, cipher.size() - off);
        auto prog = ds->update(cipher.subspan(off, step), chunk);
        CHECK(prog.has_value());
        if (!prog.has_value()) {
            return {};
        }
        off += prog->consumed;
        out.insert(out.end(), chunk.begin(),
                   chunk.begin() + static_cast<std::ptrdiff_t>(prog->produced));
        while (prog->needs_more_output) {
            prog = ds->update({}, chunk);
            CHECK(prog.has_value());
            if (!prog.has_value()) {
                return {};
            }
            out.insert(out.end(), chunk.begin(),
                       chunk.begin() + static_cast<std::ptrdiff_t>(prog->produced));
        }
    }
    CHECK(ds->finish().has_value());
    return out;
}

} // namespace

int main() {
    auto engine = fenc::Engine::make_default();
    CHECK(engine.has_value());
    if (!engine.has_value()) {
        return 1;
    }

    std::array<std::uint8_t, fenc::limits::KeyBytes> key{};
    CHECK(engine->crypto().random_bytes(key).has_value());

    std::vector<std::uint8_t> plain(fenc::limits::MinChunkSize + 3333U);
    for (std::size_t i = 0U; i < plain.size(); ++i) {
        plain[i] = static_cast<std::uint8_t>((i * 131U + 17U) & 0xFFU);
    }

    std::vector<fenc::AeadId> aeads = {fenc::AeadId::XChaCha20Poly1305};
#if defined(FENC_INTEROP_HAS_OPENSSL)
    aeads.push_back(fenc::AeadId::Aes256Gcm);
#endif

    for (const auto aead : aeads) {
        fenc::EncryptOptions eo{};
        eo.key_mode = fenc::KeyMode::RawKey256;
        eo.aead_id = aead;
        eo.chunk_size = fenc::limits::MinChunkSize;
        eo.secret = key;

        fenc::DecryptOptions dopts{};
        dopts.key_mode = fenc::KeyMode::RawKey256;
        dopts.secret = key;

        // 1. Engine -> DecryptSession
        auto max_ct = fenc::Engine::max_encrypted_size(plain.size(), eo.chunk_size);
        CHECK(max_ct.has_value());
        std::vector<std::uint8_t> eng_ct(*max_ct);
        auto eng_len = engine->encrypt_buffer(eo, plain, eng_ct);
        CHECK(eng_len.has_value());
        eng_ct.resize(*eng_len);
        CHECK(session_decrypt(*engine, dopts, eng_ct) == plain);

        // 2. EncryptSession -> Engine
        auto ses_ct = session_encrypt_1byte(*engine, eo, plain);
        std::vector<std::uint8_t> ses_pt(plain.size());
        auto pt_len = engine->decrypt_buffer(dopts, ses_ct, ses_pt);
        CHECK(pt_len.has_value() && *pt_len == plain.size() && ses_pt == plain);

#if defined(FENC_INTEROP_HAS_C_API)
        // 3. C11 ABI decrypts Engine & EncryptSession; Engine decrypts C11 ABI
        fenc_ctx* ctx = nullptr;
        CHECK(fenc_ctx_create(nullptr, &ctx) == FENC_OK && ctx != nullptr);
        if (ctx != nullptr) {
            fenc_decrypt_opts cd{};
            cd.key_mode = FENC_KEY_RAW_256;
            cd.secret = key.data();
            cd.secret_len = key.size();
            std::vector<std::uint8_t> c_pt(plain.size());
            size_t c_pt_len = 0U;
            CHECK(fenc_decrypt_buffer(ctx, &cd, ses_ct.data(), ses_ct.size(), c_pt.data(),
                                      c_pt.size(), &c_pt_len) == FENC_OK);
            CHECK(c_pt_len == plain.size() && c_pt == plain);

            fenc_encrypt_opts ce{};
            ce.key_mode = FENC_KEY_RAW_256;
            ce.aead_id = static_cast<fenc_aead_id>(aead);
            ce.chunk_size = eo.chunk_size;
            ce.secret = key.data();
            ce.secret_len = key.size();
            std::vector<std::uint8_t> c_ct(*max_ct);
            size_t c_ct_len = 0U;
            CHECK(fenc_encrypt_buffer(ctx, &ce, plain.data(), plain.size(), c_ct.data(),
                                      c_ct.size(), &c_ct_len) == FENC_OK);
            c_ct.resize(c_ct_len);
            CHECK(session_decrypt(*engine, dopts, c_ct) == plain);
            fenc_ctx_destroy(ctx);
        }
#endif

#if defined(FENC_INTEROP_HAS_FS)
        // 4. FileEngine sync <-> FileEngine pipelined <-> DecryptSession
        namespace fs = std::filesystem;
        const fs::path dir = fs::temp_directory_path() / "fenc_interop_test";
        std::error_code ec;
        fs::remove_all(dir, ec);
        fs::create_directories(dir, ec);
        const fs::path src = dir / "src.bin";
        const fs::path c_sync = dir / "sync.fenc";
        const fs::path c_pipe = dir / "pipe.fenc";
        const fs::path d_pipe = dir / "pipe.dec";
        const fs::path d_sync = dir / "sync.dec";
        {
            std::ofstream ofs(src, std::ios::binary);
            ofs.write(reinterpret_cast<const char*>(plain.data()),
                      static_cast<std::streamsize>(plain.size()));
        }
        const fenc::io::FileEngine fe{*engine};
        CHECK(fe.encrypt(eo, src.string(), c_sync.string()).has_value());
        CHECK(fe.decrypt_pipelined(dopts, c_sync.string(), d_pipe.string()).has_value());
        CHECK(fe.encrypt_pipelined(eo, src.string(), c_pipe.string()).has_value());
        CHECK(fe.decrypt(dopts, c_pipe.string(), d_sync.string()).has_value());

        auto read_all = [](const fs::path& p) {
            std::ifstream ifs(p, std::ios::binary);
            return std::vector<std::uint8_t>{std::istreambuf_iterator<char>(ifs),
                                             std::istreambuf_iterator<char>()};
        };
        CHECK(read_all(d_pipe) == plain);
        CHECK(read_all(d_sync) == plain);
        CHECK(session_decrypt(*engine, dopts, read_all(c_pipe)) == plain);
        fs::remove_all(dir, ec);
#endif
    }

    return g_failures == 0 ? 0 : 1;
}
