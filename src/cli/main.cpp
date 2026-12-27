#include "prompt.hpp"

#include <fenc/backend.hpp>
#include <fenc/fenc.hpp>
#include <fenc/io.hpp>

#if defined(FENC_CLI_HAS_SIGN)
#include <fenc/sign.hpp>
#endif
#if defined(FENC_CLI_HAS_COMPRESS)
#include <fenc/compress.hpp>
#include <zstd.h>
#endif
#if defined(FENC_CLI_HAS_ENVELOPE)
#include <fenc/envelope.hpp>
#endif
#if defined(FENC_CLI_HAS_ARCHIVE)
#include <fenc/archive.hpp>
#endif
#if defined(FENC_CLI_HAS_ECC)
#include <fenc/ecc.hpp>
#endif

#include <array>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#endif

namespace {

void print_usage(std::FILE* out) noexcept {
    std::fputs(
        "Usage:\n"
        "  fenc --version | -V\n"
        "  fenc --help | -h\n"
        "  fenc selftest\n"
        "  fenc info <archive>\n"
        "  fenc verify <archive> [--key-file <path>] [--mfa] [--max-mem-kib <n>]\n"
        "  fenc encrypt <input> <output> [--key-file <path>] [--mfa] [--chunk-size <bytes>]\n"
        "                                [--aead xchacha20|aes256gcm] [--compress none|zstd]\n"
        "                                [--kdf-mem-kib <n>] [--kdf-iterations <n>]\n"
        "                                [--kdf-parallelism <n>]\n"
        "  fenc decrypt <input> <output> [--key-file <path>] [--mfa] [--max-mem-kib <n>]\n"
        "  fenc keygen <xwing|mldsa44|mldsa65|mldsa87|slhdsa128f|slhdsa128s> <pub> <sec>\n"
        "  fenc sign <mldsa44|mldsa65|mldsa87|slhdsa128f|slhdsa128s> <sec> <input> <sig>\n"
        "  fenc verify-sig <mldsa44|mldsa65|mldsa87|slhdsa128f|slhdsa128s> <pub> <input> <sig>\n"
        "  fenc envelope encrypt <input> <output> --recipient <pub>... [--aead xchacha20|aes256gcm]\n"
        "  fenc envelope decrypt <input> <output> --key-file <sec>\n"
        "  fenc archive pack <dir> <output.farc>\n"
        "  fenc archive unpack <input.farc> <dir>\n"
        "  fenc ecc encode <data-shards> <parity-shards> <input> <out-prefix>\n"
        "  fenc ecc reconstruct <data-shards> <parity-shards> <output> <shard-prefix>\n"
        "\n"
        "Passwords are never accepted on argv or via environment variables.\n",
        out
    );
}

int print_err(std::string_view prefix, fenc::Error err) noexcept {
    const auto msg = fenc::error_message(err);
    std::fprintf(stderr, "fenc: %.*s: %.*s\n",
                 static_cast<int>(prefix.size()), prefix.data(),
                 static_cast<int>(msg.size()), msg.data());
    return 1;
}

bool parse_u32(std::string_view s, std::uint32_t& out) noexcept {
    if (s.empty()) {
        return false;
    }
    auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), out);
    return ec == std::errc{} && ptr == s.data() + s.size();
}

struct LoadedSecret {
    fenc::SecretBuffer buf{};
    std::size_t len = 0;
    fenc::SecretBuffer keyfile_buf{};
    std::size_t keyfile_len = 0;
    fenc::KeyMode key_mode = fenc::KeyMode::Password;
};

fenc::Result<LoadedSecret> load_secret(
    std::string_view key_file,
    bool mfa,
    bool confirm_password,
    fenc::CryptoPort& crypto,
    fenc::AllocatorPort alloc
) noexcept {
    LoadedSecret out{};
    if (mfa && key_file.empty()) {
        return std::unexpected(fenc::Error::Usage);
    }
    if (!key_file.empty() && !mfa) {
        auto kf = fenc::cli::read_key_file(
            key_file, fenc::limits::KeyBytes, crypto, alloc, out.len
        );
        if (!kf.has_value()) {
            return std::unexpected(kf.error());
        }
        if (out.len != fenc::limits::KeyBytes) {
            return std::unexpected(fenc::Error::Usage);
        }
        out.buf = std::move(*kf);
        out.key_mode = fenc::KeyMode::RawKey256;
        return out;
    }

    if (mfa) {
        constexpr std::size_t MaxMfaKeyfileBytes = 64U * 1024U * 1024U;
        auto kf = fenc::cli::read_key_file(
            key_file, MaxMfaKeyfileBytes, crypto, alloc, out.keyfile_len
        );
        if (!kf.has_value()) {
            return std::unexpected(kf.error());
        }
        if (out.keyfile_len == 0U) {
            return std::unexpected(fenc::Error::Usage);
        }
        out.keyfile_buf = std::move(*kf);
    }

    auto pw = fenc::cli::read_password("Passphrase: ", crypto, alloc, out.len);
    if (!pw.has_value()) {
        return std::unexpected(pw.error());
    }
    if (confirm_password) {
        std::size_t confirm_len = 0;
        auto confirm =
            fenc::cli::read_password("Confirm passphrase: ", crypto, alloc, confirm_len);
        if (!confirm.has_value()) {
            return std::unexpected(confirm.error());
        }
        if (!crypto.constant_time_equal(
                pw->span().first(out.len), confirm->span().first(confirm_len)
            )) {
            return std::unexpected(fenc::Error::Usage);
        }
    }
    out.buf = std::move(*pw);
    out.key_mode = fenc::KeyMode::Password;
    return out;
}

struct ParsedFlags {
    std::string_view key_file{};
    bool mfa = false;
    std::uint32_t max_mem_kib = 0U;
    std::uint32_t chunk_size = fenc::limits::DefaultChunkSize;
    fenc::AeadId aead_id = fenc::AeadId::XChaCha20Poly1305;
    fenc::CompressionId compression_id = fenc::CompressionId::None;
    fenc::KdfParams kdf{};
};

bool parse_aead(std::string_view s, fenc::AeadId& out) noexcept {
    if (s == "xchacha20" || s == "xchacha20poly1305") {
        out = fenc::AeadId::XChaCha20Poly1305;
        return true;
    }
    if (s == "aes256gcm" || s == "aes-256-gcm") {
        out = fenc::AeadId::Aes256Gcm;
        return true;
    }
    return false;
}

bool parse_compression(std::string_view s, fenc::CompressionId& out) noexcept {
    if (s == "none") {
        out = fenc::CompressionId::None;
        return true;
    }
    if (s == "zstd") {
        out = fenc::CompressionId::Zstd;
        return true;
    }
    return false;
}

#if defined(FENC_CLI_HAS_SIGN)
bool parse_sig_alg(std::string_view s, fenc::SignatureId& out) noexcept {
    if (s == "mldsa44") {
        out = fenc::SignatureId::MlDsa44;
        return true;
    }
    if (s == "mldsa65") {
        out = fenc::SignatureId::MlDsa65;
        return true;
    }
    if (s == "mldsa87") {
        out = fenc::SignatureId::MlDsa87;
        return true;
    }
    if (s == "slhdsa128f") {
        out = fenc::SignatureId::SlhDsaSha2_128f;
        return true;
    }
    if (s == "slhdsa128s") {
        out = fenc::SignatureId::SlhDsaSha2_128s;
        return true;
    }
    return false;
}
#endif

class StdFileReader final : public fenc::Reader {
  public:
    explicit StdFileReader(std::FILE* f) noexcept : file_(f) {}
    fenc::Result<std::size_t> read(std::span<std::uint8_t> dst) noexcept override {
        if (file_ == nullptr) {
            return std::unexpected(fenc::Error::Io);
        }
        if (dst.empty()) {
            return std::size_t{0};
        }
        const std::size_t n = std::fread(dst.data(), 1U, dst.size(), file_);
        if (n == 0U && std::ferror(file_) != 0) {
            return std::unexpected(fenc::Error::Io);
        }
        return n;
    }

  private:
    std::FILE* file_ = nullptr;
};

class StdFileWriter final : public fenc::Writer {
  public:
    explicit StdFileWriter(std::FILE* f) noexcept : file_(f) {}
    fenc::Status write(std::span<const std::uint8_t> src) noexcept override {
        if (file_ == nullptr) {
            return std::unexpected(fenc::Error::Io);
        }
        if (!src.empty() && std::fwrite(src.data(), 1U, src.size(), file_) != src.size()) {
            return std::unexpected(fenc::Error::Io);
        }
        return {};
    }

  private:
    std::FILE* file_ = nullptr;
};

std::FILE* open_file_ro(std::string_view path) noexcept {
    std::string p{path};
    std::FILE* f = nullptr;
#ifdef _MSC_VER
    if (fopen_s(&f, p.c_str(), "rb") != 0) {
        return nullptr;
    }
#else
    f = std::fopen(p.c_str(), "rb");
#endif
    return f;
}

std::FILE* open_file_new_wb(std::string_view path) noexcept {
    std::string p{path};
    std::FILE* f = nullptr;
#ifdef _MSC_VER
    if (fopen_s(&f, p.c_str(), "wbx") != 0) {
        return nullptr;
    }
#else
    // Create exclusively with owner-only permissions (0600) and never follow symlinks.
    const int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        return nullptr;
    }
    f = ::fdopen(fd, "wb");
    if (f == nullptr) {
        ::close(fd);
        ::unlink(p.c_str());
        return nullptr;
    }
#endif
    return f;
}

#if defined(FENC_CLI_HAS_COMPRESS)
// Single-pass in-process zstd compressing Reader (zero unencrypted temp files on disk).
class ZstdCompressingReader final : public fenc::Reader {
  public:
    explicit ZstdCompressingReader(fenc::Reader& src, int level = fenc::compress::DefaultLevel) noexcept
        : src_(src), ctx_(ZSTD_createCCtx()) {
        if (ctx_ != nullptr &&
            ZSTD_isError(ZSTD_CCtx_setParameter(ctx_, ZSTD_c_compressionLevel, level)) != 0U) {
            ZSTD_freeCCtx(ctx_);
            ctx_ = nullptr;
        }
    }
    ~ZstdCompressingReader() noexcept override {
        if (ctx_ != nullptr) {
            ZSTD_freeCCtx(ctx_);
        }
    }

    fenc::Result<std::size_t> read(std::span<std::uint8_t> dst) noexcept override {
        if (ctx_ == nullptr) {
            return std::unexpected(fenc::Error::NoMem);
        }
        if (dst.empty() || done_) {
            return std::size_t{0};
        }
        ZSTD_outBuffer out{dst.data(), dst.size(), 0U};
        while (out.pos == 0U && !done_) {
            if (in_pos_ == in_len_ && !src_eof_) {
                auto got = src_.read(in_buf_);
                if (!got.has_value()) {
                    return std::unexpected(got.error());
                }
                in_pos_ = 0U;
                in_len_ = *got;
                src_eof_ = (*got == 0U);
            }
            ZSTD_inBuffer in{in_buf_.data(), in_len_, in_pos_};
            const ZSTD_EndDirective mode = src_eof_ ? ZSTD_e_end : ZSTD_e_continue;
            const std::size_t rem = ZSTD_compressStream2(ctx_, &out, &in, mode);
            if (ZSTD_isError(rem) != 0U) {
                return std::unexpected(fenc::Error::Internal);
            }
            in_pos_ = in.pos;
            if (src_eof_ && rem == 0U) {
                done_ = true;
                break;
            }
        }
        return out.pos;
    }

  private:
    fenc::Reader& src_;
    ZSTD_CCtx* ctx_ = nullptr;
    std::array<std::uint8_t, 65536> in_buf_{};
    std::size_t in_pos_ = 0U;
    std::size_t in_len_ = 0U;
    bool src_eof_ = false;
    bool done_ = false;
};

// Single-pass in-process zstd decompressing Writer with bomb cap.
class ZstdDecompressingWriter final : public fenc::Writer {
  public:
    explicit ZstdDecompressingWriter(
        fenc::Writer& dst,
        std::uint64_t max_bytes = fenc::compress::DefaultMaxDecompressedBytes) noexcept
        : dst_(dst), max_bytes_(max_bytes), ctx_(ZSTD_createDCtx()) {
        if (ctx_ != nullptr &&
            ZSTD_isError(ZSTD_DCtx_setParameter(ctx_, ZSTD_d_windowLogMax, 23)) != 0U) {
            ZSTD_freeDCtx(ctx_);
            ctx_ = nullptr;
        }
    }
    ~ZstdDecompressingWriter() noexcept override {
        if (ctx_ != nullptr) {
            ZSTD_freeDCtx(ctx_);
        }
    }

    fenc::Status write(std::span<const std::uint8_t> src) noexcept override {
        if (ctx_ == nullptr) {
            return std::unexpected(fenc::Error::NoMem);
        }
        if (src.empty()) {
            return {};
        }
        seen_any_ = true;
        ZSTD_inBuffer in{src.data(), src.size(), 0U};
        while (in.pos < in.size) {
            ZSTD_outBuffer out{out_buf_.data(), out_buf_.size(), 0U};
            const std::size_t ret = ZSTD_decompressStream(ctx_, &out, &in);
            if (ZSTD_isError(ret) != 0U) {
                return std::unexpected(fenc::Error::Format);
            }
            last_ret_ = ret;
            if (out.pos > 0U) {
                if (out.pos > max_bytes_ || total_out_ > max_bytes_ - out.pos) {
                    return std::unexpected(fenc::Error::NoMem);
                }
                total_out_ += out.pos;
                if (auto st = dst_.write(std::span<const std::uint8_t>{out_buf_.data(), out.pos});
                    !st.has_value()) {
                    return st;
                }
            }
        }
        return {};
    }

    [[nodiscard]] fenc::Status finish() const noexcept {
        if (!seen_any_ || last_ret_ != 0U) {
            return std::unexpected(fenc::Error::Format);
        }
        return {};
    }

  private:
    fenc::Writer& dst_;
    std::uint64_t max_bytes_ = 0U;
    std::uint64_t total_out_ = 0U;
    ZSTD_DCtx* ctx_ = nullptr;
    std::array<std::uint8_t, 65536> out_buf_{};
    std::size_t last_ret_ = 0U;
    bool seen_any_ = false;
};
#endif

fenc::Status write_bytes_new(std::string_view path,
                             std::span<const std::uint8_t> bytes) noexcept {
    std::FILE* f = open_file_new_wb(path);
    if (f == nullptr) {
        return std::unexpected(fenc::Error::Exists);
    }
    const bool ok = bytes.empty() || std::fwrite(bytes.data(), 1U, bytes.size(), f) == bytes.size();
    const bool close_ok = std::fclose(f) == 0;
    if (!ok || !close_ok) {
        return std::unexpected(fenc::Error::Io);
    }
    return {};
}

bool parse_flags(
    int argc,
    char** argv,
    int start_idx,
    bool allow_encrypt_flags,
    bool allow_decrypt_flags,
    ParsedFlags& out,
    std::string_view& err_label
) noexcept {
    for (int i = start_idx; i < argc; ++i) {
        const std::string_view flag{argv[i]};
        if (flag == "--key-file" && i + 1 < argc) {
            out.key_file = argv[++i];
        } else if (flag == "--mfa") {
            out.mfa = true;
        } else if (allow_decrypt_flags && flag == "--max-mem-kib" && i + 1 < argc) {
            if (!parse_u32(argv[++i], out.max_mem_kib)) {
                err_label = "invalid --max-mem-kib";
                return false;
            }
        } else if (allow_encrypt_flags && flag == "--chunk-size" && i + 1 < argc) {
            if (!parse_u32(argv[++i], out.chunk_size)) {
                err_label = "invalid --chunk-size";
                return false;
            }
        } else if (allow_encrypt_flags && flag == "--aead" && i + 1 < argc) {
            if (!parse_aead(argv[++i], out.aead_id)) {
                err_label = "invalid --aead (use xchacha20|aes256gcm)";
                return false;
            }
        } else if (allow_encrypt_flags && flag == "--compress" && i + 1 < argc) {
            if (!parse_compression(argv[++i], out.compression_id)) {
                err_label = "invalid --compress (use none|zstd)";
                return false;
            }
        } else if (allow_encrypt_flags && flag == "--kdf-mem-kib" && i + 1 < argc) {
            if (!parse_u32(argv[++i], out.kdf.mem_kib)) {
                err_label = "invalid --kdf-mem-kib";
                return false;
            }
        } else if (allow_encrypt_flags && flag == "--kdf-iterations" && i + 1 < argc) {
            if (!parse_u32(argv[++i], out.kdf.iterations)) {
                err_label = "invalid --kdf-iterations";
                return false;
            }
        } else if (allow_encrypt_flags && flag == "--kdf-parallelism" && i + 1 < argc) {
            if (!parse_u32(argv[++i], out.kdf.parallelism)) {
                err_label = "invalid --kdf-parallelism";
                return false;
            }
        } else {
            return false;
        }
    }
    return true;
}

int cmd_selftest(fenc::CryptoPort& crypto, fenc::AllocatorPort alloc) noexcept {
    std::array<std::uint8_t, fenc::limits::KeyBytes> key{};
    if (auto st = crypto.random_bytes(key); !st.has_value()) {
        return print_err("selftest rng", st.error());
    }
    const std::array<std::uint8_t, 16> plain = {
        'f', 'e', 'n', 'c', '-', 's', 'e', 'l', 'f', 't', 'e', 's', 't', '-', 'o', 'k'
    };
    auto max_ct = fenc::Engine::max_encrypted_size(plain.size(), fenc::limits::MinChunkSize);
    if (!max_ct.has_value()) {
        crypto.secure_zero(key);
        return print_err("selftest size", max_ct.error());
    }
    std::vector<std::uint8_t> ct(*max_ct);
    fenc::EncryptOptions eopts{};
    eopts.key_mode = fenc::KeyMode::RawKey256;
    eopts.chunk_size = fenc::limits::MinChunkSize;
    eopts.secret = key;

    const fenc::Engine engine{crypto, alloc};
    auto ct_len = engine.encrypt_buffer(eopts, plain, ct);
    if (!ct_len.has_value()) {
        crypto.secure_zero(key);
        return print_err("selftest encrypt", ct_len.error());
    }

    std::array<std::uint8_t, 16> out{};
    fenc::DecryptOptions dopts{};
    dopts.key_mode = fenc::KeyMode::RawKey256;
    dopts.secret = key;
    auto pt_len = engine.decrypt_buffer(
        dopts, std::span<const std::uint8_t>{ct.data(), *ct_len}, out
    );
    crypto.secure_zero(key);
    if (!pt_len.has_value() || *pt_len != plain.size() || !crypto.constant_time_equal(out, plain)) {
        return print_err("selftest decrypt", pt_len.has_value() ? fenc::Error::Auth : pt_len.error());
    }
    std::puts("selftest: ok");
    return 0;
}

int cmd_info(std::string_view path) noexcept {
    auto info = fenc::io::FileEngine::inspect(path);
    if (!info.has_value()) {
        return print_err("info", info.error());
    }
    const char* aead_name = info->aead_id == fenc::AeadId::Aes256Gcm ? "aes256gcm" : "xchacha20";
    const char* comp_name = info->compression_id == fenc::CompressionId::Zstd ? "zstd" : "none";
    std::printf("version:        %u\n", static_cast<unsigned>(info->version));
    std::printf("payload_mode:   %u\n", static_cast<unsigned>(info->payload_mode));
    std::printf("key_mode:       %u\n", static_cast<unsigned>(info->key_mode));
    std::printf("aead_id:        %u (%s)\n", static_cast<unsigned>(info->aead_id), aead_name);
    std::printf("compression_id: %u (%s)\n", static_cast<unsigned>(info->compression_id),
                comp_name);
    std::printf("signature_id:   %u\n", static_cast<unsigned>(info->signature_id));
    std::printf("chunk_size:     %u\n", static_cast<unsigned>(info->chunk_size));
    std::printf("kdf_mem_kib:    %u\n", static_cast<unsigned>(info->kdf.mem_kib));
    std::printf("kdf_iterations: %u\n", static_cast<unsigned>(info->kdf.iterations));
    std::printf("kdf_parallel:   %u\n", static_cast<unsigned>(info->kdf.parallelism));
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage(stderr);
        return 2;
    }

    const std::string_view cmd{argv[1]};
    if (cmd == "--version" || cmd == "-V") {
        std::printf("fenc %.*s (%.*s)\n",
                    static_cast<int>(fenc::version::String.size()), fenc::version::String.data(),
                    static_cast<int>(fenc::version::Commit.size()), fenc::version::Commit.data());
        return 0;
    }
    if (cmd == "--help" || cmd == "-h") {
        print_usage(stdout);
        return 0;
    }
    if (cmd == "info") {
        if (argc != 3) {
            print_usage(stderr);
            return 2;
        }
        return cmd_info(argv[2]);
    }

    auto crypto = fenc::Backend::get_default();
    if (!crypto.has_value()) {
        return print_err("crypto init", crypto.error());
    }
    const auto alloc = fenc::Allocator::system();

    if (cmd == "selftest") {
        if (argc != 2) {
            print_usage(stderr);
            return 2;
        }
        return cmd_selftest(**crypto, alloc);
    }

    if (cmd == "keygen") {
        if (argc != 5) {
            print_usage(stderr);
            return 2;
        }
        const std::string_view alg_str{argv[2]};
        const std::string_view pk_path{argv[3]};
        const std::string_view sk_path{argv[4]};
        const fenc::Engine engine{**crypto, alloc};
        if (alg_str == "xwing") {
            std::array<std::uint8_t, fenc::limits::XWingPublicKeyBytes> pk{};
            fenc::SecretArray<fenc::limits::XWingSecretKeyBytes> sk{};
            if (auto st = engine.generate_xwing_keypair(pk, sk.span()); !st.has_value()) {
                return print_err("keygen", st.error());
            }
            if (auto st = write_bytes_new(pk_path, pk); !st.has_value()) {
                return print_err("keygen pub", st.error());
            }
            if (auto st = write_bytes_new(sk_path, sk.span()); !st.has_value()) {
                return print_err("keygen sec", st.error());
            }
            return 0;
        }
#if defined(FENC_CLI_HAS_SIGN)
        fenc::SignatureId alg{};
        if (!parse_sig_alg(alg_str, alg)) {
            return print_err("keygen alg", fenc::Error::Usage);
        }
        std::vector<std::uint8_t> pk(fenc::sign::public_key_bytes(alg));
        auto sk_buf = fenc::SecretBuffer::create(fenc::sign::secret_key_bytes(alg), alloc);
        if (!sk_buf.has_value()) {
            return print_err("keygen alloc", sk_buf.error());
        }
        const fenc::sign::Signer signer{alg, engine};
        if (auto st = signer.generate_keypair(pk, sk_buf->span()); !st.has_value()) {
            return print_err("keygen", st.error());
        }
        if (auto st = write_bytes_new(pk_path, pk); !st.has_value()) {
            return print_err("keygen pub", st.error());
        }
        if (auto st = write_bytes_new(sk_path, sk_buf->span()); !st.has_value()) {
            return print_err("keygen sec", st.error());
        }
        return 0;
#else
        return print_err("keygen", fenc::Error::Unsupported);
#endif
    }

    if (cmd == "sign" || cmd == "verify-sig") {
        if (argc != 6) {
            print_usage(stderr);
            return 2;
        }
#if defined(FENC_CLI_HAS_SIGN)
        fenc::SignatureId alg{};
        if (!parse_sig_alg(argv[2], alg)) {
            return print_err("sign alg", fenc::Error::Usage);
        }
        const bool is_sign = (cmd == "sign");
        const std::size_t expected_key =
            is_sign ? fenc::sign::secret_key_bytes(alg) : fenc::sign::public_key_bytes(alg);
        std::size_t key_len = 0U;
        auto key_buf = fenc::cli::read_key_file(argv[3], expected_key, **crypto, alloc, key_len);
        if (!key_buf.has_value() || key_len != expected_key) {
            return print_err("sign key", key_buf.has_value() ? fenc::Error::Usage : key_buf.error());
        }
        std::FILE* data_f = open_file_ro(argv[4]);
        if (data_f == nullptr) {
            return print_err("sign input", fenc::Error::Io);
        }
        const fenc::Engine engine{**crypto, alloc};
        const fenc::sign::Signer signer{alg, engine};
        StdFileReader data_r{data_f};
        if (is_sign) {
            std::FILE* sig_f = open_file_new_wb(argv[5]);
            if (sig_f == nullptr) {
                std::fclose(data_f);
                return print_err("sign output", fenc::Error::Exists);
            }
            StdFileWriter sig_w{sig_f};
            auto st = signer.sign(key_buf->span().first(key_len), data_r, sig_w);
            const bool close_ok = std::fclose(sig_f) == 0;
            std::fclose(data_f);
            if (!st.has_value()) {
                return print_err("sign", st.error());
            }
            if (!close_ok) {
                return print_err("sign close", fenc::Error::Io);
            }
            return 0;
        }
        std::FILE* sig_f = open_file_ro(argv[5]);
        if (sig_f == nullptr) {
            std::fclose(data_f);
            return print_err("verify-sig input", fenc::Error::Io);
        }
        StdFileReader sig_r{sig_f};
        auto st = signer.verify(key_buf->span().first(key_len), data_r, sig_r);
        std::fclose(sig_f);
        std::fclose(data_f);
        if (!st.has_value()) {
            return print_err("verify-sig", st.error());
        }
        std::puts("verify-sig: ok");
        return 0;
#else
        return print_err("sign", fenc::Error::Unsupported);
#endif
    }

    if (cmd == "envelope") {
        if (argc < 5) {
            print_usage(stderr);
            return 2;
        }
        const std::string_view sub{argv[2]};
        const std::string_view src_path{argv[3]};
        const std::string_view dst_path{argv[4]};
#if defined(FENC_CLI_HAS_ENVELOPE)
        const fenc::Engine engine{**crypto, alloc};
        const fenc::envelope::Envelope env{engine};
        if (sub == "encrypt") {
            std::vector<fenc::envelope::PublicKey> pks;
            fenc::AeadId aead = fenc::AeadId::XChaCha20Poly1305;
            for (int i = 5; i < argc; ++i) {
                const std::string_view fl{argv[i]};
                if (fl == "--recipient" && i + 1 < argc) {
                    std::size_t pk_len = 0U;
                    auto pk_buf = fenc::cli::read_key_file(
                        argv[++i], fenc::limits::XWingPublicKeyBytes, **crypto, alloc, pk_len);
                    if (!pk_buf.has_value() || pk_len != fenc::limits::XWingPublicKeyBytes) {
                        return print_err("envelope recipient",
                                         pk_buf.has_value() ? fenc::Error::Usage : pk_buf.error());
                    }
                    fenc::envelope::PublicKey pk{};
                    std::memcpy(pk.data(), pk_buf->data(), pk.size());
                    pks.push_back(pk);
                } else if (fl == "--aead" && i + 1 < argc) {
                    if (!parse_aead(argv[++i], aead)) {
                        return print_err("envelope --aead", fenc::Error::Usage);
                    }
                } else {
                    print_usage(stderr);
                    return 2;
                }
            }
            if (pks.empty()) {
                return print_err("envelope", fenc::Error::Usage);
            }
            std::FILE* in_f = open_file_ro(src_path);
            if (in_f == nullptr) {
                return print_err("envelope input", fenc::Error::Io);
            }
            std::FILE* out_f = open_file_new_wb(dst_path);
            if (out_f == nullptr) {
                std::fclose(in_f);
                return print_err("envelope output", fenc::Error::Exists);
            }
            StdFileReader r{in_f};
            StdFileWriter w{out_f};
            fenc::envelope::EncryptOptions eopts{};
            eopts.aead_id = aead;
            auto st = env.encrypt(eopts, pks, r, w);
            std::fclose(in_f);
            const bool ok = std::fclose(out_f) == 0;
            if (!st.has_value() || !ok) {
                std::string dp{dst_path};
                std::remove(dp.c_str());
                return print_err("envelope encrypt", st.has_value() ? fenc::Error::Io : st.error());
            }
            return 0;
        }
        if (sub == "decrypt") {
            if (argc != 7 || std::string_view{argv[5]} != "--key-file") {
                print_usage(stderr);
                return 2;
            }
            std::size_t sk_len = 0U;
            auto sk_buf = fenc::cli::read_key_file(
                argv[6], fenc::limits::XWingSecretKeyBytes, **crypto, alloc, sk_len);
            if (!sk_buf.has_value() || sk_len != fenc::limits::XWingSecretKeyBytes) {
                return print_err("envelope key",
                                 sk_buf.has_value() ? fenc::Error::Usage : sk_buf.error());
            }
            fenc::envelope::SecretKey sk{};
            std::memcpy(sk.data(), sk_buf->data(), fenc::limits::XWingSecretKeyBytes);
            std::FILE* in_f = open_file_ro(src_path);
            if (in_f == nullptr) {
                return print_err("envelope input", fenc::Error::Io);
            }
            std::FILE* out_f = open_file_new_wb(dst_path);
            if (out_f == nullptr) {
                std::fclose(in_f);
                return print_err("envelope output", fenc::Error::Exists);
            }
            StdFileReader r{in_f};
            StdFileWriter w{out_f};
            auto st = env.decrypt({}, sk, r, w);
            std::fclose(in_f);
            const bool ok = std::fclose(out_f) == 0;
            if (!st.has_value() || !ok) {
                std::string dp{dst_path};
                std::remove(dp.c_str());
                return print_err("envelope decrypt", st.has_value() ? fenc::Error::Io : st.error());
            }
            return 0;
        }
        print_usage(stderr);
        return 2;
#else
        (void)sub;
        (void)src_path;
        (void)dst_path;
        return print_err("envelope", fenc::Error::Unsupported);
#endif
    }

    if (cmd == "archive") {
        if (argc != 5) {
            print_usage(stderr);
            return 2;
        }
        const std::string_view sub{argv[2]};
        const std::string_view p1{argv[3]};
        const std::string_view p2{argv[4]};
#if defined(FENC_CLI_HAS_ARCHIVE)
        namespace fs = std::filesystem;
        std::error_code ec;
        if (sub == "pack") {
            const fs::path root{p1};
            if (!fs::is_directory(root, ec) || ec) {
                return print_err("archive pack", fenc::Error::Io);
            }
            std::FILE* out_f = open_file_new_wb(p2);
            if (out_f == nullptr) {
                return print_err("archive output", fenc::Error::Exists);
            }
            StdFileWriter w{out_f};
            fenc::archive::ArchiveWriter aw{w};
            if (auto st = aw.begin(); !st.has_value()) {
                std::fclose(out_f);
                std::string dp{p2};
                std::remove(dp.c_str());
                return print_err("archive begin", st.error());
            }
            fs::recursive_directory_iterator it{
                root, fs::directory_options::skip_permission_denied, ec};
            for (; !ec && it != fs::recursive_directory_iterator{}; it.increment(ec)) {
                const auto& entry = *it;
                if (entry.is_symlink(ec) || ec) {
                    continue;
                }
                const fs::path rel = entry.path().lexically_relative(root);
                std::string rel_str = rel.generic_string();
                if (entry.is_directory(ec)) {
                    if (auto st = aw.add_directory(rel_str); !st.has_value()) {
                        std::fclose(out_f);
                        std::string dp{p2};
                        std::remove(dp.c_str());
                        return print_err("archive dir", st.error());
                    }
                } else if (entry.is_regular_file(ec)) {
                    const auto fsz = static_cast<std::uint64_t>(entry.file_size(ec));
                    std::FILE* inf = open_file_ro(entry.path().string());
                    if (inf == nullptr || ec) {
                        if (inf != nullptr) {
                            std::fclose(inf);
                        }
                        std::fclose(out_f);
                        std::string dp{p2};
                        std::remove(dp.c_str());
                        return print_err("archive file", fenc::Error::Io);
                    }
                    StdFileReader fr{inf};
                    auto st = aw.add_file(rel_str, fsz, fr);
                    std::fclose(inf);
                    if (!st.has_value()) {
                        std::fclose(out_f);
                        std::string dp{p2};
                        std::remove(dp.c_str());
                        return print_err("archive add", st.error());
                    }
                }
            }
            auto fin = aw.finish();
            const bool close_ok = std::fclose(out_f) == 0;
            if (!fin.has_value() || !close_ok) {
                std::string dp{p2};
                std::remove(dp.c_str());
                return print_err("archive finish", fin.has_value() ? fenc::Error::Io : fin.error());
            }
            return 0;
        }
        if (sub == "unpack") {
            const fs::path dst_root{p2};
            fs::create_directories(dst_root, ec);
            if (ec) {
                return print_err("archive mkdir", fenc::Error::Io);
            }
            std::FILE* in_f = open_file_ro(p1);
            if (in_f == nullptr) {
                return print_err("archive input", fenc::Error::Io);
            }
            StdFileReader r{in_f};
            fenc::archive::ArchiveReader ar{r};
            if (auto st = ar.begin(); !st.has_value()) {
                std::fclose(in_f);
                return print_err("archive begin", st.error());
            }
            std::vector<char> path_buf(fenc::archive::MaxPathBytes);
            for (;;) {
                fenc::archive::EntryMeta meta{};
                if (auto st = ar.next_entry(path_buf, meta); !st.has_value()) {
                    std::fclose(in_f);
                    return print_err("archive entry", st.error());
                }
                if (meta.kind == fenc::archive::EntryKind::EndOfArchive) {
                    break;
                }
                const fs::path target = dst_root / fs::path{std::string{meta.path}};
                if (meta.kind == fenc::archive::EntryKind::Directory) {
                    fs::create_directories(target, ec);
                    if (ec) {
                        std::fclose(in_f);
                        return print_err("archive mkdir", fenc::Error::Io);
                    }
                } else {
                    fs::create_directories(target.parent_path(), ec);
                    std::FILE* outf = open_file_new_wb(target.string());
                    if (outf == nullptr) {
                        std::fclose(in_f);
                        return print_err("archive extract", fenc::Error::Exists);
                    }
                    StdFileWriter fw{outf};
                    auto st = ar.read_entry_data(fw);
                    const bool ok = std::fclose(outf) == 0;
                    if (!st.has_value() || !ok) {
                        std::fclose(in_f);
                        return print_err("archive data", st.has_value() ? fenc::Error::Io : st.error());
                    }
                }
            }
            std::fclose(in_f);
            return 0;
        }
        print_usage(stderr);
        return 2;
#else
        (void)sub;
        (void)p1;
        (void)p2;
        return print_err("archive", fenc::Error::Unsupported);
#endif
    }

    if (cmd == "ecc") {
        if (argc != 7) {
            print_usage(stderr);
            return 2;
        }
        const std::string_view sub{argv[2]};
        std::uint32_t k = 0U;
        std::uint32_t m = 0U;
        if (!parse_u32(argv[3], k) || !parse_u32(argv[4], m) || k == 0U || m == 0U ||
            k + m > 255U) {
            return print_err("ecc shards", fenc::Error::Usage);
        }
        const std::string_view file_arg{argv[5]};
        const std::string_view prefix_arg{argv[6]};
#if defined(FENC_CLI_HAS_ECC)
        const std::size_t total = static_cast<std::size_t>(k) + static_cast<std::size_t>(m);
        if (sub == "encode") {
            std::error_code ec;
            const auto file_sz = std::filesystem::file_size(std::filesystem::path{file_arg}, ec);
            if (ec) {
                return print_err("ecc input", fenc::Error::Io);
            }
            const std::size_t shard_sz =
                file_sz == 0U ? 1U : static_cast<std::size_t>((file_sz + k - 1U) / k);
            std::vector<std::uint8_t> buf(total * shard_sz, 0U);
            std::FILE* inf = open_file_ro(file_arg);
            if (inf == nullptr) {
                return print_err("ecc input", fenc::Error::Io);
            }
            const std::size_t got = std::fread(buf.data(), 1U, static_cast<std::size_t>(file_sz), inf);
            std::fclose(inf);
            if (got != static_cast<std::size_t>(file_sz)) {
                return print_err("ecc read", fenc::Error::Io);
            }
            const fenc::ecc::ReedSolomon rs{k, m, alloc};
            if (auto st = rs.encode(
                    shard_sz,
                    std::span<const std::uint8_t>{buf.data(), k * shard_sz},
                    std::span<std::uint8_t>{buf.data() + k * shard_sz, m * shard_sz});
                !st.has_value()) {
                return print_err("ecc encode", st.error());
            }
            for (std::size_t i = 0U; i < total; ++i) {
                std::string sp{prefix_arg};
                sp += "." + std::to_string(i);
                if (auto st = write_bytes_new(sp, std::span<const std::uint8_t>{
                                                      buf.data() + i * shard_sz, shard_sz});
                    !st.has_value()) {
                    return print_err("ecc write", st.error());
                }
            }
            return 0;
        }
        if (sub == "reconstruct") {
            std::size_t shard_sz = 0U;
            std::vector<std::uint8_t> buf;
            std::vector<bool> present(total, false);
            std::error_code ec;
            for (std::size_t i = 0U; i < total; ++i) {
                std::string sp{prefix_arg};
                sp += "." + std::to_string(i);
                const std::filesystem::path p{sp};
                if (!std::filesystem::exists(p, ec) || ec) {
                    ec.clear();
                    continue;
                }
                const auto sz = static_cast<std::size_t>(std::filesystem::file_size(p, ec));
                if (ec || sz == 0U) {
                    return print_err("ecc shard", fenc::Error::Io);
                }
                if (shard_sz == 0U) {
                    shard_sz = sz;
                    buf.assign(total * shard_sz, 0U);
                } else if (sz != shard_sz) {
                    return print_err("ecc shard size", fenc::Error::Format);
                }
                std::FILE* sf = open_file_ro(sp);
                if (sf == nullptr || std::fread(buf.data() + i * shard_sz, 1U, shard_sz, sf) != shard_sz) {
                    if (sf != nullptr) {
                        std::fclose(sf);
                    }
                    return print_err("ecc read", fenc::Error::Io);
                }
                std::fclose(sf);
                present[i] = true;
            }
            if (shard_sz == 0U) {
                return print_err("ecc missing shards", fenc::Error::Format);
            }
            bool flags[fenc::ecc::MaxTotalShards]{};
            for (std::size_t i = 0U; i < total; ++i) {
                flags[i] = present[i];
            }
            const fenc::ecc::ReedSolomon rs{k, m, alloc};
            if (auto st = rs.reconstruct(shard_sz, buf, std::span<const bool>{flags, total});
                !st.has_value()) {
                return print_err("ecc reconstruct", st.error());
            }
            if (auto st = write_bytes_new(
                    file_arg, std::span<const std::uint8_t>{buf.data(), k * shard_sz});
                !st.has_value()) {
                return print_err("ecc write", st.error());
            }
            return 0;
        }
        print_usage(stderr);
        return 2;
#else
        (void)sub;
        (void)file_arg;
        (void)prefix_arg;
        return print_err("ecc", fenc::Error::Unsupported);
#endif
    }

    if (cmd == "verify" || cmd == "encrypt" || cmd == "decrypt") {
        const bool is_verify = (cmd == "verify");
        const bool is_encrypt = (cmd == "encrypt");
        const int min_args = is_verify ? 3 : 4;
        if (argc < min_args) {
            print_usage(stderr);
            return 2;
        }

        const std::string_view src_path{argv[2]};
        const std::string_view dst_path = is_verify ? std::string_view{} : std::string_view{argv[3]};
        ParsedFlags flags{};
        std::string_view err_label{};
        if (!parse_flags(argc, argv, min_args, is_encrypt, !is_encrypt, flags, err_label)) {
            if (!err_label.empty()) {
                return print_err(err_label, fenc::Error::Usage);
            }
            print_usage(stderr);
            return 2;
        }

        auto secret = load_secret(flags.key_file, flags.mfa, is_encrypt, **crypto, alloc);
        if (!secret.has_value()) {
            const std::string_view label =
                !flags.key_file.empty() ? "key-file" : "passphrase";
            return print_err(label, secret.error());
        }

        const auto keyfile_span = secret->keyfile_len > 0U
                                      ? secret->keyfile_buf.span().first(secret->keyfile_len)
                                      : std::span<const std::uint8_t>{};

        if (is_encrypt) {
            fenc::EncryptOptions opts{};
            opts.key_mode = secret->key_mode;
            opts.aead_id = flags.aead_id;
            opts.compression_id = flags.compression_id;
            opts.chunk_size = flags.chunk_size;
            opts.kdf = (secret->key_mode == fenc::KeyMode::Password)
                           ? flags.kdf
                           : fenc::KdfParams::none();
            opts.secret = secret->buf.span().first(secret->len);
            opts.keyfile = keyfile_span;
            const fenc::Engine engine{**crypto, alloc};
            const fenc::io::FileEngine files{engine};
            if (flags.compression_id == fenc::CompressionId::Zstd) {
#if defined(FENC_CLI_HAS_COMPRESS)
                std::FILE* in_f = open_file_ro(src_path);
                if (in_f == nullptr) {
                    return print_err("encrypt open", fenc::Error::Io);
                }
                std::FILE* out_f = open_file_new_wb(dst_path);
                if (out_f == nullptr) {
                    std::fclose(in_f);
                    return print_err("encrypt output", fenc::Error::Exists);
                }
                StdFileReader raw_in{in_f};
                ZstdCompressingReader z_in{raw_in};
                StdFileWriter raw_out{out_f};
                auto st = engine.encrypt_stream(opts, z_in, raw_out);
                std::fclose(in_f);
                const bool close_ok = std::fclose(out_f) == 0;
                if (!st.has_value() || !close_ok) {
                    std::string dp{dst_path};
                    std::remove(dp.c_str());
                    return print_err("encrypt", st.has_value() ? fenc::Error::Io : st.error());
                }
                return 0;
#else
                return print_err("compress", fenc::Error::Unsupported);
#endif
            }
            auto st = files.encrypt(opts, src_path, dst_path);
            if (!st.has_value()) {
                return print_err("encrypt", st.error());
            }
            return 0;
        }

        fenc::DecryptOptions opts{};
        opts.key_mode = secret->key_mode;
        opts.max_mem_kib = flags.max_mem_kib;
        opts.secret = secret->buf.span().first(secret->len);
        opts.keyfile = keyfile_span;

        const fenc::Engine engine{**crypto, alloc};
        const fenc::io::FileEngine files{engine};

        if (is_verify) {
            auto st = files.verify(opts, src_path);
            if (!st.has_value()) {
                return print_err("verify", st.error());
            }
            std::puts("verify: ok");
            return 0;
        }

        auto hdr = fenc::io::FileEngine::inspect(src_path);
        if (hdr.has_value() && hdr->compression_id == fenc::CompressionId::Zstd) {
#if defined(FENC_CLI_HAS_COMPRESS)
            std::FILE* in_f = open_file_ro(src_path);
            if (in_f == nullptr) {
                return print_err("decrypt open", fenc::Error::Io);
            }
            std::FILE* out_f = open_file_new_wb(dst_path);
            if (out_f == nullptr) {
                std::fclose(in_f);
                return print_err("decrypt output", fenc::Error::Exists);
            }
            StdFileReader raw_in{in_f};
            StdFileWriter raw_out{out_f};
            ZstdDecompressingWriter z_out{raw_out};
            auto st = engine.decrypt_stream(opts, raw_in, z_out);
            std::fclose(in_f);
            const auto fin_st = st.has_value() ? z_out.finish() : st;
            const bool close_ok = std::fclose(out_f) == 0;
            if (!fin_st.has_value() || !close_ok) {
                std::string dp{dst_path};
                std::remove(dp.c_str());
                return print_err("decrypt", fin_st.has_value() ? fenc::Error::Io : fin_st.error());
            }
            return 0;
#else
            return print_err("decompress", fenc::Error::Unsupported);
#endif
        }

        auto st = files.decrypt(opts, src_path, dst_path);
        if (!st.has_value()) {
            return print_err("decrypt", st.error());
        }
        return 0;
    }

    print_usage(stderr);
    return 2;
}
