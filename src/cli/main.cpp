#include "prompt.hpp"

#include <fenc.hpp>
#include <fenc/backend.hpp>
#include <fenc/io.hpp>

#if defined(FENC_CLI_HAS_SIGN)
#include <fenc/sign.hpp>
#endif
#if defined(FENC_CLI_HAS_MLKEM)
#include <fenc/mlkem.hpp>
#endif
#if defined(FENC_CLI_HAS_COMPRESS)
#include <fenc/compress.hpp>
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
#if defined(FENC_CLI_HAS_SEEKABLE)
#include <fenc/seekable.hpp>
#endif
#if defined(FENC_CLI_HAS_ASYNC)
#include <fenc/async.hpp>
#endif

#include <array>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <limits>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/resource.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/prctl.h>
#endif
#endif

namespace {

void harden_process() noexcept {
#ifndef _WIN32
    const rlimit zero_lim{0, 0};
    (void)::setrlimit(RLIMIT_CORE, &zero_lim);
#if defined(__linux__) && defined(PR_SET_DUMPABLE)
    (void)::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
#endif
}

void print_usage(std::FILE* out) noexcept {
    std::fputs(
        "Usage:\n"
        "  fenc --version | -V\n"
        "  fenc --help | -h\n"
        "  fenc selftest\n"
        "  fenc info <archive> [--json]\n"
        "  fenc verify <archive> [--key-file <path>] [--mfa] [--max-mem-kib <n>] [--json]\n"
        "  fenc encrypt <input> <output> [--key-file <path>] [--mfa] [--chunk-size <bytes>]\n"
        "                                [--aead xchacha20|aes256gcm] [--compress none|zstd]\n"
        "                                [--workers <n>] [--pipelined] [--no-fsync]\n"
        "                                [--kdf-mem-kib <n>] [--kdf-iterations <n>]\n"
        "                                [--kdf-parallelism <n>]\n"
        "  fenc decrypt <input> <output> [--key-file <path>] [--mfa] [--max-mem-kib <n>] "
        "[--pipelined] [--no-fsync]\n"
        "  fenc keygen "
        "<xwing|mlkem512|mlkem768|mlkem1024|mldsa44|mldsa65|mldsa87|slhdsa128f|slhdsa128s> <pub> "
        "<sec>\n"
        "  fenc sign <mldsa44|mldsa65|mldsa87|slhdsa128f|slhdsa128s> <sec> <input> <out> "
        "[--embedded]\n"
        "  fenc verify-sig <mldsa44|mldsa65|mldsa87|slhdsa128f|slhdsa128s> <pub> <input> [<sig>] "
        "[--embedded]\n"
        "  fenc envelope encrypt <input> <output> --recipient <pub>... [--aead "
        "xchacha20|aes256gcm] [--workers <n>]\n"
        "  fenc envelope decrypt <input> <output> --key-file <sec>\n"
        "  fenc archive pack <dir> <output.farc>\n"
        "  fenc archive unpack <input.farc> <dir>\n"
        "  fenc armor encode <label> <input> <output>\n"
        "  fenc armor decode <label> <input> <output>\n"
        "  fenc ecc encode <data-shards> <parity-shards> <input> <out-prefix> [--workers <n>]\n"
        "  fenc ecc reconstruct <data-shards> <parity-shards> <output> <shard-prefix> [--workers "
        "<n>]\n"
        "  fenc seekable encrypt <input> <output> --key-file <k> [--aead xchacha20|aes256gcm] "
        "[--chunk-size <n>] [--threads <n>]\n"
        "  fenc seekable decrypt <input> <output> --key-file <k> [--threads <n>]\n"
        "  fenc seekable decrypt-chunk <input> <output> --key-file <k> --chunk <index>\n"
        "  fenc seekable info <input> [--json]\n"
        "\n"
        "Passwords are never accepted on argv or via environment variables.\n",
        out);
}

int print_err(std::string_view prefix, fenc::Error err) noexcept {
    const auto msg = fenc::error_message(err);
    std::fprintf(stderr, "fenc: %.*s: %.*s\n", static_cast<int>(prefix.size()), prefix.data(),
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
    fenc::SecretBuffer buf;
    std::size_t len = 0;
    fenc::SecretBuffer keyfile_buf;
    std::size_t keyfile_len = 0;
    fenc::KeyMode key_mode = fenc::KeyMode::Password;
};

fenc::Result<LoadedSecret> load_secret(std::string_view key_file, bool mfa, bool confirm_password,
                                       fenc::CryptoPort& crypto,
                                       fenc::AllocatorPort alloc) noexcept {
    LoadedSecret out{};
    if (mfa && key_file.empty()) {
        return std::unexpected(fenc::Error::Usage);
    }
    if (!key_file.empty() && !mfa) {
        auto kf =
            fenc::cli::read_key_file(key_file, fenc::limits::KeyBytes, crypto, alloc, out.len);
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
        constexpr std::size_t MaxMfaKeyfileBytes = std::size_t{64} * 1024U * 1024U;
        auto kf =
            fenc::cli::read_key_file(key_file, MaxMfaKeyfileBytes, crypto, alloc, out.keyfile_len);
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
        auto confirm = fenc::cli::read_password("Confirm passphrase: ", crypto, alloc, confirm_len);
        if (!confirm.has_value()) {
            return std::unexpected(confirm.error());
        }
        if (!crypto.constant_time_equal(pw->span().first(out.len),
                                        confirm->span().first(confirm_len))) {
            return std::unexpected(fenc::Error::Usage);
        }
    }
    out.buf = std::move(*pw);
    out.key_mode = fenc::KeyMode::Password;
    return out;
}

struct ParsedFlags {
    std::string_view key_file;
    bool mfa = false;
    bool pipelined = false;
    bool no_fsync = false;
    bool json = false;
    std::uint32_t workers = 0U;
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

#if defined(FENC_CLI_HAS_MLKEM)
bool parse_kem_alg(std::string_view s, fenc::mlkem::KemId& out) noexcept {
    if (s == "mlkem512") {
        out = fenc::mlkem::KemId::MlKem512;
        return true;
    }
    if (s == "mlkem768") {
        out = fenc::mlkem::KemId::MlKem768;
        return true;
    }
    if (s == "mlkem1024") {
        out = fenc::mlkem::KemId::MlKem1024;
        return true;
    }
    return false;
}
#endif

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

fenc::Status write_bytes_new(std::string_view path, std::span<const std::uint8_t> bytes) noexcept {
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

bool parse_flags(int argc, char** argv, int start_idx, bool allow_encrypt_flags,
                 bool allow_decrypt_flags, ParsedFlags& out, std::string_view& err_label) noexcept {
    for (int i = start_idx; i < argc; ++i) {
        const std::string_view flag{argv[i]};
        if (flag == "--key-file" && i + 1 < argc) {
            out.key_file = argv[++i];
        } else if (flag == "--mfa") {
            out.mfa = true;
        } else if (flag == "--pipelined") {
            out.pipelined = true;
        } else if (flag == "--no-fsync") {
            out.no_fsync = true;
        } else if (flag == "--json") {
            out.json = true;
        } else if (allow_encrypt_flags && flag == "--workers" && i + 1 < argc) {
            if (!parse_u32(argv[++i], out.workers)) {
                err_label = "invalid --workers";
                return false;
            }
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
    const std::array<std::uint8_t, 16> plain = {'f', 'e', 'n', 'c', '-', 's', 'e', 'l',
                                                'f', 't', 'e', 's', 't', '-', 'o', 'k'};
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
    auto pt_len =
        engine.decrypt_buffer(dopts, std::span<const std::uint8_t>{ct.data(), *ct_len}, out);
    crypto.secure_zero(key);
    if (!pt_len.has_value() || *pt_len != plain.size() || !crypto.constant_time_equal(out, plain)) {
        return print_err("selftest decrypt",
                         pt_len.has_value() ? fenc::Error::Auth : pt_len.error());
    }
    std::puts("selftest: ok");
    return 0;
}

int cmd_info(std::string_view path, bool json) noexcept {
    auto info = fenc::io::FileEngine::inspect(path);
    if (!info.has_value()) {
        return print_err("info", info.error());
    }
    const char* aead_name = info->aead_id == fenc::AeadId::Aes256Gcm ? "aes256gcm" : "xchacha20";
    const char* comp_name = info->compression_id == fenc::CompressionId::Zstd ? "zstd" : "none";
    if (json) {
        std::printf(
            "{\"format\":\"FENC\",\"version\":%u,\"payload_mode\":%u,\"key_mode\":%u,"
            "\"aead_id\":%u,\"aead\":\"%s\",\"compression_id\":%u,\"compression\":\"%s\","
            "\"signature_id\":%u,\"chunk_size\":%u,\"kdf_mem_kib\":%u,"
            "\"kdf_iterations\":%u,\"kdf_parallel\":%u}\n",
            static_cast<unsigned>(info->version), static_cast<unsigned>(info->payload_mode),
            static_cast<unsigned>(info->key_mode), static_cast<unsigned>(info->aead_id), aead_name,
            static_cast<unsigned>(info->compression_id), comp_name,
            static_cast<unsigned>(info->signature_id), static_cast<unsigned>(info->chunk_size),
            static_cast<unsigned>(info->kdf.mem_kib), static_cast<unsigned>(info->kdf.iterations),
            static_cast<unsigned>(info->kdf.parallelism));
        return 0;
    }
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
    harden_process();
    if (argc < 2) {
        print_usage(stderr);
        return 2;
    }

    const std::string_view cmd{argv[1]};
    if (cmd == "--version" || cmd == "-V") {
        std::printf("fenc %.*s (%.*s)\n", static_cast<int>(fenc::version::String.size()),
                    fenc::version::String.data(), static_cast<int>(fenc::version::Commit.size()),
                    fenc::version::Commit.data());
        return 0;
    }
    if (cmd == "--help" || cmd == "-h") {
        print_usage(stdout);
        return 0;
    }
    if (cmd == "info") {
        if (argc == 4 && std::string_view{argv[3]} == "--json") {
            return cmd_info(argv[2], true);
        }
        if (argc != 3) {
            print_usage(stderr);
            return 2;
        }
        return cmd_info(argv[2], false);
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
                std::string pkp{pk_path};
                std::remove(pkp.c_str());
                return print_err("keygen sec", st.error());
            }
            return 0;
        }
#if defined(FENC_CLI_HAS_MLKEM)
        fenc::mlkem::KemId kem_alg{};
        if (parse_kem_alg(alg_str, kem_alg)) {
            std::vector<std::uint8_t> pk(fenc::mlkem::public_key_bytes(kem_alg));
            auto sk_buf = fenc::SecretBuffer::create(fenc::mlkem::secret_key_bytes(kem_alg), alloc);
            if (!sk_buf.has_value()) {
                return print_err("keygen alloc", sk_buf.error());
            }
            if (auto st = fenc::mlkem::generate_keypair(kem_alg, pk, sk_buf->span());
                !st.has_value()) {
                return print_err("keygen", st.error());
            }
            if (auto st = write_bytes_new(pk_path, pk); !st.has_value()) {
                return print_err("keygen pub", st.error());
            }
            if (auto st = write_bytes_new(sk_path, sk_buf->span()); !st.has_value()) {
                std::string pkp{pk_path};
                std::remove(pkp.c_str());
                return print_err("keygen sec", st.error());
            }
            return 0;
        }
#endif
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
            std::string pkp{pk_path};
            std::remove(pkp.c_str());
            return print_err("keygen sec", st.error());
        }
        return 0;
#else
        return print_err("keygen", fenc::Error::Unsupported);
#endif
    }

    if (cmd == "sign" || cmd == "verify-sig") {
        const bool is_sign = (cmd == "sign");
        [[maybe_unused]] bool embedded = false;
        if (is_sign) {
            if (argc == 7 && std::string_view{argv[6]} == "--embedded") {
                embedded = true;
            } else if (argc != 6) {
                print_usage(stderr);
                return 2;
            }
        } else {
            if (argc == 6 && std::string_view{argv[5]} == "--embedded") {
                embedded = true;
            } else if (argc != 6) {
                print_usage(stderr);
                return 2;
            }
        }
#if defined(FENC_CLI_HAS_SIGN)
        fenc::SignatureId alg{};
        if (!parse_sig_alg(argv[2], alg)) {
            return print_err("sign alg", fenc::Error::Usage);
        }
        const std::size_t expected_key =
            is_sign ? fenc::sign::secret_key_bytes(alg) : fenc::sign::public_key_bytes(alg);
        std::size_t key_len = 0U;
        auto key_buf = fenc::cli::read_key_file(argv[3], expected_key, **crypto, alloc, key_len);
        if (!key_buf.has_value() || key_len != expected_key) {
            return print_err("sign key",
                             key_buf.has_value() ? fenc::Error::Usage : key_buf.error());
        }
        const fenc::Engine engine{**crypto, alloc};
        const fenc::io::FileEngine files{engine};
        const fenc::sign::Signer signer{alg, engine};
        const auto key_span = key_buf->span().first(key_len);
        if (is_sign) {
            if (embedded) {
                std::error_code ec;
                const auto fsz = std::filesystem::file_size(std::filesystem::path{argv[4]}, ec);
                if (ec) {
                    return print_err("sign input", fenc::Error::Io);
                }
                struct WrapCtx {
                    const fenc::sign::Signer* signer;
                    std::span<const std::uint8_t> sk;
                    std::uint64_t len;
                } wctx{&signer, key_span, fsz};
                auto st = files.transform(
                    argv[4], argv[5],
                    [](void* ctx, fenc::Reader& r, fenc::Writer& w) noexcept -> fenc::Status {
                        auto* c = static_cast<WrapCtx*>(ctx);
                        return c->signer->wrap(c->sk, c->len, r, w);
                    },
                    &wctx);
                if (!st.has_value()) {
                    return print_err("sign", st.error());
                }
                return 0;
            }
            struct SignCtx {
                const fenc::sign::Signer* signer;
                std::span<const std::uint8_t> sk;
            } sctx{&signer, key_span};
            auto st = files.transform(
                argv[4], argv[5],
                [](void* ctx, fenc::Reader& r, fenc::Writer& w) noexcept -> fenc::Status {
                    auto* c = static_cast<SignCtx*>(ctx);
                    return c->signer->sign(c->sk, r, w);
                },
                &sctx);
            if (!st.has_value()) {
                return print_err("sign", st.error());
            }
            return 0;
        }
        if (embedded) {
            struct EmbVerifyCtx {
                const fenc::sign::Signer* signer;
                std::span<const std::uint8_t> pk;
            } evctx{&signer, key_span};
            auto st = fenc::io::FileEngine::with_reader(
                argv[4],
                [](void* ctx, fenc::Reader& r) noexcept -> fenc::Status {
                    auto* c = static_cast<EmbVerifyCtx*>(ctx);
                    return c->signer->verify_embedded(c->pk, r);
                },
                &evctx);
            if (!st.has_value()) {
                return print_err("verify-sig", st.error());
            }
            std::puts("verify-sig: ok");
            return 0;
        }
        struct VerifyCtx {
            const fenc::sign::Signer* signer;
            std::span<const std::uint8_t> pk;
            std::string_view sig_path;
        } vctx{&signer, key_span, argv[5]};
        auto st = fenc::io::FileEngine::with_reader(
            argv[4],
            [](void* ctx, fenc::Reader& data_r) noexcept -> fenc::Status {
                auto* c = static_cast<VerifyCtx*>(ctx);
                struct InnerCtx {
                    const VerifyCtx* outer;
                    fenc::Reader* data_r;
                } ictx{c, &data_r};
                return fenc::io::FileEngine::with_reader(
                    c->sig_path,
                    [](void* raw_in, fenc::Reader& sig_r) noexcept -> fenc::Status {
                        auto* in = static_cast<InnerCtx*>(raw_in);
                        return in->outer->signer->verify(in->outer->pk, *in->data_r, sig_r);
                    },
                    &ictx);
            },
            &vctx);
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
            std::uint32_t env_workers = 0U;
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
                } else if (fl == "--workers" && i + 1 < argc) {
                    if (!parse_u32(argv[++i], env_workers)) {
                        return print_err("envelope --workers", fenc::Error::Usage);
                    }
                } else {
                    print_usage(stderr);
                    return 2;
                }
            }
            if (pks.empty()) {
                return print_err("envelope", fenc::Error::Usage);
            }
            const fenc::io::FileEngine files{engine};
            fenc::envelope::EncryptOptions eopts{};
            eopts.aead_id = aead;
#if defined(FENC_CLI_HAS_ASYNC)
            fenc::async::ThreadPoolExecutor pool{};
            if (env_workers > 1U) {
                if (auto pst = pool.start(env_workers); !pst.has_value()) {
                    return print_err("envelope pool", pst.error());
                }
                eopts.executor = pool.port();
            }
#else
            (void)env_workers;
#endif
            struct EnvEncCtx {
                const fenc::envelope::Envelope* env;
                const fenc::envelope::EncryptOptions* opts;
                std::span<const fenc::envelope::PublicKey> pks;
            } ectx{&env, &eopts, pks};
            auto st = files.transform(
                src_path, dst_path,
                [](void* ctx, fenc::Reader& r, fenc::Writer& w) noexcept -> fenc::Status {
                    auto* c = static_cast<EnvEncCtx*>(ctx);
                    return c->env->encrypt(*c->opts, c->pks, r, w);
                },
                &ectx);
            if (!st.has_value()) {
                return print_err("envelope encrypt", st.error());
            }
            return 0;
        }
        if (sub == "decrypt") {
            if (argc != 7 || std::string_view{argv[5]} != "--key-file") {
                print_usage(stderr);
                return 2;
            }
            std::size_t sk_len = 0U;
            auto sk_buf = fenc::cli::read_key_file(argv[6], fenc::limits::XWingSecretKeyBytes,
                                                   **crypto, alloc, sk_len);
            if (!sk_buf.has_value() || sk_len != fenc::limits::XWingSecretKeyBytes) {
                return print_err("envelope key",
                                 sk_buf.has_value() ? fenc::Error::Usage : sk_buf.error());
            }
            fenc::envelope::SecretKey sk{};
            std::memcpy(sk.data(), sk_buf->data(), fenc::limits::XWingSecretKeyBytes);
            const fenc::io::FileEngine files{engine};
            struct EnvDecCtx {
                const fenc::envelope::Envelope* env;
                const fenc::envelope::SecretKey* sk;
            } dctx{&env, &sk};
            auto st = files.transform(
                src_path, dst_path,
                [](void* ctx, fenc::Reader& r, fenc::Writer& w) noexcept -> fenc::Status {
                    auto* c = static_cast<EnvDecCtx*>(ctx);
                    return c->env->decrypt({}, *c->sk, r, w);
                },
                &dctx);
            if (!st.has_value()) {
                return print_err("envelope decrypt", st.error());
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
            fs::recursive_directory_iterator it{root, fs::directory_options::skip_permission_denied,
                                                ec};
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
                    if (ec) {
                        std::fclose(out_f);
                        std::string dp{p2};
                        std::remove(dp.c_str());
                        return print_err("archive file", fenc::Error::Io);
                    }
                    struct AddFileCtx {
                        fenc::archive::ArchiveWriter* aw;
                        std::string_view rel_str;
                        std::uint64_t fsz;
                    } afctx{&aw, rel_str, fsz};
                    auto st = fenc::io::FileEngine::with_reader(
                        entry.path().string(),
                        [](void* ctx, fenc::Reader& fr) noexcept -> fenc::Status {
                            auto* c = static_cast<AddFileCtx*>(ctx);
                            return c->aw->add_file(c->rel_str, c->fsz, fr);
                        },
                        &afctx);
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
            if (fs::is_symlink(dst_root, ec)) {
                return print_err("archive dst", fenc::Error::Io);
            }
            ec.clear();
            fs::create_directories(dst_root, ec);
            if (ec) {
                return print_err("archive mkdir", fenc::Error::Io);
            }
            struct UnpackCtx {
                const fs::path* dst_root;
            } uctx{&dst_root};
            auto st = fenc::io::FileEngine::with_reader(
                p1,
                [](void* ctx, fenc::Reader& r) noexcept -> fenc::Status {
                    const auto& root = *static_cast<UnpackCtx*>(ctx)->dst_root;
                    fenc::archive::ArchiveReader ar{r};
                    if (auto bst = ar.begin(); !bst.has_value()) {
                        return bst;
                    }
                    std::vector<char> path_buf(fenc::archive::MaxPathBytes);
                    std::error_code lec;
                    for (;;) {
                        fenc::archive::EntryMeta meta{};
                        if (auto est = ar.next_entry(path_buf, meta); !est.has_value()) {
                            return est;
                        }
                        if (meta.kind == fenc::archive::EntryKind::EndOfArchive) {
                            return {};
                        }
                        const fs::path rel{std::string{meta.path}};
                        fs::path cur = root;
                        for (const auto& part : rel.parent_path()) {
                            cur /= part;
                            if (fs::is_symlink(cur, lec)) {
                                return std::unexpected(fenc::Error::Io);
                            }
                            lec.clear();
                        }
                        const fs::path target = root / rel;
                        if (fs::is_symlink(target, lec)) {
                            return std::unexpected(fenc::Error::Io);
                        }
                        lec.clear();
                        if (meta.kind == fenc::archive::EntryKind::Directory) {
                            fs::create_directories(target, lec);
                            if (lec) {
                                return std::unexpected(fenc::Error::Io);
                            }
                        } else {
                            fs::create_directories(target.parent_path(), lec);
                            if (lec) {
                                return std::unexpected(fenc::Error::Io);
                            }
                            const std::string target_str = target.string();
                            std::FILE* outf = open_file_new_wb(target_str);
                            if (outf == nullptr) {
                                return std::unexpected(fenc::Error::Exists);
                            }
                            StdFileWriter fw{outf};
                            auto dst = ar.read_entry_data(fw);
                            const bool ok = std::fclose(outf) == 0;
                            if (!dst.has_value() || !ok) {
                                std::remove(target_str.c_str());
                                return dst.has_value() ? std::unexpected(fenc::Error::Io) : dst;
                            }
                        }
                    }
                },
                &uctx);
            if (!st.has_value()) {
                return print_err("archive unpack", st.error());
            }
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

    if (cmd == "armor") {
        if (argc != 6) {
            print_usage(stderr);
            return 2;
        }
        const std::string_view sub{argv[2]};
        const std::string_view label{argv[3]};
        const std::string_view in_path{argv[4]};
        const std::string_view out_path{argv[5]};
        std::error_code ec;
        const auto in_sz64 = std::filesystem::file_size(std::filesystem::path{in_path}, ec);
        if (ec || in_sz64 > std::size_t{64} * 1024U * 1024U) {
            return print_err("armor input", ec ? fenc::Error::Io : fenc::Error::NoMem);
        }
        const auto in_sz = static_cast<std::size_t>(in_sz64);
        std::vector<std::uint8_t> in_bytes(in_sz);
        if (in_sz > 0U) {
            struct ArmorReadCtx {
                std::uint8_t* dst;
                std::size_t expected;
            } rctx{in_bytes.data(), in_sz};
            auto rd = fenc::io::FileEngine::with_reader(
                in_path,
                [](void* ctx, fenc::Reader& r) noexcept -> fenc::Status {
                    auto* c = static_cast<ArmorReadCtx*>(ctx);
                    std::size_t off = 0U;
                    while (off < c->expected) {
                        auto got = r.read(std::span<std::uint8_t>{c->dst + off, c->expected - off});
                        if (!got.has_value())
                            return std::unexpected(got.error());
                        if (*got == 0U || *got > c->expected - off)
                            return std::unexpected(fenc::Error::Io);
                        off += *got;
                    }
                    return {};
                },
                &rctx);
            if (!rd.has_value()) {
                return print_err("armor read", rd.error());
            }
        }
        if (sub == "encode") {
            auto cap = fenc::armor::armor_encoded_size(label, in_bytes.size());
            if (!cap.has_value()) {
                return print_err("armor encode", cap.error());
            }
            std::vector<char> out_txt(*cap);
            auto written = fenc::armor::encode_armor(label, in_bytes, out_txt);
            if (!written.has_value()) {
                return print_err("armor encode", written.error());
            }
            if (auto st = write_bytes_new(
                    out_path,
                    std::span<const std::uint8_t>{
                        reinterpret_cast<const std::uint8_t*>(out_txt.data()), *written});
                !st.has_value()) {
                return print_err("armor write", st.error());
            }
            return 0;
        }
        if (sub == "decode") {
            const std::string_view sv{reinterpret_cast<const char*>(in_bytes.data()),
                                      in_bytes.size()};
            std::vector<std::uint8_t> out_raw(in_bytes.size());
            auto written = fenc::armor::decode_armor(label, sv, out_raw);
            if (!written.has_value()) {
                return print_err("armor decode", written.error());
            }
            if (auto st = write_bytes_new(out_path,
                                          std::span<const std::uint8_t>{out_raw.data(), *written});
                !st.has_value()) {
                return print_err("armor write", st.error());
            }
            return 0;
        }
        print_usage(stderr);
        return 2;
    }

    if (cmd == "seekable") {
        if (argc < 4) {
            print_usage(stderr);
            return 2;
        }
        const std::string_view sub{argv[2]};
#if defined(FENC_CLI_HAS_SEEKABLE)
        if (sub == "info") {
            const bool want_json = (argc == 5 && std::string_view{argv[4]} == "--json");
            if (argc != 4 && !want_json) {
                print_usage(stderr);
                return 2;
            }
            std::array<std::uint8_t, fenc::seekable::HeaderBytes> hdr{};
            struct HdrReadCtx {
                std::uint8_t* dst;
                std::size_t expected;
            } hctx{hdr.data(), hdr.size()};
            auto rd = fenc::io::FileEngine::with_reader(
                argv[3],
                [](void* ctx, fenc::Reader& r) noexcept -> fenc::Status {
                    auto* c = static_cast<HdrReadCtx*>(ctx);
                    std::size_t off = 0U;
                    while (off < c->expected) {
                        auto got = r.read(std::span<std::uint8_t>{c->dst + off, c->expected - off});
                        if (!got.has_value())
                            return std::unexpected(got.error());
                        if (*got == 0U || *got > c->expected - off)
                            return std::unexpected(fenc::Error::Format);
                        off += *got;
                    }
                    return {};
                },
                &hctx);
            if (!rd.has_value()) {
                return print_err("seekable info", rd.error());
            }
            auto info = fenc::seekable::SeekableContainer::inspect_header(hdr);
            if (!info.has_value()) {
                return print_err("seekable info", info.error());
            }
            const char* aead_name =
                info->aead_id == fenc::AeadId::Aes256Gcm ? "aes256gcm" : "xchacha20";
            if (want_json) {
                std::printf("{\"format\":\"FSK2\",\"version\":%u,\"aead_id\":%u,\"aead\":\"%s\","
                            "\"chunk_size\":%u,\"plaintext_size\":%llu}\n",
                            static_cast<unsigned>(info->version),
                            static_cast<unsigned>(info->aead_id), aead_name,
                            static_cast<unsigned>(info->chunk_size),
                            static_cast<unsigned long long>(info->total_plaintext_bytes));
                return 0;
            }
            std::printf("format:         FSK2\n");
            std::printf("version:        %u\n", static_cast<unsigned>(info->version));
            std::printf("aead_id:        %u (%s)\n", static_cast<unsigned>(info->aead_id),
                        aead_name);
            std::printf("chunk_size:     %u\n", static_cast<unsigned>(info->chunk_size));
            std::printf("plaintext_size: %llu\n",
                        static_cast<unsigned long long>(info->total_plaintext_bytes));
            return 0;
        }
        if (sub == "decrypt-chunk" && argc >= 7) {
            const std::string_view src_path{argv[3]};
            const std::string_view dst_path{argv[4]};
            std::string_view key_file;
            std::uint32_t chunk_idx = 0U;
            bool has_chunk = false;
            for (int i = 5; i < argc; ++i) {
                const std::string_view fl{argv[i]};
                if (fl == "--key-file" && i + 1 < argc) {
                    key_file = argv[++i];
                } else if (fl == "--chunk" && i + 1 < argc) {
                    if (!parse_u32(argv[++i], chunk_idx)) {
                        return print_err("seekable --chunk", fenc::Error::Usage);
                    }
                    has_chunk = true;
                } else {
                    print_usage(stderr);
                    return 2;
                }
            }
            if (key_file.empty() || !has_chunk) {
                return print_err("seekable decrypt-chunk", fenc::Error::Usage);
            }
            std::size_t key_len = 0U;
            auto key_buf = fenc::cli::read_key_file(key_file, fenc::limits::KeyBytes, **crypto,
                                                    alloc, key_len);
            if (!key_buf.has_value() || key_len != fenc::limits::KeyBytes) {
                return print_err("seekable key",
                                 key_buf.has_value() ? fenc::Error::Usage : key_buf.error());
            }
            std::string sp{src_path};
            std::FILE* f = nullptr;
#ifdef _MSC_VER
            if (fopen_s(&f, sp.c_str(), "rb") != 0 || f == nullptr) {
                return print_err("seekable open", fenc::Error::Io);
            }
#else
            f = std::fopen(sp.c_str(), "rb");
            if (f == nullptr) {
                return print_err("seekable open", fenc::Error::Io);
            }
#endif
            auto read_at = [](void* raw, std::uint64_t offset,
                              std::span<std::uint8_t> dst) noexcept -> fenc::Status {
                auto* fp = static_cast<std::FILE*>(raw);
#ifdef _MSC_VER
                if (_fseeki64(fp, static_cast<__int64>(offset), SEEK_SET) != 0) {
                    return std::unexpected(fenc::Error::Io);
                }
#else
                if (fseeko(fp, static_cast<off_t>(offset), SEEK_SET) != 0) {
                    return std::unexpected(fenc::Error::Io);
                }
#endif
                if (!dst.empty() && std::fread(dst.data(), 1U, dst.size(), fp) != dst.size()) {
                    return std::unexpected(fenc::Error::Format);
                }
                return {};
            };
            std::array<std::uint8_t, fenc::seekable::HeaderBytes> hdr{};
            if (auto st = read_at(f, 0U, hdr); !st.has_value()) {
                std::fclose(f);
                return print_err("seekable header", st.error());
            }
            auto info = fenc::seekable::SeekableContainer::inspect_header(hdr);
            if (!info.has_value()) {
                std::fclose(f);
                return print_err("seekable header", info.error());
            }
            std::vector<std::uint8_t> chunk_pt(info->chunk_size);
            const fenc::Engine engine{**crypto, alloc};
            const fenc::seekable::SeekableContainer sc{engine};
            const auto key_span = std::span<const std::uint8_t, fenc::limits::KeyBytes>{
                key_buf->data(), fenc::limits::KeyBytes};
            auto got = sc.decrypt_chunk_at(key_span, read_at, f, chunk_idx, chunk_pt);
            std::fclose(f);
            if (!got.has_value()) {
                return print_err("seekable decrypt-chunk", got.error());
            }
            if (auto st =
                    write_bytes_new(dst_path, std::span<const std::uint8_t>{chunk_pt.data(), *got});
                !st.has_value()) {
                return print_err("seekable write", st.error());
            }
            return 0;
        }
        if ((sub == "encrypt" || sub == "decrypt") && argc >= 7) {
            const std::string_view src_path{argv[3]};
            const std::string_view dst_path{argv[4]};
            std::string_view key_file;
            fenc::AeadId aead = fenc::AeadId::XChaCha20Poly1305;
            std::uint32_t chunk_size = fenc::limits::DefaultChunkSize;
            std::uint32_t threads = 1U;
            for (int i = 5; i < argc; ++i) {
                const std::string_view fl{argv[i]};
                if (fl == "--key-file" && i + 1 < argc) {
                    key_file = argv[++i];
                } else if (sub == "encrypt" && fl == "--aead" && i + 1 < argc) {
                    if (!parse_aead(argv[++i], aead)) {
                        return print_err("seekable --aead", fenc::Error::Usage);
                    }
                } else if (sub == "encrypt" && fl == "--chunk-size" && i + 1 < argc) {
                    if (!parse_u32(argv[++i], chunk_size)) {
                        return print_err("seekable --chunk-size", fenc::Error::Usage);
                    }
                } else if (fl == "--threads" && i + 1 < argc) {
                    if (!parse_u32(argv[++i], threads) || threads == 0U) {
                        return print_err("seekable --threads", fenc::Error::Usage);
                    }
                } else {
                    print_usage(stderr);
                    return 2;
                }
            }
            if (key_file.empty()) {
                return print_err("seekable --key-file", fenc::Error::Usage);
            }
            std::size_t key_len = 0U;
            auto key_buf = fenc::cli::read_key_file(key_file, fenc::limits::KeyBytes, **crypto,
                                                    alloc, key_len);
            if (!key_buf.has_value() || key_len != fenc::limits::KeyBytes) {
                return print_err("seekable key",
                                 key_buf.has_value() ? fenc::Error::Usage : key_buf.error());
            }
            std::error_code ec;
            const auto sz64 = std::filesystem::file_size(std::filesystem::path{src_path}, ec);
            if (ec || sz64 > std::numeric_limits<std::size_t>::max()) {
                return print_err("seekable input", fenc::Error::Io);
            }
            const auto sz = static_cast<std::size_t>(sz64);
            std::vector<std::uint8_t> in_buf(sz);
            if (sz > 0U) {
                struct SkReadCtx {
                    std::uint8_t* dst;
                    std::size_t expected;
                } sctx{in_buf.data(), sz};
                auto rd = fenc::io::FileEngine::with_reader(
                    src_path,
                    [](void* ctx, fenc::Reader& r) noexcept -> fenc::Status {
                        auto* c = static_cast<SkReadCtx*>(ctx);
                        std::size_t off = 0U;
                        while (off < c->expected) {
                            auto got =
                                r.read(std::span<std::uint8_t>{c->dst + off, c->expected - off});
                            if (!got.has_value())
                                return std::unexpected(got.error());
                            if (*got == 0U || *got > c->expected - off)
                                return std::unexpected(fenc::Error::Io);
                            off += *got;
                        }
                        return {};
                    },
                    &sctx);
                if (!rd.has_value()) {
                    return print_err("seekable read", rd.error());
                }
            }
            const fenc::Engine engine{**crypto, alloc};
            fenc::ExecutorPort exec{};
#if defined(FENC_CLI_HAS_ASYNC)
            fenc::async::ThreadPoolExecutor pool{};
            if (threads > 1U) {
                if (auto pst = pool.start(threads); !pst.has_value()) {
                    return print_err("seekable pool", pst.error());
                }
                exec = pool.port();
            }
#endif
            const fenc::seekable::SeekableContainer sc{engine, exec};
            const auto key_span = std::span<const std::uint8_t, fenc::limits::KeyBytes>{
                key_buf->data(), fenc::limits::KeyBytes};
            if (sub == "encrypt") {
                auto ct_sz = fenc::seekable::SeekableContainer::encrypted_size(sz, chunk_size);
                if (!ct_sz.has_value()) {
                    return print_err("seekable size", ct_sz.error());
                }
                std::vector<std::uint8_t> ct(*ct_sz);
                auto written = sc.encrypt_buffer(key_span, aead, chunk_size, in_buf, ct, threads);
                if (!written.has_value()) {
                    return print_err("seekable encrypt", written.error());
                }
                if (auto st = write_bytes_new(dst_path,
                                              std::span<const std::uint8_t>{ct.data(), *written});
                    !st.has_value()) {
                    return print_err("seekable write", st.error());
                }
                return 0;
            }
            auto info = fenc::seekable::SeekableContainer::inspect_header(in_buf);
            if (!info.has_value()) {
                return print_err("seekable decrypt", info.error());
            }
            if (info->total_plaintext_bytes > std::numeric_limits<std::size_t>::max()) {
                return print_err("seekable decrypt", fenc::Error::NoMem);
            }
            std::vector<std::uint8_t> pt(static_cast<std::size_t>(info->total_plaintext_bytes));
            auto written = sc.decrypt_buffer(key_span, in_buf, pt, threads);
            if (!written.has_value()) {
                return print_err("seekable decrypt", written.error());
            }
            if (auto st =
                    write_bytes_new(dst_path, std::span<const std::uint8_t>{pt.data(), *written});
                !st.has_value()) {
                return print_err("seekable write", st.error());
            }
            return 0;
        }
        print_usage(stderr);
        return 2;
#else
        (void)sub;
        return print_err("seekable", fenc::Error::Unsupported);
#endif
    }

    if (cmd == "ecc") {
        if (argc != 7 && !(argc == 9 && std::string_view{argv[7]} == "--workers")) {
            print_usage(stderr);
            return 2;
        }
        std::uint32_t ecc_workers = 0U;
        if (argc == 9 && !parse_u32(argv[8], ecc_workers)) {
            return print_err("ecc --workers", fenc::Error::Usage);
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
            if (ec || file_sz > std::numeric_limits<std::size_t>::max()) {
                return print_err("ecc input", fenc::Error::Io);
            }
            const std::uint64_t shard_sz64 = file_sz == 0U ? 1U : ((file_sz - 1U) / k) + 1U;
            if (shard_sz64 > std::numeric_limits<std::size_t>::max() / total) {
                return print_err("ecc size", fenc::Error::NoMem);
            }
            const std::size_t shard_sz = static_cast<std::size_t>(shard_sz64);
            std::vector<std::uint8_t> buf(total * shard_sz, 0U);
            struct ReadAllCtx {
                std::uint8_t* dst;
                std::size_t expected;
            } rctx{buf.data(), static_cast<std::size_t>(file_sz)};
            auto rd_st = fenc::io::FileEngine::with_reader(
                file_arg,
                [](void* ctx, fenc::Reader& r) noexcept -> fenc::Status {
                    auto* c = static_cast<ReadAllCtx*>(ctx);
                    std::size_t off = 0U;
                    while (off < c->expected) {
                        auto got = r.read(std::span<std::uint8_t>{c->dst + off, c->expected - off});
                        if (!got.has_value()) {
                            return std::unexpected(got.error());
                        }
                        if (*got == 0U || *got > c->expected - off) {
                            return std::unexpected(fenc::Error::Io);
                        }
                        off += *got;
                    }
                    return {};
                },
                &rctx);
            if (!rd_st.has_value()) {
                return print_err("ecc read", rd_st.error());
            }
            fenc::ExecutorPort ecc_exec{};
#if defined(FENC_CLI_HAS_ASYNC)
            fenc::async::ThreadPoolExecutor ecc_pool{};
            if (ecc_workers > 1U) {
                if (auto pst = ecc_pool.start(ecc_workers); !pst.has_value()) {
                    return print_err("ecc pool", pst.error());
                }
                ecc_exec = ecc_pool.port();
            }
#else
            (void)ecc_workers;
#endif
            const fenc::ecc::ReedSolomon rs{k, m, alloc, ecc_exec};
            if (auto st =
                    rs.encode(shard_sz, std::span<const std::uint8_t>{buf.data(), k * shard_sz},
                              std::span<std::uint8_t>{buf.data() + k * shard_sz, m * shard_sz});
                !st.has_value()) {
                return print_err("ecc encode", st.error());
            }
            for (std::size_t i = 0U; i < total; ++i) {
                std::string sp{prefix_arg};
                sp += "." + std::to_string(i);
                if (auto st = write_bytes_new(
                        sp, std::span<const std::uint8_t>{buf.data() + i * shard_sz, shard_sz});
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
                const auto sz64 = std::filesystem::file_size(p, ec);
                if (ec || sz64 == 0U || sz64 > std::numeric_limits<std::size_t>::max() / total) {
                    return print_err("ecc shard", fenc::Error::Io);
                }
                const auto sz = static_cast<std::size_t>(sz64);
                if (shard_sz == 0U) {
                    shard_sz = sz;
                    buf.assign(total * shard_sz, 0U);
                } else if (sz != shard_sz) {
                    return print_err("ecc shard size", fenc::Error::Format);
                }
                struct ShardReadCtx {
                    std::uint8_t* dst;
                    std::size_t expected;
                } srctx{buf.data() + i * shard_sz, shard_sz};
                auto rd_st = fenc::io::FileEngine::with_reader(
                    sp,
                    [](void* ctx, fenc::Reader& r) noexcept -> fenc::Status {
                        auto* c = static_cast<ShardReadCtx*>(ctx);
                        std::size_t off = 0U;
                        while (off < c->expected) {
                            auto got =
                                r.read(std::span<std::uint8_t>{c->dst + off, c->expected - off});
                            if (!got.has_value()) {
                                return std::unexpected(got.error());
                            }
                            if (*got == 0U || *got > c->expected - off) {
                                return std::unexpected(fenc::Error::Io);
                            }
                            off += *got;
                        }
                        return {};
                    },
                    &srctx);
                if (!rd_st.has_value()) {
                    return print_err("ecc read", rd_st.error());
                }
                present[i] = true;
            }
            if (shard_sz == 0U) {
                return print_err("ecc missing shards", fenc::Error::Format);
            }
            bool flags[fenc::ecc::MaxTotalShards]{};
            for (std::size_t i = 0U; i < total; ++i) {
                flags[i] = present[i];
            }
            fenc::ExecutorPort ecc_exec{};
#if defined(FENC_CLI_HAS_ASYNC)
            fenc::async::ThreadPoolExecutor ecc_pool{};
            if (ecc_workers > 1U) {
                if (auto pst = ecc_pool.start(ecc_workers); !pst.has_value()) {
                    return print_err("ecc pool", pst.error());
                }
                ecc_exec = ecc_pool.port();
            }
#else
            (void)ecc_workers;
#endif
            const fenc::ecc::ReedSolomon rs{k, m, alloc, ecc_exec};
            if (auto st = rs.reconstruct(shard_sz, buf, std::span<const bool>{flags, total});
                !st.has_value()) {
                return print_err("ecc reconstruct", st.error());
            }
            if (auto st = write_bytes_new(file_arg,
                                          std::span<const std::uint8_t>{buf.data(), k * shard_sz});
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
        const std::string_view dst_path =
            is_verify ? std::string_view{} : std::string_view{argv[3]};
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
            const std::string_view label = !flags.key_file.empty() ? "key-file" : "passphrase";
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
            opts.kdf =
                (secret->key_mode == fenc::KeyMode::Password) ? flags.kdf : fenc::KdfParams::none();
            opts.secret = secret->buf.span().first(secret->len);
            opts.keyfile = keyfile_span;
            const fenc::Engine engine{**crypto, alloc};
            const fenc::io::FileEngine files{engine, !flags.no_fsync};
            if (flags.compression_id == fenc::CompressionId::Zstd) {
#if defined(FENC_CLI_HAS_COMPRESS)
                struct ZEncCtx {
                    const fenc::Engine* engine;
                    const fenc::EncryptOptions* opts;
                    int workers;
                } zctx{&engine, &opts, static_cast<int>(flags.workers)};
                auto st = files.transform(
                    src_path, dst_path,
                    [](void* ctx, fenc::Reader& raw_in,
                       fenc::Writer& raw_out) noexcept -> fenc::Status {
                        auto* c = static_cast<ZEncCtx*>(ctx);
                        struct InnerCtx {
                            const ZEncCtx* outer;
                            fenc::Writer* out;
                        } ictx{c, &raw_out};
                        return fenc::compress::with_compressing_reader(
                            raw_in,
                            [](void* raw_in_ctx, fenc::Reader& z_in) noexcept -> fenc::Status {
                                auto* in = static_cast<InnerCtx*>(raw_in_ctx);
                                return in->outer->engine->encrypt_stream(*in->outer->opts, z_in,
                                                                         *in->out);
                            },
                            &ictx, fenc::compress::DefaultLevel, c->workers);
                    },
                    &zctx);
                if (!st.has_value()) {
                    return print_err("encrypt", st.error());
                }
                return 0;
#else
                return print_err("compress", fenc::Error::Unsupported);
#endif
            }
            auto st = flags.pipelined ? files.encrypt_pipelined(opts, src_path, dst_path)
                                      : files.encrypt(opts, src_path, dst_path);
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
        const fenc::io::FileEngine files{engine, !flags.no_fsync};

        if (is_verify) {
            auto st = files.verify(opts, src_path);
            if (!st.has_value()) {
                return print_err("verify", st.error());
            }
            if (flags.json) {
                std::puts("{\"ok\":true,\"verified\":true}");
            } else {
                std::puts("verify: ok");
            }
            return 0;
        }

        auto hdr = fenc::io::FileEngine::inspect(src_path);
        if (hdr.has_value() && hdr->compression_id == fenc::CompressionId::Zstd) {
#if defined(FENC_CLI_HAS_COMPRESS)
            struct ZDecCtx {
                const fenc::Engine* engine;
                const fenc::DecryptOptions* opts;
            } zdctx{&engine, &opts};
            auto st = files.transform(
                src_path, dst_path,
                [](void* ctx, fenc::Reader& raw_in,
                   fenc::Writer& raw_out) noexcept -> fenc::Status {
                    auto* c = static_cast<ZDecCtx*>(ctx);
                    struct InnerCtx {
                        const ZDecCtx* outer;
                        fenc::Reader* in;
                    } ictx{c, &raw_in};
                    return fenc::compress::with_decompressing_writer(
                        raw_out,
                        [](void* raw_in_ctx, fenc::Writer& z_out) noexcept -> fenc::Status {
                            auto* in = static_cast<InnerCtx*>(raw_in_ctx);
                            return in->outer->engine->decrypt_stream(*in->outer->opts, *in->in,
                                                                     z_out);
                        },
                        &ictx);
                },
                &zdctx);
            if (!st.has_value()) {
                return print_err("decrypt", st.error());
            }
            return 0;
#else
            return print_err("decompress", fenc::Error::Unsupported);
#endif
        }

        auto st = flags.pipelined ? files.decrypt_pipelined(opts, src_path, dst_path)
                                  : files.decrypt(opts, src_path, dst_path);
        if (!st.has_value()) {
            return print_err("decrypt", st.error());
        }
        return 0;
    }

    print_usage(stderr);
    return 2;
}
