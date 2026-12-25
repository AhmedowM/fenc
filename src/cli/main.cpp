#include "prompt.hpp"

#include <fenc/backend.hpp>
#include <fenc/fenc.hpp>
#include <fenc/io.hpp>

#include <array>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <string_view>
#include <vector>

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
        "                                [--kdf-mem-kib <n>] [--kdf-iterations <n>]\n"
        "                                [--kdf-parallelism <n>]\n"
        "  fenc decrypt <input> <output> [--key-file <path>] [--mfa] [--max-mem-kib <n>]\n"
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
    fenc::KdfParams kdf{};
};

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
    std::printf("version:        %u\n", static_cast<unsigned>(info->version));
    std::printf("payload_mode:   %u\n", static_cast<unsigned>(info->payload_mode));
    std::printf("key_mode:       %u\n", static_cast<unsigned>(info->key_mode));
    std::printf("aead_id:        %u\n", static_cast<unsigned>(info->aead_id));
    std::printf("compression_id: %u\n", static_cast<unsigned>(info->compression_id));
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
            opts.chunk_size = flags.chunk_size;
            opts.kdf = (secret->key_mode == fenc::KeyMode::Password)
                           ? flags.kdf
                           : fenc::KdfParams::none();
            opts.secret = secret->buf.span().first(secret->len);
            opts.keyfile = keyfile_span;
            const fenc::Engine engine{**crypto, alloc};
            const fenc::io::FileEngine files{engine};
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

        auto st = files.decrypt(opts, src_path, dst_path);
        if (!st.has_value()) {
            return print_err("decrypt", st.error());
        }
        return 0;
    }

    print_usage(stderr);
    return 2;
}
