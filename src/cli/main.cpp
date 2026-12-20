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
        "  fenc verify <archive> [--key-file <path>] [--max-mem-kib <n>]\n"
        "  fenc encrypt <input> <output> [--key-file <path>]\n"
        "  fenc decrypt <input> <output> [--key-file <path>] [--max-mem-kib <n>]\n"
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

int cmd_selftest(fenc::CryptoPort& crypto, fenc::AllocatorPort alloc) noexcept {
    std::array<std::uint8_t, fenc::limits::kKeyBytes> key{};
    if (auto st = crypto.random_bytes(key); !st.has_value()) {
        return print_err("selftest rng", st.error());
    }
    const std::array<std::uint8_t, 16> plain = {
        'f', 'e', 'n', 'c', '-', 's', 'e', 'l', 'f', 't', 'e', 's', 't', '-', 'o', 'k'
    };
    auto max_ct = fenc::Engine::max_encrypted_size(plain.size(), fenc::limits::kMinChunkSize);
    if (!max_ct.has_value()) {
        crypto.secure_zero(key);
        return print_err("selftest size", max_ct.error());
    }
    std::vector<std::uint8_t> ct(*max_ct);
    fenc::EncryptOptions eopts{};
    eopts.key_mode = fenc::KeyMode::RawKey256;
    eopts.chunk_size = fenc::limits::kMinChunkSize;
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
    auto info = fenc::io::inspect_file(path);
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
                    static_cast<int>(fenc::version::kString.size()), fenc::version::kString.data(),
                    static_cast<int>(fenc::version::kCommit.size()), fenc::version::kCommit.data());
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

    if (cmd == "verify") {
        if (argc < 3) {
            print_usage(stderr);
            return 2;
        }
        const std::string_view src_path{argv[2]};
        std::string_view key_file{};
        std::uint32_t max_mem_kib = 0U;

        for (int i = 3; i < argc; ++i) {
            const std::string_view flag{argv[i]};
            if (flag == "--key-file" && i + 1 < argc) {
                key_file = argv[++i];
            } else if (flag == "--max-mem-kib" && i + 1 < argc) {
                if (!parse_u32(argv[++i], max_mem_kib)) {
                    return print_err("invalid --max-mem-kib", fenc::Error::Usage);
                }
            } else {
                print_usage(stderr);
                return 2;
            }
        }

        std::size_t secret_len = 0;
        fenc::SecretBuffer secret_buf{};
        fenc::KeyMode key_mode = fenc::KeyMode::Password;

        if (!key_file.empty()) {
            auto kf = fenc::cli::read_key_file(
                key_file, fenc::limits::kKeyBytes, **crypto, alloc, secret_len
            );
            if (!kf.has_value()) {
                return print_err("key-file", kf.error());
            }
            if (secret_len != fenc::limits::kKeyBytes) {
                return print_err("key-file must be 32 bytes", fenc::Error::Usage);
            }
            secret_buf = std::move(*kf);
            key_mode = fenc::KeyMode::RawKey256;
        } else {
            auto pw = fenc::cli::read_password("Passphrase: ", **crypto, alloc, secret_len);
            if (!pw.has_value()) {
                return print_err("passphrase", pw.error());
            }
            secret_buf = std::move(*pw);
        }

        fenc::DecryptOptions opts{};
        opts.key_mode = key_mode;
        opts.max_mem_kib = max_mem_kib;
        opts.secret = secret_buf.span().first(secret_len);
        auto st = fenc::io::verify_file(**crypto, alloc, opts, src_path);
        if (!st.has_value()) {
            return print_err("verify", st.error());
        }
        std::puts("verify: ok");
        return 0;
    }

    if (cmd == "encrypt" || cmd == "decrypt") {
        if (argc < 4) {
            print_usage(stderr);
            return 2;
        }
        const std::string_view src_path{argv[2]};
        const std::string_view dst_path{argv[3]};
        std::string_view key_file{};
        std::uint32_t max_mem_kib = 0U;

        for (int i = 4; i < argc; ++i) {
            const std::string_view flag{argv[i]};
            if (flag == "--key-file" && i + 1 < argc) {
                key_file = argv[++i];
            } else if (cmd == "decrypt" && flag == "--max-mem-kib" && i + 1 < argc) {
                if (!parse_u32(argv[++i], max_mem_kib)) {
                    return print_err("invalid --max-mem-kib", fenc::Error::Usage);
                }
            } else {
                print_usage(stderr);
                return 2;
            }
        }

        std::size_t secret_len = 0;
        fenc::SecretBuffer secret_buf{};
        fenc::KeyMode key_mode = fenc::KeyMode::Password;

        if (!key_file.empty()) {
            auto kf = fenc::cli::read_key_file(
                key_file, fenc::limits::kKeyBytes, **crypto, alloc, secret_len
            );
            if (!kf.has_value()) {
                return print_err("key-file", kf.error());
            }
            if (secret_len != fenc::limits::kKeyBytes) {
                return print_err("key-file must be 32 bytes", fenc::Error::Usage);
            }
            secret_buf = std::move(*kf);
            key_mode = fenc::KeyMode::RawKey256;
        } else {
            auto pw = fenc::cli::read_password("Passphrase: ", **crypto, alloc, secret_len);
            if (!pw.has_value()) {
                return print_err("passphrase", pw.error());
            }
            if (cmd == "encrypt") {
                std::size_t confirm_len = 0;
                auto confirm =
                    fenc::cli::read_password("Confirm passphrase: ", **crypto, alloc, confirm_len);
                if (!confirm.has_value()) {
                    return print_err("confirm passphrase", confirm.error());
                }
                if (!(*crypto)->constant_time_equal(
                        pw->span().first(secret_len), confirm->span().first(confirm_len)
                    )) {
                    return print_err("passphrases do not match", fenc::Error::Usage);
                }
            }
            secret_buf = std::move(*pw);
        }

        if (cmd == "encrypt") {
            fenc::EncryptOptions opts{};
            opts.key_mode = key_mode;
            opts.secret = secret_buf.span().first(secret_len);
            auto st = fenc::io::encrypt_file(**crypto, alloc, opts, src_path, dst_path);
            if (!st.has_value()) {
                return print_err("encrypt", st.error());
            }
            return 0;
        } else {
            fenc::DecryptOptions opts{};
            opts.key_mode = key_mode;
            opts.max_mem_kib = max_mem_kib;
            opts.secret = secret_buf.span().first(secret_len);
            auto st = fenc::io::decrypt_file(**crypto, alloc, opts, src_path, dst_path);
            if (!st.has_value()) {
                return print_err("decrypt", st.error());
            }
            return 0;
        }
    }

    print_usage(stderr);
    return 2;
}
