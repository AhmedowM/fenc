#include <fenc.hpp>
#include <fenc/backend.hpp>
#include <fenc/envelope.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <vector>

namespace {

int g_failures = 0;

void check_impl(bool cond, int line, const char* expr) noexcept {
    if (!cond) {
        std::fprintf(stderr, "test_envelope failure at line %d: %s\n", line, expr);
        ++g_failures;
    }
}

#define check(cond) check_impl((cond), __LINE__, #cond)

class VecWriter final : public fenc::Writer {
  public:
    std::vector<std::uint8_t> data{};
    fenc::Status write(std::span<const std::uint8_t> src) noexcept override {
        data.insert(data.end(), src.begin(), src.end());
        return {};
    }
};

class VecReader final : public fenc::Reader {
  public:
    explicit VecReader(std::span<const std::uint8_t> src) noexcept : data_(src) {}
    fenc::Result<std::size_t> read(std::span<std::uint8_t> dst) noexcept override {
        const std::size_t rem = data_.size() - pos_;
        const std::size_t n = rem < dst.size() ? rem : dst.size();
        for (std::size_t i = 0; i < n; ++i) {
            dst[i] = data_[pos_ + i];
        }
        pos_ += n;
        return n;
    }

  private:
    std::span<const std::uint8_t> data_;
    std::size_t pos_ = 0U;
};

void test_multi_recipient_round_trip() noexcept {
    auto crypto = fenc::Backend::get_default();
    check(crypto.has_value());
    const auto alloc = fenc::Allocator::system();
    const fenc::Engine engine{**crypto, alloc};
    const fenc::envelope::Envelope envelope{engine};

    std::array<fenc::envelope::PublicKey, 3> pks{};
    std::array<fenc::envelope::SecretKey, 3> sks{};
    for (std::size_t i = 0; i < 3U; ++i) {
        check(engine.generate_xwing_keypair(pks[i], sks[i]).has_value());
    }
    fenc::envelope::PublicKey outsider_pk{};
    fenc::envelope::SecretKey outsider_sk{};
    check(engine.generate_xwing_keypair(outsider_pk, outsider_sk).has_value());

    std::vector<std::uint8_t> plain(70000U);
    for (std::size_t i = 0; i < plain.size(); ++i) {
        plain[i] = static_cast<std::uint8_t>((i * 41U + 11U) & 0xFFU);
    }

    VecReader in{plain};
    VecWriter env{};
    fenc::envelope::EncryptOptions eopts{};
    eopts.chunk_size = fenc::limits::MinChunkSize;
    check(envelope.encrypt(eopts, pks, in, env).has_value());

    // Every legitimate recipient must decrypt the exact payload.
    fenc::envelope::DecryptOptions dopts{};
    for (std::size_t i = 0; i < 3U; ++i) {
        VecReader r{env.data};
        VecWriter out{};
        auto st = envelope.decrypt(dopts, sks[i], r, out);
        check(st.has_value());
        check(out.data == plain);
    }

    // Outsider must fail Auth.
    {
        VecReader r{env.data};
        VecWriter out{};
        auto st = envelope.decrypt(dopts, outsider_sk, r, out);
        check(!st.has_value() && st.error() == fenc::Error::Auth);
    }

    // Tampered preamble count / magic must fail Format.
    {
        auto bad = env.data;
        check(!bad.empty());
        if (!bad.empty()) {
            bad[0] ^= 0xFFU;
        }
        VecReader r{bad};
        VecWriter out{};
        auto st = envelope.decrypt(dopts, sks[0], r, out);
        check(!st.has_value() && st.error() == fenc::Error::Format);
    }

    // Empty recipient list rejected.
    {
        VecReader empty_in{plain};
        VecWriter empty_out{};
        auto st = envelope.encrypt(eopts, {}, empty_in, empty_out);
        check(!st.has_value() && st.error() == fenc::Error::Usage);
    }

    // MaxRecipients + 1 rejected with Error::Usage.
    {
        std::vector<fenc::envelope::PublicKey> too_many(fenc::envelope::MaxRecipients + 1U);
        VecReader r_in{plain};
        VecWriter r_out{};
        auto st = envelope.encrypt(eopts, too_many, r_in, r_out);
        check(!st.has_value() && st.error() == fenc::Error::Usage);
    }

    // Exactly MaxRecipients succeeds; first and last recipient can decrypt.
    {
        std::vector<fenc::envelope::PublicKey> max_pks(fenc::envelope::MaxRecipients);
        fenc::envelope::SecretKey first_sk{};
        fenc::envelope::SecretKey last_sk{};
        for (std::size_t i = 0; i < fenc::envelope::MaxRecipients; ++i) {
            fenc::envelope::SecretKey tmp_sk{};
            check(engine.generate_xwing_keypair(max_pks[i], tmp_sk).has_value());
            if (i == 0U) {
                first_sk = tmp_sk.copy();
            }
            if (i + 1U == fenc::envelope::MaxRecipients) {
                last_sk = tmp_sk.copy();
            }
        }
        const std::vector<std::uint8_t> msg = {1, 2, 3, 4, 5, 6, 7};
        VecReader r_in{msg};
        VecWriter max_env{};
        std::size_t env_dispatches = 0U;
        fenc::envelope::EncryptOptions par_opts = eopts;
        par_opts.executor = fenc::ExecutorPort{
            .parallel_for =
                [](void* raw, std::size_t count,
                   void (*task)(void* task_ctx, std::size_t index) noexcept,
                   void* task_ctx) noexcept {
                    *static_cast<std::size_t*>(raw) += count;
                    for (std::size_t i = count; i > 0U; --i) {
                        task(task_ctx, i - 1U);
                    }
                },
            .ctx = &env_dispatches,
        };
        check(envelope.encrypt(par_opts, max_pks, r_in, max_env).has_value());
        check(env_dispatches == fenc::envelope::MaxRecipients);
        VecReader r_first{max_env.data};
        VecWriter out_first{};
        check(envelope.decrypt(dopts, first_sk, r_first, out_first).has_value());
        check(out_first.data == msg);

        VecReader r_last{max_env.data};
        VecWriter out_last{};
        check(envelope.decrypt(dopts, last_sk, r_last, out_last).has_value());
        check(out_last.data == msg);
    }

    // Truncated preamble fails Format.
    {
        std::vector<std::uint8_t> trunc = {'F', 'E', 'N', 'V', 1};
        VecReader r{trunc};
        VecWriter out{};
        auto st = envelope.decrypt(dopts, sks[0], r, out);
        check(!st.has_value() && st.error() == fenc::Error::Format);
    }

    // Optional AES-256-GCM bulk payload inside X-Wing envelope (succeeds when OpenSSL built).
    {
        fenc::envelope::EncryptOptions aes_opts = eopts;
        aes_opts.aead_id = fenc::AeadId::Aes256Gcm;
        VecReader r_in{plain};
        VecWriter aes_env{};
        auto enc_st = envelope.encrypt(
            aes_opts, std::span<const fenc::envelope::PublicKey>{pks.data(), 1U}, r_in, aes_env);
        if (enc_st.has_value()) {
            VecReader r_dec{aes_env.data};
            VecWriter out_aes{};
            check(envelope.decrypt(dopts, sks[0], r_dec, out_aes).has_value());
            check(out_aes.data == plain);
        } else {
            check(enc_st.error() == fenc::Error::Unsupported);
        }
    }
}

} // namespace

int main() {
    test_multi_recipient_round_trip();
    return g_failures == 0 ? 0 : 1;
}
