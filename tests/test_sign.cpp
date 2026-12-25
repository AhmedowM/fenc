#include <fenc/backend.hpp>
#include <fenc/mlkem.hpp>
#include <fenc/sign.hpp>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <vector>

namespace {

int g_failures = 0;

void check_impl(bool cond, int line, const char* expr) noexcept {
    if (!cond) {
        std::fprintf(stderr, "test_sign failure at line %d: %s\n", line, expr);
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

void test_mldsa65_detached_round_trip() noexcept {
    auto crypto = fenc::Backend::get_default();
    check(crypto.has_value());
    const auto alloc = fenc::Allocator::system();

    fenc::sign::PublicKey pk{};
    fenc::sign::SecretKey sk{};
    fenc::sign::PublicKey wrong_pk{};
    fenc::sign::SecretKey wrong_sk{};
    check(fenc::sign::generate_mldsa65_keypair(pk, sk).has_value());
    check(fenc::sign::generate_mldsa65_keypair(wrong_pk, wrong_sk).has_value());

    std::vector<std::uint8_t> payload(50000U);
    for (std::size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<std::uint8_t>((i * 73U + 19U) & 0xFFU);
    }

    VecReader r_in{payload};
    VecWriter sig_out{};
    check(fenc::sign::sign_stream(**crypto, alloc, sk, r_in, sig_out).has_value());
    check(sig_out.data.size() == fenc::sign::DetachedSigBytes);

    // Valid verify.
    {
        VecReader r_data{payload};
        VecReader r_sig{sig_out.data};
        check(fenc::sign::verify_stream(**crypto, alloc, pk, r_data, r_sig).has_value());
    }

    // Wrong public key fails Auth.
    {
        VecReader r_data{payload};
        VecReader r_sig{sig_out.data};
        auto st = fenc::sign::verify_stream(**crypto, alloc, wrong_pk, r_data, r_sig);
        check(!st.has_value() && st.error() == fenc::Error::Auth);
    }

    // Tampered payload fails Auth.
    {
        auto bad_data = payload;
        if (!bad_data.empty()) {
            bad_data[123] ^= 0x01U;
        }
        VecReader r_data{bad_data};
        VecReader r_sig{sig_out.data};
        auto st = fenc::sign::verify_stream(**crypto, alloc, pk, r_data, r_sig);
        check(!st.has_value() && st.error() == fenc::Error::Auth);
    }

    // Tampered signature byte fails Auth.
    {
        auto bad_sig = sig_out.data;
        if (bad_sig.size() > 10U) {
            bad_sig[10] ^= 0xFFU;
        }
        VecReader r_data{payload};
        VecReader r_sig{bad_sig};
        auto st = fenc::sign::verify_stream(**crypto, alloc, pk, r_data, r_sig);
        check(!st.has_value() && st.error() == fenc::Error::Auth);
    }

    // Bad magic fails Format.
    {
        auto bad_magic = sig_out.data;
        if (!bad_magic.empty()) {
            bad_magic[0] ^= 0xFFU;
        }
        VecReader r_data{payload};
        VecReader r_sig{bad_magic};
        auto st = fenc::sign::verify_stream(**crypto, alloc, pk, r_data, r_sig);
        check(!st.has_value() && st.error() == fenc::Error::Format);
    }
}

void test_mldsa65_embedded_round_trip() noexcept {
    auto crypto = fenc::Backend::get_default();
    check(crypto.has_value());
    const auto alloc = fenc::Allocator::system();

    fenc::sign::PublicKey pk{};
    fenc::sign::SecretKey sk{};
    fenc::sign::PublicKey wrong_pk{};
    fenc::sign::SecretKey wrong_sk{};
    check(fenc::sign::generate_mldsa65_keypair(pk, sk).has_value());
    check(fenc::sign::generate_mldsa65_keypair(wrong_pk, wrong_sk).has_value());

    std::vector<std::uint8_t> payload(33333U);
    for (std::size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<std::uint8_t>((i * 53U + 7U) & 0xFFU);
    }

    VecReader r_in{payload};
    VecWriter wrapped{};
    check(fenc::sign::wrap_signed_stream(
              **crypto, alloc, sk, payload.size(), r_in, wrapped
          )
              .has_value());
    check(wrapped.data.size() == fenc::sign::EmbeddedHeaderBytes + payload.size() +
                                     fenc::sign::MlDsa65SignatureBytes);

    // Valid unwrap.
    {
        VecReader r_s{wrapped.data};
        VecWriter out{};
        check(fenc::sign::verify_and_unwrap_signed_stream(**crypto, alloc, pk, r_s, out)
                  .has_value());
        check(out.data == payload);
    }

    // Wrong key fails Auth.
    {
        VecReader r_s{wrapped.data};
        VecWriter out{};
        auto st = fenc::sign::verify_and_unwrap_signed_stream(**crypto, alloc, wrong_pk, r_s, out);
        check(!st.has_value() && st.error() == fenc::Error::Auth);
    }

    // Tampered payload byte fails Auth.
    {
        auto bad = wrapped.data;
        if (bad.size() > 30U) {
            bad[30] ^= 0x01U;
        }
        VecReader r_s{bad};
        VecWriter out{};
        auto st = fenc::sign::verify_and_unwrap_signed_stream(**crypto, alloc, pk, r_s, out);
        check(!st.has_value() && st.error() == fenc::Error::Auth);
    }

    // Trailing byte fails Format.
    {
        auto bad = wrapped.data;
        bad.push_back(0xAAU);
        VecReader r_s{bad};
        VecWriter out{};
        auto st = fenc::sign::verify_and_unwrap_signed_stream(**crypto, alloc, pk, r_s, out);
        check(!st.has_value() && st.error() == fenc::Error::Format);
    }

    // Empty (0-byte) payload detached + embedded round-trip.
    {
        const std::span<const std::uint8_t> empty{};
        VecReader r_empty{empty};
        VecWriter dsig{};
        check(fenc::sign::sign_stream(**crypto, alloc, sk, r_empty, dsig).has_value());
        VecReader r_ev{empty};
        VecReader r_dsig{dsig.data};
        check(fenc::sign::verify_stream(**crypto, alloc, pk, r_ev, r_dsig).has_value());

        // Truncated detached .sig fails Format.
        auto trunc_sig = dsig.data;
        trunc_sig.pop_back();
        VecReader r_ev2{empty};
        VecReader r_ts{trunc_sig};
        auto st_t = fenc::sign::verify_stream(**crypto, alloc, pk, r_ev2, r_ts);
        check(!st_t.has_value() && st_t.error() == fenc::Error::Format);

        // Trailing byte on detached .sig fails Format.
        auto extra_sig = dsig.data;
        extra_sig.push_back(0x00U);
        VecReader r_ev3{empty};
        VecReader r_es{extra_sig};
        auto st_e = fenc::sign::verify_stream(**crypto, alloc, pk, r_ev3, r_es);
        check(!st_e.has_value() && st_e.error() == fenc::Error::Format);

        // Embedded empty payload.
        VecReader r_ew{empty};
        VecWriter ewrap{};
        check(fenc::sign::wrap_signed_stream(**crypto, alloc, sk, 0U, r_ew, ewrap).has_value());
        VecReader r_eu{ewrap.data};
        VecWriter eout{};
        check(fenc::sign::verify_and_unwrap_signed_stream(**crypto, alloc, pk, r_eu, eout)
                  .has_value());
        check(eout.data.empty());
    }

    // Truncated FSGE header fails Format.
    {
        std::vector<std::uint8_t> trunc_hdr = {'F', 'S', 'G', 'E', 1};
        VecReader r_th{trunc_hdr};
        VecWriter out{};
        auto st = fenc::sign::verify_and_unwrap_signed_stream(**crypto, alloc, pk, r_th, out);
        check(!st.has_value() && st.error() == fenc::Error::Format);
    }
}

void test_slhdsa128f_detached_round_trip() noexcept {
    auto crypto = fenc::Backend::get_default();
    check(crypto.has_value());
    const auto alloc = fenc::Allocator::system();

    fenc::sign::SlhDsaPublicKey pk{};
    fenc::sign::SlhDsaSecretKey sk{};
    fenc::sign::SlhDsaPublicKey wrong_pk{};
    fenc::sign::SlhDsaSecretKey wrong_sk{};
    check(fenc::sign::generate_slhdsa128f_keypair(pk, sk).has_value());
    check(fenc::sign::generate_slhdsa128f_keypair(wrong_pk, wrong_sk).has_value());

    const std::vector<std::uint8_t> payload = {'s', 'l', 'h', '-', 'd', 's', 'a', '-', 'p', 'q'};
    VecReader r_in{payload};
    VecWriter sig_out{};
    check(fenc::sign::sign_stream_slhdsa128f(**crypto, alloc, sk, r_in, sig_out).has_value());
    check(sig_out.data.size() == fenc::sign::SlhDsa128fDetachedSigBytes);

    {
        VecReader r_d{payload};
        VecReader r_s{sig_out.data};
        check(fenc::sign::verify_stream_slhdsa128f(**crypto, alloc, pk, r_d, r_s).has_value());
    }
    {
        VecReader r_d{payload};
        VecReader r_s{sig_out.data};
        auto st = fenc::sign::verify_stream_slhdsa128f(**crypto, alloc, wrong_pk, r_d, r_s);
        check(!st.has_value() && st.error() == fenc::Error::Auth);
    }
    {
        auto bad_sig = sig_out.data;
        bad_sig[10] ^= 0xFFU;
        VecReader r_d{payload};
        VecReader r_s{bad_sig};
        auto st = fenc::sign::verify_stream_slhdsa128f(**crypto, alloc, pk, r_d, r_s);
        check(!st.has_value() && st.error() == fenc::Error::Auth);
    }
    {
        auto bad_magic = sig_out.data;
        bad_magic[0] ^= 0xFFU;
        VecReader r_d{payload};
        VecReader r_s{bad_magic};
        auto st = fenc::sign::verify_stream_slhdsa128f(**crypto, alloc, pk, r_d, r_s);
        check(!st.has_value() && st.error() == fenc::Error::Format);
    }
}

void test_mlkem1024_round_trip() noexcept {
    fenc::mlkem::PublicKey pk{};
    fenc::mlkem::SecretKey sk{};
    fenc::mlkem::PublicKey wrong_pk{};
    fenc::mlkem::SecretKey wrong_sk{};
    check(fenc::mlkem::generate_keypair(pk, sk).has_value());
    check(fenc::mlkem::generate_keypair(wrong_pk, wrong_sk).has_value());

    fenc::mlkem::Ciphertext ct{};
    fenc::mlkem::SharedSecret ss_enc{};
    fenc::mlkem::SharedSecret ss_dec{};
    check(fenc::mlkem::encapsulate(pk, ct, ss_enc).has_value());
    check(fenc::mlkem::decapsulate(sk, ct, ss_dec).has_value());
    check(ss_enc == ss_dec);

    // Wrong key yields a different shared secret (implicit rejection per FIPS 203).
    fenc::mlkem::SharedSecret ss_wrong{};
    check(fenc::mlkem::decapsulate(wrong_sk, ct, ss_wrong).has_value());
    check(ss_wrong != ss_enc);

    // Tampered ciphertext yields a different shared secret.
    auto bad_ct = ct;
    bad_ct[7] ^= 0x01U;
    fenc::mlkem::SharedSecret ss_bad{};
    check(fenc::mlkem::decapsulate(sk, bad_ct, ss_bad).has_value());
    check(ss_bad != ss_enc);
}

} // namespace

int main() {
    test_mldsa65_detached_round_trip();
    test_mldsa65_embedded_round_trip();
    test_slhdsa128f_detached_round_trip();
    test_mlkem1024_round_trip();
    return g_failures == 0 ? 0 : 1;
}
