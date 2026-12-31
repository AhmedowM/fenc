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

void test_algorithm_round_trip(fenc::SignatureId alg) noexcept {
    auto engine = fenc::Engine::make_default({.backend = fenc::BackendKind::Default});
    check(engine.has_value());
    const auto alloc = engine->allocator();
    const fenc::sign::Signer signer{alg, *engine};

    const std::size_t pk_sz = fenc::sign::public_key_bytes(alg);
    const std::size_t sk_sz = fenc::sign::secret_key_bytes(alg);
    const std::size_t sig_sz = fenc::sign::signature_bytes(alg);
    const std::size_t det_sz = fenc::sign::detached_sig_bytes(alg);
    check(pk_sz > 0U && sk_sz > 0U && sig_sz > 0U &&
          det_sz == fenc::sign::DetachedHeaderBytes + sig_sz);

    std::vector<std::uint8_t> pk(pk_sz);
    auto sk = fenc::SecretBuffer::create(sk_sz, alloc);
    std::vector<std::uint8_t> wrong_pk(pk_sz);
    auto wrong_sk = fenc::SecretBuffer::create(sk_sz, alloc);
    check(sk.has_value() && wrong_sk.has_value());
    check(signer.generate_keypair(pk, sk->span()).has_value());
    check(signer.generate_keypair(wrong_pk, wrong_sk->span()).has_value());

    std::vector<std::uint8_t> payload(33333U);
    for (std::size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<std::uint8_t>((i * 73U + 19U) & 0xFFU);
    }

    // Detached sign & verify.
    VecReader r_in{payload};
    VecWriter sig_out{};
    check(signer.sign(sk->span(), r_in, sig_out).has_value());
    check(sig_out.data.size() == det_sz);

    {
        VecReader r_data{payload};
        VecReader r_sig{sig_out.data};
        check(signer.verify(pk, r_data, r_sig).has_value());
    }
    {
        VecReader r_data{payload};
        VecReader r_sig{sig_out.data};
        auto st = signer.verify(wrong_pk, r_data, r_sig);
        check(!st.has_value() && st.error() == fenc::Error::Auth);
    }
    {
        auto bad_data = payload;
        bad_data[123] ^= 0x01U;
        VecReader r_data{bad_data};
        VecReader r_sig{sig_out.data};
        auto st = signer.verify(pk, r_data, r_sig);
        check(!st.has_value() && st.error() == fenc::Error::Auth);
    }
    {
        auto bad_sig = sig_out.data;
        bad_sig[10] ^= 0xFFU;
        VecReader r_data{payload};
        VecReader r_sig{bad_sig};
        auto st = signer.verify(pk, r_data, r_sig);
        check(!st.has_value() && st.error() == fenc::Error::Auth);
    }
    {
        auto bad_magic = sig_out.data;
        bad_magic[0] ^= 0xFFU;
        VecReader r_data{payload};
        VecReader r_sig{bad_magic};
        auto st = signer.verify(pk, r_data, r_sig);
        check(!st.has_value() && st.error() == fenc::Error::Format);
    }

    // Embedded "FSIG" (mode=1) wrap & verify (pinned algorithm).
    VecReader r_w{payload};
    VecWriter wrapped{};
    check(signer.wrap(sk->span(), payload.size(), r_w, wrapped).has_value());
    check(wrapped.data.size() == fenc::sign::EmbeddedHeaderBytes + payload.size() + sig_sz);

    {
        VecReader r_s{wrapped.data};
        VecWriter out{};
        check(signer.unwrap(pk, r_s, out).has_value());
        check(out.data == payload);
    }
    {
        VecReader r_s{wrapped.data};
        VecWriter out{};
        auto st = signer.unwrap(wrong_pk, r_s, out);
        check(!st.has_value() && st.error() == fenc::Error::Auth);
    }
    {
        auto bad = wrapped.data;
        bad.push_back(0xAAU);
        VecReader r_s{bad};
        VecWriter out{};
        auto st = signer.unwrap(pk, r_s, out);
        check(!st.has_value() && st.error() == fenc::Error::Format);
    }

    // Algorithm-confusion check: pinning the wrong SignatureId must fail Unsupported.
    const fenc::SignatureId other = (alg == fenc::SignatureId::MlDsa65)
                                        ? fenc::SignatureId::SlhDsaSha2_128f
                                        : fenc::SignatureId::MlDsa65;
    {
        const fenc::sign::Signer other_signer{other, *engine};
        std::vector<std::uint8_t> other_pk(fenc::sign::public_key_bytes(other));
        VecReader r_s{wrapped.data};
        VecWriter out{};
        auto st = other_signer.unwrap(other_pk, r_s, out);
        check(!st.has_value() && st.error() == fenc::Error::Unsupported);
    }

    // Mode-confusion check: detached passed to unwrap and embedded passed to verify must fail
    // Format.
    {
        VecReader r_s{sig_out.data};
        VecWriter out{};
        auto st = signer.unwrap(pk, r_s, out);
        check(!st.has_value() && st.error() == fenc::Error::Format);
    }
    {
        VecReader r_data{payload};
        VecReader r_s{wrapped.data};
        auto st = signer.verify(pk, r_data, r_s);
        check(!st.has_value() && st.error() == fenc::Error::Format);
    }

    // Empty (0-byte) payload detached + embedded.
    {
        const std::span<const std::uint8_t> empty{};
        VecReader r_empty{empty};
        VecWriter dsig{};
        check(signer.sign(sk->span(), r_empty, dsig).has_value());
        auto trunc = dsig.data;
        trunc.pop_back();
        VecReader r_ev{empty};
        VecReader r_ts{trunc};
        auto st_t = signer.verify(pk, r_ev, r_ts);
        check(!st_t.has_value() && st_t.error() == fenc::Error::Format);
    }
}

void test_secret_array_and_mlkem1024() noexcept {
    fenc::mlkem::PublicKey pk{};
    fenc::mlkem::SecretKey sk{};
    fenc::mlkem::PublicKey wrong_pk{};
    fenc::mlkem::SecretKey wrong_sk{};
    check(fenc::mlkem::generate_keypair(pk, sk).has_value());
    check(fenc::mlkem::generate_keypair(wrong_pk, wrong_sk).has_value());

    // Explicit copy() and move semantics on SecretArray.
    auto sk_copy = sk.copy();
    check(sk_copy == sk);
    auto sk_moved = std::move(sk_copy);
    check(sk_moved == sk);

    fenc::mlkem::Ciphertext ct{};
    fenc::mlkem::SharedSecret ss_enc{};
    fenc::mlkem::SharedSecret ss_dec{};
    check(fenc::mlkem::encapsulate(pk, ct, ss_enc).has_value());
    check(fenc::mlkem::decapsulate(sk_moved, ct, ss_dec).has_value());
    check(ss_enc == ss_dec);

    fenc::mlkem::SharedSecret ss_wrong{};
    check(fenc::mlkem::decapsulate(wrong_sk, ct, ss_wrong).has_value());
    check(ss_wrong != ss_enc);

    auto bad_ct = ct;
    bad_ct[7] ^= 0x01U;
    fenc::mlkem::SharedSecret ss_bad{};
    check(fenc::mlkem::decapsulate(sk, bad_ct, ss_bad).has_value());
    check(ss_bad != ss_enc);
}

void test_mlkem_kem_id(fenc::mlkem::KemId id) noexcept {
    const auto alloc = fenc::Allocator::system();
    std::vector<std::uint8_t> pk(fenc::mlkem::public_key_bytes(id));
    auto sk = fenc::SecretBuffer::create(fenc::mlkem::secret_key_bytes(id), alloc);
    std::vector<std::uint8_t> wrong_pk(fenc::mlkem::public_key_bytes(id));
    auto wrong_sk = fenc::SecretBuffer::create(fenc::mlkem::secret_key_bytes(id), alloc);
    check(sk.has_value() && wrong_sk.has_value());
    if (!sk.has_value() || !wrong_sk.has_value()) {
        return;
    }
    check(fenc::mlkem::generate_keypair(id, pk, sk->span()).has_value());
    check(fenc::mlkem::generate_keypair(id, wrong_pk, wrong_sk->span()).has_value());

    std::vector<std::uint8_t> ct(fenc::mlkem::ciphertext_bytes(id));
    fenc::mlkem::SharedSecret ss_enc{};
    fenc::mlkem::SharedSecret ss_dec{};
    check(fenc::mlkem::encapsulate(id, pk, ct, ss_enc).has_value());
    check(fenc::mlkem::decapsulate(id, sk->span(), ct, ss_dec).has_value());
    check(ss_enc == ss_dec);

    fenc::mlkem::SharedSecret ss_wrong{};
    check(fenc::mlkem::decapsulate(id, wrong_sk->span(), ct, ss_wrong).has_value());
    check(ss_wrong != ss_enc);

    auto bad_ct = ct;
    if (!bad_ct.empty()) {
        bad_ct[0] ^= 0x01U;
    }
    fenc::mlkem::SharedSecret ss_bad{};
    check(fenc::mlkem::decapsulate(id, sk->span(), bad_ct, ss_bad).has_value());
    check(ss_bad != ss_enc);
}

void test_verify_embedded() noexcept {
    auto engine = fenc::Engine::make_default({.backend = fenc::BackendKind::Default});
    check(engine.has_value());
    if (!engine.has_value()) {
        return;
    }
    const fenc::sign::Signer signer{fenc::SignatureId::MlDsa44, *engine};
    std::vector<std::uint8_t> pk(fenc::sign::public_key_bytes(fenc::SignatureId::MlDsa44));
    auto sk = fenc::SecretBuffer::create(fenc::sign::secret_key_bytes(fenc::SignatureId::MlDsa44),
                                         engine->allocator());
    check(sk.has_value());
    check(signer.generate_keypair(pk, sk->span()).has_value());

    const std::vector<std::uint8_t> payload = {'h', 'e', 'l', 'l', 'o', '-', 'v', 'e', 'r'};
    VecReader pr{payload};
    VecWriter wrapped{};
    check(signer.wrap(sk->span(), payload.size(), pr, wrapped).has_value());

    VecReader wr{wrapped.data};
    check(signer.verify_embedded(pk, wr).has_value());

    auto bad = wrapped.data;
    bad[fenc::sign::EmbeddedHeaderBytes] ^= 0x01U;
    VecReader br{bad};
    auto bst = signer.verify_embedded(pk, br);
    check(!bst.has_value() && bst.error() == fenc::Error::Auth);

    auto ext = wrapped.data;
    ext.push_back(0x00U);
    VecReader er{ext};
    auto est = signer.verify_embedded(pk, er);
    check(!est.has_value() && est.error() == fenc::Error::Format);
}

} // namespace

int main() {
    test_algorithm_round_trip(fenc::SignatureId::MlDsa44);
    test_algorithm_round_trip(fenc::SignatureId::MlDsa65);
    test_algorithm_round_trip(fenc::SignatureId::MlDsa87);
    test_algorithm_round_trip(fenc::SignatureId::SlhDsaSha2_128f);
    test_algorithm_round_trip(fenc::SignatureId::SlhDsaSha2_128s);
    test_verify_embedded();
    test_secret_array_and_mlkem1024();
    test_mlkem_kem_id(fenc::mlkem::KemId::MlKem512);
    test_mlkem_kem_id(fenc::mlkem::KemId::MlKem768);
    test_mlkem_kem_id(fenc::mlkem::KemId::MlKem1024);
    return g_failures == 0 ? 0 : 1;
}
