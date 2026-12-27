#include <fenc/armor.hpp>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

int g_failures = 0;

void check(bool cond, const char* msg) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", msg);
        ++g_failures;
    }
}

void check_b64_kat(std::string_view raw, std::string_view expected, const char* name) {
    const std::span<const std::uint8_t> in{
        reinterpret_cast<const std::uint8_t*>(raw.data()), raw.size()
    };
    const std::size_t enc_len = fenc::armor::base64_encoded_size(in.size());
    std::string enc(enc_len, '\0');
    auto r = fenc::armor::encode_base64(in, enc);
    check(r.has_value() && *r == expected.size() && enc == expected, name);

    std::vector<std::uint8_t> dec(fenc::armor::base64_max_decoded_size(expected.size()), 0U);
    auto d = fenc::armor::decode_base64(expected, dec);
    check(d.has_value() && *d == raw.size(), "decode_base64 KAT len");
    if (d.has_value() && !raw.empty()) {
        check(std::memcmp(dec.data(), raw.data(), raw.size()) == 0, "decode_base64 KAT bytes");
    }
}

void test_base64() {
    // RFC 4648 section 10 test vectors
    check_b64_kat("", "", "RFC4648 empty");
    check_b64_kat("f", "Zg==", "RFC4648 f");
    check_b64_kat("fo", "Zm8=", "RFC4648 fo");
    check_b64_kat("foo", "Zm9v", "RFC4648 foo");
    check_b64_kat("foob", "Zm9vYg==", "RFC4648 foob");
    check_b64_kat("fooba", "Zm9vYmE=", "RFC4648 fooba");
    check_b64_kat("foobar", "Zm9vYmFy", "RFC4648 foobar");

    std::array<std::uint8_t, 16> out{};
    // Non-multiple-of-4 rejected
    check(!fenc::armor::decode_base64("abc", out).has_value(), "non-multiple-of-4 rejected");
    // Invalid char rejected
    check(!fenc::armor::decode_base64("Zm9*", out).has_value(), "invalid char rejected");
    // Whitespace rejected in raw decode_base64
    check(!fenc::armor::decode_base64("Zm 9", out).has_value(), "whitespace rejected");
    // Non-canonical trailing bits rejected ("Zh==" has low 4 bits of 'h' == 1)
    check(!fenc::armor::decode_base64("Zh==", out).has_value(), "non-canonical == rejected");
    // Non-canonical trailing bits rejected ("Zm9=" has low 2 bits of '9' == 1)
    check(!fenc::armor::decode_base64("Zm9=", out).has_value(), "non-canonical = rejected");
    // Misplaced padding rejected
    check(!fenc::armor::decode_base64("====", out).has_value(), "all padding rejected");
    check(!fenc::armor::decode_base64("Z===", out).has_value(), "triple padding rejected");
    check(!fenc::armor::decode_base64("Zg=a", out).has_value(), "mid padding rejected");
    // Short output buffer rejected
    std::array<std::uint8_t, 2> tiny{};
    auto small = fenc::armor::decode_base64("Zm9v", tiny);
    check(!small.has_value() && small.error() == fenc::Error::NoMem, "tiny dst rejected");
}

void test_armor() {
    std::vector<std::uint8_t> raw(1216U, 0U); // X-Wing public key size
    for (std::size_t i = 0U; i < raw.size(); ++i) {
        raw[i] = static_cast<std::uint8_t>((i * 73U + 19U) & 0xFFU);
    }

    const std::string_view label = "FENC X-WING PUBLIC KEY";
    auto sz = fenc::armor::armor_encoded_size(label, raw.size());
    check(sz.has_value(), "armor_encoded_size");

    std::string armored(*sz, '\0');
    auto enc = fenc::armor::encode_armor(label, raw, armored);
    check(enc.has_value() && *enc == *sz, "encode_armor exact size");
    check(armored.starts_with("-----BEGIN FENC X-WING PUBLIC KEY-----\n"), "armor header");
    check(armored.ends_with("-----END FENC X-WING PUBLIC KEY-----\n"), "armor footer");

    std::vector<std::uint8_t> dec(raw.size(), 0U);
    auto d = fenc::armor::decode_armor(label, armored, dec);
    check(d.has_value() && *d == raw.size() && dec == raw, "decode_armor round-trip");

    // Empty payload armor
    auto esz = fenc::armor::armor_encoded_size("EMPTY", 0U);
    check(esz.has_value(), "empty armor size");
    std::string earm(*esz, '\0');
    check(fenc::armor::encode_armor("EMPTY", {}, earm).has_value(), "encode empty armor");
    auto edec = fenc::armor::decode_armor("EMPTY", earm, {});
    check(edec.has_value() && *edec == 0U, "decode empty armor");

    // Wrong label rejected
    check(!fenc::armor::decode_armor("WRONG LABEL", armored, dec).has_value(),
          "mismatched label rejected");
    // Trailing garbage rejected
    check(!fenc::armor::decode_armor(label, armored + "EXTRA", dec).has_value(),
          "trailing garbage rejected");
    // Invalid label rejected
    check(!fenc::armor::armor_encoded_size("lowercase", 10U).has_value(),
          "lowercase label rejected");
    // Missing newline before END boundary rejected
    check(!fenc::armor::decode_armor("X", "-----BEGIN X-----\nZm9v-----END X-----\n", dec)
               .has_value(),
          "missing newline before END rejected");
    // Extra non-newline chars after padded quantum rejected
    check(!fenc::armor::decode_armor("X", "-----BEGIN X-----\nZg==\nZm9v\n-----END X-----\n", dec)
               .has_value(),
          "extra chars after padded quantum rejected");
}

} // namespace

int main() {
    test_base64();
    test_armor();
    if (g_failures > 0) {
        std::fprintf(stderr, "test_armor: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_armor: OK\n");
    return 0;
}
