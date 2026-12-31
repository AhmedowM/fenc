#include <fenc/backend.hpp>
#include <fenc/buffer.hpp>
#include <fenc/seekable.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

namespace {

int g_failures = 0;

void check_impl(bool cond, int line, const char* expr) noexcept {
    if (!cond) {
        std::fprintf(stderr, "test_seekable failure at line %d: %s\n", line, expr);
        ++g_failures;
    }
}

#define check(cond) check_impl((cond), __LINE__, #cond)

void test_aead(const fenc::Engine& engine, fenc::AeadId aead) noexcept {
    const fenc::seekable::SeekableContainer sc{engine};
    std::array<std::uint8_t, fenc::limits::KeyBytes> key{};
    check(engine.crypto().random_bytes(key).has_value());

    constexpr std::uint32_t Chunk = fenc::limits::MinChunkSize;
    const std::vector<std::size_t> sizes = {0U, 17U, Chunk, Chunk * 3U + 1234U};

    for (const std::size_t sz : sizes) {
        std::vector<std::uint8_t> plain(sz);
        for (std::size_t i = 0; i < sz; ++i) {
            plain[i] = static_cast<std::uint8_t>((i * 41U + 7U) & 0xFFU);
        }
        auto ct_sz = fenc::seekable::SeekableContainer::encrypted_size(sz, Chunk);
        check(ct_sz.has_value());
        std::vector<std::uint8_t> ct(*ct_sz);
        auto enc_len = sc.encrypt_buffer(key, aead, Chunk, plain, ct, 4U);
        if (!enc_len.has_value()) {
            // Allow Unsupported when OpenSSL AES-256-GCM isn't compiled in.
            check(aead == fenc::AeadId::Aes256Gcm && enc_len.error() == fenc::Error::Unsupported);
            return;
        }
        check(*enc_len == *ct_sz);

        std::vector<std::uint8_t> pt(sz);
        auto dec_len = sc.decrypt_buffer(key, ct, pt, 4U);
        check(dec_len.has_value() && *dec_len == sz && pt == plain);

        // Random-access decrypt of every chunk in reverse order.
        const std::uint64_t n = fenc::seekable::SeekableContainer::chunk_count(sz, Chunk);
        for (std::uint64_t idx = n; idx > 0U; --idx) {
            const std::uint64_t cidx = idx - 1U;
            const std::size_t off = static_cast<std::size_t>(cidx) * Chunk;
            const std::size_t len = (sz - off) < Chunk ? (sz - off) : Chunk;
            std::vector<std::uint8_t> one(len);
            auto one_len = sc.decrypt_chunk(key, ct, cidx, one);
            check(one_len.has_value() && *one_len == len);
            check(std::memcmp(one.data(), plain.data() + off, len) == 0);
        }

        // Chunk-swap attack must fail Auth on multi-chunk container.
        if (n >= 2U) {
            auto swapped = ct;
            const std::size_t slot_sz = Chunk + fenc::seekable::ChunkOverheadBytes;
            const std::size_t off0 = fenc::seekable::SeekableContainer::chunk_offset(0U, Chunk);
            const std::size_t off1 = fenc::seekable::SeekableContainer::chunk_offset(1U, Chunk);
            for (std::size_t i = 0; i < slot_sz; ++i) {
                std::swap(swapped[off0 + i], swapped[off1 + i]);
            }
            std::vector<std::uint8_t> bad_pt(sz);
            auto sw_st = sc.decrypt_buffer(key, swapped, bad_pt, 2U);
            check(!sw_st.has_value() && sw_st.error() == fenc::Error::Auth);
        }

        // Wrong key & trailing byte rejection (including 0-byte containers).
        auto wrong_key = key;
        wrong_key[0] ^= 0xFFU;
        {
            std::vector<std::uint8_t> bad_pt(sz);
            auto wk_st = sc.decrypt_buffer(wrong_key, ct, bad_pt, 1U);
            check(!wk_st.has_value() && wk_st.error() == fenc::Error::Auth);
        }
        // Forged bare 64-byte empty header without authenticated chunk must be rejected.
        if (sz == 0U) {
            std::vector<std::uint8_t> bare_hdr(
                ct.begin(), ct.begin() + static_cast<std::ptrdiff_t>(fenc::seekable::HeaderBytes));
            std::vector<std::uint8_t> bad_pt{};
            auto bare_st = sc.decrypt_buffer(wrong_key, bare_hdr, bad_pt, 1U);
            check(!bare_st.has_value() && bare_st.error() == fenc::Error::Format);
        }
        // Multi-chunk tamper on chunk 1 must wipe already-decrypted chunk 0 in out_plain.
        if (n >= 2U) {
            auto bad_ct = ct;
            const std::size_t off1 = fenc::seekable::SeekableContainer::chunk_offset(1U, Chunk);
            const std::size_t tamper_pos = off1 + fenc::seekable::ChunkOverheadBytes;
            check(tamper_pos < bad_ct.size());
            if (tamper_pos < bad_ct.size()) {
                bad_ct[tamper_pos] ^= 0x5AU;
            }
            std::vector<std::uint8_t> bad_pt(sz, 0xCCU);
            auto t_st = sc.decrypt_buffer(key, bad_ct, bad_pt, 2U);
            check(!t_st.has_value() && t_st.error() == fenc::Error::Auth);
            bool all_wiped = true;
            for (const auto b : bad_pt) {
                if (b != 0U) {
                    all_wiped = false;
                    break;
                }
            }
            check(all_wiped);

            // ExecutorPort dispatch produces identical decrypt output without spawning threads.
            std::size_t dispatched = 0U;
            const fenc::ExecutorPort exec{
                .parallel_for =
                    [](void* raw, std::size_t count,
                       void (*task)(void* task_ctx, std::size_t index) noexcept,
                       void* task_ctx) noexcept {
                        *static_cast<std::size_t*>(raw) += count;
                        for (std::size_t i = 0U; i < count; ++i) {
                            task(task_ctx, i);
                        }
                    },
                .ctx = &dispatched,
            };
            const fenc::seekable::SeekableContainer sc_exec{engine, exec};
            std::vector<std::uint8_t> ct_exec(*ct_sz);
            auto enc_ex = sc_exec.encrypt_buffer(key, aead, Chunk, plain, ct_exec, 0U);
            check(enc_ex.has_value() && *enc_ex == *ct_sz);
            std::vector<std::uint8_t> pt_exec(sz);
            auto dec_ex = sc_exec.decrypt_buffer(key, ct_exec, pt_exec, 0U);
            check(dec_ex.has_value() && *dec_ex == sz && pt_exec == plain);
            check(dispatched == 2U * static_cast<std::size_t>(n));
        }
        std::vector<std::uint8_t> ext(ct.size() + 1U);
        if (!ct.empty()) {
            std::memcpy(ext.data(), ct.data(), ct.size());
        }
        ext.back() = 0x00U;
        std::vector<std::uint8_t> ext_pt(sz);
        auto ext_st = sc.decrypt_buffer(key, ext, ext_pt, 1U);
        check(!ext_st.has_value() && ext_st.error() == fenc::Error::Format);

        // Streaming encrypt_stream / decrypt_stream + O(1) decrypt_chunk_at interop
        struct VecWriter final : fenc::Writer {
            std::vector<std::uint8_t> buf;
            fenc::Status write(std::span<const std::uint8_t> s) noexcept override {
                buf.insert(buf.end(), s.begin(), s.end());
                return {};
            }
        };
        fenc::SpanReader sr_in{plain};
        VecWriter vw_ct{};
        check(sc.encrypt_stream(key, aead, Chunk, sz, sr_in, vw_ct).has_value());
        check(vw_ct.buf.size() == *ct_sz);

        fenc::SpanReader sr_ct{vw_ct.buf};
        VecWriter vw_pt{};
        check(sc.decrypt_stream(key, sr_ct, vw_pt).has_value());
        check(vw_pt.buf == plain);

        auto read_at_fn = [](void* raw, std::uint64_t offset,
                             std::span<std::uint8_t> dst) noexcept -> fenc::Status {
            const auto* v = static_cast<const std::vector<std::uint8_t>*>(raw);
            if (offset > v->size() || dst.size() > v->size() - static_cast<std::size_t>(offset)) {
                return std::unexpected(fenc::Error::Format);
            }
            if (!dst.empty()) {
                std::memcpy(dst.data(), v->data() + static_cast<std::size_t>(offset), dst.size());
            }
            return {};
        };
        const std::uint64_t last_idx = n - 1U;
        const std::size_t last_len =
            sz == 0U ? 0U : (sz - static_cast<std::size_t>(last_idx) * Chunk);
        std::vector<std::uint8_t> last_out(last_len);
        auto cat = sc.decrypt_chunk_at(key, read_at_fn, &vw_ct.buf, last_idx, last_out);
        check(cat.has_value() && *cat == last_len);
        if (last_len > 0U) {
            check(std::equal(last_out.begin(), last_out.end(),
                             plain.begin() + static_cast<std::ptrdiff_t>(last_idx * Chunk)));
        }
    }
}

} // namespace

int main() {
    auto engine = fenc::Engine::make_default();
    check(engine.has_value());
    if (!engine.has_value()) {
        return 1;
    }
    test_aead(*engine, fenc::AeadId::XChaCha20Poly1305);
    test_aead(*engine, fenc::AeadId::Aes256Gcm);
    return g_failures == 0 ? 0 : 1;
}
