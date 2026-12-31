#include <fenc/secret.hpp>
#include <fenc/seekable.hpp>

#include "../common/wire.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <thread>

namespace fenc::seekable {

namespace {

using wire::get_u32_le;
using wire::get_u64_le;
using wire::put_u32_le;
using wire::put_u64_le;

constexpr std::size_t OffMagic = 0U;
constexpr std::size_t OffVersion = 4U;
constexpr std::size_t OffAeadId = 5U;
constexpr std::size_t OffReserved0 = 6U;
constexpr std::size_t OffChunkSize = 8U;
constexpr std::size_t OffTotalLen = 12U;
constexpr std::size_t OffReservedTail = 20U;

constexpr std::size_t ChunkAadBytes = HeaderBytes + 8U;

void build_chunk_aad(std::span<const std::uint8_t, HeaderBytes> hdr, std::uint64_t chunk_index,
                     std::span<std::uint8_t, ChunkAadBytes> out_aad) noexcept {
    std::copy(hdr.begin(), hdr.end(), out_aad.begin());
    put_u64_le(std::span<std::uint8_t, 8>{out_aad.data() + HeaderBytes, 8U}, chunk_index);
}

[[nodiscard]] bool all_zero(std::span<const std::uint8_t> bytes) noexcept {
    return std::all_of(bytes.begin(), bytes.end(), [](std::uint8_t b) { return b == 0U; });
}

[[nodiscard]] bool checked_add(std::size_t a, std::size_t b, std::size_t& out) noexcept {
    if (b > std::numeric_limits<std::size_t>::max() - a) {
        return false;
    }
    out = a + b;
    return true;
}

[[nodiscard]] bool checked_mul(std::size_t a, std::size_t b, std::size_t& out) noexcept {
    if (a != 0U && b > std::numeric_limits<std::size_t>::max() / a) {
        return false;
    }
    out = a * b;
    return true;
}

[[nodiscard]] bool checked_chunk_offset(std::uint64_t index, std::uint32_t chunk_size,
                                        std::size_t& out_offset) noexcept {
    if (index > std::numeric_limits<std::size_t>::max()) {
        return false;
    }
    std::size_t stride = 0U;
    std::size_t prod = 0U;
    if (!checked_add(static_cast<std::size_t>(chunk_size), ChunkOverheadBytes, stride) ||
        !checked_mul(static_cast<std::size_t>(index), stride, prod) ||
        !checked_add(HeaderBytes, prod, out_offset)) {
        return false;
    }
    return true;
}

[[nodiscard]] Status encrypt_one_chunk(CryptoPort& crypto, AllocatorPort alloc, AeadId aead,
                                       std::span<const std::uint8_t, limits::KeyBytes> key,
                                       std::span<const std::uint8_t, HeaderBytes> hdr,
                                       std::uint64_t chunk_index,
                                       std::span<const std::uint8_t> plain_chunk,
                                       std::span<std::uint8_t> out_slot) noexcept {
    std::array<std::uint8_t, limits::StreamHeaderBytes> shdr{};
    auto enc = crypto.create_stream_encryptor(aead, key, shdr, alloc);
    if (!enc.has_value()) {
        return std::unexpected(enc.error());
    }
    std::copy(shdr.begin(), shdr.end(), out_slot.begin());

    std::array<std::uint8_t, ChunkAadBytes> aad{};
    build_chunk_aad(hdr, chunk_index, aad);
    auto ct_len = (*enc)->push(plain_chunk, aad, true, out_slot.subspan(limits::StreamHeaderBytes));
    if (!ct_len.has_value()) {
        return std::unexpected(ct_len.error());
    }
    if (*ct_len != plain_chunk.size() + limits::AeadTagBytes) {
        return std::unexpected(Error::Internal);
    }
    return {};
}

[[nodiscard]] Result<std::size_t>
decrypt_one_chunk(CryptoPort& crypto, AllocatorPort alloc, AeadId aead,
                  std::span<const std::uint8_t, limits::KeyBytes> key,
                  std::span<const std::uint8_t, HeaderBytes> hdr, std::uint64_t chunk_index,
                  std::span<const std::uint8_t> slot, std::span<std::uint8_t> out_plain) noexcept {
    if (slot.size() < ChunkOverheadBytes) {
        return std::unexpected(Error::Format);
    }
    const auto shdr = std::span<const std::uint8_t, limits::StreamHeaderBytes>{
        slot.data(), limits::StreamHeaderBytes};
    auto dec = crypto.create_stream_decryptor(aead, key, shdr, alloc);
    if (!dec.has_value()) {
        return std::unexpected(dec.error());
    }
    std::array<std::uint8_t, ChunkAadBytes> aad{};
    build_chunk_aad(hdr, chunk_index, aad);
    bool is_final = false;
    auto pt_len = (*dec)->pull(slot.subspan(limits::StreamHeaderBytes), aad, out_plain, is_final);
    if (!pt_len.has_value()) {
        return std::unexpected(pt_len.error());
    }
    if (!is_final) {
        return std::unexpected(Error::Auth);
    }
    return *pt_len;
}

} // namespace

Result<std::size_t> SeekableContainer::encrypted_size(std::size_t plain_len,
                                                      std::uint32_t chunk_size) noexcept {
    if (chunk_size < limits::MinChunkSize || chunk_size > limits::MaxChunkSize) {
        return std::unexpected(Error::Usage);
    }
    const std::uint64_t n = chunk_count(plain_len, chunk_size);
    std::size_t overhead = 0U;
    std::size_t total = 0U;
    if (!checked_mul(static_cast<std::size_t>(n), ChunkOverheadBytes, overhead) ||
        !checked_add(HeaderBytes, plain_len, total) || !checked_add(total, overhead, total)) {
        return std::unexpected(Error::Format);
    }
    return total;
}

Result<SeekableInfo>
SeekableContainer::inspect_header(std::span<const std::uint8_t> header_bytes) noexcept {
    if (header_bytes.size() < HeaderBytes) {
        return std::unexpected(Error::Format);
    }
    if (!std::equal(Magic.begin(), Magic.end(), header_bytes.begin() + OffMagic)) {
        return std::unexpected(Error::Format);
    }
    if (header_bytes[OffVersion] != FormatVersion) {
        return std::unexpected(Error::Unsupported);
    }
    const auto aead = static_cast<AeadId>(header_bytes[OffAeadId]);
    if (aead != AeadId::XChaCha20Poly1305 && aead != AeadId::Aes256Gcm) {
        return std::unexpected(Error::Unsupported);
    }
    if (!all_zero(header_bytes.subspan(OffReserved0, 2U)) ||
        !all_zero(header_bytes.subspan(OffReservedTail, HeaderBytes - OffReservedTail))) {
        return std::unexpected(Error::Format);
    }
    const std::uint32_t chunk_size =
        get_u32_le(std::span<const std::uint8_t, 4>{header_bytes.data() + OffChunkSize, 4U});
    if (chunk_size < limits::MinChunkSize || chunk_size > limits::MaxChunkSize) {
        return std::unexpected(Error::Format);
    }
    const std::uint64_t total_len =
        get_u64_le(std::span<const std::uint8_t, 8>{header_bytes.data() + OffTotalLen, 8U});
    return SeekableInfo{
        .version = FormatVersion,
        .aead_id = aead,
        .chunk_size = chunk_size,
        .total_plaintext_bytes = total_len,
    };
}

Result<std::size_t>
SeekableContainer::encrypt_buffer(std::span<const std::uint8_t, limits::KeyBytes> key, AeadId aead,
                                  std::uint32_t chunk_size, std::span<const std::uint8_t> plain,
                                  std::span<std::uint8_t> out_cipher,
                                  std::size_t threads) const noexcept {
    if (aead != AeadId::XChaCha20Poly1305 && aead != AeadId::Aes256Gcm) {
        return std::unexpected(Error::Unsupported);
    }
    auto expected_sz = encrypted_size(plain.size(), chunk_size);
    if (!expected_sz.has_value()) {
        return std::unexpected(expected_sz.error());
    }
    if (out_cipher.size() < *expected_sz) {
        return std::unexpected(Error::NoMem);
    }

    std::array<std::uint8_t, HeaderBytes> hdr{};
    std::copy(Magic.begin(), Magic.end(), hdr.begin() + OffMagic);
    hdr[OffVersion] = FormatVersion;
    hdr[OffAeadId] = static_cast<std::uint8_t>(aead);
    put_u32_le(std::span<std::uint8_t, 4>{hdr.data() + OffChunkSize, 4U}, chunk_size);
    put_u64_le(std::span<std::uint8_t, 8>{hdr.data() + OffTotalLen, 8U}, plain.size());
    std::copy(hdr.begin(), hdr.end(), out_cipher.begin());

    const std::uint64_t n_chunks = chunk_count(plain.size(), chunk_size);
    const bool allow_parallel =
        (n_chunks >= 2U && plain.size() >= std::size_t{2} * limits::MinChunkSize);
    auto& crypto = engine_.crypto();
    const auto alloc = engine_.allocator();
    std::atomic<int> first_err{0};

    auto process_chunk = [&](std::uint64_t idx) noexcept {
        if (first_err.load(std::memory_order_relaxed) != 0) {
            return;
        }
        const std::size_t p_off = static_cast<std::size_t>(idx) * chunk_size;
        const std::size_t p_len = std::min<std::size_t>(chunk_size, plain.size() - p_off);
        std::size_t c_off = 0U;
        if (!checked_chunk_offset(idx, chunk_size, c_off)) {
            int expected = 0;
            first_err.compare_exchange_strong(expected, static_cast<int>(Error::Format),
                                              std::memory_order_relaxed);
            return;
        }
        auto st = encrypt_one_chunk(crypto, alloc, aead, key, hdr, idx, plain.subspan(p_off, p_len),
                                    out_cipher.subspan(c_off, p_len + ChunkOverheadBytes));
        if (!st.has_value()) {
            int expected = 0;
            first_err.compare_exchange_strong(expected, static_cast<int>(st.error()),
                                              std::memory_order_relaxed);
        }
    };

    if (allow_parallel && executor_.is_valid() && threads != 1U) {
        struct DispatchCtx {
            decltype(process_chunk)* fn;
        } dctx{&process_chunk};
        executor_.parallel_for(
            executor_.ctx, static_cast<std::size_t>(n_chunks),
            [](void* raw, std::size_t idx) noexcept {
                (*static_cast<DispatchCtx*>(raw)->fn)(static_cast<std::uint64_t>(idx));
            },
            &dctx);
    } else {
        // Avoid OS thread-creation overhead for single-chunk or tiny workloads.
        const std::size_t workers =
            !allow_parallel
                ? 1U
                : std::min<std::size_t>(std::clamp<std::size_t>(threads, 1U, MaxThreads),
                                        static_cast<std::size_t>(n_chunks));
        std::atomic<std::uint64_t> next_idx{0U};
        auto run_worker = [&]() noexcept {
            for (;;) {
                const std::uint64_t idx = next_idx.fetch_add(1U, std::memory_order_relaxed);
                if (idx >= n_chunks || first_err.load(std::memory_order_relaxed) != 0) {
                    return;
                }
                process_chunk(idx);
            }
        };

        if (workers == 1U) {
            run_worker();
        } else {
            std::array<std::thread, MaxThreads - 1U> pool{};
            for (std::size_t t = 1U; t < workers; ++t) {
                pool[t - 1U] = std::thread(run_worker);
            }
            run_worker();
            for (std::size_t t = 1U; t < workers; ++t) {
                pool[t - 1U].join();
            }
        }
    }

    const int err_code = first_err.load(std::memory_order_relaxed);
    if (err_code != 0) {
        return std::unexpected(static_cast<Error>(err_code));
    }
    return *expected_sz;
}

Result<std::size_t>
SeekableContainer::decrypt_chunk(std::span<const std::uint8_t, limits::KeyBytes> key,
                                 std::span<const std::uint8_t> container, std::uint64_t chunk_index,
                                 std::span<std::uint8_t> out_plain) const noexcept {
    auto info = inspect_header(container);
    if (!info.has_value()) {
        return std::unexpected(info.error());
    }
    if (info->total_plaintext_bytes > std::numeric_limits<std::size_t>::max()) {
        return std::unexpected(Error::Format);
    }
    const std::size_t plain_len = static_cast<std::size_t>(info->total_plaintext_bytes);
    const std::uint64_t n_chunks = chunk_count(info->total_plaintext_bytes, info->chunk_size);
    if (chunk_index >= n_chunks) {
        return std::unexpected(Error::Usage);
    }
    const auto expected_total = encrypted_size(plain_len, info->chunk_size);
    if (!expected_total.has_value() || container.size() != *expected_total) {
        return std::unexpected(Error::Format);
    }

    std::size_t p_off = 0U;
    std::size_t c_off = 0U;
    if (!checked_mul(static_cast<std::size_t>(chunk_index), info->chunk_size, p_off) ||
        p_off > plain_len || !checked_chunk_offset(chunk_index, info->chunk_size, c_off)) {
        return std::unexpected(Error::Format);
    }
    const std::size_t p_len = std::min<std::size_t>(info->chunk_size, plain_len - p_off);
    if (out_plain.size() < p_len) {
        return std::unexpected(Error::NoMem);
    }
    const auto hdr = std::span<const std::uint8_t, HeaderBytes>{container.data(), HeaderBytes};
    auto res = decrypt_one_chunk(engine_.crypto(), engine_.allocator(), info->aead_id, key, hdr,
                                 chunk_index, container.subspan(c_off, p_len + ChunkOverheadBytes),
                                 out_plain.first(p_len));
    if (!res.has_value() && p_len > 0U) {
        engine_.crypto().secure_zero(out_plain.first(p_len));
    }
    return res;
}

Result<std::size_t> SeekableContainer::decrypt_buffer(
    std::span<const std::uint8_t, limits::KeyBytes> key, std::span<const std::uint8_t> cipher,
    std::span<std::uint8_t> out_plain, std::size_t threads) const noexcept {
    auto info = inspect_header(cipher);
    if (!info.has_value()) {
        return std::unexpected(info.error());
    }
    if (info->total_plaintext_bytes > std::numeric_limits<std::size_t>::max()) {
        return std::unexpected(Error::Format);
    }
    const std::size_t plain_len = static_cast<std::size_t>(info->total_plaintext_bytes);
    auto expected_total = encrypted_size(plain_len, info->chunk_size);
    if (!expected_total.has_value() || cipher.size() != *expected_total) {
        return std::unexpected(Error::Format);
    }
    if (out_plain.size() < plain_len) {
        return std::unexpected(Error::NoMem);
    }

    const std::uint64_t n_chunks = chunk_count(plain_len, info->chunk_size);
    const bool allow_parallel =
        (n_chunks >= 2U && plain_len >= std::size_t{2} * limits::MinChunkSize);
    const auto hdr = std::span<const std::uint8_t, HeaderBytes>{cipher.data(), HeaderBytes};
    auto& crypto = engine_.crypto();
    const auto alloc = engine_.allocator();
    std::atomic<int> first_err{0};

    auto process_chunk = [&](std::uint64_t idx) noexcept {
        if (first_err.load(std::memory_order_relaxed) != 0) {
            return;
        }
        const std::size_t p_off = static_cast<std::size_t>(idx) * info->chunk_size;
        const std::size_t p_len = std::min<std::size_t>(info->chunk_size, plain_len - p_off);
        std::size_t c_off = 0U;
        if (!checked_chunk_offset(idx, info->chunk_size, c_off)) {
            int expected = 0;
            first_err.compare_exchange_strong(expected, static_cast<int>(Error::Format),
                                              std::memory_order_relaxed);
            return;
        }
        auto pt_len = decrypt_one_chunk(crypto, alloc, info->aead_id, key, hdr, idx,
                                        cipher.subspan(c_off, p_len + ChunkOverheadBytes),
                                        out_plain.subspan(p_off, p_len));
        if (!pt_len.has_value()) {
            int expected = 0;
            first_err.compare_exchange_strong(expected, static_cast<int>(pt_len.error()),
                                              std::memory_order_relaxed);
        }
    };

    if (allow_parallel && executor_.is_valid() && threads != 1U) {
        struct DispatchCtx {
            decltype(process_chunk)* fn;
        } dctx{&process_chunk};
        executor_.parallel_for(
            executor_.ctx, static_cast<std::size_t>(n_chunks),
            [](void* raw, std::size_t idx) noexcept {
                (*static_cast<DispatchCtx*>(raw)->fn)(static_cast<std::uint64_t>(idx));
            },
            &dctx);
    } else {
        const std::size_t workers =
            !allow_parallel
                ? 1U
                : std::min<std::size_t>(std::clamp<std::size_t>(threads, 1U, MaxThreads),
                                        static_cast<std::size_t>(n_chunks));
        std::atomic<std::uint64_t> next_idx{0U};
        auto run_worker = [&]() noexcept {
            for (;;) {
                const std::uint64_t idx = next_idx.fetch_add(1U, std::memory_order_relaxed);
                if (idx >= n_chunks || first_err.load(std::memory_order_relaxed) != 0) {
                    return;
                }
                process_chunk(idx);
            }
        };

        if (workers == 1U) {
            run_worker();
        } else {
            std::array<std::thread, MaxThreads - 1U> pool{};
            for (std::size_t t = 1U; t < workers; ++t) {
                pool[t - 1U] = std::thread(run_worker);
            }
            run_worker();
            for (std::size_t t = 1U; t < workers; ++t) {
                pool[t - 1U].join();
            }
        }
    }

    const int err_code = first_err.load(std::memory_order_relaxed);
    if (err_code != 0) {
        if (plain_len > 0U) {
            crypto.secure_zero(out_plain.first(plain_len));
        }
        return std::unexpected(static_cast<Error>(err_code));
    }
    return plain_len;
}

Result<std::size_t> SeekableContainer::decrypt_chunk_at(
    std::span<const std::uint8_t, limits::KeyBytes> key,
    Status (*read_at)(void* ctx, std::uint64_t offset, std::span<std::uint8_t> dst) noexcept,
    void* ctx, std::uint64_t chunk_index, std::span<std::uint8_t> out_plain) const noexcept {
    if (read_at == nullptr) {
        return std::unexpected(Error::Usage);
    }
    std::array<std::uint8_t, HeaderBytes> hdr{};
    if (auto st = read_at(ctx, 0U, hdr); !st.has_value()) {
        return std::unexpected(st.error());
    }
    auto info = inspect_header(hdr);
    if (!info.has_value()) {
        return std::unexpected(info.error());
    }
    const std::uint64_t n_chunks = chunk_count(info->total_plaintext_bytes, info->chunk_size);
    if (chunk_index >= n_chunks) {
        return std::unexpected(Error::Usage);
    }
    const std::uint64_t p_off = chunk_index * static_cast<std::uint64_t>(info->chunk_size);
    const std::size_t p_len = static_cast<std::size_t>(
        std::min<std::uint64_t>(info->chunk_size, info->total_plaintext_bytes - p_off));
    if (out_plain.size() < p_len) {
        return std::unexpected(Error::NoMem);
    }
    const std::uint64_t stride = static_cast<std::uint64_t>(info->chunk_size) + ChunkOverheadBytes;
    const std::uint64_t c_off = HeaderBytes + chunk_index * stride;
    const std::size_t slot_len = p_len + ChunkOverheadBytes;

    const auto alloc = engine_.allocator();
    auto slot_buf = SecretBuffer::create(slot_len, alloc);
    if (!slot_buf.has_value()) {
        return std::unexpected(slot_buf.error());
    }
    if (auto st = read_at(ctx, c_off, slot_buf->span()); !st.has_value()) {
        return std::unexpected(st.error());
    }
    return decrypt_one_chunk(engine_.crypto(), alloc, info->aead_id, key, hdr, chunk_index,
                             slot_buf->span(), out_plain.first(p_len));
}

Status SeekableContainer::encrypt_stream(std::span<const std::uint8_t, limits::KeyBytes> key,
                                         AeadId aead, std::uint32_t chunk_size,
                                         std::uint64_t total_plaintext_bytes, Reader& reader,
                                         Writer& writer) const noexcept {
    if (chunk_size < limits::MinChunkSize || chunk_size > limits::MaxChunkSize) {
        return std::unexpected(Error::Usage);
    }
    if (aead != AeadId::XChaCha20Poly1305 && aead != AeadId::Aes256Gcm) {
        return std::unexpected(Error::Unsupported);
    }
    std::array<std::uint8_t, HeaderBytes> hdr{};
    std::copy(Magic.begin(), Magic.end(), hdr.begin() + OffMagic);
    hdr[OffVersion] = FormatVersion;
    hdr[OffAeadId] = static_cast<std::uint8_t>(aead);
    put_u32_le(std::span<std::uint8_t, 4>{hdr.data() + OffChunkSize, 4U}, chunk_size);
    put_u64_le(std::span<std::uint8_t, 8>{hdr.data() + OffTotalLen, 8U}, total_plaintext_bytes);
    if (auto st = writer.write(hdr); !st.has_value()) {
        return st;
    }

    const auto alloc = engine_.allocator();
    auto plain_buf = SecretBuffer::create(chunk_size, alloc);
    auto slot_buf =
        SecretBuffer::create(static_cast<std::size_t>(chunk_size) + ChunkOverheadBytes, alloc);
    if (!plain_buf.has_value() || !slot_buf.has_value()) {
        return std::unexpected(Error::NoMem);
    }

    const std::uint64_t n_chunks = chunk_count(total_plaintext_bytes, chunk_size);
    std::uint64_t remaining = total_plaintext_bytes;
    for (std::uint64_t idx = 0U; idx < n_chunks; ++idx) {
        const std::size_t expect =
            static_cast<std::size_t>(std::min<std::uint64_t>(chunk_size, remaining));
        if (expect > 0U) {
            if (auto st = wire::read_exact(reader, plain_buf->span().first(expect));
                !st.has_value()) {
                return st;
            }
        }
        const std::size_t slot_len = expect + ChunkOverheadBytes;
        if (auto st = encrypt_one_chunk(engine_.crypto(), alloc, aead, key, hdr, idx,
                                        plain_buf->span().first(expect),
                                        slot_buf->span().first(slot_len));
            !st.has_value()) {
            return st;
        }
        if (auto st = writer.write(slot_buf->span().first(slot_len)); !st.has_value()) {
            return st;
        }
        remaining -= expect;
    }
    std::uint8_t extra = 0U;
    auto tail = reader.read(std::span<std::uint8_t>{&extra, 1U});
    if (!tail.has_value()) {
        return std::unexpected(tail.error());
    }
    if (*tail != 0U) {
        return std::unexpected(Error::Format);
    }
    return {};
}

Status SeekableContainer::decrypt_stream(std::span<const std::uint8_t, limits::KeyBytes> key,
                                         Reader& reader, Writer& writer) const noexcept {
    std::array<std::uint8_t, HeaderBytes> hdr{};
    if (auto st = wire::read_exact(reader, hdr); !st.has_value()) {
        return st;
    }
    auto info = inspect_header(hdr);
    if (!info.has_value()) {
        return std::unexpected(info.error());
    }

    const auto alloc = engine_.allocator();
    auto plain_buf = SecretBuffer::create(info->chunk_size, alloc);
    auto slot_buf = SecretBuffer::create(
        static_cast<std::size_t>(info->chunk_size) + ChunkOverheadBytes, alloc);
    if (!plain_buf.has_value() || !slot_buf.has_value()) {
        return std::unexpected(Error::NoMem);
    }

    const std::uint64_t n_chunks = chunk_count(info->total_plaintext_bytes, info->chunk_size);
    std::uint64_t remaining = info->total_plaintext_bytes;
    for (std::uint64_t idx = 0U; idx < n_chunks; ++idx) {
        const std::size_t p_len =
            static_cast<std::size_t>(std::min<std::uint64_t>(info->chunk_size, remaining));
        const std::size_t slot_len = p_len + ChunkOverheadBytes;
        if (auto st = wire::read_exact(reader, slot_buf->span().first(slot_len)); !st.has_value()) {
            return st;
        }
        auto got =
            decrypt_one_chunk(engine_.crypto(), alloc, info->aead_id, key, hdr, idx,
                              slot_buf->span().first(slot_len), plain_buf->span().first(p_len));
        if (!got.has_value()) {
            return std::unexpected(got.error());
        }
        if (*got > 0U) {
            if (auto st = writer.write(plain_buf->span().first(*got)); !st.has_value()) {
                return st;
            }
        }
        remaining -= p_len;
    }
    std::uint8_t extra = 0U;
    auto tail = reader.read(std::span<std::uint8_t>{&extra, 1U});
    if (!tail.has_value()) {
        return std::unexpected(tail.error());
    }
    if (*tail != 0U) {
        return std::unexpected(Error::Format);
    }
    return {};
}

} // namespace fenc::seekable
