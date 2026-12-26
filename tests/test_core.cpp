#include <fenc/fenc.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

namespace {

int g_failures = 0;

void check(bool cond) noexcept {
    if (!cond) {
        ++g_failures;
    }
}

void* test_alloc(void* ctx, std::size_t size) noexcept {
    auto* count = static_cast<std::size_t*>(ctx);
    ++(*count);
    return std::malloc(size);
}

void test_free(void* ctx, void* ptr, std::size_t) noexcept {
    auto* count = static_cast<std::size_t*>(ctx);
    if (*count > 0U) {
        --(*count);
    }
    std::free(ptr);
}

void test_version() noexcept {
    check(fenc::version::Number > 0U);
    check(!fenc::version::String.empty());
    check(!fenc::version::FullString.empty());
}

void test_errors() noexcept {
    check(fenc::error_message(fenc::Error::Ok) == "ok");
    check(fenc::error_message(fenc::Error::Auth) == "authentication failed");
    check(fenc::error_message(fenc::Error::NoMem) == "insufficient memory or budget exceeded");
    check(fenc::error_message(fenc::Error::Unsupported) == "unsupported version or algorithm");
}

void test_secret_buffer() noexcept {
    std::size_t live = 0;
    const fenc::AllocatorPort alloc{
        .alloc = &test_alloc,
        .free = &test_free,
        .ctx = &live,
    };

    // Invalid allocator is rejected.
    auto bad = fenc::SecretBuffer::create(32, fenc::AllocatorPort{});
    check(!bad.has_value());
    check(bad.error() == fenc::Error::Usage);

    {
        auto buf = fenc::SecretBuffer::create(32, alloc);
        check(buf.has_value());
        check(live == 1U);
        if (!buf.has_value() || buf->size() != 32U) {
            check(false);
            return;
        }
        check(buf->size() == 32U);

        // Must be zero-initialized on creation.
        for (const auto byte : buf->span()) {
            check(byte == 0U);
        }

        // Write non-zero data and verify move transfers ownership without leak.
        auto view = buf->span();
        view[0] = 0xABU;
        view[31] = 0xCDU;

        auto moved = std::move(*buf);
        check(buf->empty());
        check(live == 1U);
        check(moved.span()[0] == 0xABU);
        check(moved.span()[31] == 0xCDU);
    }

    // RAII destructor freed allocation.
    check(live == 0U);

    // Zero-length buffer performs no allocation.
    auto empty = fenc::SecretBuffer::create(0, alloc);
    check(empty.has_value());
    check(empty->empty());
    check(live == 0U);
}

void test_header_defaults() noexcept {
    const fenc::HeaderInfo hdr{};
    check(hdr.version == fenc::limits::FormatVersion);
    check(hdr.payload_mode == fenc::PayloadMode::RawBlob);
    check(hdr.key_mode == fenc::KeyMode::Password);
    check(hdr.aead_id == fenc::AeadId::XChaCha20Poly1305);
    check(hdr.compression_id == fenc::CompressionId::None);
    check(hdr.signature_id == fenc::SignatureId::None);
    check(hdr.chunk_size == fenc::limits::DefaultChunkSize);
    check(fenc::limits::FullHeaderBytes == 88U);
}

} // namespace

int main() {
    test_version();
    test_errors();
    test_secret_buffer();
    test_header_defaults();
    return g_failures == 0 ? 0 : 1;
}
