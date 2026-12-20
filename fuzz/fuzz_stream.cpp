#include <fenc/fenc.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <new>
#include <span>

namespace {

void* fuzz_alloc(void*, std::size_t size) noexcept {
    return std::malloc(size);
}

void fuzz_free(void*, void* ptr, std::size_t) noexcept {
    std::free(ptr);
}

class NoopHash final : public fenc::HashState {
public:
    fenc::Status update(std::span<const std::uint8_t>) noexcept override { return {}; }
    fenc::Status finalize(
        std::span<std::uint8_t, fenc::limits::kDigestBytes> out
    ) noexcept override {
        std::fill(out.begin(), out.end(), std::uint8_t{0});
        return {};
    }
};

class NoopDecryptor final : public fenc::StreamDecryptor {
public:
    fenc::Result<std::size_t> pull(
        std::span<const std::uint8_t> ct,
        std::span<const std::uint8_t>,
        std::span<std::uint8_t> out_pt,
        bool& out_is_final
    ) noexcept override {
        if (ct.size() < fenc::limits::kAeadTagBytes) {
            return std::unexpected(fenc::Error::Auth);
        }
        const std::size_t pt_len = ct.size() - fenc::limits::kAeadTagBytes;
        if (out_pt.size() < pt_len) {
            return std::unexpected(fenc::Error::NoMem);
        }
        std::copy_n(ct.begin(), pt_len, out_pt.begin());
        out_is_final = (ct.back() & 1U) != 0U;
        return pt_len;
    }
};

class FuzzCrypto final : public fenc::CryptoPort {
public:
    void secure_zero(std::span<std::uint8_t> buf) noexcept override {
        fenc::fallback_secure_zero(buf);
    }
    fenc::Status random_bytes(std::span<std::uint8_t> out) noexcept override {
        std::fill(out.begin(), out.end(), std::uint8_t{0});
        return {};
    }
    fenc::Status derive_key_argon2id(
        std::span<const std::uint8_t>,
        std::span<const std::uint8_t>,
        const fenc::KdfParams& params,
        std::uint32_t max_mem_kib,
        std::span<std::uint8_t> out_key
    ) noexcept override {
        if (max_mem_kib > 0U && params.mem_kib > max_mem_kib) {
            return std::unexpected(fenc::Error::NoMem);
        }
        std::fill(out_key.begin(), out_key.end(), std::uint8_t{0});
        return {};
    }
    bool constant_time_equal(
        std::span<const std::uint8_t> a,
        std::span<const std::uint8_t> b
    ) noexcept override {
        return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin());
    }

    template <typename T, typename Base>
    static void destroy_obj(void* ctx, Base* obj) noexcept {
        auto* alloc = static_cast<fenc::AllocatorPort*>(ctx);
        auto* typed = static_cast<T*>(obj);
        typed->~T();
        alloc->free(alloc->ctx, typed, sizeof(T));
    }

    fenc::AllocatorPort alloc_{&fuzz_alloc, &fuzz_free, nullptr};

    fenc::Result<fenc::OwnedHandle<fenc::HashState>> create_blake2b_256(
        fenc::AllocatorPort alloc
    ) noexcept override {
        void* mem = alloc.alloc(alloc.ctx, sizeof(NoopHash));
        if (!mem) {
            return std::unexpected(fenc::Error::NoMem);
        }
        alloc_ = alloc;
        return fenc::OwnedHandle<fenc::HashState>(
            new (mem) NoopHash(), &destroy_obj<NoopHash, fenc::HashState>, &alloc_
        );
    }

    fenc::Result<fenc::OwnedHandle<fenc::StreamEncryptor>> create_stream_encryptor(
        fenc::AeadId,
        std::span<const std::uint8_t, fenc::limits::kKeyBytes>,
        std::span<std::uint8_t, fenc::limits::kStreamHeaderBytes>,
        fenc::AllocatorPort
    ) noexcept override {
        return std::unexpected(fenc::Error::Unsupported);
    }

    fenc::Result<fenc::OwnedHandle<fenc::StreamDecryptor>> create_stream_decryptor(
        fenc::AeadId,
        std::span<const std::uint8_t, fenc::limits::kKeyBytes>,
        std::span<const std::uint8_t, fenc::limits::kStreamHeaderBytes>,
        fenc::AllocatorPort alloc
    ) noexcept override {
        void* mem = alloc.alloc(alloc.ctx, sizeof(NoopDecryptor));
        if (!mem) {
            return std::unexpected(fenc::Error::NoMem);
        }
        alloc_ = alloc;
        return fenc::OwnedHandle<fenc::StreamDecryptor>(
            new (mem) NoopDecryptor(), &destroy_obj<NoopDecryptor, fenc::StreamDecryptor>, &alloc_
        );
    }
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (data == nullptr) {
        return 0;
    }

    fenc::SpanReader inspect_r{std::span<const std::uint8_t>{data, size}};
    (void)fenc::Engine::inspect_header(inspect_r);

    FuzzCrypto crypto;
    const fenc::AllocatorPort alloc{&fuzz_alloc, &fuzz_free, nullptr};
    const fenc::Engine engine{crypto, alloc};
    const std::array<std::uint8_t, fenc::limits::kKeyBytes> key{};
    fenc::DecryptOptions opts{};
    opts.key_mode = fenc::KeyMode::RawKey256;
    opts.max_mem_kib = fenc::limits::kMinKdfMemKiB;
    opts.secret = key;

    fenc::SpanReader stream_r{std::span<const std::uint8_t>{data, size}};
    (void)engine.verify_stream(opts, stream_r);
    return 0;
}
