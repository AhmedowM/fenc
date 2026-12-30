#include <fenc/archive.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace {

class NullWriter final : public fenc::Writer {
  public:
    fenc::Status write(std::span<const std::uint8_t>) noexcept override { return {}; }
};

class FuzzReader final : public fenc::Reader {
  public:
    explicit FuzzReader(std::span<const std::uint8_t> s) noexcept : s_(s) {}
    fenc::Result<std::size_t> read(std::span<std::uint8_t> dst) noexcept override {
        const std::size_t rem = s_.size() - pos_;
        const std::size_t n = rem < dst.size() ? rem : dst.size();
        for (std::size_t i = 0U; i < n; ++i) {
            dst[i] = s_[pos_ + i];
        }
        pos_ += n;
        return n;
    }

  private:
    std::span<const std::uint8_t> s_;
    std::size_t pos_ = 0U;
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (data == nullptr) {
        return 0;
    }
    FuzzReader r{std::span<const std::uint8_t>{data, size}};
    fenc::archive::ArchiveReader ar{r};
    if (!ar.begin().has_value()) {
        return 0;
    }
    std::array<char, fenc::archive::MaxPathBytes> path_buf{};
    NullWriter sink{};
    for (std::size_t i = 0U; i < 64U; ++i) {
        fenc::archive::EntryMeta meta{};
        if (!ar.next_entry(path_buf, meta).has_value()) {
            return 0;
        }
        if (meta.kind == fenc::archive::EntryKind::EndOfArchive) {
            return 0;
        }
        if (meta.kind == fenc::archive::EntryKind::File) {
            if (!ar.read_entry_data(sink).has_value()) {
                return 0;
            }
        }
    }
    return 0;
}
