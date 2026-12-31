#include <fenc/ratchet.hpp>

#include <fenc/kdf.hpp>

#include <algorithm>
#include <array>
#include <limits>
#include <utility>

namespace fenc::ratchet {

SymmetricRatchet::SymmetricRatchet(SymmetricRatchet&& other) noexcept
    : chain_key_(std::move(other.chain_key_)), step_(std::exchange(other.step_, 0U)),
      initialized_(std::exchange(other.initialized_, false)) {}

SymmetricRatchet& SymmetricRatchet::operator=(SymmetricRatchet&& other) noexcept {
    if (this != &other) {
        reset();
        chain_key_ = std::move(other.chain_key_);
        step_ = std::exchange(other.step_, 0U);
        initialized_ = std::exchange(other.initialized_, false);
    }
    return *this;
}

SymmetricRatchet::~SymmetricRatchet() noexcept {
    reset();
}

SymmetricRatchet
SymmetricRatchet::init(std::span<const std::uint8_t, limits::KeyBytes> initial_chain_key) noexcept {
    SymmetricRatchet r;
    std::copy(initial_chain_key.begin(), initial_chain_key.end(), r.chain_key_.span().begin());
    r.step_ = 0U;
    r.initialized_ = true;
    return r;
}

Result<SecretArray<limits::KeyBytes>>
SymmetricRatchet::next_message_key(CryptoPort& crypto, AllocatorPort alloc) noexcept {
    if (!initialized_) {
        return std::unexpected(Error::Usage);
    }
    if (step_ == std::numeric_limits<std::uint64_t>::max()) {
        return std::unexpected(Error::Format);
    }

    constexpr std::array<std::uint8_t, 18> MsgCtx = {'f', 'e', 'n', 'c', '-', 'r', 'a', 't', 'c',
                                                     'h', 'e', 't', '-', 'm', 's', 'g', '-', '1'};
    constexpr std::array<std::uint8_t, 20> ChainCtx = {'f', 'e', 'n', 'c', '-', 'r', 'a',
                                                       't', 'c', 'h', 'e', 't', '-', 'c',
                                                       'h', 'a', 'i', 'n', '-', '1'};

    SecretArray<limits::KeyBytes> msg_key;
    SecretArray<limits::KeyBytes> next_chain;

    if (auto st =
            kdf::derive_subkey(crypto, alloc, chain_key_.span(), MsgCtx, step_, msg_key.span());
        !st.has_value()) {
        return std::unexpected(st.error());
    }
    if (auto st = kdf::derive_subkey(crypto, alloc, chain_key_.span(), ChainCtx, step_,
                                     next_chain.span());
        !st.has_value()) {
        msg_key.wipe();
        return std::unexpected(st.error());
    }

    chain_key_ = std::move(next_chain);
    ++step_;
    return msg_key;
}

void SymmetricRatchet::reset() noexcept {
    chain_key_.wipe();
    step_ = 0U;
    initialized_ = false;
}

} // namespace fenc::ratchet
