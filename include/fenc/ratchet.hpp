/**
 * @file ratchet.hpp
 * @brief Minimal symmetric hash ratchet for forward-secret per-message key derivation.
 *
 * Composes cleanly with `fenc::mlkem` / `X-Wing` and `fenc::packet` to build
 * post-quantum end-to-end encrypted messaging channels.
 */
#ifndef FENC_RATCHET_HPP
#define FENC_RATCHET_HPP

#include <fenc/engine.hpp>
#include <fenc/error.hpp>
#include <fenc/limits.hpp>
#include <fenc/ports.hpp>
#include <fenc/secret.hpp>

#include <cstdint>
#include <span>

namespace fenc::ratchet {

/**
 * @brief Forward-secret symmetric chain-key ratchet.
 *
 * Each call to @ref next_message_key derives a fresh 256-bit message key and replaces the
 * internal chain key with a domain-separated successor, immediately wiping the previous
 * chain key so compromised future state cannot recover past message keys.
 */
class SymmetricRatchet {
  public:
    SymmetricRatchet() noexcept = default;
    SymmetricRatchet(const SymmetricRatchet&) = delete;
    SymmetricRatchet& operator=(const SymmetricRatchet&) = delete;

    SymmetricRatchet(SymmetricRatchet&& other) noexcept;
    SymmetricRatchet& operator=(SymmetricRatchet&& other) noexcept;
    ~SymmetricRatchet() noexcept;

    /**
     * @brief Initializes a ratchet from a 256-bit starting chain key.
     * @param initial_chain_key 32-byte starting chain key (e.g. from @ref
     * fenc::kdf::derive_subkey).
     * @return Initialized @ref SymmetricRatchet instance at step `0`.
     */
    [[nodiscard]] static SymmetricRatchet
    init(std::span<const std::uint8_t, limits::KeyBytes> initial_chain_key) noexcept;

    /**
     * @brief Advances the ratchet by one step and returns the fresh 256-bit message key.
     * @param crypto Active cryptographic backend implementing BLAKE2b-256.
     * @param alloc Allocator callbacks used for temporary hash state.
     * @return Auto-wiping 32-byte message key, @ref Error::Usage if uninitialized,
     *         or @ref Error::Format if the 64-bit step counter is exhausted.
     */
    [[nodiscard]] Result<SecretArray<limits::KeyBytes>>
    next_message_key(CryptoPort& crypto, AllocatorPort alloc) noexcept;

    /**
     * @brief Convenience overload of @ref next_message_key using @p engine.
     */
    [[nodiscard]] Result<SecretArray<limits::KeyBytes>>
    next_message_key(const Engine& engine) noexcept {
        return next_message_key(engine.crypto(), engine.allocator());
    }

    /** @brief Returns the number of message keys already emitted (`0` immediately after @ref init).
     */
    [[nodiscard]] std::uint64_t step() const noexcept { return step_; }

    /** @brief Returns true if the ratchet currently holds an active chain key. */
    [[nodiscard]] bool is_initialized() const noexcept { return initialized_; }

    /** @brief Securely wipes the internal chain key and resets the ratchet to uninitialized. */
    void reset() noexcept;

  private:
    SecretArray<limits::KeyBytes> chain_key_{};
    std::uint64_t step_ = 0U;
    bool initialized_ = false;
};

} // namespace fenc::ratchet

#endif // FENC_RATCHET_HPP
