#ifndef FENC_CLI_PROMPT_HPP
#define FENC_CLI_PROMPT_HPP

#include <fenc/error.hpp>
#include <fenc/ports.hpp>
#include <fenc/secret.hpp>

#include <cstddef>
#include <string_view>

namespace fenc::cli {

inline constexpr std::size_t MaxPasswordBytes = 1024U;

// Reads a single line from the terminal without echo directly into a SecretBuffer.
// Never uses std::string for secret material.
[[nodiscard]] Result<SecretBuffer> read_password(std::string_view prompt, CryptoPort& crypto,
                                                 AllocatorPort alloc,
                                                 std::size_t& out_len) noexcept;

// Reads a raw 32-byte key or password file into a SecretBuffer (bounded by max_bytes).
[[nodiscard]] Result<SecretBuffer> read_key_file(std::string_view path, std::size_t max_bytes,
                                                 CryptoPort& crypto, AllocatorPort alloc,
                                                 std::size_t& out_len) noexcept;

} // namespace fenc::cli

#endif // FENC_CLI_PROMPT_HPP
