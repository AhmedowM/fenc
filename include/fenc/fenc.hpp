/**
 * @file fenc.hpp
 * @brief Primary umbrella header for the first-class C++23 `fenc` API.
 *
 * Includes core types, ports, RAII secret buffers, streaming/buffer @ref fenc::Engine,
 * and version metadata. For the built-in default backend factory, include
 * `<fenc/backend.hpp>`. For optional atomic file helpers, include `<fenc/io.hpp>`.
 */
#ifndef FENC_HPP
#define FENC_HPP

#include <fenc/armor.hpp>
#include <fenc/buffer.hpp>
#include <fenc/engine.hpp>
#include <fenc/error.hpp>
#include <fenc/kdf.hpp>
#include <fenc/limits.hpp>
#include <fenc/packet.hpp>
#include <fenc/ports.hpp>
#include <fenc/ratchet.hpp>
#include <fenc/secret.hpp>
#include <fenc/session.hpp>
#include <fenc/types.hpp>
#include <fenc/version.hpp>

#endif // FENC_HPP
