import Cfenc
import Foundation

/// Typed Swift error mirroring `fenc_error`.
public enum FencError: Error, CustomStringConvertible {
    case usage
    case auth
    case format
    case io
    case unsupported
    case noMem
    case exists
    case cancelled
    case internalError
    case unknown(Int32)

    init(_ code: fenc_error) {
        switch code {
        case FENC_E_USAGE: self = .usage
        case FENC_E_AUTH: self = .auth
        case FENC_E_FORMAT: self = .format
        case FENC_E_IO: self = .io
        case FENC_E_UNSUPPORTED: self = .unsupported
        case FENC_E_NOMEM: self = .noMem
        case FENC_E_EXISTS: self = .exists
        case FENC_E_CANCELLED: self = .cancelled
        case FENC_E_INTERNAL: self = .internalError
        default: self = .unknown(Int32(code.rawValue))
        }
    }

    public var description: String {
        switch self {
        case .usage: return String(cString: fenc_strerror(FENC_E_USAGE))
        case .auth: return String(cString: fenc_strerror(FENC_E_AUTH))
        case .format: return String(cString: fenc_strerror(FENC_E_FORMAT))
        case .io: return String(cString: fenc_strerror(FENC_E_IO))
        case .unsupported: return String(cString: fenc_strerror(FENC_E_UNSUPPORTED))
        case .noMem: return String(cString: fenc_strerror(FENC_E_NOMEM))
        case .exists: return String(cString: fenc_strerror(FENC_E_EXISTS))
        case .cancelled: return String(cString: fenc_strerror(FENC_E_CANCELLED))
        case .internalError: return String(cString: fenc_strerror(FENC_E_INTERNAL))
        case .unknown(let code): return "fenc error \(code)"
        }
    }
}

/// Streaming AEAD cipher identifier.
public enum FencAead: UInt32 {
    case xchacha20Poly1305 = 1
    case aes256Gcm = 2
}

/// Thin RAII Swift wrapper around `fenc_ctx`.
public final class FencContext {
    private var raw: OpaquePointer?

    /// Semantic version string of the linked `fenc` library.
    public static var versionString: String {
        String(cString: fenc_version_string())
    }

    /// Short Git commit hash string of the linked `fenc` library.
    public static var versionCommit: String {
        String(cString: fenc_version_commit())
    }

    public init() throws {
        var ctx: OpaquePointer?
        let rc = fenc_ctx_create(nil, &ctx)
        guard rc == FENC_OK, let created = ctx else {
            throw FencError(rc)
        }
        self.raw = created
    }

    deinit {
        if let raw {
            fenc_ctx_destroy(raw)
        }
    }

    /// Encrypts `plaintext` with a 32-byte raw key.
    public func encrypt(
        plaintext: Data,
        key: Data,
        aead: FencAead = .xchacha20Poly1305,
        chunkSize: UInt32 = 1_048_576
    ) throws -> Data {
        guard let raw else { throw FencError.usage }
        let maxCap = fenc_encrypt_max_size(plaintext.count, chunkSize)
        guard maxCap > 0 else { throw FencError.format }

        var out = Data(count: maxCap)
        var written: Int = 0
        let rc = key.withUnsafeBytes { keyBuf in
            plaintext.withUnsafeBytes { plainBuf in
                out.withUnsafeMutableBytes { outBuf in
                    var opts = fenc_encrypt_opts()
                    opts.key_mode = FENC_KEY_RAW_256
                    opts.aead_id = fenc_aead_id(rawValue: aead.rawValue)
                    opts.compression_id = FENC_COMPRESSION_NONE
                    opts.chunk_size = chunkSize
                    opts.secret = keyBuf.bindMemory(to: UInt8.self).baseAddress
                    opts.secret_len = key.count
                    return fenc_encrypt_buffer(
                        raw,
                        &opts,
                        plainBuf.bindMemory(to: UInt8.self).baseAddress,
                        plaintext.count,
                        outBuf.bindMemory(to: UInt8.self).baseAddress,
                        maxCap,
                        &written
                    )
                }
            }
        }
        guard rc == FENC_OK else {
            out.withUnsafeMutableBytes { buf in
                if let ptr = buf.baseAddress {
                    fenc_memzero(ptr, buf.count)
                }
            }
            throw FencError(rc)
        }
        out.count = written
        return out
    }

    /// Decrypts `ciphertext` with a 32-byte raw key.
    public func decrypt(ciphertext: Data, key: Data) throws -> Data {
        guard let raw else { throw FencError.usage }
        var out = Data(count: ciphertext.count)
        var written: Int = 0
        let rc = key.withUnsafeBytes { keyBuf in
            ciphertext.withUnsafeBytes { ctBuf in
                out.withUnsafeMutableBytes { outBuf in
                    var opts = fenc_decrypt_opts()
                    opts.key_mode = FENC_KEY_RAW_256
                    opts.secret = keyBuf.bindMemory(to: UInt8.self).baseAddress
                    opts.secret_len = key.count
                    return fenc_decrypt_buffer(
                        raw,
                        &opts,
                        ctBuf.bindMemory(to: UInt8.self).baseAddress,
                        ciphertext.count,
                        outBuf.bindMemory(to: UInt8.self).baseAddress,
                        ciphertext.count,
                        &written
                    )
                }
            }
        }
        guard rc == FENC_OK else {
            out.withUnsafeMutableBytes { buf in
                if let ptr = buf.baseAddress {
                    fenc_memzero(ptr, buf.count)
                }
            }
            throw FencError(rc)
        }
        out.count = written
        return out
    }

    /// Generates a hybrid post-quantum X-Wing (`X25519 + ML-KEM-768`) keypair.
    public func generateXWingKeypair() throws -> (publicKey: Data, secretKey: Data) {
        guard let raw else { throw FencError.usage }
        var pk = Data(count: Int(FENC_XWING_PUBLIC_KEY_BYTES))
        var sk = Data(count: Int(FENC_XWING_SECRET_KEY_BYTES))
        let rc = pk.withUnsafeMutableBytes { pkBuf in
            sk.withUnsafeMutableBytes { skBuf in
                fenc_xwing_keypair(
                    raw,
                    pkBuf.bindMemory(to: UInt8.self).baseAddress,
                    skBuf.bindMemory(to: UInt8.self).baseAddress
                )
            }
        }
        guard rc == FENC_OK else {
            sk.withUnsafeMutableBytes { buf in
                if let ptr = buf.baseAddress {
                    fenc_memzero(ptr, buf.count)
                }
            }
            throw FencError(rc)
        }
        return (pk, sk)
    }

    /// One-shot packet AEAD seal (16-byte tag overhead).
    public func aeadSeal(
        aead: FencAead,
        key: Data,
        nonce: Data,
        aad: Data = Data(),
        plaintext: Data
    ) throws -> Data {
        guard let raw else { throw FencError.usage }
        guard key.count == 32 else { throw FencError.usage }
        let cap = plaintext.count + Int(FENC_PACKET_TAG_BYTES)
        var out = Data(count: cap)
        var written = 0
        let rc = key.withUnsafeBytes { kBuf in
            nonce.withUnsafeBytes { nBuf in
                aad.withUnsafeBytes { aBuf in
                    plaintext.withUnsafeBytes { pBuf in
                        out.withUnsafeMutableBytes { oBuf in
                            fenc_aead_seal(
                                raw,
                                fenc_aead_id(rawValue: aead.rawValue),
                                kBuf.bindMemory(to: UInt8.self).baseAddress,
                                nBuf.bindMemory(to: UInt8.self).baseAddress,
                                nonce.count,
                                aBuf.bindMemory(to: UInt8.self).baseAddress,
                                aad.count,
                                pBuf.bindMemory(to: UInt8.self).baseAddress,
                                plaintext.count,
                                oBuf.bindMemory(to: UInt8.self).baseAddress,
                                cap,
                                &written
                            )
                        }
                    }
                }
            }
        }
        guard rc == FENC_OK else {
            out.withUnsafeMutableBytes { if let p = $0.baseAddress { fenc_memzero(p, $0.count) } }
            throw FencError(rc)
        }
        out.count = written
        return out
    }

    /// One-shot packet AEAD open.
    public func aeadOpen(
        aead: FencAead,
        key: Data,
        nonce: Data,
        aad: Data = Data(),
        ciphertext: Data
    ) throws -> Data {
        guard let raw else { throw FencError.usage }
        guard key.count == 32, ciphertext.count >= Int(FENC_PACKET_TAG_BYTES) else {
            throw FencError.auth
        }
        let cap = ciphertext.count - Int(FENC_PACKET_TAG_BYTES)
        var out = Data(count: cap)
        var written = 0
        let rc = key.withUnsafeBytes { kBuf in
            nonce.withUnsafeBytes { nBuf in
                aad.withUnsafeBytes { aBuf in
                    ciphertext.withUnsafeBytes { cBuf in
                        out.withUnsafeMutableBytes { oBuf in
                            fenc_aead_open(
                                raw,
                                fenc_aead_id(rawValue: aead.rawValue),
                                kBuf.bindMemory(to: UInt8.self).baseAddress,
                                nBuf.bindMemory(to: UInt8.self).baseAddress,
                                nonce.count,
                                aBuf.bindMemory(to: UInt8.self).baseAddress,
                                aad.count,
                                cBuf.bindMemory(to: UInt8.self).baseAddress,
                                ciphertext.count,
                                oBuf.bindMemory(to: UInt8.self).baseAddress,
                                cap,
                                &written
                            )
                        }
                    }
                }
            }
        }
        guard rc == FENC_OK else {
            out.withUnsafeMutableBytes { if let p = $0.baseAddress { fenc_memzero(p, $0.count) } }
            throw FencError(rc)
        }
        out.count = written
        return out
    }

    /// Domain-separated 32-byte subkey derivation (HMAC-BLAKE2b-256).
    public func deriveSubkey(ikm: Data, context: Data = Data(), id: UInt64) throws -> Data {
        guard let raw else { throw FencError.usage }
        var out = Data(count: 32)
        let rc = ikm.withUnsafeBytes { iBuf in
            context.withUnsafeBytes { cBuf in
                out.withUnsafeMutableBytes { oBuf in
                    fenc_kdf_derive_subkey(
                        raw,
                        iBuf.bindMemory(to: UInt8.self).baseAddress,
                        ikm.count,
                        cBuf.bindMemory(to: UInt8.self).baseAddress,
                        context.count,
                        id,
                        oBuf.bindMemory(to: UInt8.self).baseAddress
                    )
                }
            }
        }
        guard rc == FENC_OK else {
            out.withUnsafeMutableBytes { if let p = $0.baseAddress { fenc_memzero(p, $0.count) } }
            throw FencError(rc)
        }
        return out
    }

    /// Constant-time SIMD RFC 4648 Base64 encode.
    public func base64Encode(_ data: Data) throws -> String {
        guard let raw else { throw FencError.usage }
        let cap = fenc_base64_encoded_size(data.count)
        if data.isEmpty { return "" }
        guard cap > 0 else { throw FencError.format }
        var out = Data(count: cap)
        var written = 0
        let rc = data.withUnsafeBytes { inBuf in
            out.withUnsafeMutableBytes { outBuf in
                fenc_base64_encode(
                    raw,
                    inBuf.bindMemory(to: UInt8.self).baseAddress,
                    data.count,
                    outBuf.bindMemory(to: CChar.self).baseAddress,
                    cap,
                    &written
                )
            }
        }
        guard rc == FENC_OK else { throw FencError(rc) }
        out.count = written
        return String(decoding: out, as: UTF8.self)
    }

    /// Constant-time SIMD RFC 4648 Base64 decode.
    public func base64Decode(_ text: String) throws -> Data {
        guard let raw else { throw FencError.usage }
        let utf8 = Data(text.utf8)
        let cap = fenc_base64_max_decoded_size(utf8.count)
        var out = Data(count: cap)
        var written = 0
        let rc = utf8.withUnsafeBytes { inBuf in
            out.withUnsafeMutableBytes { outBuf in
                fenc_base64_decode(
                    raw,
                    inBuf.bindMemory(to: CChar.self).baseAddress,
                    utf8.count,
                    outBuf.bindMemory(to: UInt8.self).baseAddress,
                    cap,
                    &written
                )
            }
        }
        guard rc == FENC_OK else {
            out.withUnsafeMutableBytes { if let p = $0.baseAddress { fenc_memzero(p, $0.count) } }
            throw FencError(rc)
        }
        out.count = written
        return out
    }

    /// Creates a forward-secret symmetric hash ratchet bound to this context.
    public func createRatchet(initialChainKey: Data) throws -> FencRatchet {
        guard let raw else { throw FencError.usage }
        guard initialChainKey.count == 32 else { throw FencError.usage }
        var r: OpaquePointer?
        let rc = initialChainKey.withUnsafeBytes { kBuf in
            fenc_ratchet_create(raw, kBuf.bindMemory(to: UInt8.self).baseAddress, &r)
        }
        guard rc == FENC_OK, let created = r else { throw FencError(rc) }
        return FencRatchet(ctx: self, raw: created)
    }

    fileprivate func unsafeRawContext() throws -> OpaquePointer {
        guard let raw else { throw FencError.usage }
        return raw
    }
}

/// Forward-secret symmetric hash ratchet bound to a `FencContext`.
public final class FencRatchet {
    private let ctx: FencContext
    private var raw: OpaquePointer?

    fileprivate init(ctx: FencContext, raw: OpaquePointer) {
        self.ctx = ctx
        self.raw = raw
    }

    deinit {
        if let raw {
            fenc_ratchet_destroy(raw)
        }
    }

    public var step: UInt64 {
        guard let raw else { return 0 }
        return fenc_ratchet_step(raw)
    }

    public func nextMessageKey() throws -> Data {
        guard let raw else { throw FencError.usage }
        let ctxRaw = try ctx.unsafeRawContext()
        var out = Data(count: 32)
        let rc = out.withUnsafeMutableBytes { oBuf in
            fenc_ratchet_next_message_key(ctxRaw, raw, oBuf.bindMemory(to: UInt8.self).baseAddress)
        }
        guard rc == FENC_OK else {
            out.withUnsafeMutableBytes { if let p = $0.baseAddress { fenc_memzero(p, $0.count) } }
            throw FencError(rc)
        }
        return out
    }
}
