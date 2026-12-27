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
}
