import {
  FENC_AEAD_XCHACHA20_POLY1305,
  FENC_KEY_HYBRID_XWING,
  FENC_KEY_PASSWORD,
  FENC_KEY_RAW_256,
  FENC_XWING_PUBLIC_KEY_BYTES,
  FENC_XWING_SECRET_KEY_BYTES,
  FencContext,
} from '../../../bindings/wasm/index.mjs';
import {
  FSK2_DEFAULT_CHUNK_SIZE,
  fsk2ChunkCount,
  fsk2DecryptBufferWebCrypto,
  fsk2EncryptBufferWebCrypto,
  fsk2InspectHeader,
} from '../../../bindings/wasm/webcrypto.mjs';

export type EngineKind = 'webcrypto-fsk2' | 'wasm-fenc';
export type ActionKind = 'encrypt' | 'decrypt';
export type InputKind = 'file' | 'text';
export type KeyModeKind = 'raw256' | 'password' | 'xwing';

export interface InspectInfo {
  format: 'FSK2' | 'FENC' | 'ARMOR' | 'UNKNOWN';
  summary: string;
  suggestedEngine?: EngineKind;
}

let wasmContextPromise: Promise<FencContext | null> | null = null;

export function getBasePath(): string {
  return document.documentElement.dataset.base?.replace(/\/$/, '') || '';
}

/**
 * Dynamically load the Emscripten WASM module from `${BASE}/wasm/fenc_wasm.js`
 * if it was built and bundled (CI/Emscripten). Returns null cleanly when absent.
 */
export async function loadWasmContext(): Promise<FencContext | null> {
  if (!wasmContextPromise) {
    wasmContextPromise = (async () => {
      const base = getBasePath();
      const moduleUrl = `${base}/wasm/fenc_wasm.js`;
      try {
        const imported = await import(/* @vite-ignore */ moduleUrl);
        const factory = imported.default || imported.createFencModule;
        if (typeof factory !== 'function') return null;
        const mod = await factory({
          locateFile: (path: string) => `${base}/wasm/${path}`,
        });
        return new FencContext(mod);
      } catch {
        return null;
      }
    })();
  }
  return wasmContextPromise;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    binary += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, '');
  const binary = atob(clean);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export function parseKeyMaterial(raw: string, expectedBytes: number, label: string): Uint8Array {
  const trimmed = raw.trim();
  if (!trimmed) throw new Error(`Missing ${label}.`);

  // Hex match (exact 2 * expectedBytes hex chars, optional 0x prefix)
  const noPrefix = trimmed.replace(/^0x/i, '').replace(/[\s:-]+/g, '');
  if (/^[0-9a-fA-F]+$/.test(noPrefix) && noPrefix.length === expectedBytes * 2) {
    const out = new Uint8Array(expectedBytes);
    for (let i = 0; i < expectedBytes; i++) {
      out[i] = parseInt(noPrefix.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  // Otherwise try Base64 (or stripped PEM armor)
  const stripped = trimmed
    .replace(/-----BEGIN [A-Z0-9 -]+-----/g, '')
    .replace(/-----END [A-Z0-9 -]+-----/g, '')
    .replace(/\s+/g, '');
  try {
    const decoded = base64ToBytes(stripped);
    if (decoded.length === expectedBytes) return decoded;
    throw new Error(
      `${label} must be ${expectedBytes} bytes (${expectedBytes * 2} hex chars or Base64), got ${decoded.length} bytes.`
    );
  } catch (err) {
    if (err instanceof Error && err.message.includes('must be')) throw err;
    throw new Error(`${label} is neither valid hex nor valid Base64 (${expectedBytes} bytes expected).`);
  }
}

export function wrapArmor(label: string, bytes: Uint8Array): string {
  const b64 = bytesToBase64(bytes);
  const lines: string[] = [`-----BEGIN ${label}-----`];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  lines.push(`-----END ${label}-----`);
  return lines.join('\n');
}

export function unwrapArmor(input: string): { label: string | null; bytes: Uint8Array } {
  const trimmed = input.trim();
  const match = trimmed.match(/^-----BEGIN ([A-Z0-9 -]+)-----\r?\n([\s\S]+?)\r?\n-----END \1-----$/);
  if (match) {
    return { label: match[1], bytes: base64ToBytes(match[2]) };
  }
  return { label: null, bytes: base64ToBytes(trimmed) };
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

export function formatThroughput(bytes: number, elapsedMs: number): string {
  if (bytes <= 0 || elapsedMs <= 0) return '—';
  const bps = bytes / (elapsedMs / 1000);
  if (bps >= 1024 * 1024 * 1024) return `${(bps / (1024 * 1024 * 1024)).toFixed(2)} GiB/s`;
  if (bps >= 1024 * 1024) return `${(bps / (1024 * 1024)).toFixed(1)} MiB/s`;
  if (bps >= 1024) return `${(bps / 1024).toFixed(1)} KiB/s`;
  return `${Math.round(bps)} B/s`;
}

export function inspectPayload(bytes: Uint8Array): InspectInfo {
  if (bytes.length >= 4) {
    const magic = String.fromCharCode(bytes[0], bytes[1], bytes[2], bytes[3]);
    if (magic === 'FSK2') {
      try {
        const info = fsk2InspectHeader(bytes);
        const chunks = fsk2ChunkCount(info.totalPlaintextBytes, info.chunkSize);
        const aead = info.aeadId === 2 ? 'AES-256-GCM' : info.aeadId === 1 ? 'XChaCha20-Poly1305' : `AEAD #${info.aeadId}`;
        return {
          format: 'FSK2',
          suggestedEngine: 'webcrypto-fsk2',
          summary: `FSK2 v${info.version} · ${aead} · ${formatBytes(Number(info.totalPlaintextBytes))} plaintext · ${chunks} chunk${chunks === 1n ? '' : 's'} (${formatBytes(info.chunkSize)}/chunk)`,
        };
      } catch (err) {
        return {
          format: 'FSK2',
          suggestedEngine: 'webcrypto-fsk2',
          summary: `FSK2 header detected (${err instanceof Error ? err.message : 'invalid header'})`,
        };
      }
    }
    if (magic === 'FENC') {
      const ver = bytes.length > 4 ? bytes[4] : 0;
      const modeByte = bytes.length > 5 ? bytes[5] : 0;
      const aeadByte = bytes.length > 6 ? bytes[6] : 0;
      const modeLabel =
        modeByte === 1 ? 'Password (Argon2id)' : modeByte === 2 ? 'Raw-256' : modeByte === 3 ? 'X-Wing PQ' : `Mode #${modeByte}`;
      const aeadLabel = aeadByte === 1 ? 'XChaCha20-Poly1305' : aeadByte === 2 ? 'AES-256-GCM' : `AEAD #${aeadByte}`;
      return {
        format: 'FENC',
        suggestedEngine: 'wasm-fenc',
        summary: `FENC v${ver} · ${aeadLabel} · ${modeLabel} · ${formatBytes(bytes.length)} total`,
      };
    }
  }
  return {
    format: 'UNKNOWN',
    summary: `Unencrypted / raw payload (${formatBytes(bytes.length)})`,
  };
}

export function generateRandomKey32(): Uint8Array {
  const key = new Uint8Array(32);
  crypto.getRandomValues(key);
  return key;
}

export async function runEncrypt(params: {
  engine: EngineKind;
  keyMode: KeyModeKind;
  plaintext: Uint8Array;
  secretText: string;
  argon2MemKib?: number;
  armorText?: boolean;
  textEncoding?: 'armor' | 'base64';
}): Promise<{ output: Uint8Array; textOutput?: string; elapsedMs: number; extension: string }> {
  const t0 = performance.now();
  let secretBytes: Uint8Array | null = null;
  try {
    if (params.engine === 'webcrypto-fsk2') {
      secretBytes = parseKeyMaterial(params.secretText, 32, '256-bit key');
      const output = await fsk2EncryptBufferWebCrypto(secretBytes, params.plaintext, FSK2_DEFAULT_CHUNK_SIZE);
      const elapsedMs = performance.now() - t0;
      const textOutput = params.armorText
        ? params.textEncoding === 'base64'
          ? bytesToBase64(output)
          : wrapArmor('FENC FSK2 CONTAINER', output)
        : undefined;
      return {
        output,
        textOutput,
        elapsedMs,
        extension: '.fsk2',
      };
    }

    const ctx = await loadWasmContext();
    if (!ctx) {
      throw new Error(
        'WASM module (fenc_wasm.js) is not loaded in this build. Switch to WebCrypto (FSK2 AES-256-GCM) or build fenc_wasm.js with Emscripten.'
      );
    }

    let mode = FENC_KEY_RAW_256;
    if (params.keyMode === 'password') {
      if (!params.secretText) throw new Error('Enter a passphrase for Argon2id encryption.');
      mode = FENC_KEY_PASSWORD;
      secretBytes = new TextEncoder().encode(params.secretText);
    } else if (params.keyMode === 'xwing') {
      mode = FENC_KEY_HYBRID_XWING;
      secretBytes = parseKeyMaterial(params.secretText, FENC_XWING_PUBLIC_KEY_BYTES, 'X-Wing public key');
    } else {
      mode = FENC_KEY_RAW_256;
      secretBytes = parseKeyMaterial(params.secretText, 32, '256-bit key');
    }

    let output: Uint8Array;
    if (mode === FENC_KEY_RAW_256 && params.plaintext.length >= 4 * 1024 * 1024) {
      // Stream large Raw-256 payloads in 1 MiB slices via EncryptSession
      const sess = ctx.createEncryptSession(secretBytes, FENC_AEAD_XCHACHA20_POLY1305, 0);
      const chunks: Uint8Array[] = [];
      let totalOut = 0;
      const sliceSize = 1024 * 1024;
      try {
        for (let off = 0; off < params.plaintext.length; off += sliceSize) {
          const slice = params.plaintext.subarray(off, Math.min(off + sliceSize, params.plaintext.length));
          const res = sess.update(slice, slice.length + 65536);
          if (res.output.length > 0) {
            chunks.push(res.output);
            totalOut += res.output.length;
          }
        }
        const fin = sess.finish(131072);
        if (fin.output.length > 0) {
          chunks.push(fin.output);
          totalOut += fin.output.length;
        }
      } finally {
        sess.dispose();
      }
      output = new Uint8Array(totalOut);
      let pos = 0;
      for (const c of chunks) {
        output.set(c, pos);
        pos += c.length;
      }
    } else {
      output = ctx.encryptWithMode(params.plaintext, mode, secretBytes, {
        aeadId: FENC_AEAD_XCHACHA20_POLY1305,
        memKib: params.keyMode === 'password' ? params.argon2MemKib || 65536 : 0,
        iterations: params.keyMode === 'password' ? 3 : 0,
        parallelism: params.keyMode === 'password' ? 1 : 0,
      });
    }
    const elapsedMs = performance.now() - t0;
    const textOutput = params.armorText
      ? params.textEncoding === 'base64'
        ? ctx.base64Encode(output)
        : ctx.armorEncode('FENC MESSAGE', output)
      : undefined;
    return {
      output,
      textOutput,
      elapsedMs,
      extension: '.fenc',
    };
  } finally {
    secretBytes?.fill(0);
  }
}

export async function runDecrypt(params: {
  engine: EngineKind;
  keyMode: KeyModeKind;
  ciphertext: Uint8Array;
  secretText: string;
  maxMemKib?: number;
}): Promise<{ output: Uint8Array; elapsedMs: number }> {
  const t0 = performance.now();
  let secretBytes: Uint8Array | null = null;
  try {
    if (params.engine === 'webcrypto-fsk2') {
      secretBytes = parseKeyMaterial(params.secretText, 32, '256-bit key');
      const output = await fsk2DecryptBufferWebCrypto(secretBytes, params.ciphertext);
      return { output, elapsedMs: performance.now() - t0 };
    }

    const ctx = await loadWasmContext();
    if (!ctx) {
      throw new Error(
        'WASM module (fenc_wasm.js) is not loaded in this build. Switch to WebCrypto (FSK2) or build fenc_wasm.js with Emscripten.'
      );
    }

    let mode = FENC_KEY_RAW_256;
    if (params.keyMode === 'password') {
      if (!params.secretText) throw new Error('Enter the passphrase used to encrypt this payload.');
      mode = FENC_KEY_PASSWORD;
      secretBytes = new TextEncoder().encode(params.secretText);
    } else if (params.keyMode === 'xwing') {
      mode = FENC_KEY_HYBRID_XWING;
      secretBytes = parseKeyMaterial(params.secretText, FENC_XWING_SECRET_KEY_BYTES, 'X-Wing secret key');
    } else {
      mode = FENC_KEY_RAW_256;
      secretBytes = parseKeyMaterial(params.secretText, 32, '256-bit key');
    }

    const output = ctx.decryptWithMode(params.ciphertext, mode, secretBytes, {
      maxMemKib: params.keyMode === 'password' ? params.maxMemKib || 262144 : 0,
    });
    return { output, elapsedMs: performance.now() - t0 };
  } finally {
    secretBytes?.fill(0);
  }
}

export async function generateXWingKeys(): Promise<{ publicKeyB64: string; secretKeyB64: string }> {
  const ctx = await loadWasmContext();
  if (!ctx) {
    throw new Error('X-Wing keypair generation requires the fenc WASM module.');
  }
  const { publicKey, secretKey } = ctx.generateXWingKeypair();
  try {
    return {
      publicKeyB64: bytesToBase64(publicKey),
      secretKeyB64: bytesToBase64(secretKey),
    };
  } finally {
    secretKey.fill(0);
  }
}
