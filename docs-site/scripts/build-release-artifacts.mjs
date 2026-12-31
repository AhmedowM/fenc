/**
 * Fetch GitHub Release artifacts for the Download page at build time.
 * Gracefully falls back to an empty list if offline or rate-limited.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

const REPO = 'AhmedowM/fenc';
const PACKAGE_RE = /\.(tar\.gz|zip|aar)$/i;
const siteRoot = process.cwd();
const metaPath = join(siteRoot, 'src', 'data', 'project-meta.json');
const outPath = join(siteRoot, 'src', 'data', 'release-artifacts.json');

function classifyAsset(name) {
  const lower = name.toLowerCase();
  let os = 'Other';
  let arch = 'any';
  let variant = 'SDK + CLI';

  if (lower.includes('linux')) os = 'Linux';
  else if (lower.includes('macos') || lower.includes('darwin')) os = 'macOS';
  else if (lower.includes('windows') || lower.includes('win')) os = 'Windows';
  else if (lower.includes('android')) os = 'Android';
  else if (lower.includes('wasm')) os = 'WebAssembly';
  else if (lower.includes('amalgamation')) os = 'Amalgamation';

  if (lower.includes('x86_64') || lower.includes('amd64') || lower.includes('x64')) arch = 'x86_64';
  else if (lower.includes('arm64') || lower.includes('aarch64')) arch = 'arm64';
  else if (lower.includes('wasm32')) arch = 'wasm32';
  else if (lower.includes('universal')) arch = 'universal';

  if (lower.includes('amalgamation')) variant = 'Single-header + source';
  else if (lower.includes('wasm')) variant = 'Emscripten static libs';
  else if (lower.includes('android')) variant = 'NDK static libs';
  else if (lower.includes('minimal') || lower.includes('cli')) variant = 'CLI';

  return { os, arch, variant };
}

function parseSha256Sums(rawText) {
  const map = new Map();
  for (const line of (rawText || '').split(/\r?\n/)) {
    const m = line.trim().match(/^([a-fA-F0-9]{64})\s+\*?(.+)$/);
    if (m) map.set(m[2].trim(), m[1].toLowerCase());
  }
  return map;
}

async function fetchJson(url, headers) {
  const res = await fetch(url, { headers, signal: AbortSignal.timeout(8000) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

async function fetchText(url, headers) {
  const res = await fetch(url, { headers, signal: AbortSignal.timeout(8000) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.text();
}

async function run() {
  let currentTag = null;
  if (existsSync(metaPath)) {
    try {
      currentTag = JSON.parse(readFileSync(metaPath, 'utf8')).tag || null;
    } catch {
      // ignore
    }
  }

  const headers = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'fenc-docs-builder',
  };
  if (process.env.GITHUB_TOKEN) {
    headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  }

  let payload = {
    release: null,
    pendingTag: currentTag,
    assets: [],
    checksumUrl: null,
  };

  try {
    const releases = await fetchJson(
      `https://api.github.com/repos/${REPO}/releases?per_page=10`,
      headers
    );
    const published = (releases || []).filter(
      (r) => !r.draft && Array.isArray(r.assets) && r.assets.some((a) => PACKAGE_RE.test(a.name))
    );

    if (published.length > 0) {
      const chosen = (currentTag && published.find((r) => r.tag_name === currentTag)) || published[0];
      const pendingTag = currentTag && chosen.tag_name !== currentTag ? currentTag : null;
      const checksumAsset = chosen.assets.find((a) => /^SHA256SUMS(\.txt)?$/i.test(a.name)) || null;

      let checksumMap = new Map();
      if (checksumAsset?.browser_download_url) {
        try {
          checksumMap = parseSha256Sums(await fetchText(checksumAsset.browser_download_url, headers));
        } catch {
          // ignore checksum download error
        }
      }

      const assets = chosen.assets
        .filter((a) => PACKAGE_RE.test(a.name))
        .map((a) => {
          const meta = classifyAsset(a.name);
          return {
            name: a.name,
            size: a.size || 0,
            url: a.browser_download_url,
            os: meta.os,
            arch: meta.arch,
            variant: meta.variant,
            sha256: checksumMap.get(a.name) || null,
          };
        });

      payload = {
        release: {
          tag: chosen.tag_name,
          name: chosen.name || chosen.tag_name,
          publishedAt: chosen.published_at || null,
          htmlUrl: chosen.html_url || `https://github.com/${REPO}/releases/tag/${chosen.tag_name}`,
          prerelease: Boolean(chosen.prerelease),
        },
        pendingTag,
        assets,
        checksumUrl: checksumAsset ? checksumAsset.browser_download_url : null,
      };
    }
  } catch (err) {
    console.warn(`Release artifacts fetch skipped (${err.message}); using empty fallback.`);
  }

  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, JSON.stringify(payload, null, 2) + '\n', 'utf8');
  console.log(`Release artifacts: ${payload.assets.length} assets (${payload.release?.tag || 'none'})`);
}

run();
