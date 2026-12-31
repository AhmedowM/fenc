/**
 * Resolve project version using cmake/version.cmake precedence:
 *   1. FENC_PROJECT_VERSION env var
 *   2. git describe --tags --abbrev=0
 *   3. CMakeLists.txt project(fenc VERSION ...)
 *   4. fallback 0.28.1
 *
 * Emits src/data/project-meta.json and public/assets/og.svg.
 */
import { execSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

const siteRoot = process.cwd();
const repoRoot = resolve(siteRoot, '..');
const metaPath = join(siteRoot, 'src', 'data', 'project-meta.json');
const ogSvgPath = join(siteRoot, 'public', 'assets', 'og.svg');

function normalizeTag(raw) {
  const trimmed = (raw || '').trim();
  const m = trimmed.match(/^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/);
  if (!m) return null;
  return { version: m[1], tag: `v${m[1]}` };
}

function resolveVersion() {
  if (process.env.FENC_PROJECT_VERSION) {
    const parsed = normalizeTag(process.env.FENC_PROJECT_VERSION);
    if (parsed) return { ...parsed, source: 'env' };
  }

  try {
    const gitTag = execSync('git describe --tags --abbrev=0', {
      cwd: repoRoot,
      stdio: ['ignore', 'pipe', 'ignore'],
      encoding: 'utf8',
    });
    const parsed = normalizeTag(gitTag);
    if (parsed) return { ...parsed, source: 'git' };
  } catch {
    // Git unavailable or no tags
  }

  const cmakeLists = join(repoRoot, 'CMakeLists.txt');
  if (existsSync(cmakeLists)) {
    const text = readFileSync(cmakeLists, 'utf8');
    const m = text.match(/project\s*\(\s*fenc[\s\S]*?VERSION\s+([0-9]+\.[0-9]+\.[0-9]+)/i);
    if (m) {
      const parsed = normalizeTag(m[1]);
      if (parsed) return { ...parsed, source: 'CMakeLists.txt' };
    }
  }

  return { version: '0.28.1', tag: 'v0.28.1', source: 'fallback' };
}

function buildOgSvg(tag) {
  return `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" fill="none">
  <rect width="1200" height="630" fill="#090c10"/>
  <g opacity="0.1" stroke="#2dd4bf" stroke-width="1">
    <path d="M0 126H1200M0 252H1200M0 378H1200M0 504H1200M150 0V630M350 0V630M550 0V630M750 0V630M950 0V630"/>
  </g>
  <rect x="84" y="84" width="1032" height="462" rx="14" fill="#0f141b" stroke="rgba(45,212,191,0.28)"/>
  <g transform="translate(148 166) scale(2.8)">
    <path d="M16 4.5 26 9.5v8.2c0 4.6-4.2 8.2-10 9.8-5.8-1.6-10-5.2-10-9.8V9.5L16 4.5Z" stroke="#2dd4bf" stroke-width="2" stroke-linejoin="round"/>
    <rect x="11.5" y="14.5" width="9" height="7" rx="1.5" fill="#2dd4bf"/>
    <path d="M13.5 14.5v-2a2.5 2.5 0 0 1 5 0v2" stroke="#2dd4bf" stroke-width="2" stroke-linecap="round"/>
  </g>
  <text x="260" y="236" fill="#ecf1f7" font-family="Segoe UI, system-ui, sans-serif" font-weight="700" font-size="78" letter-spacing="-2">fenc</text>
  <text x="148" y="336" fill="#9aa7b8" font-family="Segoe UI, system-ui, sans-serif" font-size="28">Misuse-resistant, post-quantum-ready C++23 streaming encryption library.</text>
  <text x="148" y="380" fill="#7d8ca1" font-family="Consolas, monospace" font-size="20">XChaCha20-Poly1305 · AES-256-GCM · Argon2id · X-Wing · ML-DSA-65 · SLH-DSA</text>
  <rect x="148" y="432" width="286" height="44" rx="8" fill="rgba(45,212,191,0.12)" stroke="rgba(45,212,191,0.4)"/>
  <circle cx="176" cy="454" r="5" fill="#4ade80"/>
  <text x="194" y="461" fill="#2dd4bf" font-family="Consolas, monospace" font-size="19">${tag} · Apache-2.0 / MIT</text>
</svg>
`;
}

const info = resolveVersion();
mkdirSync(dirname(metaPath), { recursive: true });
writeFileSync(
  metaPath,
  JSON.stringify({ version: info.version, tag: info.tag, source: info.source }, null, 2) + '\n',
  'utf8'
);

mkdirSync(dirname(ogSvgPath), { recursive: true });
writeFileSync(ogSvgPath, buildOgSvg(info.tag), 'utf8');
console.log(`Project metadata: ${info.tag} (${info.source})`);
