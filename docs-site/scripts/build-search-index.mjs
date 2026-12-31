/**
 * Build client-side search index for fenc docs site.
 * Reads Markdown docs, generated Doxygen API JSON, and static Astro tool/download routes.
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { extname, join, relative } from 'node:path';

const docsRoot = join(process.cwd(), 'src', 'content', 'docs');
const publicDir = join(process.cwd(), 'public');
const apiCatalogPath = join(process.cwd(), 'src', 'data', 'doxygen-api.json');

function parseFrontmatter(content) {
  const match = content.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n/);
  if (!match) return {};
  const fm = {};
  for (const line of match[1].split('\n')) {
    const colonIdx = line.indexOf(':');
    if (colonIdx > 0) {
      const key = line.slice(0, colonIdx).trim();
      let val = line.slice(colonIdx + 1).trim();
      if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
        val = val.slice(1, -1);
      }
      fm[key] = val;
    }
  }
  return fm;
}

function stripMarkdown(md) {
  return md
    .replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n/, '')
    .replace(/```[\w-]*\r?\n([\s\S]*?)```/g, '$1')
    .replace(/!\[[^\]]*\]\([^)]*\)/g, ' ')
    .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
    .replace(/<[^>]+>/g, ' ')
    .replace(/^#{1,6}\s+/gm, '')
    .replace(/[*_~]/g, '')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/\s+/g, ' ')
    .trim();
}

function walkDir(dir, fileList = []) {
  if (!existsSync(dir)) return fileList;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) walkDir(fullPath, fileList);
    else if (entry.isFile() && extname(entry.name) === '.md') fileList.push(fullPath);
  }
  return fileList;
}

function slugToUrl(slug) {
  if (slug === 'index') return '/';
  if (slug.endsWith('/index')) return `/${slug.slice(0, -6)}/`;
  return `/${slug}/`;
}

function normalize(value) {
  return value
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[^\p{Letter}\p{Number}]+/gu, ' ')
    .trim();
}

function build() {
  const index = [];

  for (const filePath of walkDir(docsRoot)) {
    const content = readFileSync(filePath, 'utf8');
    const fm = parseFrontmatter(content);
    const relPath = relative(docsRoot, filePath).replace(/\\/g, '/');
    const slug = relPath.replace(/\.md$/, '');
    const url = slugToUrl(slug);
    const body = stripMarkdown(content);
    const title = fm.title || slug;
    const description = fm.description || '';
    index.push({
      title,
      description,
      url,
      section: slug.split('/')[0],
      searchText: normalize(`${title} ${description} ${body}`),
    });
  }

  if (existsSync(apiCatalogPath)) {
    const apiCatalog = JSON.parse(readFileSync(apiCatalogPath, 'utf8'));
    for (const compound of apiCatalog.compounds || []) {
      const memberText = (compound.members || [])
        .map((member) => `${member.name || ''} ${member.brief || ''}`)
        .join(' ');
      index.push({
        title: `${compound.name}`,
        description: compound.brief || `Generated ${compound.kind || 'API'} reference`,
        searchText: normalize(`${compound.name} ${memberText}`),
        url: `/reference/api/${compound.id}/`,
        section: 'reference',
        kind: 'doxygen',
      });
    }
  }

  const staticPages = [
    {
      title: 'Web Encrypt / Decrypt Tool',
      description: 'Encrypt and decrypt files or text 100% locally in your browser via fenc WebAssembly and WebCrypto.',
      url: '/tool/',
      section: 'tool',
      searchText: normalize(
        'Web Encrypt Decrypt Tool WASM WebCrypto FENC FSK2 XChaCha20-Poly1305 AES-256-GCM Argon2id X-Wing Armor Base64 local browser'
      ),
    },
    {
      title: 'Download',
      description: 'Download prebuilt fenc binaries, C++23 SDK packages, Android/WASM archives, amalgamation, and SHA-256 checksums.',
      url: '/download/',
      section: 'download',
      searchText: normalize('Download fenc binaries Linux macOS Windows Android WASM amalgamation tar.gz zip SHA256'),
    },
  ];

  for (const page of staticPages) {
    if (!index.some((entry) => entry.url === page.url)) index.push(page);
  }

  mkdirSync(publicDir, { recursive: true });
  writeFileSync(join(publicDir, 'search-index.json'), JSON.stringify(index), 'utf8');
  console.log(`Search index built: ${index.length} entries`);
}

build();
