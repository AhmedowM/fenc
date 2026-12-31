export interface NavItem {
  label: string;
  slug: string;
  href: string;
}

export interface NavGroup {
  id: string;
  label: string;
  href: string;
  items: NavItem[];
}

export const TOP_NAV: Array<{ id: string; label: string; href: string }> = [
  { id: 'getting-started', label: 'Getting Started', href: '/getting-started/' },
  { id: 'guides', label: 'Guides', href: '/guides/' },
  { id: 'reference', label: 'Reference', href: '/reference/' },
  { id: 'concepts', label: 'Concepts', href: '/concepts/' },
  { id: 'tool', label: 'Web Tool', href: '/tool/' },
  { id: 'download', label: 'Download', href: '/download/' },
];

export const SIDEBAR_GROUPS: NavGroup[] = [
  {
    id: 'getting-started',
    label: 'Getting Started',
    href: '/getting-started/',
    items: [
      { label: 'Introduction', slug: 'getting-started/index', href: '/getting-started/' },
      { label: 'Installation', slug: 'getting-started/installation', href: '/getting-started/installation' },
      { label: 'Quick Start', slug: 'getting-started/quickstart', href: '/getting-started/quickstart' },
    ],
  },
  {
    id: 'guides',
    label: 'Guides',
    href: '/guides/',
    items: [
      { label: 'Guides Overview', slug: 'guides/index', href: '/guides/' },
      { label: 'CLI Usage', slug: 'guides/cli', href: '/guides/cli' },
      { label: 'C++23 & C11 Integration', slug: 'guides/library', href: '/guides/library' },
      { label: 'WebAssembly & WebCrypto', slug: 'guides/wasm', href: '/guides/wasm' },
      { label: 'Build from Source', slug: 'guides/build-from-source', href: '/guides/build-from-source' },
    ],
  },
  {
    id: 'reference',
    label: 'Reference',
    href: '/reference/',
    items: [
      { label: 'Reference Overview', slug: 'reference/index', href: '/reference/' },
      { label: 'API Reference', slug: 'reference/api/index', href: '/reference/api/' },
      { label: 'Wire Formats (SPEC)', slug: 'reference/wire-formats', href: '/reference/wire-formats' },
      { label: 'Benchmarks', slug: 'reference/benchmarks', href: '/reference/benchmarks' },
    ],
  },
  {
    id: 'concepts',
    label: 'Concepts',
    href: '/concepts/',
    items: [
      { label: 'Concepts Overview', slug: 'concepts/index', href: '/concepts/' },
      { label: 'Architecture', slug: 'concepts/architecture', href: '/concepts/architecture' },
      { label: 'Post-Quantum Security', slug: 'concepts/security', href: '/concepts/security' },
    ],
  },
  {
    id: 'project',
    label: 'Project',
    href: '/tool/',
    items: [
      { label: 'Web Encrypt / Decrypt Tool', slug: 'tool', href: '/tool/' },
      { label: 'Download', slug: 'download', href: '/download/' },
      { label: 'Release Notes', slug: 'release-notes', href: '/release-notes' },
      { label: 'Contributing', slug: 'contributing', href: '/contributing' },
    ],
  },
];

export const FLAT_PAGES: NavItem[] = SIDEBAR_GROUPS.flatMap((group) => group.items);

export function normalizeSlug(slug: string): string {
  const clean = slug.replace(/^\/+|\/+$/g, '');
  if (!clean) return 'index';
  return clean;
}

export function isItemActive(itemSlug: string, currentPage: string): boolean {
  const normCurrent = normalizeSlug(currentPage);
  const normItem = normalizeSlug(itemSlug);
  if (normCurrent === normItem) return true;
  if (normItem.endsWith('/index')) {
    const dir = normItem.slice(0, -6);
    if (normCurrent === dir) return true;
  }
  if (normItem === 'reference/api/index' && normCurrent.startsWith('reference/api/')) {
    return true;
  }
  return false;
}

export function getNeighbors(currentPage: string): { prev: NavItem | null; next: NavItem | null } {
  const norm = normalizeSlug(currentPage);
  const idx = FLAT_PAGES.findIndex(
    (p) => isItemActive(p.slug, norm) && !norm.startsWith('reference/api/')
  );
  if (idx === -1) return { prev: null, next: null };
  return {
    prev: idx > 0 ? FLAT_PAGES[idx - 1] : null,
    next: idx < FLAT_PAGES.length - 1 ? FLAT_PAGES[idx + 1] : null,
  };
}

export function getBreadcrumbs(
  currentPage: string,
  title: string
): Array<{ label: string; href?: string }> {
  const norm = normalizeSlug(currentPage);
  if (norm === 'index' || norm === '404' || norm === 'search' || norm === 'tool') return [];
  const crumbs: Array<{ label: string; href?: string }> = [
    { label: 'Docs', href: '/getting-started/' },
  ];

  for (const group of SIDEBAR_GROUPS) {
    const match = group.items.find((item) => isItemActive(item.slug, norm));
    if (match) {
      if (group.id !== 'project' && norm !== `${group.id}/index` && norm !== group.id) {
        crumbs.push({ label: group.label, href: group.href });
      }
      if (norm.startsWith('reference/api/') && norm !== 'reference/api/index') {
        crumbs.push({ label: 'API Reference', href: '/reference/api/' });
      }
      crumbs.push({ label: title });
      return crumbs;
    }
  }

  crumbs.push({ label: title });
  return crumbs;
}
