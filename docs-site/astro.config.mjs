import { defineConfig } from 'astro/config';

// GitHub Pages project site: https://ahmedowm.github.io/fenc/
const base = '/fenc/';

/**
 * Rewrite root-relative links and image sources written in Markdown so they
 * carry the GitHub Pages base prefix at build time.
 */
function rehypeBaseLinks() {
  const prefix = base.replace(/\/$/, '');

  const walk = (node) => {
    if (
      node.type === 'element' &&
      (node.tagName === 'a' || node.tagName === 'img')
    ) {
      const attribute = node.tagName === 'a' ? 'href' : 'src';
      const value = node.properties?.[attribute];
      if (
        typeof value === 'string' &&
        value.startsWith('/') &&
        !value.startsWith('//') &&
        value !== prefix &&
        !value.startsWith(`${prefix}/`)
      ) {
        node.properties[attribute] = `${prefix}${value}`;
      }
    }
    if (Array.isArray(node.children)) {
      node.children.forEach(walk);
    }
  };

  return (tree) => walk(tree);
}

export default defineConfig({
  site: 'https://ahmedowm.github.io',
  base,
  output: 'static',
  markdown: {
    rehypePlugins: [rehypeBaseLinks],
  },
});
