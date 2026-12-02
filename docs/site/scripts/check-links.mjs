// SPDX-License-Identifier: AGPL-3.0-or-later
// Fails the build if a page links to a page or an anchor that the site does not have.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

const DIST = new URL('../dist/', import.meta.url).pathname;
const SKIP = ['/_astro', '/pagefind', '/favicon', '/sitemap'];

function pages(dir) {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return pages(path);
    return path.endsWith('.html') ? [path] : [];
  });
}

const html = new Map(pages(DIST).map((path) => [path, readFileSync(path, 'utf8')]));
const ids = new Map(
  [...html].map(([path, text]) => [path, new Set([...text.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]))]),
);

const broken = [];
for (const [path, text] of html) {
  for (const [, href] of text.matchAll(/href="(\/[^"]*)"/g)) {
    if (SKIP.some((prefix) => href.startsWith(prefix))) continue;
    const [route, anchor] = href.replaceAll('&amp;', '&').split('#');
    const target = join(DIST, route, route.endsWith('/') ? 'index.html' : '');
    const from = relative(DIST, path);
    if (!html.has(target)) broken.push(`${from}: ${href} (no such page)`);
    else if (anchor && !ids.get(target).has(decodeURIComponent(anchor)))
      broken.push(`${from}: ${href} (no such anchor)`);
  }
}

if (broken.length > 0) {
  console.error([...new Set(broken)].join('\n'));
  process.exit(1);
}
console.log(`Links checked on ${html.size} pages.`);
