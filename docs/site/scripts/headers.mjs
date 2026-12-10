// SPDX-License-Identifier: AGPL-3.0-or-later
// Writes dist/_headers for Cloudflare Pages after the build: security headers, and a
// Content-Security-Policy that allows Starlight's inline scripts by their SHA-256 hash
// and nothing else. Run by `npm run build`.
import { createHash } from 'node:crypto';
import { readdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

const dist = new URL('../dist/', import.meta.url).pathname;

async function* html(dir) {
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) yield* html(path);
    else if (entry.name.endsWith('.html')) yield path;
  }
}

const hashes = new Set();
const inline = /<script(?![^>]*\ssrc=)[^>]*>([\s\S]*?)<\/script>/g;
for await (const file of html(dist)) {
  for (const [, body] of (await readFile(file, 'utf8')).matchAll(inline)) {
    if (body.trim()) hashes.add(`'sha256-${createHash('sha256').update(body).digest('base64')}'`);
  }
}

const csp = [
  "default-src 'none'",
  // Search (Pagefind) runs WebAssembly.
  `script-src 'self' 'wasm-unsafe-eval' ${[...hashes].sort().join(' ')}`,
  // Starlight sets a few style attributes; styles cannot run code.
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self' data:",
  "connect-src 'self'",
  "manifest-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
  'upgrade-insecure-requests',
].join('; ');

const headers = `# Written by scripts/headers.mjs at build time. Do not edit by hand.
/*
  Content-Security-Policy: ${csp}
  Strict-Transport-Security: max-age=63072000; includeSubDomains
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()
  Cross-Origin-Opener-Policy: same-origin

/_astro/*
  Cache-Control: public, max-age=31536000, immutable

# Preview deployments (*.pages.dev) must not be indexed.
https://:project.pages.dev/*
  X-Robots-Tag: noindex
`;

await writeFile(join(dist, '_headers'), headers);
console.log(`wrote dist/_headers with ${hashes.size} inline script hashes`);
