// SPDX-License-Identifier: AGPL-3.0-or-later
// Links to other sites (GitHub, the website, upstream tools) open in a new tab.
for (const link of document.querySelectorAll('a[href^="http"]')) {
  if (new URL(link.href).host !== location.host) {
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
  }
}
