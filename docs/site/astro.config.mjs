// SPDX-License-Identifier: AGPL-3.0-or-later
// @ts-check
import starlight from '@astrojs/starlight';
import { defineConfig } from 'astro/config';
import starlightOpenAPI, { openAPISidebarGroups } from 'starlight-openapi';

const REPO = 'https://github.com/lykoisec/lykoi';

export default defineConfig({
  site: 'https://docs.lykoi.app',
  // The logo lives in assets/brand at the repository root, outside this project.
  vite: { server: { fs: { allow: ['.', '../../assets/brand'] } } },
  integrations: [
    starlight({
      title: 'Lykoi',
      description:
        'Documentation for Lykoi, the open source context layer that links the security tools you already run.',
      logo: {
        light: '../../assets/brand/lykoi-mark-light.svg',
        dark: '../../assets/brand/lykoi-mark-dark.svg',
        alt: 'Lykoi',
      },
      favicon: '/favicon.svg',
      // A file, not an inline script, so a strict Content-Security-Policy can allow it.
      head: [{ tag: 'script', attrs: { src: '/external-links.js', defer: true } }],
      social: [{ icon: 'github', label: 'GitHub', href: REPO }],
      editLink: { baseUrl: `${REPO}/edit/main/docs/site/` },
      lastUpdated: false,
      components: {
        ThemeProvider: './src/components/ThemeProvider.astro',
        ThemeSelect: './src/components/ThemeSelect.astro',
      },
      customCss: [
        '@fontsource/space-grotesk/400.css',
        '@fontsource/space-grotesk/500.css',
        '@fontsource/space-grotesk/600.css',
        '@fontsource/jetbrains-mono/400.css',
        '@fontsource/jetbrains-mono/600.css',
        './src/styles/theme.css',
      ],
      plugins: [
        starlightOpenAPI([
          {
            base: 'api/reference',
            schema: '../../api/openapi.json',
            sidebar: { label: 'API reference', collapsed: true },
          },
        ]),
      ],
      sidebar: [
        { label: 'Start here', items: [{ autogenerate: { directory: 'start' } }] },
        { label: 'Concepts', items: [{ autogenerate: { directory: 'concepts' } }] },
        { label: 'Install and run', items: [{ autogenerate: { directory: 'install' } }] },
        { label: 'Sources', items: [{ autogenerate: { directory: 'sources' } }] },
        { label: 'Use the portal', items: [{ autogenerate: { directory: 'portal' } }] },
        { label: 'API and MCP', items: [{ autogenerate: { directory: 'api' } }] },
        ...openAPISidebarGroups,
        { label: 'Reference', items: [{ autogenerate: { directory: 'reference' } }] },
        { label: 'Contribute', items: [{ autogenerate: { directory: 'contribute' } }] },
      ],
    }),
  ],
});
