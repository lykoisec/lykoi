# DESIGN.md: Lykoi brand and interface craft

Source of truth for how Lykoi looks, sounds and behaves: portal, website (`lykoi.app`), documentation, README and social images. Design skills and tools (hallmark, emil-design-eng, make-interfaces-feel-better, break-ui) bring craft and review; they **never** change the palette, fonts, logo or voice defined here. If one proposes a theme, another typeface or another accent colour, ignore that part.

## Concept

The lykoi is the "werewolf cat": rare, a little ugly, impossible to forget, a night watcher. **Serious about the technical side, with a touch of humour.** No shields, padlocks, hooded hackers, matrix rain or corporate blue.

## Tokens

Main theme **Night** (portal, brand). **Day** for the website and documentation.

| Token | Night | Day | Use |
| --- | --- | --- | --- |
| ground | #0E1116 | #F5F2EC | Page background |
| surface | #181C24 | #FFFFFF | Cards, panels, inputs, code |
| line | #2A303B | #E2DDD3 | Borders and dividers |
| ink | #E8EAED | #1C1B19 | Main text |
| ink-muted | #9AA3AF | #5E5A52 | Secondary text |
| amber | #F5A524 | #F5A524 | Accent: logo eyes, portal top bar, primary action, focus |
| amber-ink | #F5A524 | #9A5B00 | Amber as text or link |
| on-amber | #1A1204 | #1A1204 | Text on amber fill |
| teal | #5EC8C0 | #1A7068 | Secondary: information, active connectors |
| sev-critical | #FF5C5C | #B42318 | Critical severity (text on it: on-signal in Night, white in Day) |
| sev-high | #FF9F43 | #FF9F43 | High severity |
| sev-medium | #F5D547 | #F5D547 | Medium severity |
| sev-low | #5AA9FF | #5AA9FF | Low severity |
| on-signal | #14110A | #14110A | Text on severity pills |
| danger | #FF5C5C | #B42318 | Errors and destructive actions: text, icon and border only, never a fill |
| focus | = amber | = amber | Focus ring (on the amber top bar: on-amber) |
| shadow-float | 0 8px 24px rgb(0 0 0 / 0.45) | 0 8px 24px rgb(28 27 25 / 0.12) | Floating layers only, always with a 1 px `line` border |
| backdrop | rgb(14 17 22 / 0.72) | rgb(28 27 25 / 0.40) | Behind modal dialogs |
| on-amber-line | rgb(26 18 4 / 0.24) | rgb(26 18 4 / 0.24) | Borders and dividers on the amber top bar |

- **Type:** Space Grotesk (400, 500, 600) for all text; JetBrains Mono (400, 600) only for technical values. Both from Google Fonts.
- **Scale:** display-xl 64/60, display 40/44, h1 28/34, h2 22/28, h3 18/24 (600, tracking −0.02 em); body 16/26 (web), body-sm 14/22 (dense portal), caption 12/16 (500); code 14/22.
- **Spacing:** 4, 8, 12, 16, 24, 32, 48, 64 px.
- **Radii:** sm 6, md 10, lg 16, xl 40, pill 999. Nested: outer radius = inner radius + padding.
- **Motion:** `--ease-out: cubic-bezier(0.23, 1, 0.32, 1)`, `--ease-in-out: cubic-bezier(0.77, 0, 0.175, 1)`.

Every colour and font comes from CSS variables declared in `:root` (or the theme block). No loose hex values or `font-family` outside the tokens.

## Logo

The lykoi's face: a head with tufted fur, a dark mask and amber cat eyes with slit pupils, no nose. **One drawing in every version.** Files in `assets/brand/`:

- `lykoi-mark-dark.svg`: main version, for dark backgrounds (light head, dark mask).
- `lykoi-mark-light.svg`: for light backgrounds, the inverse (dark head, light mask, same amber eyes).
- `lykoi-favicon.svg`: exactly `lykoi-mark-dark` on a rounded dark square.
- `lykoi-mark-mono.svg`: one ink, only when colour is impossible.

Pupils are clipped to the eye shape. Wordmark: "lykoi" in Space Grotesk 600, lowercase, tracking −0.03 em, to the right of the mark.

- Eyes always `amber` in the colour versions.
- Clear space: a quarter of the mark's width. Minimum size 24 px (16 px for the favicon).
- Never stretch, rotate, or add shadow, outline, glow or gradient. Never redraw the logo: use the files.

## Voice

Technical, direct, approachable; occasional humour. In running text, "Lykoi"; in the logo, CLI and technical names, "lykoi".

- Short sentences. Fact first, then explanation.
- Buttons say what happens ("Isolate host", "Connect Wazuh"), never "Submit" or "OK". The same action keeps its name across the flow (button "Isolate host", toast "Host isolated").
- Errors: what happened and how to fix it. No apologies, never vague.
- Empty states: an invitation to act ("Connect your first source"), not a sad illustration.
- Humour only in calm places (404, risk-free empty states, social). Never in alerts, incidents or errors.
- Forbidden: fear ("hackers are already inside!"), hype ("next-generation AI-powered platform"), and any invented figure, testimonial, customer logo or case study. If the data is missing, it is missing.

## What Lykoi never does (anti-slop)

Our palette (near-black background with one bright accent) is a default pattern of AI-generated interfaces. We earn it with discipline:

1. Amber only where it means "Lykoi" or "act here": the logo eyes, the portal's top bar, the primary action and focus. The portal's top bar is the **only** amber fill besides buttons; there is still **one** amber primary action per screen. Never as any other section fill, gradient, glow or neon, and never place severity pills on or against the top bar (amber and `sev-high` are close).
2. No decorative gradients (and never purple-blue), glassmorphism, coloured shadows or glows.
3. No UPPERCASE tracked labels, no eyebrows above every heading. Labels in sentence case, one step smaller than body.
4. No middle-dot chains (`A · B · C`), arrows glued to links (`See more →`) or decorative status dots. Use lists, columns or real dividers.
5. No single word highlighted in another colour or italics inside a headline.
6. No card inside a card, and no kit of identical cards with the same radius and shadow for all content.
7. No 01 / 02 / 03 numbering unless the content really is a sequence.
8. No emojis as icons, no hand-drawn browser or OS windows.
9. No entrance animation on every section on scroll.
10. Monospace only for real technical values (IP, host, hash, CVE, rule IDs, commands, paths). Never for labels, headings or buttons.

## Surfaces

- **Borders for structure** (1 px `line`): cards, tables, dividers, selected states. Default rule in the portal.
- **Shadows only for floating layers:** popover, menu, modal, toast. In Night, shadow plus a 1 px `line` border, because shadow alone is invisible.
- Concentric radii in nested elements. One radius per nesting level.
- Images and screenshots with a 1 px low-opacity outline: pure white at 10 % in Night, pure black at 10 % in Day.

## Interface typography

- `font-variant-numeric: tabular-nums` on every number that changes or is compared: counters, risk scores, tables, dates, durations.
- `text-wrap: balance` on headings, `text-wrap: pretty` on paragraphs. `-webkit-font-smoothing: antialiased` at the root.
- Line length under 80 characters in running text.
- Headings in one weight and one colour.

## Security data

This is what makes Lykoi different from a generic landing page. Every data screen follows these rules:

- **Severity always as word plus colour** (pill "Critical"), never colour alone. Severity colours are never decorative.
- **Errors and destructive actions use `danger`**, never a severity token. It has the same value as `sev-critical` and is told apart by shape: severity is a filled pill with its word; `danger` is only text, an icon or a border (form errors, sources in error, error toasts, outlined destructive buttons such as "Delete source"). Never fill a surface or a button with `danger`.
- **Never truncate** numbers, amounts, IPs or anything the user compares.
- Hashes, long hostnames, paths and ARNs: truncate **in the middle** (`srv-web-prod…-eu-west-1`), with the full value in a tooltip and the detail view, plus a copy button.
- Dates: relative in lists ("3 min ago"), absolute with time zone in tooltip and detail (ISO 8601, UTC).
- Plurals with `Intl.PluralRules` and numbers with `Intl.NumberFormat` per locale (never "1 alerts" or `1284`).
- Large lists paginated or virtualised, and say so in the interface.
- Every screen designs its states: loading, empty, error, no permission, 1 item and thousands of items.
- Realistic, adversarial test data (for break-ui and fixtures): 63-character hostname, full IPv6, 64-character SHA-256, CVE IDs, user names with accents or non-Latin characters, 10,000 alerts, an empty tenant and long translated rule names.
- Data shown by Lykoi comes from logs and may contain attacker text: always escape, never render HTML from data.

## Motion

A security dashboard is crisp and fast, not playful.

- Will it be seen hundreds of times a day (navigation, keyboard shortcuts, filters, the live alert list)? No animation.
- Durations: press 100–160 ms; tooltips 125–200 ms; menus 150–250 ms; modals and side panels 200–300 ms. Exit faster than entry.
- `--ease-out` curve for enter and exit; never `ease-in` in UI.
- Only `transform` and `opacity`. Never `transition: all`, never animate `width`, `height`, `top` or `left`.
- Buttons: `scale(0.97)` on press. Nothing appears from `scale(0)`: at least `scale(0.95)` with opacity.
- Popovers and menus scale from their trigger; modals from the centre.
- CSS transitions (interruptible) for interactive states; keyframes only for one-off sequences.
- New live data gets a single short background highlight, not movement.
- Always respect `prefers-reduced-motion: reduce`: remove movement, keep fades that aid understanding.
- Motion is never the only signal: every state change also has colour, icon or text.
- Hover only inside `@media (hover: hover) and (pointer: fine)`.

## Icons

Lucide, stroke style. 1.5 px stroke next to regular text, 2 px next to semibold. One icon library per screen. Icons in `currentColor`, states via colour and opacity. Outline by default; filled only for the active state. Third-party logos (Wazuh, Prowler…) only on integration pages and following their brand guidelines.

## Accessibility

- Text contrast of at least 4.5:1 in both themes (the tokens above comply; do not invent new greys).
- `:focus-visible` on every interactive element: 2 px focus ring with 2 px offset, instant. On the amber top bar the ring is `on-amber`, because an amber ring is invisible there.
- Hit areas of at least 40×40 px in the portal and 44×44 px on touch, without overlap.
- Fully keyboard usable. Real buttons and links, never a `div` with `onClick`.

## Marketing website (lykoi.app)

- Day theme, with Night sections where the product is shown.
- Hero: headline of seven words or fewer, one sentence, one primary action (copyable `docker compose up` or "View on GitHub"), all visible at 1280×800 without scrolling.
- Show, don't tell: real portal screenshots with demo data, never a fake drawn dashboard.
- About 80 words per screen. Centred container with a max width.
- No logo walls, testimonials or metrics until they really exist.
- The mascot (the lykoi face) may appear on the 404 page and in website empty states; never in portal incident screens.

## Before shipping

1. Go through "What Lykoi never does" and remove anything that appears.
2. Web pages: if hallmark is installed, run `/hallmark audit <path>` and its `sloplint --render`. Fix every FAIL.
3. Portal components and screens: quick review with make-interfaces-feel-better; lists and tables through break-ui with the adversarial data above.
4. Check both themes, 320 px width, 200 % zoom and `prefers-reduced-motion`.
5. Remove one ornament before calling it done.

## Credits

Rules adapted from MIT or Apache-2.0 licensed skills: make-interfaces-feel-better (Jakub Krehel), emil-design-eng and break-ui (Emil Kowalski), hallmark (Nutlope) and frontend-design (Anthropic). Conflicts between them are resolved here in favour of the Lykoi brand.
