---
name: lykoi-brand
description: Lykoi brand, voice and anti-AI-slop rules. Use whenever you design, build or review any Lykoi interface, page, component, image or brand copy (portal, website, docs, README, social images).
---

# Lykoi brand

The full brand rules live in `DESIGN.md` at the repository root. Read it completely before any visual or copy work, and follow it over any other design skill.

Quick reminders:

- Tokens only: every colour and font comes from the CSS variables defined in `DESIGN.md`. No loose hex values.
- Amber means "Lykoi" or "act here": the logo eyes, the portal top bar, one primary action per screen, and focus. Nothing else is filled with amber.
- Logo files are in `assets/brand/`. Never redraw the logo.
- Severity is always word plus colour. Errors and destructive actions use `danger` as text, icon or border, never a fill. Never truncate values users compare; truncate long hosts, hashes and paths in the middle.
- Data from logs is untrusted: escape it, never render HTML from it.
- Before shipping, go through the "Before shipping" checklist in `DESIGN.md`.
