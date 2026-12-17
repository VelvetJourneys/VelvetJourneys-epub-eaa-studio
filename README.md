# EPUB Accessibility Studio — EU EAA 2026 Auto-Fixer

A 100% browser-local, zero-dependency tool that audits an EPUB 3 against a
12-point **EPUB Accessibility 1.1 / WCAG 2.1 AA** checklist, then re-packages a
compliant `-eaa-fixed.epub` — with real DEFLATE/ZIP encoding and no uploads.

## Tabs

1. **EAA 2026 Auditor & Auto-Fixer** — drag-and-drop (or demo) → 12-point
   audit, visual alt-text editor, one-click fix + download.
2. **Structure, Headings & Contrast Audit** — heading-tree outline, skipped
   levels, tables/links and CSS transformability checks.
3. **ONIX 3.0 & EU Statement Kit** — EDItEUR Code List 196 XML generator plus an
   EU EAA / German BFSG accessibility statement generator.

## Architecture

- **Zero runtime dependencies.** No npm packages, no backend, no uploads.
  Web APIs only: `CompressionStream('deflate-raw')`, `DOMParser`, `crypto`,
  `localStorage`.
- **Real EPUB repackaging.** `mimetype` is entry #0, STORE (method 0), no extra
  field; all other entries DEFLATE (method 8) with CRC-32 and the UTF-8 flag.
- **Strict CSP.** `default-src 'none'`, no `unsafe-inline`, no `unsafe-eval`.
  Paddle checkout loads lazily only on an explicit "Buy" click.
- **6 EU locales** (EN/DE/FR/ES/IT/PL) via `?lang=` and a language selector.

## Run locally

Serve the folder (the app requires `http://localhost` or `https://` for secure
Web Crypto + compression streams):

```bash
npx serve .
# or
python -m http.server 8080
```

Then open `http://localhost:8080/index.html`.

## Demo URLs

- `?demo=fail` — non-compliant EPUB 3 (3/12) → auto-fix → 12/12.
- `?demo=pass` — already compliant EPUB 3 (12/12).

## Verify

```bash
npm run verify
```

Runs the full headless-Chromium audit + the independent Python
`zipfile` / `xml.etree.ElementTree` round-trip on the real Book #03 EPUB.

## Licensing

Pro licenses use the format `EAA-PRO-<4HEX>-0001-<4HEX>`. The generator script
(`generate_license_key.mjs`) is gitignored — never commit it.

---

© 2026 Velvet Studio · Abduraman Umerov · All Rights Reserved.
