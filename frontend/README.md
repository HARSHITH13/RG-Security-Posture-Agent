# RG+ Security Posture — frontend

React 18 + TypeScript (strict) + Vite, built on the **Siemens Industrial Experience (iX) v6** design system
(`@siemens/ix`, `@siemens/ix-react`, `@siemens/ix-icons`). Data via TanStack Query; API shapes follow
`docs/03-detailed-design.md` section 3 (`src/api/types.ts`).

## Commands

```powershell
npm install
npm run dev:mock   # sample data served by MSW (Vite mode "mock"); no backend needed
npm run dev        # real mode: /api and /auth are proxied to http://localhost:8000
npm run build      # tsc -b && vite build (mocks are excluded from the production bundle)
npm test           # vitest run (jsdom; real iX web components)
npm run lint       # type-check only
```

Mock mode is enabled by `VITE_MOCK=true` or by running Vite in `mock` mode.

## UX

`IxApplication` shell: Deep Blue header (product name, scope pill, readiness pill, light/dark toggle, avatar / sign-in),
`IxMenu` navigation and hash routes (`#/overview`, `#/findings`, `#/matches`, `#/feed`, `#/graph`, `#/chat`, `#/settings`).
Pages are centred at max 1600 px with 16 px gutters; every page uses the same `PageHeader` (24/32 bold title + subtitle).

- **Overview** (dashboard-first, heatmap above the fold at 1366×768) — slim dismissible mock-mode bar; one-row
  *posture band*: score gauge + readiness pill + "How is this calculated?" info button (`IxModal`) | 4 clickable KPI tiles
  (open findings, zero-day matches with alarm accent, advisories today, components) | primary **Scan** (opens the source
  dialog) + secondary **Ingest now**. Below: full-width heatmap (modules as rows × APP/DEP/SECRETS-CRYPTO/THREAT columns,
  where SECRETS/CRYPTO is the display label for area key `CFG`; each
  cell shows icon + status text + score + item count) with an `IxModal` drill-down, then *Top risks* | OWASP | ST011 bars.
- **Findings** — toolbar with search, filter chips (severity, area, status), module select and result count; dense zebra
  table (severity as coloured left border + pill); detail pane on the right (rule, OWASP, ST011, file:line, masked
  snippet, remediation).
- **Threat matches** — same toolbar pattern (type / confidence / verdict chips); table with zero-day badge; detail pane
  with reason, CVEs and advisory link.
- **Advisory feed** — `IxTabs` filters; two-column card grid, zero-day cards with an alarm left border, CVE / OWASP
  tags, plain-text summary and attribution line.
- **Relationships** — SVG graph on a light canvas: Deep Blue labels, petrol edges, alarm-coloured selected path, legend;
  keyboard-selectable nodes; upstream / downstream summary.
- **Copilot chat** — `IxChat`; suggested slash commands as petrol outline chips; answers rendered as plain text, split
  into "Confirmed in code" / "Advisory match — verify".

## Theming

Custom iX theme **`rgsec`** (`index.html`: `data-ix-theme="rgsec"` + `data-ix-color-schema="light"`; light is the
default, the header toggle switches to dark via iX `themeSwitcher`; the choice is not persisted).

- **Palette source**: siemens.com production CSS — Deep Blue `#000028` (+ 60/40/20/10 % tints), Petrol `#007993`
  (hover `#005c6c`, pressed `#005159`; dark-mode interactive `#00cccc` / `#00e6dc`), Bold Green `#00ffb9` (sparingly:
  active menu indicator in dark mode), light-sand page `#f3f3f0`, white cards, borders `#d9d9df`, secondary text
  `#4c4c68`, focus ring `#1491eb`. Status colours: alarm `#d72339`, at-risk orange `#ec6602` and warning yellow
  `#e9c32a` (both with Deep Blue text), success `#01893a`, info `#0087be` (darker `#00709e` fills for AA contrast with
  white text), neutral `#66667e`. Status is never colour-only: pills, cells and rows always carry a text label / icon.
- **Token override approach**: iX 6 scopes all foundation tokens to `[data-ix-theme=community]`. A tiny Vite plugin in
  `vite.config.ts` rewrites that selector in the bundled iX CSS to `:is([data-ix-theme=community],[data-ix-theme=rgsec])`,
  so `rgsec` inherits sizing/typography. `src/theme/rgsec-theme.css` then overrides the real `--si-sys-color-*` tokens on
  `[data-ix-theme='rgsec'][data-ix-color-schema='light'|'dark']` (custom properties inherit into the components' shadow
  DOM) plus a few component tokens (`--ix-application-header--*`, `--ix-menu-item--*`, `--ix-card--*`,
  `--ix-content--padding`). Dark mode uses layered Deep Blue surfaces (`#000028`, `#00183b`, `#23233c`), never black.
  The header is a Deep Blue island in both schemas (it reuses the dark token block).
- `src/styles.css` (layout) uses only `--si-sys-*` tokens and the theme's `--rg-*` app tokens — no hard-coded colours.
- **Font**: Siemens Sans is proprietary and not bundled. The theme sets
  `"Siemens Sans", SiemensSans, "Helvetica Neue", "Segoe UI", Arial, sans-serif`, so it is used only where installed
  locally. All CSS/icons are bundled locally (no CDN, no external fonts).

## Layout

- `src/api` — types, typed fetch client (same-origin, problem+json `title` only), query hooks
- `src/components` — shared building blocks (PageHeader, ScanActions, ChipFilter, SearchBox, IngestHealthBanner,
  BarsCard, QueryState, SortHeader)
- `src/features/*` — overview, heatmap, findings, matches, feed, graph, chat, settings
- `src/lib` — router, theme, status → iX variant mapping, formatting, remediation hints
- `src/theme` — `rgsec` iX theme (colour token overrides)
- `src/mocks` — MSW handlers with sample data reshaped to the API contract

## Security notes

No `dangerouslySetInnerHTML`, no browser storage, no tokens in the browser (session cookie only; sign-in via
`/auth/login`). External text is rendered as plain text; external links are limited to http(s) and use
`rel="noopener noreferrer"`.