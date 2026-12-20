# Front-end (KrimsonTrace-style interface)

The UI is server-rendered Jinja with a **precompiled** Tailwind stylesheet. The running application
and the Docker image need no Node.js and make no request to a CDN: fonts, icons and CSS are served
from `app/static/` (about 150 KB). Dark theme by default, light theme via the header toggle
(stored in the browser), French / English / Arabic with right-to-left layout.

```
app/templates/   base.html, index.html, report.html (URL/PDF), pe_report.html, settings.html, error.html, _macros.html
app/static/      css/app.css (compiled) · fonts/*.woff2 (latin subset) · icons.svg (lucide sprite) · js/app.js
frontend/        build tooling only (excluded from the image): tailwind.config.js, tokens.cjs, input.css, build.mjs
```

## Rebuild the CSS (only after editing templates or design tokens)

```bash
cd frontend
npm ci            # or: npm install
npm run build     # writes app/static/css/app.css, fonts and icons.svg
```

Tailwind only generates classes it finds as **literal strings** in `app/templates/**/*.html`.
Never build class names dynamically (`'bg-' ~ color`); use the full class in a mapping like the
`BADGE` table in `_macros.html`. Commit the regenerated `app/static/css/app.css`.

Colors are CSS variables (`--c-<token>`) defined from the KrimsonTrace palettes in `frontend/tokens.cjs`,
so the same utility (`bg-surface-container-low`) works in both themes. To add an icon, append its
lucide name to the list in `frontend/build.mjs`.

Not carried over from the design mockup on purpose: YARA rules, MITRE ATT&CK techniques and
"48/72 engines" counts. Legit-Lab has no engine behind them, so showing them would be invented data.
