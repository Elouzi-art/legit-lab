// Build-time only. Usage: cd frontend && npm ci && npm run build
// Produces app/static/css/app.css, app/static/fonts/*.woff2 and app/static/icons.svg.
import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';

const require = createRequire(import.meta.url);
const { light, dark, cssVars } = require('./tokens.cjs');
const here = path.dirname(new URL(import.meta.url).pathname);
const staticDir = path.resolve(here, '../app/static');
mkdirSync(path.join(staticDir, 'css'), { recursive: true });
mkdirSync(path.join(staticDir, 'fonts'), { recursive: true });

// 1) theme variables injected into the CSS source
const theme = `:root {\n  ${cssVars(light)}\n}\nhtml.dark {\n  ${cssVars(dark)}\n}`;
const source = readFileSync(path.join(here, 'input.css'), 'utf8').replace('/*__THEME_VARS__*/', theme);
writeFileSync(path.join(here, '.input.generated.css'), source);

// 2) fonts (latin subset only)
const fonts = [
  ['@fontsource/red-hat-display', 'red-hat-display', [600, 700]],
  ['@fontsource/commissioner', 'commissioner', [400, 600]],
  ['@fontsource/source-code-pro', 'source-code-pro', [400, 500]],
];
for (const [pkg, name, weights] of fonts) {
  for (const w of weights) {
    const file = `${name}-latin-${w}-normal.woff2`;
    copyFileSync(path.join(here, 'node_modules', pkg, 'files', file), path.join(staticDir, 'fonts', file));
  }
}

// 3) icon sprite from lucide (ISC license): only the icons the templates use
const icons = ['shield-check', 'file-up', 'link', 'cpu', 'search', 'globe', 'server', 'fingerprint',
  'triangle-alert', 'circle-check', 'circle-x', 'info', 'copy', 'download', 'refresh-cw', 'settings',
  'key-round', 'sun', 'moon', 'external-link', 'file-search', 'flask-conical', 'network', 'lock',
  'arrow-left', 'file-text', 'binary', 'database', 'clock', 'ban'];
const symbols = icons.map((name) => {
  const svg = readFileSync(path.join(here, 'node_modules/lucide-static/icons', `${name}.svg`), 'utf8');
  const inner = svg.replace(/^[\s\S]*?<svg[^>]*>/, '').replace(/<\/svg>\s*$/, '').trim();
  return `<symbol id="i-${name}" viewBox="0 0 24 24">${inner}</symbol>`;
});
writeFileSync(path.join(staticDir, 'icons.svg'),
  `<svg xmlns="http://www.w3.org/2000/svg" style="display:none">\n${symbols.join('\n')}\n</svg>\n`);

// 4) Tailwind
execFileSync(path.join(here, 'node_modules/.bin/tailwindcss'),
  ['-c', 'tailwind.config.js', '-i', '.input.generated.css', '-o', path.join(staticDir, 'css/app.css'), '--minify'],
  { cwd: here, stdio: 'inherit' });
console.log('frontend built');
