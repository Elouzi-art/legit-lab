// KrimsonTrace palettes (light + dark), exposed as CSS variables so that every
// utility (bg-surface-container-low, text-on-surface, ...) works in both themes.
const light = {
  primary: '#760009', 'on-primary': '#FFFFFF', 'primary-container': '#991B1B', 'on-primary-container': '#FFAAA1',
  secondary: '#B6191A', 'on-secondary': '#FFFFFF', 'secondary-container': '#D9352F', 'on-secondary-container': '#FFFBFF',
  tertiary: '#572C00', 'on-tertiary': '#FFFFFF', 'tertiary-container': '#793F00', 'on-tertiary-container': '#FFAE6A',
  error: '#B91A24', 'on-error': '#FFFFFF', 'error-container': '#FFDAD7', 'on-error-container': '#930013',
  background: '#FFF8F7', 'on-background': '#201A1B',
  surface: '#FFF8F7', 'surface-dim': '#E4D7D8', 'surface-bright': '#FFF8F7',
  'surface-container-lowest': '#FFFFFF', 'surface-container-low': '#FEF0F1', 'surface-container': '#F8EBEC',
  'surface-container-high': '#F2E5E6', 'surface-container-highest': '#ECDFE0',
  'on-surface': '#201A1B', 'surface-variant': '#FEDAD6', 'on-surface-variant': '#59413E',
  outline: '#8D706D', 'outline-variant': '#E1BFBB',
  'inverse-surface': '#362F30', 'inverse-on-surface': '#FBEEEF', 'inverse-primary': '#FFB4AC',
  warning: '#855300', 'on-warning': '#FFFFFF', 'warning-container': '#FFDDB8', 'on-warning-container': '#2A1700',
  success: '#006C49', 'on-success': '#FFFFFF', 'success-container': '#6FFBBE', 'on-success-container': '#002113',
  info: '#00668A', 'on-info': '#FFFFFF', 'info-container': '#C4E7FF', 'on-info-container': '#001E2C',
};
const dark = {
  primary: '#FFB4AC', 'on-primary': '#690007', 'primary-container': '#991B1B', 'on-primary-container': '#FFAAA1',
  secondary: '#FFB4AB', 'on-secondary': '#690005', 'secondary-container': '#A0010D', 'on-secondary-container': '#FFA99F',
  tertiary: '#FFB77D', 'on-tertiary': '#4D2600', 'tertiary-container': '#793F00', 'on-tertiary-container': '#FFAE6A',
  error: '#FFB3AD', 'on-error': '#68000A', 'error-container': '#930013', 'on-error-container': '#FFDAD7',
  background: '#181213', 'on-background': '#ECDFE0',
  surface: '#181213', 'surface-dim': '#181213', 'surface-bright': '#3F3738',
  'surface-container-lowest': '#120D0E', 'surface-container-low': '#201A1B', 'surface-container': '#241E1F',
  'surface-container-high': '#2F2829', 'surface-container-highest': '#3A3334',
  'on-surface': '#ECDFE0', 'surface-variant': '#59413E', 'on-surface-variant': '#E1BFBB',
  outline: '#A88A86', 'outline-variant': '#59413E',
  'inverse-surface': '#ECDFE0', 'inverse-on-surface': '#362F30', 'inverse-primary': '#B02D29',
  warning: '#FFB95F', 'on-warning': '#472A00', 'warning-container': '#653E00', 'on-warning-container': '#FFDDB8',
  success: '#4EDEA3', 'on-success': '#003824', 'success-container': '#005236', 'on-success-container': '#6FFBBE',
  info: '#7BD0FF', 'on-info': '#00354A', 'info-container': '#004C69', 'on-info-container': '#C4E7FF',
};
const channels = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16)).join(' ');
const cssVars = (palette) =>
  Object.entries(palette).map(([k, v]) => `--c-${k}: ${channels(v)};`).join('\n  ');
const colors = Object.fromEntries(Object.keys(light).map((k) => [k, `rgb(var(--c-${k}) / <alpha-value>)`]));
module.exports = { light, dark, cssVars, colors };
