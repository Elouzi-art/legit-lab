const { colors } = require('./tokens.cjs');
const sans = ['Commissioner', 'system-ui', '"Segoe UI"', 'Tahoma', '"Noto Sans Arabic"', 'Arial', 'sans-serif'];
const head = ['"Red Hat Display"', 'Commissioner', 'system-ui', '"Segoe UI"', 'Tahoma', '"Noto Sans Arabic"', 'sans-serif'];
/** @type {import('tailwindcss').Config} */
module.exports = {
  content: ['../app/templates/**/*.html', '../app/static/js/**/*.js'],
  darkMode: 'class',
  theme: {
    extend: {
      colors,
      borderRadius: { sm: '4px', DEFAULT: '6px', md: '8px', lg: '12px', full: '9999px' },
      spacing: { xs: '4px', sm: '8px', md: '12px', lg: '16px', xl: '24px', '2xl': '32px', section: '40px' },
      fontFamily: { display: head, headline: head, title: sans, body: sans, label: sans,
        mono: ['"Source Code Pro"', 'ui-monospace', 'Menlo', 'Consolas', 'monospace'] },
      fontSize: {
        'display-lg': ['40px', { lineHeight: '44px', letterSpacing: '-0.5px', fontWeight: '700' }],
        'display-lg-mobile': ['28px', { lineHeight: '32px', letterSpacing: '-0.25px', fontWeight: '700' }],
        'headline-lg': ['24px', { lineHeight: '30px', letterSpacing: '-0.2px', fontWeight: '600' }],
        'headline-md': ['18px', { lineHeight: '24px', letterSpacing: '0px', fontWeight: '600' }],
        'title-md': ['15px', { lineHeight: '20px', letterSpacing: '0px', fontWeight: '600' }],
        'body-md': ['14px', { lineHeight: '21px', letterSpacing: '0px', fontWeight: '400' }],
        'body-sm': ['12px', { lineHeight: '18px', letterSpacing: '0.1px', fontWeight: '400' }],
        'label-lg': ['13px', { lineHeight: '18px', letterSpacing: '0.2px', fontWeight: '600' }],
        'label-sm': ['12px', { lineHeight: '14px', letterSpacing: '0.4px', fontWeight: '600' }],
        'mono-md': ['13px', { lineHeight: '18px', letterSpacing: '0px', fontWeight: '500' }],
        'mono-sm': ['12px', { lineHeight: '16px', letterSpacing: '0px', fontWeight: '400' }],
      },
      transitionDuration: { 'state-change': '100ms', 'tab-switch': '150ms', 'panel-enter': '200ms' },
    },
  },
  plugins: [],
};
