const withOpacity = (varName) => `rgb(var(${varName}) / <alpha-value>)`;

/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
    "!./src/**/*.test.{ts,tsx}",
    "!./src/api/**",
    "!./src/types/**",
    "!./src/utils/**",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        canvas: withOpacity('--rgb-canvas'),
        surface: {
          base: withOpacity('--rgb-surface-base'),
          elevated: withOpacity('--rgb-surface-elevated'),
          hover: withOpacity('--rgb-surface-hover'),
          code: withOpacity('--rgb-surface-code'),
          input: withOpacity('--rgb-surface-input'),
        },
        border: {
          DEFAULT: withOpacity('--rgb-border'),
          subtle: withOpacity('--rgb-border-subtle'),
          strong: withOpacity('--rgb-border-strong'),
        },
        accent: {
          primary: withOpacity('--rgb-accent-primary'),
          dark: withOpacity('--rgb-accent-dark'),
          glow: withOpacity('--rgb-accent-glow'),
          light: withOpacity('--rgb-accent-glow'),
          contrast: withOpacity('--rgb-accent-contrast'),
          soft: 'var(--accent-soft)',
          secondary: withOpacity('--rgb-accent-dark'),
        },
        brand: {
          title: withOpacity('--rgb-text-title'),
          body: withOpacity('--rgb-text-body'),
          muted: withOpacity('--rgb-text-muted'),
        },
        status: {
          healthy: withOpacity('--rgb-status-success'),
          success: withOpacity('--rgb-status-success'),
          warning: withOpacity('--rgb-status-warning'),
          danger: withOpacity('--rgb-status-danger'),
          info: withOpacity('--rgb-status-info'),
        },
        chart: {
          1: withOpacity('--rgb-chart-1'),
          2: withOpacity('--rgb-chart-2'),
          3: withOpacity('--rgb-chart-3'),
          4: withOpacity('--rgb-chart-4'),
          5: withOpacity('--rgb-chart-5'),
          6: withOpacity('--rgb-chart-6'),
        },
      },
      fontFamily: {
        sans: ['system-ui', '-apple-system', 'BlinkMacSystemFont', 'Segoe UI', 'Roboto', 'sans-serif'],
        mono: ['ui-monospace', 'SFMono-Regular', 'Menlo', 'Monaco', 'Consolas', 'monospace'],
      },
      fontSize: {
        caption: ['0.75rem', { lineHeight: '1.125rem' }],
        meta: ['0.8125rem', { lineHeight: '1.25rem' }],
        body: ['0.875rem', { lineHeight: '1.375rem' }],
        section: ['1rem', { lineHeight: '1.5rem' }],
        page: ['1.25rem', { lineHeight: '1.75rem' }],
      },
      borderRadius: {
        sm: '0.35rem',
        md: '0.55rem',
        lg: '0.65rem',
        xl: '1.25rem',
      },
      transitionDuration: {
        DEFAULT: '160ms',
      },
    },
  },
  plugins: [],
};
