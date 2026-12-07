/// <reference types="vitest/config" />
import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';

/**
 * iX 6 scopes every foundation token (sizing, typography, colours) to `[data-ix-theme=community]`.
 * The custom `rgsec` theme reuses those foundation tokens by aliasing the selector at build time;
 * `src/theme/rgsec-theme.css` then overrides the colour tokens for `[data-ix-theme=rgsec]`.
 * `:is()` keeps the original specificity, so the later-loaded rgsec overrides win.
 */
function ixThemeAlias(theme: string): Plugin {
  return {
    name: 'rgsec-ix-theme-alias',
    enforce: 'pre',
    transform(code, id) {
      if (!/@siemens[\\/]ix[\\/]dist[\\/]siemens-ix[\\/][^?]*\.css(\?|$)/.test(id)) return null;
      return {
        code: code.replaceAll('[data-ix-theme=community]', `:is([data-ix-theme=community],[data-ix-theme=${theme}])`),
        map: null,
      };
    },
  };
}

// Real mode proxies /api and /auth to the FastAPI backend so the browser stays same-origin.
export default defineConfig({
  plugins: [ixThemeAlias('rgsec'), react()],
  server: {
    port: 5173,
    proxy: {
      '/api': { target: 'http://localhost:8000', changeOrigin: false },
      '/auth': { target: 'http://localhost:8000', changeOrigin: false },
    },
  },
  build: {
    sourcemap: false,
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            { name: 'ix', test: /node_modules[\\/](@siemens|@stencil|@floating-ui|luxon)/ },
            { name: 'vendor', test: /node_modules/ },
          ],
        },
      },
    },
    // iX registers its web components eagerly; its chunk is ~0.8 MB minified (~190 kB gzip).
    chunkSizeWarningLimit: 1000,
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['./src/test/setup.ts'],
    include: ['src/**/*.test.{ts,tsx}'],
  },
});
