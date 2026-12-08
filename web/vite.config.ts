import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import pkg from './package.json' with { type: 'json' };

export default defineConfig({
  plugins: [react()],
  base: '/ui/',
  define: {
    __APP_VERSION__: JSON.stringify(pkg.version),
  },
  esbuild: {
    legalComments: 'none',
  },
  build: {
    target: 'es2022',
    outDir: 'dist',
    emptyOutDir: true,
    rollupOptions: {
      output: {
        manualChunks: {
          vendor: ['react', 'react-dom'],
          query: ['@tanstack/react-query', 'lucide-react'],
          common: [
            './src/components/common/Badge.tsx',
            './src/components/common/BrandLogo.tsx',
            './src/components/common/CodeBlock.tsx',
            './src/components/common/ConfirmDialog.tsx',
            './src/components/common/ErrorAlert.tsx',
            './src/components/common/ErrorBoundary.tsx',
            './src/components/common/Modal.tsx',
            './src/components/common/TabList.tsx',
            './src/ui/styles.ts',
            './src/ui/CopyChip.tsx',
            './src/ui/ProgressMeter.tsx',
            './src/hooks/useUrlState.ts',
            './src/utils/budget.ts',
            './src/utils/money.ts',
            './src/utils/datetime.ts',
          ],
          charts: [
            './src/ui/charts/RangeBar.tsx',
            './src/ui/charts/SegmentedBar.tsx',
            './src/ui/charts/BarList.tsx',
            './src/ui/charts/Histogram.tsx',
            './src/ui/charts/PipelineDiagram.tsx',
          ],
          auth: [
            './src/views/LoginView.tsx',
            './src/views/CLILoginView.tsx',
          ],
        },
      },
    },
  },
  server: {
    port: 5173,
    proxy: {
      '/auth': {
        target: 'http://localhost:8080',
        changeOrigin: true,
      },
      '/admin/v1': {
        target: 'http://localhost:8080',
        changeOrigin: true,
      },
      '/v1': {
        target: 'http://localhost:8080',
        changeOrigin: true,
      },
      '/mcp-rest': {
        target: 'http://localhost:8080',
        changeOrigin: true,
      },
    },
  },
});
