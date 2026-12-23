import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'node:path';

const apiTarget = process.env.DASHBOARD_API_TARGET || 'http://127.0.0.1:3000';

export default defineConfig({
  root: path.resolve(__dirname),
  plugins: [react()],
  build: {
    outDir: path.resolve(__dirname, 'dist'),
    emptyOutDir: true,
  },
  server: {
    proxy: {
      '/shield/api': apiTarget,
      '/api/v1': apiTarget,
    },
  },
});
