import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  const proxyTarget = env.VITE_API_PROXY_TARGET || 'http://127.0.0.1:8443';
  const proxy = {
    target: proxyTarget,
    changeOrigin: true,
  };

  return {
    plugins: [react()],
    server: {
      proxy: {
        '/api': proxy,
        '/healthz': proxy,
      },
    },
    test: {
      environment: 'jsdom',
      setupFiles: ['./src/test/setup.ts'],
      css: true,
      globals: true,
      restoreMocks: true,
    },
  };
});
