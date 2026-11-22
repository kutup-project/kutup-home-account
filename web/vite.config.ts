import { defineConfig } from 'vite'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'

// Dev: `pnpm dev` serves the frontend on :5173 and proxies /api to the Rust backend.
// Prod: `pnpm build` writes static files to dist/, served by kutup-home-accounts (static_dir) or any web server.
export default defineConfig({
  plugins: [tailwindcss(), react()],
  server: {
    port: 5173,
    proxy: {
      '/api': { target: 'http://127.0.0.1:18098', changeOrigin: false },
      '/oauth2': { target: 'http://127.0.0.1:18098', changeOrigin: false },
      '/gate': { target: 'http://127.0.0.1:18098', changeOrigin: false },
    },
  },
  build: { outDir: 'dist', sourcemap: false, chunkSizeWarningLimit: 1500 },
})
