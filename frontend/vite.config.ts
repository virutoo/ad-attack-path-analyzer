import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Dev-server proxy target is configurable via VITE_API_BASE_URL in the shell
// environment (see .env.example). Default points at the local FastAPI backend.
const apiBaseUrl = process.env.VITE_API_BASE_URL ?? 'http://127.0.0.1:8000'

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      // Keeps /api calls same-origin in dev.
      '/api': {
        target: apiBaseUrl,
        changeOrigin: true,
      },
    },
  },
})
