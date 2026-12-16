import { defineConfig } from 'vite'

declare const process: { env: Record<string, string | undefined> }

const apiOrigin = process.env.PENTRAI_E2E_API_ORIGIN || 'http://127.0.0.1:8765'
const proxy = {
  '/v1': { target: apiOrigin, changeOrigin: false },
  '/healthz': apiOrigin,
}

export default defineConfig({
  server: { proxy },
  preview: { proxy },
})
