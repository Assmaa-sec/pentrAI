import { defineConfig, devices } from '@playwright/test'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const webDir = path.dirname(fileURLToPath(import.meta.url))
const localPython = process.platform === 'win32'
  ? path.resolve(webDir, '../pentrai-env/Scripts/python.exe')
  : path.resolve(webDir, '../pentrai-env/bin/python')
const python = process.env.PENTRAI_E2E_PYTHON || (fs.existsSync(localPython) ? localPython : 'python')
const apiPort = process.env.PENTRAI_E2E_PORT || '8765'
const webPort = process.env.PENTRAI_E2E_WEB_PORT || '5173'
const apiOrigin = process.env.PENTRAI_E2E_API_ORIGIN || `http://127.0.0.1:${apiPort}`

export default defineConfig({
  testDir: './e2e',
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: process.env.CI
    ? [['list'], ['html', { outputFolder: 'playwright-report', open: 'never' }]]
    : 'list',
  use: {
    baseURL: `http://127.0.0.1:${webPort}`,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    video: 'retain-on-failure',
  },
  projects: [
    { name: 'chromium', use: { ...devices['Desktop Chrome'] } },
  ],
  webServer: [
    {
      command: `"${python}" ../scripts/ci_e2e_stack.py`,
      cwd: webDir,
      url: `${apiOrigin}/healthz`,
      reuseExistingServer: false,
      timeout: 120_000,
      env: { PENTRAI_E2E_PORT: apiPort },
    },
    {
      command: `npm run preview -- --port ${webPort} --strictPort`,
      cwd: webDir,
      url: `http://127.0.0.1:${webPort}`,
      reuseExistingServer: false,
      timeout: 60_000,
      env: { PENTRAI_E2E_API_ORIGIN: apiOrigin },
    },
  ],
})
