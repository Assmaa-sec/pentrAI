import { test, expect, type Page } from '@playwright/test'
import fs from 'node:fs'
import { fileURLToPath } from 'node:url'

test.describe.configure({ mode: 'serial' })

const statePath = fileURLToPath(new URL('../../.tmp/e2e-browser/state.json', import.meta.url))
const isolatedPort = (process.env.PENTRAI_E2E_WEB_PORT || '5173') !== '5173'

function trackPageErrors(page: Page) {
  const errors: string[] = []
  page.on('pageerror', error => errors.push(`pageerror: ${error.message}`))
  page.on('console', message => {
    if (message.type() !== 'error') return
    // On a non-default local port the loopback-only auto-session helper rejects
    // the origin by design; the test then signs in with the bootstrap token.
    if (isolatedPort && message.text().includes('403')) return
    errors.push(`console: ${message.text()}`)
  })
  return errors
}

async function openWorkspace(page: Page) {
  await page.goto('/')
  const overview = page.getByRole('heading', { level: 1, name: 'Your security workspace' })
  const signIn = page.getByRole('heading', { level: 1, name: 'Connect to your workspace' })
  await expect(overview.or(signIn)).toBeVisible()
  if (await signIn.isVisible()) {
    const state = JSON.parse(fs.readFileSync(statePath, 'utf8')) as { organization_id: string; token: string }
    await page.getByLabel('Organization ID').fill(state.organization_id)
    await page.getByLabel('Access token').fill(state.token)
    await page.getByRole('button', { name: 'Connect workspace' }).click()
  }
  await expect(overview).toBeVisible()
}

test('auto-connects the local workspace and lists the seeded project', async ({ page }) => {
  const errors = trackPageErrors(page)
  await openWorkspace(page)
  const nav = page.getByRole('navigation', { name: 'Main navigation' })
  await nav.getByRole('button', { name: /Projects/ }).click()
  await expect(page.getByRole('heading', { name: 'Your projects' })).toBeVisible()
  await expect(page.getByRole('button', { name: /My project/ })).toBeVisible()
  expect(errors).toEqual([])
})

test('owner creates a project and the workspace selects it', async ({ page }) => {
  const errors = trackPageErrors(page)
  await openWorkspace(page)
  const nav = page.getByRole('navigation', { name: 'Main navigation' })
  await nav.getByRole('button', { name: /Projects/ }).click()
  await page.getByPlaceholder('Name your project').fill('E2E Project')
  await page.getByRole('button', { name: 'Create project' }).click()
  await expect(page.getByRole('heading', { level: 1, name: 'Your security workspace' })).toBeVisible()
  await nav.getByRole('button', { name: /Projects/ }).click()
  const project = page.getByRole('button', { name: /E2E Project/ })
  await expect(project).toBeVisible()
  await expect(project).toContainText('Current project')
  expect(errors).toEqual([])
})

test('owner records organization assessment authorization', async ({ page }) => {
  const errors = trackPageErrors(page)
  await openWorkspace(page)
  const nav = page.getByRole('navigation', { name: 'Main navigation' })
  await nav.getByRole('button', { name: /Administration/ }).click()
  await expect(page.getByRole('heading', { name: 'Organization authorization' })).toBeVisible()
  await page.getByLabel('Authorized scope').fill(
    'Authorized source review of the E2E sample application and its dependencies.',
  )
  await page.getByRole('checkbox', { name: /I can bind this organization/ }).check()
  await page.getByRole('button', { name: 'Save authorization' }).click()
  await expect(page.getByText('Active authorization')).toBeVisible()
  await expect(page.getByText('AVAILABLE CREDITS')).toBeVisible()
  expect(errors).toEqual([])
})

test('owner submits a source assessment through the UI and cancels it', async ({ page }) => {
  const errors = trackPageErrors(page)
  await openWorkspace(page)
  await page.getByRole('button', { name: /New assessment/ }).click()
  await expect(page.getByRole('heading', { name: 'New assessment' })).toBeVisible()
  await page.locator('select[name="project"]').selectOption({ label: 'E2E Project' })
  await page.locator('[data-fd-id="source-mode-text"]').click()
  await page.getByLabel('File name').fill('e2e_sample.py')
  await page.getByLabel('Source text').fill("password = 'e2e-fixture'\nprint(password)\n")
  await page.locator('[data-fd-id="profile-quick"]').click()
  await page.getByLabel('What should this assessment cover?').fill(
    'Authorized review of the E2E sample source.',
  )
  const start = page.getByRole('button', { name: 'Start assessment' })
  await expect(start).toBeEnabled()
  await start.click()

  const cancel = page.getByRole('button', { name: 'Cancel assessment' })
  await expect(cancel).toBeVisible({ timeout: 15_000 })
  await expect(page.getByRole('heading', { name: 'Source assessment #' })).toBeVisible()
  page.once('dialog', dialog => dialog.accept())
  await cancel.click()
  await expect(page.getByRole('heading', { name: 'Assessment cancelled' })).toBeVisible({ timeout: 15_000 })
  await expect(page.getByRole('button', { name: /Retry assessment/ })).toBeVisible()
  expect(errors).toEqual([])
})

test('customer opens the findings inbox and submits a support ticket', async ({ page }) => {
  const errors = trackPageErrors(page)
  await openWorkspace(page)
  const nav = page.getByRole('navigation', { name: 'Main navigation' })
  await nav.getByRole('button', { name: /Findings/ }).click()
  await expect(page.getByRole('heading', { name: 'Issues that need a decision' })).toBeVisible()
  await expect(page.getByText('No issues match the current filters.')).toBeVisible()

  await nav.getByRole('button', { name: /Support/ }).click()
  await expect(page.getByRole('heading', { name: 'New Support Ticket' })).toBeVisible()
  await page.getByLabel('Subject').fill('E2E support check')
  await page.getByLabel('Message').fill('Created by the automated browser E2E suite.')
  await page.getByRole('button', { name: 'Send Ticket' }).click()
  await expect(page.getByText('E2E support check')).toBeVisible({ timeout: 15_000 })
  expect(errors).toEqual([])
})

test('developer console sign-in page renders', async ({ page }) => {
  await page.goto('/admin')
  await expect(page.getByRole('heading', { name: 'Developer Sign-in' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Sign In' })).toBeVisible()
  await expect(page.getByRole('link', { name: 'Back to Workspace' })).toBeVisible()
})
