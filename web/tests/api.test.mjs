import assert from 'node:assert/strict'
import test from 'node:test'
import { api, fetchAssessmentCapabilities, requestResourceId, uploadZip } from '../src/api.ts'

test('known assessment rejections have specific customer messages', async t => {
  const fetch = t.mock.method(globalThis, 'fetch')
  for (const [status, detail, message] of [
    [400, 'insufficient assessment credits', /needs more credits/],
    [400, 'unknown model option', /selected AI model is no longer available/],
    [403, 'active organization assessment authorization is required', /organization owner must approve/],
    [503, 'website scanning is not available', /Website assessments are currently unavailable/],
  ]) {
    fetch.mock.mockImplementation(async () => Response.json({ detail }, { status }))
    await assert.rejects(api('/assessment', 'token'), message)
  }
})

test('unknown errors use safe fallback messages regardless of response format', async t => {
  const fetch = t.mock.method(globalThis, 'fetch')
  for (const response of [
    Response.json({ detail: 'Unexpected private error text' }, { status: 503 }),
    new Response('<html>Unexpected private error text</html>', { status: 503 }),
  ]) {
    fetch.mock.mockImplementation(async () => response)
    await assert.rejects(api('/assessment', 'token'), { message: 'The service is temporarily unavailable. Contact your workspace administrator if this continues.' })
  }
  fetch.mock.mockImplementation(async () => { throw new TypeError('Internal network error text') })
  await assert.rejects(api('/assessment', 'token'), { message: 'Could not reach PentrAI. Check your connection.' })
})

test('source upload rejections use the same actionable feedback', async t => {
  t.mock.method(globalThis, 'fetch', async () => Response.json({ detail: 'upload exceeds declared size' }, { status: 400 }))
  await assert.rejects(uploadZip('/upload', 'token', new File(['source'], 'source.zip')), /larger than expected/)
})

test('an unreadable success response never displays raw parser text', async t => {
  t.mock.method(globalThis, 'fetch', async () => new Response('<html>Private proxy error</html>', { status: 200 }))
  await assert.rejects(api('/assessment', 'token'), {
    message: 'PentrAI returned an unreadable response. Check the current status before trying again.',
  })
})

test('submissions require an identifier in the success response', async t => {
  const fetch = t.mock.method(globalThis, 'fetch')
  const submit = () => requestResourceId('/assessment', 'token', { method: 'POST' }, 'Assessment ID unconfirmed.')
  for (const body of [null, {}, { id: 42 }, { id: ' ' }]) {
    fetch.mock.mockImplementation(async () => Response.json(body, { status: 201 }))
    await assert.rejects(submit(), { message: 'Assessment ID unconfirmed.' })
  }
  fetch.mock.mockImplementation(async () => Response.json({ id: 'fixture-assessment' }, { status: 201 }))
  assert.equal(await submit(), 'fixture-assessment')
})

test('capability checks distinguish an unavailable service from an unreadable status', async t => {
  const fetch = t.mock.method(globalThis, 'fetch')
  const signal = new AbortController().signal
  for (const available of [false, true]) {
    const value = { source_scans_available: available, web_scans_available: available }
    fetch.mock.mockImplementation(async () => Response.json(value))
    assert.deepEqual(await fetchAssessmentCapabilities(signal), value)
  }

  for (const response of [
    Response.json({ source_scans_available: true }),
    new Response('unreadable'),
    new Response(null, { status: 503 }),
  ]) {
    fetch.mock.mockImplementation(async () => response)
    assert.equal(await fetchAssessmentCapabilities(signal), null)
  }
  fetch.mock.mockImplementation(async () => { throw new TypeError('Connection lost') })
  assert.equal(await fetchAssessmentCapabilities(signal), null)
})
