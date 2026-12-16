export type Scan = {
  id: string
  organization_id: string
  project_id: string
  profile: string
  model_id: string
  reserved_credits: number
  charged_credits: number
  state: string
  dynamic_authorized: boolean
  scope_note: string
  target_url: string | null
  retry_supported: boolean
  created_at?: string
  progress?: AssessmentProgress
}

export type AssessmentProgress = {
  stage: 'queued' | 'source' | 'analysis' | 'report' | 'finalizing'
  health: 'healthy' | 'waiting' | 'delayed' | 'interrupted' | 'failed' | 'cancelled' | 'completed'
  message: string
  checked_at: string
  last_update_at: string
  last_activity_at: string
  last_signal_at: string | null
  deadline_at: string | null
  elapsed_seconds: number
  report_ready: boolean
}
export type LiveStatus = 'connecting' | 'connected' | 'reconnecting' | 'unavailable'

export type Finding = {
  id: string
  state: string
  source: string
  dependency: string
  advisory_id: string
  source_manifest: string
  scanner_version: string
  database_version: string
  scanner_output_sha256: string
  title: string | null
  severity: string | null
  explanation: string | null
  evidence_sha256: string[]
}

export type Report = { id: string; sha256: string; markdown: string; kind?: 'complete' | 'partial' }
export type ScanEvent = { kind: string; summary: string; sequence: number; created_at?: string }
export type ScanSummary = { id: string; state: string; profile: string; created_at: string }
export type Project = { id: string; name: string; organization_id: string }
export type AssessmentCapabilities = { source_scans_available: boolean; web_scans_available: boolean }

const statusMessages: Partial<Record<number, string>> = {
  400: 'Check the assessment details and try again.',
  401: 'Your session has expired. Reconnect to your workspace.',
  402: 'This assessment needs more credits than are available. Contact your workspace administrator.',
  403: 'You do not have permission to perform this action.',
  404: 'This item could not be found or is no longer available.',
  409: 'This action is no longer available. Refresh the assessment and try again.',
  415: 'Choose a ZIP archive for this upload.',
  422: 'Check the required fields and try again.',
  503: 'The service is temporarily unavailable. Contact your workspace administrator if this continues.',
}

const authorizationRequired = 'An organization owner must approve the assessment scope in Administration.'
const detailMessages: Partial<Record<string, string>> = {
  '400:active organization assessment authorization is required': authorizationRequired,
  '403:active organization assessment authorization is required': authorizationRequired,
  '400:insufficient assessment credits': statusMessages[402],
  '400:unknown model option': 'The selected AI model is no longer available. Refresh model options from Projects.',
  '400:only size-limited ZIP uploads are accepted': 'Choose a nonempty ZIP archive up to 50 MB.',
  '400:upload exceeds declared size': 'The upload is larger than expected. Check the selected source and try again.',
  '400:uploaded object digest mismatch': 'The uploaded source differs from the selected file. Select the file again.',
  '400:current web target proof required': 'This website needs current DNS verification.',
  '400:web target proof expired': 'The DNS verification record has expired.',
  '400:web target proof token did not match': 'The published DNS record does not match the expected value.',
  '503:website scanning is not available': 'Website assessments are currently unavailable.',
  '503:local artifact storage is not configured': 'Source uploads are currently unavailable. Contact your workspace administrator.',
}

export function scanPath(organizationId: string, scanId: string): string {
  return `/v1/organizations/${encodeURIComponent(organizationId)}/scans/${encodeURIComponent(scanId)}`
}

async function request(path: string, init: RequestInit, fallback?: string): Promise<Response> {
  let response: Response
  try {
    response = await fetch(path, init)
  } catch (cause) {
    if (cause instanceof Error && cause.name === 'TimeoutError') {
      throw new Error('PentrAI took too long to respond. Check the current status before trying again.', { cause })
    }
    if (cause instanceof TypeError) {
      throw new Error('Could not reach PentrAI. Check your connection.', { cause })
    }
    throw cause
  }
  if (response.ok) return response

  // Display known application errors without exposing arbitrary server text.
  const body: unknown = await response.json().catch(() => null)
  const detail = body && typeof body === 'object' && 'detail' in body ? body.detail : undefined
  const message = typeof detail === 'string' ? detailMessages[`${response.status}:${detail}`] : undefined
  throw new Error(message ?? statusMessages[response.status] ?? fallback ?? 'The request could not be completed. Please try again.')
}

export async function api<T>(path: string, token: string, init: RequestInit = {}): Promise<T> {
  const response = await request(path, {
    ...init,
    signal: init.signal ? AbortSignal.any([init.signal, AbortSignal.timeout(15000)]) : AbortSignal.timeout(15000),
    headers: {
      Authorization: `Bearer ${token}`,
      ...(init.body ? { 'Content-Type': 'application/json' } : {}),
      ...init.headers,
    },
  })
  if (response.status === 204) return undefined as T
  try {
    return await response.json() as T
  } catch (cause) {
    if (!(cause instanceof SyntaxError)) throw cause
    throw new Error('PentrAI returned an unreadable response. Check the current status before trying again.', { cause })
  }
}

export async function requestResourceId(path: string, token: string, init: RequestInit, missingIdMessage: string): Promise<string> {
  const body = await api<{ id: unknown } | null>(path, token, init)
  if (typeof body?.id !== 'string' || !body.id.trim()) throw new Error(missingIdMessage)
  return body.id
}

export async function uploadZip(path: string, token: string, file: File): Promise<void> {
  await request(path, {
    method: 'PUT', body: file,
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/zip' },
  }, 'The source upload could not be completed. Please try again.')
}

export async function fetchAssessmentCapabilities(signal: AbortSignal): Promise<AssessmentCapabilities | null> {
  try {
    const response = await fetch('/v1/capabilities', {
      cache: 'no-store', signal: AbortSignal.any([signal, AbortSignal.timeout(15000)]),
    })
    if (!response.ok) return null
    const value = await response.json() as Partial<AssessmentCapabilities> | null
    if (typeof value?.source_scans_available === 'boolean' && typeof value.web_scans_available === 'boolean') {
      return value as AssessmentCapabilities
    }
  } catch {
    // Treat an unreachable service or an unreadable response as unknown availability.
  }
  return null
}

export async function followEvents(
  path: string,
  token: string,
  onEvent: (event: ScanEvent) => void,
  signal: AbortSignal,
  onStatus?: (status: LiveStatus) => void,
): Promise<void> {
  let lastId = 0
  while (!signal.aborted) {
    const stream = new AbortController()
    const cancel = () => stream.abort()
    signal.addEventListener('abort', cancel, { once: true })
    let idleTimer: ReturnType<typeof setTimeout> | undefined
    let reader: ReadableStreamDefaultReader<string> | undefined
    const touch = () => {
      clearTimeout(idleTimer)
      idleTimer = setTimeout(() => stream.abort(), 45000)
    }
    try {
      onStatus?.(lastId ? 'reconnecting' : 'connecting')
      touch()
      const response = await fetch(`${path}/events`, {
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'text/event-stream',
          ...(lastId ? { 'Last-Event-ID': String(lastId) } : {}),
        },
        signal: stream.signal,
      })
      if ([401, 403, 404].includes(response.status)) {
        onStatus?.('unavailable')
        return
      }
      if (!response.ok || !response.body) throw new Error(`Event stream failed (${response.status})`)
      reader = response.body.pipeThrough(new TextDecoderStream()).getReader()
      onStatus?.('connected')
      let buffer = ''
      while (!signal.aborted) {
        const { done, value } = await reader.read()
        if (done) break
        touch()
        buffer = (buffer + value).replace(/\r\n/g, '\n')
        if (buffer.length > 1024 * 1024) throw new Error('Event update exceeded its limit')
        let boundary = buffer.indexOf('\n\n')
        while (boundary >= 0) {
          if (signal.aborted) return
          const frame = buffer.slice(0, boundary)
          buffer = buffer.slice(boundary + 2)
          const data = frame.split('\n').filter(line => line.startsWith('data:')).map(line => line.slice(5).replace(/^ /, '')).join('\n')
          if (data) {
            const event = JSON.parse(data) as ScanEvent
            if (Number.isSafeInteger(event.sequence) && event.sequence > lastId) {
              lastId = event.sequence
              onEvent(event)
            }
          }
          boundary = buffer.indexOf('\n\n')
        }
      }
    } catch {
      if (signal.aborted) return
    } finally {
      stream.abort()
      clearTimeout(idleTimer)
      signal.removeEventListener('abort', cancel)
      if (reader) {
        await reader.cancel().catch(() => undefined)
        reader.releaseLock()
      }
    }
    if (signal.aborted) return
    onStatus?.('reconnecting')
    await new Promise<void>(resolve => {
      const finish = () => { clearTimeout(timeout); signal.removeEventListener('abort', finish); resolve() }
      const timeout = setTimeout(finish, 2000)
      signal.addEventListener('abort', finish, { once: true })
      if (signal.aborted) finish()
    })
  }
}
