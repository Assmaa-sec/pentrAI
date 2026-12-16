import { useEffect, useRef, useState } from 'react'
import type { FormEvent } from 'react'
import { api } from './api'
import './platformAdmin.css'

type Page<T> = { items: T[]; more: boolean }
type Ticket = {
  id: string; organization: string | null; title: string; message: string; response: string
  status: 'open' | 'in_progress' | 'resolved'; priority: 'normal' | 'high'; version: number; updated_at: string
}
type Ledger = { available: number; reserved: number; spent: number }
type Workspace = Ledger & { id: string; name: string }
type Model = {
  id: string; label: string; provider_model: string; credential_configured: boolean; version: number
  prompt_credit_rate: number; completion_credit_rate: number
}
type Activity = { id: string; actor: string; action: string; resource_id: string; created_at: string }
type Overview = {
  organizations: number; open_tickets: number; overdue_leases: number; credits: Ledger
  checked_at: string; states: Record<string, number>; services: Record<string, string>
  recent: { id: string; state: string; backend: string; organization: string; created_at: string }[]
}
const sections = ['Overview', 'Tickets', 'Monitoring', 'Billing', 'Models', 'Audit'] as const
type Section = typeof sections[number]
const serviceLabels: Record<string, string> = {
  control_plane: 'Control plane', local_runner: 'Local worker', cluster_runner: 'Cluster dispatcher',
}
const number = new Intl.NumberFormat()
const time = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' })
const date = (value: string) => time.format(new Date(value))
const label = (value: string) => value.replaceAll('_', ' ').replace(/^./, c => c.toUpperCase())
const errorText = (error: unknown) => error instanceof Error ? error.message : 'Something went wrong. Try again.'

class ConsoleError extends Error {
  constructor(message: string, readonly status: number) { super(message) }
}

async function platform<T>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch('/v1/platform' + path, {
    ...init, cache: 'no-store', credentials: 'same-origin',
    signal: init.signal ? AbortSignal.any([init.signal, AbortSignal.timeout(15000)]) : AbortSignal.timeout(15000),
    headers: { 'X-PentrAI-Platform': '1', ...(init.body ? { 'Content-Type': 'application/json' } : {}), ...init.headers },
  })
  if (!response.ok) {
    const body = await response.json().catch(() => null)
    throw new ConsoleError(typeof body?.detail === 'string' ? body.detail : 'Developer request failed. Try again.', response.status)
  }
  return response.json() as Promise<T>
}

function currentSection(): Section {
  return sections.find(section => section.toLowerCase() === new URLSearchParams(location.search).get('view')) || 'Overview'
}

export default function PlatformAdmin() {
  const [email, setEmail] = useState('')
  const [checking, setChecking] = useState(true)
  const [section, setSection] = useState(currentSection)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    const controller = new AbortController()
    void platform<{ email: string }>('/session', { signal: controller.signal })
      .then(session => setEmail(session.email))
      .catch(cause => {
        if (!controller.signal.aborted && !(cause instanceof ConsoleError && cause.status === 401)) setError(errorText(cause))
      })
      .finally(() => { if (!controller.signal.aborted) setChecking(false) })
    return () => controller.abort()
  }, [])
  useEffect(() => {
    const onNavigate = () => setSection(currentSection())
    window.addEventListener('popstate', onNavigate)
    return () => window.removeEventListener('popstate', onNavigate)
  }, [])

  async function signIn(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const fields = new FormData(form)
    setBusy(true)
    setError('')
    try {
      const session = await platform<{ email: string }>('/session', {
        method: 'POST', body: JSON.stringify({ email: fields.get('email'), password: fields.get('password') }),
      })
      form.reset()
      setEmail(session.email)
    } catch (cause) {
      setError(errorText(cause))
      form.querySelector<HTMLInputElement>('[name=password]')?.focus()
    } finally { setBusy(false) }
  }

  async function signOut() {
    setBusy(true)
    setError('')
    try {
      await platform('/session', { method: 'DELETE' })
      setEmail('')
    } catch (cause) { setError(errorText(cause)) }
    finally { setBusy(false) }
  }

  if (!email) return <div className="sign-in-shell"><a className="sign-in-brand platform-brand-link" href="/"><BrandMark /><strong>PentrAI</strong></a>
    <main className="sign-in-card"><p className="eyebrow">DEVELOPER CONSOLE</p><h1>{checking ? 'Checking Session…' : 'Developer Sign-in'}</h1>
      {!checking && <form onSubmit={signIn}>
        <label>Email<input type="text" inputMode="email" name="email" autoComplete="username" spellCheck={false} maxLength={254} required /></label>
        <label>Password<input type="password" name="password" autoComplete="current-password" maxLength={256} required /></label>
        <button className="primary-button" type="submit" disabled={busy}>{busy ? 'Signing In…' : 'Sign In'}</button>
      </form>}
      {error && <p className="error" role="alert">{error}</p>}
      <a className="text-button platform-brand-link" href="/">Back to Workspace</a>
    </main>
  </div>

  return <div className="app-shell platform-shell">
    <a className="skip-link" href="#platform-main">Skip to main content</a>
    <aside className="sidebar">
      <a className="brand" href="/admin"><BrandMark /><span><strong>PentrAI</strong><small>Developer Console</small></span></a>
      <p className="nav-caption">PLATFORM OPERATIONS</p>
      <nav aria-label="Developer console">{sections.map(item => <a key={item} href={item === 'Overview' ? '/admin' : '/admin?view=' + item.toLowerCase()}
        aria-current={section === item ? 'page' : undefined}
        onClick={event => { if (event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
          event.preventDefault(); history.pushState(null, '', event.currentTarget.href); setSection(item) }}>{item}</a>)}</nav>
      <div className="sidebar-foot"><a href="/">Customer Workspace ↗</a></div>
    </aside>
    <div className="workspace">
      <header className="topbar"><span className="topbar-path">PentrAI <b>/</b> Developer Console <b>/</b> <strong>{section}</strong></span>
        <div className="platform-account"><span>{email}</span><button className="outline-button" type="button" disabled={busy} onClick={() => void signOut()}>Sign Out</button></div>
      </header>
      <main className="main" id="platform-main">
        <section className="page-heading"><div><h1>{section === 'Overview' ? 'Platform Overview' : section}</h1>
          <p>{{ Overview: 'Track platform activity across workspaces.', Tickets: 'Review support requests and reply to customers.',
            Monitoring: 'Check service readiness and recent assessment states.', Billing: 'Review credit balances and grant credits to a workspace.',
            Models: 'Manage customer-facing model names and credit rates.', Audit: 'Review developer changes to the platform.' }[section]}</p></div></section>
        {error && <p className="error" role="alert">{error}</p>}
        <ConsoleSection key={section} section={section} onExpired={() => { setEmail(''); setError('Your developer session has expired.') }} />
      </main>
    </div>
  </div>
}

function BrandMark() { return <span className="brand-mark" aria-hidden="true">P<span>.</span></span> }

function ConsoleSection({ section, onExpired }: { section: Section; onExpired: () => void }) {
  const [offset, setOffset] = useState(0)
  const [filter, setFilter] = useState('')
  const [revision, setRevision] = useState(0)
  const [data, setData] = useState<Overview | Page<Ticket | Workspace | Model | Activity> | null>(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [loading, setLoading] = useState(true)
  const expired = useRef(onExpired)
  useEffect(() => { expired.current = onExpired }, [onExpired])
  const pagePath = section === 'Overview' || section === 'Monitoring' ? '/overview' :
    '/' + section.toLowerCase() + '?offset=' + offset + (filter ? '&status=' + filter : '')

  useEffect(() => {
    if (section !== 'Monitoring') return
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') setRevision(value => value + 1)
    }, 30_000)
    return () => window.clearInterval(timer)
  }, [section])

  useEffect(() => {
    const controller = new AbortController()
    void platform<typeof data>(pagePath, { signal: controller.signal })
      .then(result => { setData(result); setError('') })
      .catch(cause => {
        if (controller.signal.aborted) return
        if (cause instanceof ConsoleError && cause.status === 401) expired.current()
        else setError(errorText(cause))
      })
      .finally(() => { if (!controller.signal.aborted) setLoading(false) })
    return () => controller.abort()
  }, [pagePath, revision])
  const refresh = () => { setLoading(true); setRevision(value => value + 1) }
  async function save(path: string, init: RequestInit, success: string) {
    setError('')
    setNotice('')
    try {
      await platform(path, init)
      setNotice(success)
      refresh()
      return true
    } catch (cause) {
      if (cause instanceof ConsoleError && cause.status === 401) expired.current()
      else setError(errorText(cause))
      return false
    }
  }
  const page = data && 'items' in data ? data : null
  return <>
    <div className="platform-toolbar">
      {section === 'Tickets' && <label>Status<select value={filter} onChange={event => {
        setData(null); setFilter(event.target.value); setOffset(0); setLoading(true)
      }}><option value="">All Statuses</option><option value="open">Open</option><option value="in_progress">In Progress</option><option value="resolved">Resolved</option></select></label>}
      <button className="outline-button" type="button" onClick={refresh} disabled={loading}>Refresh</button>
    </div>
    <div aria-live="polite">{loading && <p className="platform-muted">Loading {section.toLowerCase()}…</p>}
      {notice && <p className="platform-notice">{notice}</p>}</div>
    {error && <p className="error" role="alert">{error}</p>}
    {data && 'services' in data && <OverviewPanel overview={data} monitoring={section === 'Monitoring'} />}
    {page && <>
      {page.items.length === 0 && <p className="detail-card platform-empty">No {section === 'Audit' ? 'audit entries' : section.toLowerCase()} to display.</p>}
      {section === 'Tickets' && (page.items as Ticket[]).map(ticket => <TicketEditor key={ticket.id + ':' + ticket.version} ticket={ticket} save={save} />)}
      {section === 'Billing' && (page.items as Workspace[]).map(workspace => <CreditEditor key={workspace.id} workspace={workspace} save={save} />)}
      {section === 'Models' && (page.items as Model[]).map(model => <ModelEditor key={model.id + ':' + model.version} model={model} save={save} />)}
      {section === 'Audit' && <div className="detail-card platform-table-wrap"><table className="platform-table"><thead><tr>
        <th scope="col">When</th><th scope="col">Action</th><th scope="col">Developer</th><th scope="col">Reference</th>
      </tr></thead><tbody>{(page.items as Activity[]).map(item => <tr key={item.id}>
        <td><time dateTime={item.created_at}>{date(item.created_at)}</time></td><td>{item.action.replace('.', ' ')}</td><td>{item.actor}</td><td>{item.resource_id}</td>
      </tr>)}</tbody></table></div>}
      {(offset > 0 || page.more) && <div className="platform-toolbar">
        <button type="button" className="outline-button" disabled={!offset || loading} onClick={() => { setData(null); setOffset(offset - 25); setLoading(true) }}>Previous Page</button>
        <button type="button" className="outline-button" disabled={!page.more || loading} onClick={() => { setData(null); setOffset(offset + 25); setLoading(true) }}>Next Page</button>
      </div>}
    </>}
  </>
}

function OverviewPanel({ overview, monitoring }: { overview: Overview; monitoring: boolean }) {
  const metrics: [string, number][] = monitoring ? [
    ['Queued', overview.states.queued ?? 0], ['Failed', overview.states.failed ?? 0], ['Overdue Cleanup', overview.overdue_leases],
  ] : [['Workspaces', overview.organizations], ['Open Tickets', overview.open_tickets],
       ['Credits Used', overview.credits.spent], ['Overdue Cleanup', overview.overdue_leases]]
  return <>
    <div className="platform-metrics">{metrics.map(([name, value]) => <div className="overview-card" key={name}>
      <span>{name}</span><strong>{number.format(value)}</strong>
    </div>)}</div>
    <section className="detail-card platform-panel"><div className="section-title-row"><h2>Service Readiness</h2>
      <time dateTime={overview.checked_at}>{date(overview.checked_at)}</time></div>
      <ul className="platform-services">{Object.entries(overview.services).map(([name, state]) => <li key={name}>
        <span>{serviceLabels[name] || label(name)}</span><span className="platform-status" data-state={state}>{label(state)}</span>
      </li>)}</ul>
    </section>
    <section className="detail-card platform-panel"><div className="section-title-row"><h2>Recent Assessments</h2></div>
      {overview.recent.length === 0 ? <p className="platform-muted">No assessments recorded.</p> : <div className="platform-table-wrap">
        <table className="platform-table"><thead><tr><th scope="col">Assessment</th><th scope="col">Workspace</th>
          <th scope="col">Backend</th><th scope="col">State</th><th scope="col">Created</th></tr></thead>
          <tbody>{overview.recent.map(item => <tr key={item.id}><td><code title={item.id}>{item.id.slice(0, 8)}</code></td>
            <td>{item.organization}</td><td>{item.backend === 'hexstrike_local' ? 'Local' : item.backend}</td>
            <td><span className="platform-status" data-state={item.state}>{label(item.state)}</span></td>
            <td><time dateTime={item.created_at}>{date(item.created_at)}</time></td></tr>)}</tbody></table>
      </div>}
    </section>
  </>
}

type Save = (path: string, init: RequestInit, success: string) => Promise<boolean>

function TicketEditor({ ticket, save }: { ticket: Ticket; save: Save }) {
  const [busy, setBusy] = useState(false)
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const fields = Object.fromEntries(new FormData(event.currentTarget))
    setBusy(true)
    try {
      await save('/tickets/' + ticket.id, {
        method: 'PATCH', body: JSON.stringify({ ...fields, version: ticket.version }),
      }, 'Ticket updated.')
    } finally { setBusy(false) }
  }
  return <details className="detail-card platform-panel">
    <summary className="platform-summary"><span><strong>{ticket.title}</strong><small>{ticket.organization} · {date(ticket.updated_at)}</small></span>
      <span className="platform-status" data-state={ticket.status}>{label(ticket.status)}</span></summary>
    <p className="platform-message">{ticket.message}</p>
    <form className="platform-form" onSubmit={submit}>
      <label>Status<select name="status" defaultValue={ticket.status}><option value="open">Open</option>
        <option value="in_progress">In Progress</option><option value="resolved">Resolved</option></select></label>
      <label>Priority<select name="priority" defaultValue={ticket.priority}><option value="normal">Normal</option><option value="high">High</option></select></label>
      <label className="platform-wide">Response to Workspace<textarea name="response" rows={4} maxLength={4000} defaultValue={ticket.response} /></label>
      <button className="primary-button" type="submit" disabled={busy}>{busy ? 'Saving…' : 'Save Ticket'}</button>
    </form>
  </details>
}

function CreditEditor({ workspace, save }: { workspace: Workspace; save: Save }) {
  const [busy, setBusy] = useState(false)
  const grant = useRef<{ payload: string; key: string } | null>(null)
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const fields = new FormData(form)
    const amount = Number(fields.get('amount'))
    if (!window.confirm('Grant ' + number.format(amount) + ' credits to ' + workspace.name + '?')) return
    const payload = JSON.stringify({ amount, reason: fields.get('reason') })
    if (grant.current?.payload !== payload) grant.current = { payload, key: crypto.randomUUID() }
    setBusy(true)
    try {
      if (await save('/billing/' + workspace.id + '/grants', {
        method: 'POST', headers: { 'Idempotency-Key': grant.current.key }, body: payload,
      }, 'Credits granted.')) { grant.current = null; form.reset() }
    } finally { setBusy(false) }
  }
  return <details className="detail-card platform-panel">
    <summary className="platform-summary"><span><strong>{workspace.name}</strong><small>{workspace.id}</small></span>
      <span>{number.format(workspace.available)} available</span></summary>
    <p className="platform-muted">{number.format(workspace.reserved)} reserved · {number.format(workspace.spent)} used</p>
    <form className="platform-form" onSubmit={submit}>
      <label>Amount<input name="amount" type="number" inputMode="numeric" min={1} max={10000000} required /></label>
      <label>Reason<input name="reason" minLength={3} maxLength={240} required /></label>
      <button className="primary-button" type="submit" disabled={busy}>{busy ? 'Granting…' : 'Grant Credits'}</button>
    </form>
  </details>
}

function ModelEditor({ model, save }: { model: Model; save: Save }) {
  const [busy, setBusy] = useState(false)
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const fields = new FormData(event.currentTarget)
    setBusy(true)
    try {
      await save('/models/' + encodeURIComponent(model.id), {
        method: 'PUT', body: JSON.stringify({ version: model.version, label: fields.get('label'),
          prompt_credit_rate: Number(fields.get('prompt')), completion_credit_rate: Number(fields.get('completion')) }),
      }, 'Model settings saved.')
    } finally { setBusy(false) }
  }
  return <section className="detail-card platform-panel">
    <div className="section-title-row"><div><h2>{model.label}</h2><p>{model.provider_model} · {model.id}</p></div>
      <span className="platform-status" data-state={model.credential_configured ? 'ready' : 'disabled'}>
        {model.credential_configured ? 'Credential Available Here' : 'Credential Unavailable Here'}</span></div>
    <form className="platform-form" onSubmit={submit}>
      <label className="platform-wide">Display Name<input name="label" defaultValue={model.label} maxLength={80} required /></label>
      <label>Prompt Credits Per Token<input type="number" name="prompt" inputMode="numeric" min={1} max={1000} defaultValue={model.prompt_credit_rate} required /></label>
      <label>Completion Credits Per Token<input type="number" name="completion" inputMode="numeric" min={1} max={1000} defaultValue={model.completion_credit_rate} required /></label>
      <button className="primary-button" type="submit" disabled={busy}>{busy ? 'Saving…' : 'Save Model Settings'}</button>
    </form>
  </section>
}

export function SupportWorkspace({ organizationId, token }: { organizationId: string; token: string }) {
  const [items, setItems] = useState<Ticket[]>([])
  const [offset, setOffset] = useState(0)
  const [more, setMore] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [revision, setRevision] = useState(0)
  const [loading, setLoading] = useState(true)
  const url = '/v1/organizations/' + encodeURIComponent(organizationId) + '/support-tickets'
  useEffect(() => {
    const controller = new AbortController()
    void api<Page<Ticket>>(url + '?offset=' + offset, token, { signal: controller.signal })
      .then(result => { setItems(result.items); setMore(result.more); setError('') })
      .catch(cause => { if (!controller.signal.aborted) setError(errorText(cause)) })
      .finally(() => { if (!controller.signal.aborted) setLoading(false) })
    return () => controller.abort()
  }, [url, token, offset, revision])
  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    setBusy(true)
    setError('')
    try {
      await api<Ticket>(url, token, { method: 'POST', body: JSON.stringify(Object.fromEntries(new FormData(form))) })
      form.reset()
      setOffset(0)
      setRevision(value => value + 1)
    } catch (cause) { setError(errorText(cause)) }
    finally { setBusy(false) }
  }
  return <>
    <section className="detail-card platform-panel"><h2>New Support Ticket</h2>
      <form className="platform-form" onSubmit={create}>
        <label className="platform-wide">Subject<input name="title" maxLength={160} required /></label>
        <label className="platform-wide">Message<textarea name="message" rows={4} maxLength={4000} required /></label>
        <button className="primary-button" type="submit" disabled={busy}>{busy ? 'Sending…' : 'Send Ticket'}</button>
      </form>{error && <p className="error" role="alert">{error}</p>}
    </section>
    <section aria-label="Workspace support tickets">
      {loading && <p className="platform-muted" role="status">Loading tickets…</p>}
      {!loading && !items.length && <p className="platform-muted">This workspace has no tickets.</p>}
      {items.map(ticket => <details className="detail-card platform-panel" key={ticket.id}>
        <summary className="platform-summary"><span><strong>{ticket.title}</strong><small>{date(ticket.updated_at)}</small></span>
          <span className="platform-status" data-state={ticket.status}>{label(ticket.status)}</span></summary>
        <p className="platform-message">{ticket.message}</p>
        {ticket.response && <><h3>Support Response</h3><p className="platform-message">{ticket.response}</p></>}
      </details>)}
      <div className="platform-toolbar">
        <button className="outline-button" type="button" disabled={loading} onClick={() => { setLoading(true); setRevision(value => value + 1) }}>Refresh Tickets</button>
        {offset > 0 && <button className="outline-button" type="button" disabled={loading} onClick={() => { setLoading(true); setOffset(offset - 25) }}>Previous Page</button>}
        {more && <button className="outline-button" type="button" disabled={loading} onClick={() => { setLoading(true); setOffset(offset + 25) }}>Next Page</button>}
      </div>
    </section>
  </>
}
