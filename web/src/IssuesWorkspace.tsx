import { useEffect, useMemo, useState } from 'react'
import { api } from './api'

type Member = { id: string; user_id: string; identity: string; role: string }
type ScanOption = { id: string; state: string; profile: string; created_at?: string; project_id?: string }

type IssueSummary = {
  id: string; title: string; severity: string; triage_state: string
  assignee_membership_id: string | null; due_at: string | null; version: number
  created_at: string; updated_at: string; observation_count: number
  last_observed_at: string | null; last_scan_id: string | null
}
type IssueObservation = {
  scan_id: string; scan_state: string; title: string | null; severity: string | null
  path: string | null; start_line: number | null; state: string; created_at: string
}
type IssueActivity = {
  id: string; event_type: string; actor_id: string; comment: string | null
  created_at: string
}
type IssueDetail = IssueSummary & {
  observations: IssueObservation[]
  linked_scan_ids: string[]
  recent_activity: IssueActivity[]
}
type ComparisonRow = {
  scan_id: string; finding_id: string; issue_id: string | null; title: string | null
  severity: string | null; path: string | null; start_line: number | null
  rule_id: string | null; package_name: string | null; package_version: string | null
  fingerprint: string | null; report_kind: string | null
}
type Comparison = {
  baseline: Record<string, unknown>; candidate: Record<string, unknown>
  eligible: boolean; warnings: string[]
  counts: Record<string, number>
  groups: Record<string, ComparisonRow[]>
  omitted: number
}

const STATES = [
  ['open', 'Open'], ['in_progress', 'In progress'], ['ready_for_review', 'Ready for review'],
  ['resolved', 'Resolved'], ['accepted_risk', 'Accepted risk'], ['false_positive', 'False positive'],
] as const
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']
const GROUPS = ['new_observation', 'recurring', 'not_observed', 'coverage_unknown'] as const

function shortId(value: string | null | undefined) {
  return value ? value.slice(0, 8) : '—'
}
function when(value: string | null | undefined) {
  return value ? new Date(value).toLocaleDateString() : '—'
}
function ownerLabel(members: Member[], id: string | null) {
  return members.find(member => member.id === id)?.identity || 'Unassigned'
}
function groupLabel(group: string) {
  return group.replaceAll('_', ' ')
}

export function IssuesWorkspace({
  token, organizationId, projectId, members, scans, canWrite, onError,
}: {
  token: string; organizationId: string; projectId: string; members: Member[]
  scans: ScanOption[]; canWrite: boolean; onError: (message: string) => void
}) {
  const [tab, setTab] = useState<'inbox' | 'compare'>('inbox')
  const [issues, setIssues] = useState<IssueSummary[]>([])
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const [stateFilter, setStateFilter] = useState('all')
  const [severityFilter, setSeverityFilter] = useState('all')
  const [ownerFilter, setOwnerFilter] = useState('all')
  const [search, setSearch] = useState('')
  const [applied, setApplied] = useState({ state: 'all', severity: 'all', owner: 'all', search: '' })
  const [selectedId, setSelectedId] = useState('')
  const [detail, setDetail] = useState<IssueDetail | null>(null)
  const [activity, setActivity] = useState<IssueActivity[]>([])
  const [busy, setBusy] = useState(false)
  const [triageState, setTriageState] = useState('open')
  const [severity, setSeverity] = useState('medium')
  const [assignee, setAssignee] = useState('')
  const [dueDate, setDueDate] = useState('')
  const [reason, setReason] = useState('')
  const [comment, setComment] = useState('')
  const [baseline, setBaseline] = useState<Record<string, unknown> | null>(null)
  const [baselineScan, setBaselineScan] = useState('')
  const [candidateScan, setCandidateScan] = useState('')
  const [comparison, setComparison] = useState<Comparison | null>(null)

  const base = `/v1/organizations/${encodeURIComponent(organizationId)}/projects/${encodeURIComponent(projectId)}`
  const projectScans = useMemo(
    () => scans.filter(item => (!item.project_id || item.project_id === projectId)
      && (item.state === 'completed' || item.state === 'failed' || item.state === 'cancelled')),
    [scans, projectId],
  )

  async function loadIssues(reset = true) {
    const params = new URLSearchParams({ limit: '25' })
    if (applied.state !== 'all') params.set('state', applied.state)
    if (applied.severity !== 'all') params.set('severity', applied.severity)
    if (applied.owner !== 'all') params.set('owner', applied.owner)
    if (applied.search.trim()) params.set('query', applied.search.trim())
    if (!reset && nextCursor) params.set('cursor', nextCursor)
    try {
      const page = await api<{ issues: IssueSummary[]; next_cursor: string | null }>(
        `${base}/issues?${params.toString()}`, token)
      setIssues(current => reset ? page.issues : [...current, ...page.issues])
      setNextCursor(page.next_cursor)
      if (reset && page.issues.length && !selectedId) setSelectedId(page.issues[0].id)
    } catch (cause) {
      onError(cause instanceof Error ? cause.message : 'Could not load issues')
    }
  }

  async function loadDetail(issueId: string) {
    try {
      const [loaded, timeline] = await Promise.all([
        api<IssueDetail>(`${base}/issues/${encodeURIComponent(issueId)}`, token),
        api<{ activity: IssueActivity[] }>(`${base}/issues/${encodeURIComponent(issueId)}/activity?limit=25`, token),
      ])
      setDetail(loaded)
      setActivity(timeline.activity)
      setTriageState(loaded.triage_state)
      setSeverity(loaded.severity)
      setAssignee(loaded.assignee_membership_id || '')
      setDueDate(loaded.due_at ? loaded.due_at.slice(0, 10) : '')
      setReason('')
    } catch (cause) {
      onError(cause instanceof Error ? cause.message : 'Could not load issue')
    }
  }

  async function loadBaseline() {
    try {
      const loaded = await api<Record<string, unknown>>(`${base}/baseline`, token)
      setBaseline(loaded && Object.keys(loaded).length ? loaded : null)
      const selected = (loaded?.baseline_scan_id as string | undefined) || ''
      setBaselineScan(selected)
      if (!candidateScan && projectScans.length) setCandidateScan(projectScans[0].id)
    } catch (cause) {
      onError(cause instanceof Error ? cause.message : 'Could not load baseline')
    }
  }

  useEffect(() => {
    if (!token || !organizationId || !projectId) return
    setSelectedId('')
    setDetail(null)
    setIssues([])
    setComparison(null)
    setBaseline(null)
    void loadIssues(true)
    void loadBaseline()
    // Filters are applied explicitly through the form.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token, organizationId, projectId, applied])

  useEffect(() => {
    if (selectedId) void loadDetail(selectedId)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedId])

  async function saveIssue(event: React.FormEvent) {
    event.preventDefault()
    if (!detail || !canWrite) return
    const changes: Record<string, unknown> = { expected_version: detail.version }
    if (triageState !== detail.triage_state) changes.triage_state = triageState
    if (severity !== detail.severity) changes.severity = severity
    if ((assignee || null) !== detail.assignee_membership_id) changes.assignee_membership_id = assignee || null
    const nextDue = dueDate ? `${dueDate}T00:00:00Z` : null
    if ((nextDue || null) !== (detail.due_at || null)) changes.due_at = nextDue
    if (Object.keys(changes).length === 1) {
      onError('Choose a state, severity, owner, or due date change first.')
      return
    }
    if (reason.trim()) changes.reason = reason.trim()
    setBusy(true)
    try {
      await api(`${base}/issues/${encodeURIComponent(detail.id)}`, token, {
        method: 'PATCH', body: JSON.stringify(changes),
      })
      await loadDetail(detail.id)
      await loadIssues(true)
    } catch (cause) {
      onError(cause instanceof Error ? cause.message : 'Could not update issue')
    } finally {
      setBusy(false)
    }
  }

  async function addComment(event: React.FormEvent) {
    event.preventDefault()
    if (!detail || !canWrite || !comment.trim()) return
    setBusy(true)
    try {
      await api(`${base}/issues/${encodeURIComponent(detail.id)}/comments`, token, {
        method: 'POST',
        headers: { 'Idempotency-Key': crypto.randomUUID() },
        body: JSON.stringify({ text: comment.trim() }),
      })
      setComment('')
      await loadDetail(detail.id)
    } catch (cause) {
      onError(cause instanceof Error ? cause.message : 'Could not add comment')
    } finally {
      setBusy(false)
    }
  }

  async function chooseBaseline() {
    if (!baselineScan) return
    setBusy(true)
    try {
      const expected = Number(baseline?.version || 0)
      await api(`${base}/baseline`, token, {
        method: 'PUT', body: JSON.stringify({ scan_id: baselineScan, expected_version: expected }),
      })
      await loadBaseline()
    } catch (cause) {
      onError(cause instanceof Error ? cause.message : 'Could not set baseline')
    } finally {
      setBusy(false)
    }
  }

  async function compare() {
    if (!baselineScan || !candidateScan) return
    setBusy(true)
    try {
      const params = new URLSearchParams({
        baseline_scan_id: baselineScan, candidate_scan_id: candidateScan, limit: '200',
      })
      setComparison(await api<Comparison>(`${base}/assessment-comparisons?${params}`, token))
    } catch (cause) {
      onError(cause instanceof Error ? cause.message : 'Could not compare assessments')
    } finally {
      setBusy(false)
    }
  }

  async function downloadSarif() {
    const scanId = candidateScan || baselineScan
    if (!scanId) return
    try {
      const response = await fetch(
        `/v1/organizations/${encodeURIComponent(organizationId)}/scans/${encodeURIComponent(scanId)}/findings.sarif`,
        { headers: { Authorization: `Bearer ${token}` } },
      )
      if (!response.ok) throw new Error('SARIF export is not available for this assessment.')
      const blob = await response.blob()
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement('a')
      anchor.href = url
      anchor.download = `pentrai-${scanId.slice(0, 8)}.sarif`
      anchor.click()
      URL.revokeObjectURL(url)
    } catch (cause) {
      onError(cause instanceof Error ? cause.message : 'Could not download SARIF')
    }
  }

  return (
    <section className="results-card issues-workspace">
      <div className="section-title-row">
        <div>
          <p className="eyebrow">FINDINGS INBOX</p>
          <h2>Issues that need a decision</h2>
          <p>Observations come from completed assessments. A comparison never changes triage state.</p>
        </div>
        <div className="assessment-filters">
          <button className={tab === 'inbox' ? 'primary-button' : 'outline-button'} type="button" onClick={() => setTab('inbox')}>Inbox</button>
          <button className={tab === 'compare' ? 'primary-button' : 'outline-button'} type="button" onClick={() => setTab('compare')}>Compare</button>
        </div>
      </div>

      {tab === 'inbox' && <div className="issues-layout">
        <div className="issues-list">
          <form className="assessment-filters" onSubmit={event => { event.preventDefault(); setApplied({ state: stateFilter, severity: severityFilter, owner: ownerFilter, search }) }}>
            <input aria-label="Search issues" value={search} onChange={event => setSearch(event.target.value)} placeholder="Search title or path" />
            <select aria-label="Filter by state" value={stateFilter} onChange={event => setStateFilter(event.target.value)}><option value="all">All states</option>{STATES.map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select>
            <select aria-label="Filter by severity" value={severityFilter} onChange={event => setSeverityFilter(event.target.value)}><option value="all">All severities</option>{SEVERITIES.map(value => <option key={value} value={value}>{value}</option>)}</select>
            <select aria-label="Filter by owner" value={ownerFilter} onChange={event => setOwnerFilter(event.target.value)}><option value="all">All owners</option><option value="unassigned">Unassigned</option>{members.map(member => <option key={member.id} value={member.id}>{member.identity}</option>)}</select>
            <button className="outline-button" type="submit" disabled={busy}>Apply</button>
          </form>
          {issues.length ? <div className="issue-list">{issues.map(issue => <button key={issue.id} type="button" className={`issue-row ${selectedId === issue.id ? 'selected' : ''}`} onClick={() => setSelectedId(issue.id)}><span><strong>{issue.title}</strong><small>{issue.severity} · {issue.observation_count} observation{issue.observation_count === 1 ? '' : 's'} · {ownerLabel(members, issue.assignee_membership_id)}</small></span><span className="detected-pill">{issue.triage_state.replaceAll('_', ' ')}</span></button>)}</div> : <p className="empty">No issues match the current filters.</p>}
          {nextCursor && <button className="text-button" type="button" onClick={() => void loadIssues(false)}>Load more →</button>}
        </div>

        <div className="issue-detail">
          {detail ? <>
            <div className="section-title-row"><div><p className="eyebrow">ISSUE {shortId(detail.id)}</p><h3>{detail.title}</h3><p>{detail.severity} · version {detail.version} · last observed {when(detail.last_observed_at)}</p></div><span className="detected-pill">{detail.triage_state.replaceAll('_', ' ')}</span></div>
            <form className="triage-form" onSubmit={saveIssue}>
              <label>State<select value={triageState} disabled={!canWrite} onChange={event => setTriageState(event.target.value)}>{STATES.map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></label>
              <label>Severity<select value={severity} disabled={!canWrite} onChange={event => setSeverity(event.target.value)}>{SEVERITIES.map(value => <option key={value} value={value}>{value}</option>)}</select></label>
              <label>Owner<select value={assignee} disabled={!canWrite} onChange={event => setAssignee(event.target.value)}><option value="">Unassigned</option>{members.map(member => <option key={member.id} value={member.id}>{member.identity}</option>)}</select></label>
              <label>Due date<input type="date" value={dueDate} disabled={!canWrite} onChange={event => setDueDate(event.target.value)} /></label>
              <label className="wide">Reason for the decision<textarea value={reason} disabled={!canWrite} maxLength={2000} onChange={event => setReason(event.target.value)} placeholder="Required for acceptance, dismissal, reopening, or resolution." /></label>
              <button className="primary-button" type="submit" disabled={!canWrite || busy}>Save decision</button>
            </form>
            <div className="issue-observations"><h4>Observations</h4>{detail.observations.length ? detail.observations.map(item => <div key={`${item.scan_id}-${item.created_at}`} className="issue-observation"><strong>{item.title || 'Observation'}</strong><small>Assessment {shortId(item.scan_id)} · {item.scan_state} · {item.path || 'no source location'}{item.start_line ? `:${item.start_line}` : ''} · {when(item.created_at)}</small></div>) : <p className="empty">No observations recorded.</p>}</div>
            <div className="issue-activity"><h4>Activity</h4>{activity.length ? activity.map(item => <div key={item.id} className="issue-activity-row"><strong>{item.event_type.replaceAll('_', ' ')}</strong><small>{when(item.created_at)} · {shortId(item.actor_id)}{item.comment ? ` · ${item.comment}` : ''}</small></div>) : <p className="empty">No activity yet.</p>}</div>
            <form className="comment-form" onSubmit={addComment}><input aria-label="Add comment" value={comment} maxLength={2000} disabled={!canWrite} onChange={event => setComment(event.target.value)} placeholder="Add an internal note" /><button className="outline-button" type="submit" disabled={!canWrite || busy || !comment.trim()}>Comment</button></form>
          </> : <p className="empty">Select an issue to review its evidence and triage history.</p>}
        </div>
      </div>}

      {tab === 'compare' && <div className="comparison-panel">
        <div className="assessment-filters">
          <label>Baseline<select value={baselineScan} onChange={event => setBaselineScan(event.target.value)}><option value="">Select a completed assessment</option>{projectScans.filter(item => item.state === 'completed').map(item => <option key={item.id} value={item.id}>#{shortId(item.id)} · {item.profile} · {when(item.created_at)}</option>)}</select></label>
          <button className="outline-button" type="button" disabled={!canWrite || !baselineScan || busy} onClick={() => void chooseBaseline()}>{baseline ? 'Update baseline' : 'Set baseline'}</button>
          <label>Candidate<select value={candidateScan} onChange={event => setCandidateScan(event.target.value)}><option value="">Select an assessment</option>{projectScans.map(item => <option key={item.id} value={item.id}>#{shortId(item.id)} · {item.state} · {item.profile}</option>)}</select></label>
          <button className="primary-button" type="button" disabled={!baselineScan || !candidateScan || busy} onClick={() => void compare()}>Compare</button>
          <button className="outline-button" type="button" disabled={!candidateScan && !baselineScan} onClick={() => void downloadSarif()}>↓ SARIF</button>
        </div>
        {comparison ? <>
          <div className="comparison-summary"><span className={comparison.eligible ? 'detected-pill' : 'detected-pill warning'}>{comparison.eligible ? 'Comparable' : 'Not comparable'}</span>{GROUPS.map(group => <div key={group}><strong>{comparison.counts[group] || 0}</strong><small>{groupLabel(group)}</small></div>)}</div>
          {comparison.warnings.length > 0 && <ul className="comparison-warnings">{comparison.warnings.map(warning => <li key={warning}>{warning}</li>)}</ul>}
          {GROUPS.map(group => <div key={group} className="comparison-group"><h4>{groupLabel(group)} <span className="count">{comparison.groups[group]?.length || 0}</span></h4>{comparison.groups[group]?.length ? comparison.groups[group].map(row => <button key={`${row.scan_id}-${row.finding_id}`} type="button" className="issue-row" onClick={() => row.issue_id ? (setTab('inbox'), setSelectedId(row.issue_id)) : undefined}><span><strong>{row.title || row.rule_id || 'Finding'}</strong><small>{row.path || 'No verified source location'}{row.start_line ? `:${row.start_line}` : ''} · {row.severity || 'unknown'} · {row.report_kind || 'unknown'} report</small></span><span className="detected-pill">{row.issue_id ? 'issue' : 'observation'}</span></button>) : <p className="empty">No rows in this group.</p>}</div>)}
          {comparison.omitted > 0 && <p className="empty">{comparison.omitted} rows were omitted by the comparison limit.</p>}
        </> : <p className="empty">Choose a baseline and candidate to compare. A partial candidate never turns a baseline finding into a fix.</p>}
      </div>}
    </section>
  )
}
