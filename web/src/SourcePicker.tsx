import { useRef, type InputHTMLAttributes } from 'react'
import { packSourceArchive, sourceArchiveLimit, sourceEntryError, type SourceEntry } from './sourceArchive'

const sourceModes = [
  ['text', 'Paste text'],
  ['files', 'Choose files'],
  ['folder', 'Choose folder'],
  ['archive', 'Upload ZIP'],
] as const

export type SourceDraft =
  | { mode: 'text'; name: string; text: string }
  | { mode: 'files' | 'folder'; files: File[] }
  | { mode: 'archive'; file: File | null }

export function emptySourceDraft(mode: SourceDraft['mode'] = 'archive'): SourceDraft {
  if (mode === 'text') return { mode, name: 'snippet.txt', text: '' }
  if (mode === 'archive') return { mode, file: null }
  return { mode, files: [] }
}

export function hasSource(draft: SourceDraft) {
  if (draft.mode === 'text') return Boolean(draft.text.trim())
  if (draft.mode === 'archive') return draft.file !== null
  return draft.files.length > 0
}

function sourceEntries(draft: Exclude<SourceDraft, { mode: 'archive' }>): SourceEntry[] {
  if (draft.mode === 'text') return [{ path: draft.name, contents: new Blob([draft.text]) }]
  return draft.files.map(file => ({ path: draft.mode === 'folder' ? file.webkitRelativePath : file.name, contents: file }))
}

export function sourceDraftError(draft: SourceDraft) {
  if (!hasSource(draft)) return ''
  if (draft.mode === 'archive') {
    const file = draft.file!
    return file.name.toLowerCase().endsWith('.zip') && file.size > 0 && file.size <= sourceArchiveLimit
      ? '' : 'Choose a nonempty ZIP archive up to 50 MB.'
  }
  if (draft.mode === 'text' && (!draft.name.trim() || draft.name.includes('/'))) {
    return 'Enter a file name for the pasted source.'
  }
  return sourceEntryError(sourceEntries(draft))
}

export function sourceZip(draft: SourceDraft) {
  return draft.mode === 'archive' ? Promise.resolve(draft.file) : packSourceArchive(sourceEntries(draft))
}

function formatSize(bytes: number) {
  return `${(bytes / 1024).toLocaleString(undefined, { maximumFractionDigits: 1 })} KB`
}

const directoryInput = { webkitdirectory: '' } as InputHTMLAttributes<HTMLInputElement>

export default function SourcePicker({ draft, error, onModeChange, onChange }: {
  draft: SourceDraft; error: string; onModeChange: (mode: SourceDraft['mode']) => void; onChange: (draft: SourceDraft) => void
}) {
  const input = useRef<HTMLInputElement>(null)
  const selection = draft.mode === 'archive' ? draft.file : null
  const files = draft.mode === 'files' || draft.mode === 'folder' ? draft.files : []
  const count = files.length
  const selectedFolder = draft.mode === 'folder' ? files[0]?.webkitRelativePath.split('/')[0] : ''
  const uploadLabel = { text: '', files: 'Choose files', folder: 'Choose a folder', archive: 'Choose a ZIP archive' }[draft.mode]
  const uploadTitle = selection?.name || selectedFolder || (count === 1 ? files[0].name : count ? `${count} files selected` : uploadLabel)
  const uploadHint = error || (selection ? `${formatSize(selection.size)} · Ready to upload`
    : count ? `${count} ${count === 1 ? 'file' : 'files'} · ${formatSize(files.reduce((sum, file) => sum + file.size, 0))}`
      : draft.mode === 'archive' ? 'Up to 50 MB' : 'Up to 25 MB per file and 50 MB per submission')

  return <div className="source-picker" data-fd-id="section-source-picker">
    <div className="source-modes" role="radiogroup" aria-label="Source input method">
      {sourceModes.map(([mode, label]) => <label key={mode} className={draft.mode === mode ? 'source-mode-selected' : ''} data-fd-id={`source-mode-${mode}`}>
        <input type="radio" name="source-mode" value={mode} checked={draft.mode === mode} onChange={() => onModeChange(mode)} />
        {label}
      </label>)}
    </div>
    {draft.mode === 'text' ? <div className="source-text">
      <label>File name<input name="source_name" data-fd-id="field-source-name" value={draft.name} spellCheck={false} maxLength={255} autoComplete="off" onChange={event => onChange({ ...draft, name: event.target.value })} /></label>
      <label>Source text<textarea name="source_text" data-fd-id="field-source-text" value={draft.text} rows={7} spellCheck={false} autoComplete="off" aria-describedby="source-text-hint" aria-invalid={Boolean(error)} onChange={event => onChange({ ...draft, text: event.target.value })} /></label>
      <p id="source-text-hint" className={error ? 'source-error' : 'source-hint'} aria-live="polite">{error || 'Use a file extension that matches the text, such as .py or .js.'}</p>
    </div> : <>
      <label className={`upload-zone${selection || count ? ' has-file' : ''}${error ? ' invalid-file' : ''}`} data-fd-id="field-source">
        <input key={draft.mode} ref={input} name="source" type="file" accept={draft.mode === 'archive' ? '.zip,application/zip' : undefined} multiple={draft.mode === 'files' || draft.mode === 'folder'} {...(draft.mode === 'folder' ? directoryInput : {})} aria-label={uploadLabel} aria-describedby={selection || count ? 'source-selection source-hint' : 'source-hint'} aria-invalid={Boolean(error)} onChange={event => {
          const picked = Array.from(event.target.files ?? [])
          onChange(draft.mode === 'archive' ? { mode: 'archive', file: picked[0] ?? null } : { mode: draft.mode, files: picked })
        }} />
        <span className="upload-symbol" aria-hidden="true">{draft.mode === 'archive' ? 'ZIP' : draft.mode === 'folder' ? 'DIR' : 'FILE'}</span>
        <strong id="source-selection">{uploadTitle}</strong>
        <small id="source-hint" aria-live="polite">{uploadHint}</small>
      </label>
      {(selection || count > 0) && <button className="text-button remove-archive" type="button" onClick={() => {
        if (input.current) input.current.value = ''
        onChange(emptySourceDraft(draft.mode))
        input.current?.focus()
      }}>{draft.mode === 'archive' ? 'Remove archive' : 'Clear selection'}</button>}
    </>}
  </div>
}
