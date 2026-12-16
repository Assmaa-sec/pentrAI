const mib = 1024 * 1024
export const sourceArchiveLimit = 50 * mib
const fileLimit = 25 * mib
const memberLimit = 5000
const depthLimit = 16
const pathLimit = 2048
const localHeaderLength = 30
const centralHeaderLength = 46
const endRecordLength = 22
const utf8Names = 0x0800
const versionNeeded = 20
const dosEpochDate = 0x21
const reservedName = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i
const encoder = new TextEncoder()

export type SourceEntry = { path: string; contents: Blob }

function validatePath(path: string) {
  if (path.length > pathLimit && [...path].length > pathLimit) throw new Error('Use source paths up to 2,048 characters.')
  const parts = path.split('/')
  if (parts.length > depthLimit) throw new Error('Use source paths with at most 16 levels.')
  if (parts.some(part => !part || part === '.' || part === '..' || /[\\:\x00-\x1f\x7f]/.test(part) || /[ .]$/.test(part) || reservedName.test(part))) {
    throw new Error('Rename source entries with reserved or unsafe paths.')
  }
}

function planEntries(entries: readonly SourceEntry[]) {
  if (!entries.length) throw new Error('Choose at least one source file.')
  if (entries.length > memberLimit) throw new Error('Choose up to 5,000 source files.')
  const paths = new Set<string>()
  let archiveLength = endRecordLength
  return entries.map(entry => {
    validatePath(entry.path)
    const foldedPath = entry.path.toUpperCase().toLowerCase()
    if (paths.has(foldedPath)) throw new Error('Rename source entries that share the same path.')
    if (entry.contents.size > fileLimit) throw new Error('Each source file must be at most 25 MB.')
    paths.add(foldedPath)
    const name = encoder.encode(entry.path)
    archiveLength += localHeaderLength + centralHeaderLength + 2 * name.length + entry.contents.size
    if (archiveLength > sourceArchiveLimit) throw new Error('Select less source content. The ZIP can be up to 50 MB.')
    return { ...entry, name }
  })
}

export function sourceEntryError(entries: readonly SourceEntry[]) {
  try {
    planEntries(entries)
    return ''
  } catch (error) {
    return error instanceof Error ? error.message : 'Check the selected source files.'
  }
}

const crcTable = Uint32Array.from({ length: 256 }, (_, index) => {
  let value = index
  for (let bit = 0; bit < 8; bit++) value = (value >>> 1) ^ (value & 1 ? 0xedb88320 : 0)
  return value
})

function crc32(bytes: Uint8Array) {
  let crc = 0xffffffff
  for (const byte of bytes) crc = (crc >>> 8) ^ crcTable[(crc ^ byte) & 0xff]
  return (crc ^ 0xffffffff) >>> 0
}

export async function packSourceArchive(entries: readonly SourceEntry[]): Promise<File> {
  const planned = planEntries(entries)
  const localParts: BlobPart[] = []
  const centralParts: BlobPart[] = []
  let offset = 0
  let directorySize = 0
  for (const entry of planned) {
    const size = entry.contents.size
    const checksum = crc32(new Uint8Array(await entry.contents.arrayBuffer()))

    // ZIP records are little-endian. Method 0 stores the source bytes as-is.
    const local = new DataView(new ArrayBuffer(localHeaderLength))
    local.setUint32(0, 0x04034b50, true)
    local.setUint16(4, versionNeeded, true)
    local.setUint16(6, utf8Names, true)
    local.setUint16(12, dosEpochDate, true)
    local.setUint32(14, checksum, true)
    local.setUint32(18, size, true)
    local.setUint32(22, size, true)
    local.setUint16(26, entry.name.length, true)
    localParts.push(local.buffer, entry.name, entry.contents)

    const central = new DataView(new ArrayBuffer(centralHeaderLength))
    central.setUint32(0, 0x02014b50, true)
    central.setUint16(4, versionNeeded, true)
    central.setUint16(6, versionNeeded, true)
    central.setUint16(8, utf8Names, true)
    central.setUint16(14, dosEpochDate, true)
    central.setUint32(16, checksum, true)
    central.setUint32(20, size, true)
    central.setUint32(24, size, true)
    central.setUint16(28, entry.name.length, true)
    central.setUint32(42, offset, true)
    centralParts.push(central.buffer, entry.name)
    offset += localHeaderLength + entry.name.length + size
    directorySize += centralHeaderLength + entry.name.length
  }

  const end = new DataView(new ArrayBuffer(endRecordLength))
  end.setUint32(0, 0x06054b50, true)
  end.setUint16(8, planned.length, true)
  end.setUint16(10, planned.length, true)
  end.setUint32(12, directorySize, true)
  end.setUint32(16, offset, true)
  return new File([...localParts, ...centralParts, end.buffer], 'source.zip', { type: 'application/zip' })
}
