import test from 'node:test'
import assert from 'node:assert/strict'
import { packSourceArchive, sourceEntryError } from '../src/sourceArchive.ts'

const entry = (path, data = '123456789') => ({ path, contents: new Blob([data]) })

test('stored ZIP preserves UTF-8 paths, source bytes, CRC and entry offsets', async () => {
  const zip = await packSourceArchive([entry('src/café.txt'), entry('empty', '')])
  assert.equal(zip.name, 'source.zip')
  assert.equal(zip.type, 'application/zip')
  const archive = Buffer.from(await zip.arrayBuffer())
  const end = archive.length - 22
  assert.equal(archive.readUInt32LE(end), 0x06054b50)
  assert.equal(archive.readUInt16LE(end + 10), 2)
  const directory = archive.readUInt32LE(end + 16)
  assert.equal(directory + archive.readUInt32LE(end + 12), end)
  assert.equal(archive.readUInt32LE(directory), 0x02014b50)
  assert.equal(archive.readUInt32LE(directory + 16), 0xcbf43926)

  const nameLength = archive.readUInt16LE(directory + 28)
  assert.equal(archive.subarray(directory + 46, directory + 46 + nameLength).toString(), 'src/café.txt')
  assert.equal(archive.readUInt32LE(directory + 42), 0)
  assert.equal(archive.readUInt32LE(0), 0x04034b50)
  assert.equal(archive.readUInt16LE(6), 0x0800)
  assert.equal(archive.subarray(30 + nameLength, 30 + nameLength + 9).toString(), '123456789')
  const secondOffset = archive.readUInt32LE(directory + 46 + nameLength + 42)
  assert.equal(secondOffset, 30 + nameLength + 9)
  assert.equal(archive.readUInt32LE(secondOffset + 22), 0)
})

test('rejects unsafe archive paths before reading file content', async () => {
  for (const path of ['/tmp/file', 'x/../secret', 'x//file', 'x/./file', 'x/C:file', 'a\\b', 'x/con.txt', 'dot./file', 'file\0', 'tab\tfile', 'del\x7ffile', 'x/']) {
    await assert.rejects(packSourceArchive([entry(path)]), /unsafe paths/)
  }
  await assert.rejects(packSourceArchive([entry('app/a.txt'), entry('APP/A.txt')]), /same path/)
  await assert.rejects(packSourceArchive([entry('x/'.repeat(16) + 'file')]), /16 levels/)
  await assert.rejects(packSourceArchive([entry('x'.repeat(2049))]), /2,048 characters/)
})

test('validates the allowed member count, per-file size and stored ZIP overhead', () => {
  const maximumFileSize = 25 * 1024 * 1024
  const sizeOnly = (path, size) => ({ path, contents: { size } })
  assert.equal(sourceEntryError([]), 'Choose at least one source file.')
  assert.equal(sourceEntryError([sizeOnly('a', maximumFileSize)]), '')
  assert.match(sourceEntryError([sizeOnly('a', maximumFileSize + 1)]), /25 MB/)
  assert.match(sourceEntryError([sizeOnly('a', maximumFileSize), sizeOnly('b', maximumFileSize)]), /50 MB/)
  assert.match(sourceEntryError(Array.from({ length: 5001 }, (_, index) => sizeOnly(String(index), 0))), /5,000/)
})
