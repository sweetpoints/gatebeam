import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, sep } from 'node:path'
import { gzipSync } from 'node:zlib'
import * as installer from './install-pnpm.mjs'

const BINS = ['pnpm', 'pn', 'pnpx', 'pnx']
const HOST = { os: 'linux', cpu: 'x64', libc: 'glibc' }
const WRAPPER_BIN = Buffer.from('wrapper bin\n')
// The image builds and CI jobs that run this installer run on x64 or arm64 Linux.
const LINUX_BUILD_PLATFORMS = ['linux-arm64', 'linux-arm64-musl', 'linux-x64', 'linux-x64-musl']

const sha512 = bytes => 'sha512-' + createHash('sha512').update(bytes).digest('base64')
const script = version => Buffer.from(`#!/bin/sh\necho ${version}\n`)

// A gzipped ustar archive of regular files, laid out as an npm package tarball.
function tarball(files) {
  const blocks = []
  for (const [name, content, mode = 0o644] of files) {
    const header = Buffer.alloc(512)
    const octal = (value, offset, width) => header.write(value.toString(8).padStart(width - 1, '0'), offset, width - 1, 'latin1')
    header.write(name, 0, 100, 'latin1')
    octal(mode, 100, 8)
    octal(0, 108, 8)
    octal(0, 116, 8)
    octal(content.length, 124, 12)
    octal(0, 136, 12)
    header.write('0', 156, 1, 'latin1')
    header.write('ustar', 257, 5, 'latin1')
    header.write('00', 263, 2, 'latin1')
    header.fill(' ', 148, 156)
    let sum = 0
    for (const byte of header) sum += byte
    octal(sum, 148, 7)
    blocks.push(header, content, Buffer.alloc(-content.length & 511))
  }
  blocks.push(Buffer.alloc(1024))
  return gzipSync(Buffer.concat(blocks), { level: 1 })
}

// Makes a temporary prefix, removed after test t, with a stand-in file for each
// wrapper bin. The returned run() records each command and executes only files
// inside the prefix; request() records each URL and answers with a Response of
// `body`, or with `body()` when it is a function.
async function fixture(t, body) {
  const root = await mkdtemp(join(tmpdir(), 'install-pnpm-test-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  const prefix = join(root, 'prefix')
  await mkdir(prefix)
  for (const bin of BINS) await writeFile(join(prefix, bin), WRAPPER_BIN, { mode: 0o644 })
  const calls = []
  const requests = []
  return {
    prefix,
    calls,
    requests,
    run(command, args = [], options = {}) {
      calls.push([command, ...args])
      if (!command.startsWith(prefix + sep)) throw new Error(`unexpected command ${command}`)
      return execFileSync(command, args, options)
    },
    async request(url) {
      requests.push(url)
      return typeof body === 'function' ? body() : new Response(body)
    }
  }
}

test('places the pnpm executable of a pinned native package larger than the wrapper download limit at the pnpm, pn, pnpx and pnx bins', async t => {
  const executable = script('12.16.1')
  const archive = tarball([
    ['package/data.bin', randomBytes(17 * 1024 * 1024)],
    ['package/pnpm', executable, 0o755]
  ])
  const pin = sha512(archive)
  const { prefix, calls, run, request } = await fixture(t, archive)
  await assert.rejects(installer.downloadVerified('pnpm.tgz', pin.slice('sha512-'.length), { request }), /integrity mismatch/, 'downloadVerified with its defaults refuses the archive')

  await assert.doesNotReject(async () => installer.installNativeBinary(run, { pins: { 'linux-x64': pin }, host: HOST, request, prefix }))

  assert.deepEqual((await readdir(prefix)).sort(), [...BINS].sort())
  for (const bin of BINS) {
    assert.deepEqual(await readFile(join(prefix, bin)), executable, bin)
    assert.equal((await stat(join(prefix, bin))).mode & 0o777, 0o755, bin)
  }
  assert.deepEqual(calls, [[join(prefix, 'pnpm'), '--version']])
})

test('refuses a native package whose sha512 differs from the pin without writing to the prefix or running a command', async t => {
  const archive = tarball([['package/pnpm', script('12.16.1'), 0o755]])
  const { prefix, calls, run, request } = await fixture(t, archive)

  await assert.rejects(async () => installer.installNativeBinary(run, { pins: { 'linux-x64': sha512(Buffer.from('another package')) }, host: HOST, request, prefix }),
    /integrity mismatch/)

  assert.deepEqual(calls, [])
  assert.deepEqual((await readdir(prefix)).sort(), [...BINS].sort())
  for (const bin of BINS) assert.deepEqual(await readFile(join(prefix, bin)), WRAPPER_BIN, bin)
})

test('refuses a host that has no pinned native package, with no download and no command', async t => {
  for (const host of [{ os: 'aix', cpu: 'ppc64' }, { os: 'linux', cpu: 'x64' }]) {
    const { calls, requests, run, request, prefix } = await fixture(t)

    await assert.rejects(async () => installer.installNativeBinary(run, { host, request, prefix }), /no pinned pnpm 12\.16\.1 native package for this host/)

    assert.deepEqual(requests, [])
    assert.deepEqual(calls, [])
  }
})

test('requests the native package built for the host libc', async t => {
  for (const [libc, platform] of [['glibc', 'linux-x64'], ['musl', 'linux-x64-musl']]) {
    const { calls, requests, run, request, prefix } = await fixture(t, () => new Response('missing', { status: 404 }))

    await assert.rejects(async () => installer.installNativeBinary(run, { host: { os: 'linux', cpu: 'x64', libc }, request, prefix }), /HTTP 404/)

    assert.deepEqual(requests.map(url => new URL(url).pathname), [`/@pnpm/exe.${platform}/-/exe.${platform}-12.16.1.tgz`])
    assert.deepEqual(calls, [])
  }
})

test('every native pin equals the web lockfile integrity of its pnpm 12.16.1 package', async () => {
  const lockfile = await readFile(new URL('../web/pnpm-lock.yaml', import.meta.url), 'utf8')
  const locked = Object.fromEntries([...lockfile.matchAll(/^ {2}'@pnpm\/exe\.([^@']+)@12\.16\.1':\n {4}resolution: \{integrity: (sha512-[^}]+)\}$/gm)]
    .map(([, platform, integrity]) => [platform, integrity]))

  for (const platform of LINUX_BUILD_PLATFORMS) assert.ok(Object.hasOwn(installer.NATIVE_INTEGRITY, platform), platform)
  for (const [platform, integrity] of Object.entries(installer.NATIVE_INTEGRITY)) assert.equal(integrity, locked[platform], platform)
})

test('refuses a native package larger than the native download limit even when its sha512 matches the pin', async t => {
  const body = Buffer.alloc(installer.NATIVE_MAX_BYTES + 1)
  const { prefix, calls, run, request } = await fixture(t, body)

  await assert.rejects(async () => installer.installNativeBinary(run, { pins: { 'linux-x64': sha512(body) }, host: HOST, request, prefix }), /integrity mismatch/)

  assert.deepEqual(calls, [])
  for (const bin of BINS) assert.deepEqual(await readFile(join(prefix, bin)), WRAPPER_BIN, bin)
})

test('refuses a pinned native executable that reports another pnpm version', async t => {
  const archive = tarball([['package/pnpm', script('12.17.0'), 0o755]])
  const { prefix, calls, run, request } = await fixture(t, archive)

  await assert.rejects(async () => installer.installNativeBinary(run, { pins: { 'linux-x64': sha512(archive) }, host: HOST, request, prefix }), /version mismatch/)

  assert.deepEqual(calls, [[join(prefix, 'pnpm'), '--version']])
})
