// Fixed official package artifacts, each checked against a hard-coded sha512
// before it is unpacked or run; no npm resolution or global store.
import { createHash } from 'node:crypto'
import { chmod, mkdir, rename, writeFile } from 'node:fs/promises'
import { execFileSync } from 'node:child_process'
import { join } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { gunzipSync } from 'node:zlib'

const VERSION = '12.16.1'
const REGISTRY = 'https://registry.npmmirror.com'
// The native package download's size limit and per-attempt timeout. The
// wrapper download keeps downloadVerified's defaults.
export const NATIVE_MAX_BYTES = 128 * 1024 * 1024
const NATIVE_TIMEOUT_MS = 180000

// sha512 of the official @pnpm/exe.<platform>@12.16.1 tarball for each
// platform listed below, keyed by platform: <os>-<cpu>, with -musl on musl
// linux.
// scripts/test_install_pnpm_native.mjs checks them against web/pnpm-lock.yaml.
export const NATIVE_INTEGRITY = Object.freeze({
  'darwin-arm64': 'sha512-pVbmIIbhixiLvADLu1WA3TaW8FZy/D72R1De27WbbFx8/2mxvnsTyFVm4fO9kjpjMY7RzJd48CiQ96p8fO3ebQ==',
  'darwin-x64': 'sha512-xZvQBFqcZjO7vFKTK3XsJpqY6lnBL9EWSLCzVUPq3kZ94+D96gwJCa76xxGNK8Cj32f4eeM91Qg+yNRR4sRpDw==',
  'linux-arm64': 'sha512-JaRd5gNxwdNGBBkrZFt8bknrK4YmHVJBW0JMhUQ0fJ0dEYp6C2GT9ExaCqOO8EwYEyqM+jpKgJIK+8WFaJy3ew==',
  'linux-arm64-musl': 'sha512-BJ3mOmcmQgcUo92Ee/WfEOt1pRiv3y2MMAkhEiYHd85UiPpHTfFhv+SpCbALmfExzXk3UlaRtMYwHlkQymc4VA==',
  'linux-x64': 'sha512-RK//8ZLcXGW8A2k8bQOXZDBN1Qu92zN4dYnG1bzj1zoQ1fkZ6jNzZ1AvXtsfGVma795CJtvoaF5bLXf4l/FIUw==',
  'linux-x64-musl': 'sha512-PM6ccHCOe/O9SsTflTJTYWfwogJZa6EmUvpnwZgiPguJBddh20wDQKgxUPXf48rDsPm9vMsIij0uHswwwbXL8g=='
})

class TemporaryDownloadError extends Error {}
const networkErrors = new Set(['ECONNRESET', 'ETIMEDOUT', 'ECONNREFUSED', 'ENOTFOUND', 'EAI_AGAIN', 'ENETUNREACH', 'EHOSTUNREACH', 'UND_ERR_CONNECT_TIMEOUT', 'UND_ERR_SOCKET'])

export async function downloadVerified(url, integrity, { request = fetch, wait = sleep, maxBytes = 16 * 1024 * 1024, timeout = 30000 } = {}) {
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const response = await request(url, { signal: AbortSignal.timeout(timeout) })
      if (!response.ok) {
        await response.body?.cancel()
        const message = `pnpm artifact unavailable: HTTP ${response.status}`
        if (response.status === 429 || response.status >= 500) throw new TemporaryDownloadError(message)
        throw new Error(message)
      }
      const bytes = Buffer.from(await response.arrayBuffer())
      if (bytes.length > maxBytes || createHash('sha512').update(bytes).digest('base64') !== integrity) throw new Error('pnpm artifact integrity mismatch')
      return bytes
    } catch (error) {
      const retryable = error instanceof TemporaryDownloadError || ['AbortError', 'TimeoutError'].includes(error.name) || networkErrors.has(error.cause?.code ?? error.code)
      if (!retryable || attempt === 3) throw error
      console.warn(`pnpm artifact download attempt ${attempt}/3 failed; retrying`)
      await wait(attempt * 1000)
    }
  }
}

function detectHost() {
  if (process.platform !== 'linux') return { os: process.platform, cpu: process.arch }
  const { excludeNetwork } = process.report
  process.report.excludeNetwork = true
  try {
    return { os: 'linux', cpu: process.arch, libc: process.report.getReport().header.glibcVersionRuntime ? 'glibc' : 'musl' }
  } finally {
    process.report.excludeNetwork = excludeNetwork
  }
}

function nativePlatform({ os, cpu, libc }) {
  if (os !== 'linux') return `${os}-${cpu}`
  if (libc === 'glibc') return `linux-${cpu}`
  if (libc === 'musl') return `linux-${cpu}-musl`
}

// The first regular file `name` in a gzipped ustar archive, matched on each
// header's name and prefix fields.
function tarFile(archive, name) {
  const tar = gunzipSync(archive)
  const field = (header, start, length) => header.subarray(start, start + length).toString('latin1').replace(/\0.*$/s, '')
  for (let offset = 0; offset + 512 <= tar.length;) {
    const header = tar.subarray(offset, offset + 512)
    const size = parseInt(field(header, 124, 12).trim(), 8)
    if (!(size >= 0) || offset + 512 + size > tar.length) break
    const path = [field(header, 345, 155), field(header, 0, 100)].filter(Boolean).join('/')
    if (path === name && ['0', ''].includes(field(header, 156, 1))) return tar.subarray(offset + 512, offset + 512 + size)
    offset += 512 + Math.ceil(size / 512) * 512
  }
  throw new Error(`pnpm native package has no ${name}`)
}

// pnpm 12 ships shebang-less placeholders for its bins. This downloads the
// host's native package, checks it against its pin before it writes or runs
// anything from it, and puts its pnpm executable at the wrapper's pnpm, pn,
// pnpx and pnx bins. A host with no pin fails. The options are for tests.
export async function installNativeBinary(run = execFileSync, { pins = NATIVE_INTEGRITY, host = detectHost(), request, prefix = '/opt/pnpm' } = {}) {
  const platform = nativePlatform(host)
  const integrity = platform && Object.hasOwn(pins, platform) ? pins[platform] : undefined
  if (!integrity?.startsWith('sha512-')) throw new Error(`no pinned pnpm ${VERSION} native package for this host: ${[host.os, host.cpu, host.libc].filter(Boolean).join('-')}`)
  const archive = await downloadVerified(`${REGISTRY}/@pnpm/exe.${platform}/-/exe.${platform}-${VERSION}.tgz`, integrity.slice('sha512-'.length), { request, maxBytes: NATIVE_MAX_BYTES, timeout: NATIVE_TIMEOUT_MS })
  const binary = tarFile(archive, 'package/pnpm')
  await mkdir(prefix, { recursive: true })
  for (const bin of ['pnpm', 'pn', 'pnpx', 'pnx']) {
    const target = join(prefix, bin)
    await writeFile(`${target}.tmp`, binary, { mode: 0o755 })
    await chmod(`${target}.tmp`, 0o755)
    await rename(`${target}.tmp`, target)
  }
  const version = run(join(prefix, 'pnpm'), ['--version'], { encoding: 'utf8', timeout: 30000 }).trim()
  if (version !== VERSION) throw new Error('pnpm executable version mismatch')
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const bytes = await downloadVerified(`${REGISTRY}/pnpm/-/pnpm-${VERSION}.tgz`, 'CR0d7nknV1Zhsl2rPCrjHK/BxU1rce1qZgDPDByxBDSkR+rhQBXxsj4ua+3u1535SpMuIWTSgyKA3OP7MvZW0Q==')
  await mkdir('/opt/pnpm', { recursive: true })
  await writeFile('/tmp/pnpm.tgz', bytes, { mode: 0o600 })
  execFileSync('tar', ['-xzf', '/tmp/pnpm.tgz', '-C', '/opt/pnpm', '--strip-components=1'], { timeout: 10000 })
  await installNativeBinary()
}
