import { spawn, execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { createReadStream, createWriteStream } from 'node:fs'
import { mkdtemp, rm, stat } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { Readable } from 'node:stream'
import { pipeline } from 'node:stream/promises'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'

export const PLAYWRIGHT_VERSION = '1.65.0'
const PINS = {
  'linux-x64': {
    '/builds/cft/158.0.8127.18/linux64/chrome-linux64.zip': 'c6cb06e1574ac2f6c5c38e31551157fbcaa67e6366c89974084553c5a5772592',
    '/builds/ffmpeg/1013/ffmpeg-linux.zip': 'ee986434d158f74fb5d9c5ff1092026ceedb63f324fe90b5be89460926b7b679'
  },
  'linux-arm64': {
    '/builds/cft/158.0.8127.18/linux-arm64/chrome-linux-arm64.zip': 'bca07f65a24f7cab8758c18f41b8561a40a2a1e98aa01f01e471399179bb6c61',
    '/builds/ffmpeg/1013/ffmpeg-linux-arm64.zip': '457360e803a7d8d5f8f7f5ecf562b2d338f6b4f7f86339d0c31938a451e8878b'
  }
}
const exec = promisify(execFile)
const INSTALL = ['install', '--no-shell', 'chromium']
const LOOPBACK = 'http://127.0.0.1'
const CDN = 'https://cdn.playwright.dev'
const MIRRORS = [
  CDN + '/dbazure/download/playwright',
  'https://playwright.download.prss.microsoft.com/dbazure/download/playwright',
  CDN
]

function cliEnvironment(env, origin) {
  const child = { ...env }
  for (const name of ['PLAYWRIGHT_DOWNLOAD_HOST', 'PLAYWRIGHT_CHROMIUM_DOWNLOAD_HOST']) {
    delete child[name]
    delete child['npm_config_' + name.toLowerCase()]
    delete child['npm_package_config_' + name.toLowerCase()]
  }
  delete child.PLAYWRIGHT_HOST_PLATFORM_OVERRIDE
  delete child.PW_CLI_DISPLAY_VERSION
  child.PLAYWRIGHT_DOWNLOAD_HOST = origin
  const noProxy = child.no_proxy || child.NO_PROXY
  child.no_proxy = child.NO_PROXY = [noProxy, '127.0.0.1'].filter(Boolean).join(',')
  return child
}

class DownloadError extends Error {}

async function* archiveChunks(request, url, signal, timer, hash) {
  try {
    const response = await request(url, { signal })
    if (!response.ok || !response.body) throw new Error(`download returned HTTP ${response.status}`)
    for await (const chunk of response.body) {
      if (chunk.length) timer.refresh()
      hash.update(chunk)
      yield chunk
    }
  } catch (error) {
    throw new DownloadError(`${url}: ${error.message}`, { cause: error })
  }
}

async function downloadAttempt(request, url, file, inactivityMs) {
  const controller = new AbortController()
  const timeout = new DownloadError(`${url}: browser archive download timed out`)
  const timer = setTimeout(() => controller.abort(timeout), inactivityMs)
  const hash = createHash('sha256')
  try {
    await pipeline(
      Readable.from(archiveChunks(request, url, controller.signal, timer, hash), { objectMode: false }),
      createWriteStream(file, { flags: 'wx' }),
      { signal: controller.signal }
    )
    return hash.digest('hex')
  } catch (error) {
    throw controller.signal.reason ?? error
  } finally {
    clearTimeout(timer)
    controller.abort()
  }
}

async function download(request, path, pin, file, inactivityMs) {
  const mirrors = path.startsWith('/builds/cft/') ? [CDN] : MIRRORS
  for (let attempt = 0; attempt < 3; attempt++) {
    const url = mirrors[attempt % mirrors.length] + path
    let digest
    try {
      digest = await downloadAttempt(request, url, file, inactivityMs)
    } catch (error) {
      await rm(file, { force: true })
      if (!(error instanceof DownloadError) || attempt === 2) throw error
      continue
    }
    if (digest !== pin) throw new Error(`${path}: browser archive integrity mismatch`)
    return { file, size: (await stat(file)).size }
  }
}

// Verify the whole Chromium download plan before giving Playwright any archives.
export async function installChromium(cli, {
  host = `${process.platform}-${process.arch}`, pins = PINS, request = fetch, env = process.env, inactivityMs = 30_000
} = {}) {
  if (!Object.hasOwn(pins, host)) throw new Error(`no integrity pins for ${host}`)
  const expected = pins[host]
  const planEnv = cliEnvironment(env, LOOPBACK)
  const { stdout: version } = await exec(process.execPath, [cli, '--version'], { env: planEnv, timeout: 60_000 })
  if (version.trim() !== `Version ${PLAYWRIGHT_VERSION}`) {
    throw new Error(`expected Playwright version ${PLAYWRIGHT_VERSION}, got ${version.trim()}`)
  }
  const { stdout } = await exec(process.execPath, [cli, ...INSTALL, '--dry-run'], { env: planEnv, timeout: 60_000 })
  const paths = [...stdout.matchAll(/^\s*Download url:\s+(\S+)\s*$/gm)].map(([, address]) => {
    const url = new URL(address)
    if (url.origin !== LOOPBACK || !Object.hasOwn(expected, url.pathname) || !/^[0-9a-f]{64}$/.test(expected[url.pathname])) {
      throw new Error(`no integrity pin for ${url.pathname} on ${host}`)
    }
    return url.pathname
  })
  if (!paths.length || new Set(paths).size !== paths.length || paths.length !== Object.keys(expected).length) {
    throw new Error(`Chromium download plan does not match the integrity pins for ${host}`)
  }

  const work = await mkdtemp(join(tmpdir(), 'playwright-archives-'))
  const files = new Map()
  const server = createServer((req, res) => {
    const archive = files.get(req.url)
    if (req.method !== 'GET' || !archive) {
      res.writeHead(404).end()
      return
    }
    res.writeHead(200, { 'Content-Length': archive.size })
    pipeline(createReadStream(archive.file), res).catch(() => res.destroy())
  })
  try {
    for (const path of paths) {
      files.set(path, await download(request, path, expected[path], join(work, String(files.size)), inactivityMs))
    }
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const child = spawn(process.execPath, [cli, ...INSTALL, '--with-deps', '--force'], {
      env: cliEnvironment(env, LOOPBACK + ':' + server.address().port), stdio: 'inherit'
    })
    const [code, signal] = await once(child, 'close')
    if (code !== 0) throw new Error(`Playwright install exited with ${signal || code}`)
  } finally {
    if (server.listening) await new Promise(resolve => server.close(resolve))
    await rm(work, { recursive: true, force: true })
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  if (process.argv.length !== 3) throw new Error('usage: node install-playwright.mjs <Playwright CLI>')
  await installChromium(process.argv[2])
}
