import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import fs from 'node:fs'
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Writable } from 'node:stream'
import { test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { promisify } from 'node:util'

const exec = promisify(execFile)
const fromRoot = path => new URL('../' + path, import.meta.url)
const read = path => readFile(fromRoot(path), 'utf8')
const json = async path => JSON.parse(await read(path))
const recipe = () => read('deploy/ci/environment/Dockerfile')
const action = () => read('.github/actions/native-acceptance/action.yml')
const tools = 'deploy/ci/environment/browser/'
const npmInstall = text => text.match(/^RUN [^\n]*?\b(npm ci [^&\n]+)/m)?.[1].trim()

test('the CI image Playwright lock matches the web version and package integrity values', async () => {
  assert.match(await recipe(), /COPY deploy\/ci\/environment\/browser\/ \/opt\/ci-browser\//)
  const context = (await read('deploy/ci/environment/Dockerfile.dockerignore')).split('\n')
  for (const source of [tools + 'package.json', tools + 'package-lock.json', 'scripts/install-playwright.mjs']) {
    assert.ok(context.includes('!' + source), source)
  }
  const version = (await json('web/package.json')).devDependencies['@playwright/test']
  const manifest = await json(tools + 'package.json')
  const lock = (await json(tools + 'package-lock.json')).packages
  const webLock = await read('web/pnpm-lock.yaml')
  assert.deepEqual(manifest.dependencies, { '@playwright/test': version })
  assert.deepEqual(lock[''].dependencies, manifest.dependencies)
  assert.deepEqual(Object.keys(lock).sort(), ['', 'node_modules/@playwright/test', 'node_modules/playwright', 'node_modules/playwright-core'])
  for (const [key, pkg] of Object.entries(lock).filter(([key]) => key)) {
    const name = key.slice('node_modules/'.length)
    const entry = name.startsWith('@') ? `'${name}@${version}'` : `${name}@${version}`
    const prefix = `\n  ${entry}:\n    resolution: {integrity: `
    assert.ok(webLock.includes(prefix), entry)
    const expected = webLock.split(prefix)[1].match(/^sha512-[\w+/=]+/)?.[0]
    assert.ok(expected, entry)
    assert.equal(pkg.version, version, name)
    assert.equal(pkg.integrity, expected, name)
  }
})

test('the CI image disables Playwright package lifecycle scripts', async () => {
  assert.ok(npmInstall(await recipe())?.split(/\s+/).includes('--ignore-scripts'))
})

test('the CI image and native acceptance use the same Chromium installer', async () => {
  assert.match(await recipe(), /node \/opt\/ci\/install-playwright\.mjs \/opt\/ci-browser\/node_modules\/playwright\/cli\.js/)
  assert.match(await action(), /node scripts\/install-playwright\.mjs web\/node_modules\/@playwright\/test\/cli\.js/)
})

async function temp(t) {
  const path = await mkdtemp(join(tmpdir(), 'playwright-install-'))
  t.after(() => rm(path, { recursive: true, force: true }))
  return path
}

async function packageFixture(t, matching) {
  const command = npmInstall(await recipe())
  assert.ok(command, 'the image package install uses the committed lockfile')
  const root = await temp(t)
  const lock = await json(tools + 'package-lock.json')
  const archives = new Map()
  const requested = []
  const installRecord = join(root, 'install.txt')
  const cliContents = '// fixture CLI\n'
  const playwrightKey = 'node_modules/playwright'
  const server = createServer((req, res) => {
    requested.push(req.url)
    const bytes = archives.get(req.url)
    if (bytes) res.end(bytes)
    else res.writeHead(404).end()
  }).listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise(resolve => server.close(resolve)))
  const origin = `http://127.0.0.1:${server.address().port}`

  for (const [key, pkg] of Object.entries(lock.packages).filter(([key]) => key)) {
    const source = join(root, 'fixtures', key)
    await mkdir(join(source, 'package'), { recursive: true })
    const { version, dependencies, bin } = pkg
    const manifest = { name: key.slice('node_modules/'.length), version, dependencies, bin }
    if (key === playwrightKey) {
      manifest.scripts = { install: 'node setup.cjs' }
      pkg.hasInstallScript = true
      await writeFile(join(source, 'package/setup.cjs'), `require('node:fs').writeFileSync(${JSON.stringify(installRecord)}, 'done')\n`)
      await writeFile(join(source, 'package/cli.js'), cliContents)
    }
    await writeFile(join(source, 'package/package.json'), JSON.stringify(manifest))
    const archive = join(source, 'package.tgz')
    await exec('tar', ['-czf', archive, 'package'], { cwd: source, timeout: 5_000 })
    const bytes = await readFile(archive)
    const path = new URL(pkg.resolved).pathname
    archives.set(path, bytes)
    pkg.resolved = origin + path
    const digest = 'sha512-' + createHash('sha512').update(bytes).digest('base64')
    if (matching || key !== playwrightKey) pkg.integrity = digest
    else assert.notEqual(pkg.integrity, digest)
  }

  await writeFile(join(root, 'package.json'), await read(tools + 'package.json'))
  await writeFile(join(root, 'package-lock.json'), JSON.stringify(lock))
  const args = command.split(/\s+/).slice(1).map(arg => arg.startsWith('--registry=') ? `--registry=${origin}` : arg)
  return {
    install: () => exec('npm', args, {
      cwd: root, timeout: 10_000,
      env: { ...process.env, npm_config_cache: join(root, 'cache'), npm_config_fetch_retries: '0' }
    }),
    installRecord, cliContents, requested,
    packagePath: join(root, playwrightKey),
    tarballPath: new URL(lock.packages[playwrightKey].resolved).pathname
  }
}

test('the CI image package install refuses bytes that differ from the lockfile', async t => {
  const f = await packageFixture(t, false)
  await assert.rejects(f.install(), /EINTEGRITY/)
  assert.ok(f.requested.includes(f.tarballPath))
  for (const path of [f.installRecord, join(f.packagePath, 'cli.js')]) {
    await assert.rejects(readFile(path), { code: 'ENOENT' })
  }
})

test('the CI image installs a matching package without running its lifecycle script', async t => {
  const f = await packageFixture(t, true)
  await f.install()
  assert.ok(f.requested.includes(f.tarballPath))
  assert.equal(await readFile(join(f.packagePath, 'cli.js'), 'utf8'), f.cliContents)
  await assert.rejects(readFile(f.installRecord), { code: 'ENOENT' })
})

test('the Chromium pin table version matches both Playwright package manifests', async () => {
  const { PLAYWRIGHT_VERSION } = await import('./install-playwright.mjs')
  const web = await json('web/package.json')
  const browser = await json(tools + 'package.json')
  assert.equal(PLAYWRIGHT_VERSION, web.devDependencies['@playwright/test'])
  assert.equal(PLAYWRIGHT_VERSION, browser.dependencies['@playwright/test'])
})

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')
const chromium = '/builds/cft/158.0.8127.18/linux64/chrome-linux64.zip'
const ffmpeg = '/builds/ffmpeg/1013/ffmpeg-linux.zip'
const plans = {
  'linux-x64': [chromium, ffmpeg],
  'linux-arm64': [
    '/builds/cft/158.0.8127.18/linux-arm64/chrome-linux-arm64.zip',
    '/builds/ffmpeg/1013/ffmpeg-linux-arm64.zip'
  ]
}

async function browserFixture(t) {
  const root = await temp(t)
  const cli = join(root, 'cli.mjs')
  const dest = join(root, 'browsers')
  const bytes = Buffer.from('sample archive bytes')
  const requests = []
  const urls = []
  const installedVersion = (await json('web/package.json')).devDependencies['@playwright/test']
  await writeFile(cli, `
    import assert from 'node:assert/strict'
    import { mkdir, writeFile } from 'node:fs/promises'
    const paths = JSON.parse(process.env.FIXTURE_PATHS)
    const formats = name => [name, 'npm_config_' + name.toLowerCase(), 'npm_package_config_' + name.toLowerCase()]
    const readHost = name => formats(name).map(key => process.env[key]).find(value => value !== undefined)
    const url = path => ((path.includes('/cft/') && readHost('PLAYWRIGHT_CHROMIUM_DOWNLOAD_HOST')) ||
      readHost('PLAYWRIGHT_DOWNLOAD_HOST')) + path
    const args = process.argv.slice(2)
    if (args[0] === '--version') {
      assert.deepEqual(args, ['--version'])
      console.log('Version ' + (process.env.PW_CLI_DISPLAY_VERSION ?? process.env.FIXTURE_VERSION))
    } else if (args.includes('--dry-run')) {
      assert.deepEqual(args, ['install', '--no-shell', 'chromium', '--dry-run'])
      for (const path of paths) console.log('  Download url:        ' + url(path))
    } else {
      assert.deepEqual(args, ['install', '--no-shell', 'chromium', '--with-deps', '--force'])
      await mkdir(process.env.PLAYWRIGHT_BROWSERS_PATH)
      for (const path of paths) {
        const response = await fetch(url(path))
        assert.equal(response.status, 200)
        await writeFile(process.env.PLAYWRIGHT_BROWSERS_PATH + '/' + path.split('/').at(-1), Buffer.from(await response.arrayBuffer()))
      }
    }
  `)
  const { installChromium } = await import('./install-playwright.mjs')
  return {
    bytes, dest, requests, urls,
    run(host, { pins, paths = plans[host] ?? [], extraEnv, version = installedVersion, request, inactivityMs } = {}) {
      return installChromium(cli, {
        host, pins, inactivityMs,
        env: { ...process.env, ...extraEnv, TMPDIR: root, FIXTURE_PATHS: JSON.stringify(paths), FIXTURE_VERSION: version, PLAYWRIGHT_BROWSERS_PATH: dest },
        request(url, options) {
          urls.push(url)
          requests.push(new URL(url).pathname.replace(/^\/dbazure\/download\/playwright/, ''))
          return request ? request(url, options) : new Response(bytes)
        }
      })
    }
  }
}

test('the Chromium install requires a pin for each planned archive on both Linux architectures', async t => {
  const f = await browserFixture(t)
  for (const [host, paths] of Object.entries(plans)) {
    await assert.rejects(f.run(host), /integrity mismatch/)
    assert.equal(f.requests.splice(0).length, 1)
    for (const path of paths) {
      const newPath = path.replace(/\/(\d[^/]+)\//, '/999/')
      await assert.rejects(f.run(host, { paths: paths.map(p => p === path ? newPath : p) }), /no integrity pin/)
      assert.deepEqual(f.requests, [])
    }
  }
  await assert.rejects(f.run('linux-riscv64'), /no integrity pins/)
  assert.deepEqual(f.requests, [])
  await assert.rejects(readdir(f.dest), { code: 'ENOENT' })
})

test('a browser archive with different bytes is refused before any browser is installed', async t => {
  const f = await browserFixture(t)
  const pins = { 'linux-x64': { [chromium]: sha256(f.bytes), [ffmpeg]: sha256('other bytes') } }
  await assert.rejects(f.run('linux-x64', { pins }), /ffmpeg-linux\.zip.*integrity mismatch/)
  assert.equal(f.requests.length, 2)
  await assert.rejects(readdir(f.dest), { code: 'ENOENT' })
})

test('the Chromium CLI receives archives that match their pins', async t => {
  const f = await browserFixture(t)
  const pins = { 'linux-x64': { [chromium]: sha256(f.bytes), [ffmpeg]: sha256(f.bytes) } }
  await f.run('linux-x64', { pins })
  for (const path of [chromium, ffmpeg]) {
    assert.deepEqual(await readFile(join(f.dest, path.split('/').at(-1))), f.bytes)
  }
})

test('each Playwright download-host setting still requires matching archive integrity', async t => {
  const f = await browserFixture(t)
  const pins = { 'linux-x64': { [chromium]: sha256(f.bytes), [ffmpeg]: sha256(f.bytes) } }
  for (const key of [
    'PLAYWRIGHT_DOWNLOAD_HOST', 'npm_config_playwright_download_host', 'npm_package_config_playwright_download_host',
    'PLAYWRIGHT_CHROMIUM_DOWNLOAD_HOST', 'npm_config_playwright_chromium_download_host', 'npm_package_config_playwright_chromium_download_host'
  ]) {
    const extraEnv = { [key]: 'http://127.0.0.1:1' }
    f.requests.length = 0
    await assert.rejects(f.run('linux-x64', { extraEnv }), /integrity mismatch/, key)
    assert.equal(f.requests.length, 1, key)
    await assert.rejects(readdir(f.dest), { code: 'ENOENT' })
    await f.run('linux-x64', { pins, extraEnv })
    await rm(f.dest, { recursive: true })
  }
})

test('the Chromium installer refuses a different Playwright version before downloading', async t => {
  const f = await browserFixture(t)
  const pins = { 'linux-x64': { [chromium]: sha256(f.bytes), [ffmpeg]: sha256(f.bytes) } }
  const { PLAYWRIGHT_VERSION } = await import('./install-playwright.mjs')
  for (const displayVersion of [undefined, PLAYWRIGHT_VERSION]) {
    const extraEnv = { PW_CLI_DISPLAY_VERSION: displayVersion }
    await assert.rejects(f.run('linux-x64', { pins, version: '1.66.0', extraEnv }), /Playwright version/)
    assert.deepEqual(f.requests, [])
    await assert.rejects(readdir(f.dest), { code: 'ENOENT' })
  }
})

test('the Chromium install retries an HTTP error using the next ffmpeg mirror', async t => {
  const f = await browserFixture(t)
  const pins = { 'linux-x64': { [chromium]: sha256(f.bytes), [ffmpeg]: sha256(f.bytes) } }
  await f.run('linux-x64', {
    pins,
    request() {
      return f.urls.length === 2 ? new Response(null, { status: 500 }) : new Response(f.bytes)
    }
  })
  assert.deepEqual(f.urls, [
    'https://cdn.playwright.dev' + chromium,
    'https://cdn.playwright.dev/dbazure/download/playwright' + ffmpeg,
    'https://playwright.download.prss.microsoft.com/dbazure/download/playwright' + ffmpeg
  ])
  assert.deepEqual(await readFile(join(f.dest, 'ffmpeg-linux.zip')), f.bytes)
})

test('the Chromium install downloads an active response without retrying', async t => {
  const f = await browserFixture(t)
  const pins = { 'linux-x64': { [chromium]: sha256(f.bytes), [ffmpeg]: sha256(f.bytes) } }
  await f.run('linux-x64', {
    pins,
    inactivityMs: 400,
    request(url, { signal }) {
      if (!url.endsWith(chromium)) return new Response(f.bytes)
      let chunk = 0
      return new Response(new ReadableStream({
        async pull(controller) {
          if (chunk > 0) await delay(100, undefined, { signal })
          controller.enqueue(f.bytes.subarray(chunk, chunk === 6 ? undefined : chunk + 1))
          if (++chunk === 7) controller.close()
        }
      }))
    }
  })
  assert.deepEqual(f.requests, [chromium, ffmpeg])
  assert.deepEqual(await readFile(join(f.dest, 'chrome-linux64.zip')), f.bytes)
})

test('the Chromium install retries an inactive response with a fresh archive file', async t => {
  const f = await browserFixture(t)
  const pins = { 'linux-x64': { [chromium]: sha256(f.bytes), [ffmpeg]: sha256(f.bytes) } }
  let initialSignal
  await f.run('linux-x64', {
    pins,
    inactivityMs: 500,
    request(url, { signal }) {
      if (f.urls.length !== 1) return new Response(f.bytes)
      initialSignal = signal
      return new Response(new ReadableStream({
        start(controller) {
          controller.enqueue(f.bytes.subarray(0, 1))
          const fallback = setTimeout(() => controller.error(new Error('fixture response did not finish')), 5_000)
          signal.addEventListener('abort', () => {
            clearTimeout(fallback)
            controller.error(signal.reason)
          }, { once: true })
        }
      }))
    }
  })
  assert.equal(initialSignal.aborted, true)
  assert.deepEqual(f.requests, [chromium, chromium, ffmpeg])
  assert.deepEqual(await readFile(join(f.dest, 'chrome-linux64.zip')), f.bytes)
})

test('the Chromium install does not retry a local archive write failure', async t => {
  const f = await browserFixture(t)
  const pins = { 'linux-x64': { [chromium]: sha256(f.bytes), [ffmpeg]: sha256(f.bytes) } }
  const writeError = Object.assign(new Error('fixture archive write failed'), { code: 'ENOSPC' })
  const writeStream = t.mock.method(fs, 'createWriteStream', () => new Writable({
    write(_chunk, _encoding, callback) { callback(writeError) }
  }))
  syncBuiltinESMExports()
  try {
    await assert.rejects(f.run('linux-x64', { pins }), writeError)
  } finally {
    writeStream.mock.restore()
    syncBuiltinESMExports()
  }
  assert.deepEqual(f.requests, [chromium])
  await assert.rejects(readdir(f.dest), { code: 'ENOENT' })
})

test('the Chromium install stops after three unsuccessful attempts for one archive', async t => {
  const f = await browserFixture(t)
  const pins = { 'linux-x64': { [chromium]: sha256(f.bytes), [ffmpeg]: sha256(f.bytes) } }
  await assert.rejects(f.run('linux-x64', {
    pins,
    request(url) {
      return url.endsWith(ffmpeg) ? new Response(null, { status: 503 }) : new Response(f.bytes)
    }
  }), /HTTP 503/)
  assert.deepEqual(f.urls, [
    'https://cdn.playwright.dev' + chromium,
    'https://cdn.playwright.dev/dbazure/download/playwright' + ffmpeg,
    'https://playwright.download.prss.microsoft.com/dbazure/download/playwright' + ffmpeg,
    'https://cdn.playwright.dev' + ffmpeg
  ])
  await assert.rejects(readdir(f.dest), { code: 'ENOENT' })
})
