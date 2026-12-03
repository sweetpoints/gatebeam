<script setup lang="ts">
import { ref, watchEffect } from 'vue'
import { useRouter } from 'vue-router'
import { NButton, NInput, NAlert } from 'naive-ui'
import { encode } from 'uqr'
import { APIError, request } from '../../api/client'
import { useAuth, type Enrollment } from './store'
import AuthShell from './AuthShell.vue'

const auth = useAuth()
const router = useRouter()
const raw = ref('')
const enrollment = ref<Enrollment>()
const qr = ref<HTMLCanvasElement>()
const password = ref('')
const code = ref('')
const codes = ref<string[]>([])
const error = ref('')
const busy = ref(false)
const invalidField = ref<'password' | 'code'>()
const utf8 = new TextEncoder()
const passwordError = '密码必须为 15–1024 个 UTF-8 字节。英文字符通常占 1 个字节，中文字符通常占 3 个字节。'
const expiredError = '绑定资料已过期。请获取新的绑定资料。'
const invalidBundle = '请粘贴 Gatebeam 提供的完整一次性绑定资料，从 { 到 }。'

function resetEnrollment() {
  enrollment.value = undefined
  password.value = ''
  code.value = ''
  error.value = ''
  invalidField.value = undefined
}

function accept(bundle: unknown) {
  if (!bundle || typeof bundle !== 'object') throw new Error(invalidBundle)
  const data = bundle as Enrollment
  if (typeof data.invite_id !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(data.invite_id) ||
    typeof data.provisioning_uri !== 'string' || utf8.encode(data.provisioning_uri).length > 2048 ||
    typeof data.expires !== 'string' || !Number.isFinite(Date.parse(data.expires))) {
    throw new Error(invalidBundle)
  }
  if (Date.parse(data.expires) <= Date.now()) throw new Error(expiredError)
  const uri = URL.parse(data.provisioning_uri)
  if (uri?.protocol !== 'otpauth:' || uri.hostname !== 'totp' || !uri.searchParams.get('secret')) {
    throw new Error(invalidBundle)
  }
  enrollment.value = data
}

function load() {
  resetEnrollment()
  try {
    let bundle: unknown
    try { bundle = JSON.parse(raw.value) } catch { throw new Error(invalidBundle) }
    accept(bundle)
  } catch (e) {
    error.value = e instanceof Error ? e.message : invalidBundle
  } finally {
    raw.value = ''
  }
}

const incoming = auth.enrollment
auth.enrollment = null
if (incoming) {
  try { accept(incoming) } catch (e) {
    error.value = e instanceof Error ? e.message : invalidBundle
  }
}
// Remove the invitation from browser history before rendering it.
if (location.hash) {
  const fragment = location.hash.slice(1)
  history.replaceState(null, '', location.pathname)
  resetEnrollment()
  try {
    accept(JSON.parse(decodeURIComponent(fragment.startsWith('bundle=') ? fragment.slice(7) : fragment)))
  } catch (e) {
    error.value = e instanceof Error && e.message === expiredError ? expiredError : invalidBundle
  }
}

watchEffect(() => {
  const canvas = qr.value
  const data = enrollment.value
  if (!canvas || !data) return
  const context = canvas.getContext('2d')
  if (!context) return
  const { size, data: modules } = encode(data.provisioning_uri, { border: 4, ecc: 'M' })
  const scale = 4
  canvas.width = canvas.height = size * scale
  context.fillStyle = '#fff'
  context.fillRect(0, 0, canvas.width, canvas.height)
  context.fillStyle = '#000'
  modules.forEach((row, y) => row.forEach((dark, x) => {
    if (dark) context.fillRect(x * scale, y * scale, scale, scale)
  }))
}, { flush: 'post' })

async function submit() {
  const data = enrollment.value
  if (busy.value || !data) return
  error.value = ''
  invalidField.value = undefined
  if (Date.parse(data.expires) <= Date.now()) {
    resetEnrollment()
    error.value = expiredError
    return
  }
  const length = utf8.encode(password.value).length
  if (length < 15 || length > 1024) {
    invalidField.value = 'password'
    error.value = passwordError
    return
  }
  const otp = code.value.trim()
  if (!/^[0-9]{6}$/.test(otp)) {
    invalidField.value = 'code'
    error.value = '请输入身份验证器当前显示的 6 位数字。'
    return
  }
  busy.value = true
  try {
    const result = await request<{ recovery_codes: string[] }>('/auth/enroll', {
      invite_id: data.invite_id,
      password: password.value,
      code: otp,
    })
    resetEnrollment()
    codes.value = result.recovery_codes
  } catch (e) {
    let message = e instanceof Error ? e.message : '绑定失败，请重试。'
    if (e instanceof APIError) {
      switch (e.code) {
        case 'invalid_enrollment_password':
          invalidField.value = 'password'
          message = passwordError
          break
        case 'enrollment_code_rejected':
          invalidField.value = 'code'
          code.value = ''
          message = '动态验证码未通过。请使用刚绑定的 Gatebeam 条目，输入当前显示的 6 位数字。'
          break
        case 'enrollment_invite_unavailable':
          resetEnrollment()
          message = '这份绑定资料已失效。请获取新的绑定资料。'
          break
        default:
          break
      }
      if (message !== e.message && e.requestID) message += ` 请求编号：${e.requestID}`
    }
    error.value = message
  } finally {
    busy.value = false
  }
}

function close() {
  codes.value = []
  void router.replace('/login')
}
</script>

<template>
  <AuthShell>
    <template v-if="codes.length">
      <h1>保存恢复码</h1>
      <p class="muted">请将这些一次性恢复码保存在安全的位置。关闭后无法再次查看。</p>
      <pre class="secret my-6" data-testid="recovery-codes">{{ codes.join('\n') }}</pre>
      <NButton type="primary" block @click="close">已保存，关闭并登录</NButton>
    </template>
    <template v-else>
      <h1>绑定身份验证器</h1>
      <NAlert v-if="error" id="enrollment-error" type="error" role="alert" class="error">{{ error }}</NAlert>
      <form v-if="!enrollment" @submit.prevent="load">
        <label class="field">
          <span class="field-label">一次性绑定资料</span>
          <NInput v-model:value="raw" type="textarea" :input-props="{ 'aria-label': '一次性绑定资料', autocomplete: 'off', spellcheck: false, maxlength: 4096 }" />
        </label>
        <p class="text-xs muted">粘贴 Gatebeam 提供的完整绑定资料，从 { 到 }。</p>
        <NButton attr-type="submit" type="primary" block>读取绑定资料</NButton>
      </form>
      <template v-else>
        <p class="muted">用手机身份验证器扫描二维码，再输入应用显示的 6 位数字。</p>
        <canvas ref="qr" role="img" aria-label="TOTP 绑定二维码" class="my-4 block w-48 max-w-full"></canvas>
        <details class="my-4">
          <summary>无法扫码？查看手动绑定链接</summary>
          <code class="secret block mt-2 break-all" data-testid="provisioning-uri">{{ enrollment.provisioning_uri }}</code>
        </details>
        <p class="text-xs muted">有效期至 {{ new Date(enrollment.expires).toLocaleString('zh-CN') }}</p>
        <form novalidate @submit.prevent="submit">
          <label class="field">
            <span class="field-label">设置密码</span>
            <NInput v-model:value="password" type="password" :status="invalidField === 'password' ? 'error' : undefined"
              :input-props="{ 'aria-label': '设置密码', 'aria-describedby': invalidField === 'password' ? 'password-hint enrollment-error' : 'password-hint', 'aria-invalid': invalidField === 'password', autocomplete: 'new-password', maxlength: 1024, required: true }" />
          </label>
          <p id="password-hint" class="text-xs muted">使用 15–1024 个 UTF-8 字节。若只用英文、数字和常见符号，至少输入 15 个字符。</p>
          <label class="field">
            <span class="field-label">动态验证码</span>
            <NInput v-model:value="code" :status="invalidField === 'code' ? 'error' : undefined"
              :input-props="{ 'aria-label': '动态验证码', 'aria-describedby': invalidField === 'code' ? 'enrollment-error' : undefined, 'aria-invalid': invalidField === 'code', autocomplete: 'one-time-code', inputmode: 'numeric', maxlength: 6, required: true }" />
          </label>
          <NButton attr-type="submit" type="primary" block :loading="busy" :disabled="busy">完成绑定</NButton>
        </form>
      </template>
      <div class="actions">
        <NButton v-if="enrollment" text :disabled="busy" @click="resetEnrollment">换一份绑定资料</NButton>
        <router-link to="/login">返回登录</router-link>
      </div>
    </template>
  </AuthShell>
</template>
