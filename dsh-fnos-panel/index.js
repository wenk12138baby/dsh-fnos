/**
 * dsh-fnos-panel —— 飞牛 fnOS 的「跨设备访问 / 账号登录」面板（Host 侧）
 * ============================================================================
 *
 * 这个插件解决的问题
 * ------------------
 * 1. 用户想在手机、平板、另一台电脑上直接用 DeepSeek Harness，但不想每次
 *    都先登飞牛桌面。需要一个带令牌的直连链接。
 * 2. DeepSeek 账号登录在 NAS 上很别扭：官方把 redirect_uri 写死成
 *    127.0.0.1，用户授权后浏览器会跳到他自己电脑的本机地址，必然打不开。
 *    需要一个「把地址栏粘回来」的入口。
 *
 * 为什么这些必须在 Host 侧做
 * --------------------------
 * - 访问令牌存在 @appdata/access-token.env，只有服务端读得到；
 * - **服务端口只有服务端知道**：用户在浏览器里看到的地址是飞牛网关的
 *   5666，不是应用自己的 3080。纯前端拼链接必然拼错（这是之前真实踩过的坑）。
 *   这里从 TRIM_SERVICE_PORT / DSH_SERVICE_PORT 读，用户改端口后自动跟上。
 *
 * 职责划分
 * --------
 * 本文件（Host）：读令牌、读端口、代发登录回调、报告登录状态。
 * 前端（client.js）：渲染侧栏入口与弹窗，IP 用 window.location.hostname。
 */

const ACCESS_TOKEN_ENV = 'access-token.env'
/** 只允许 URL 安全的令牌字符（与网关 BASE64URL_PATTERN 保持一致）。 */
const TOKEN_PATTERN = /^[A-Za-z0-9_-]+$/
const ENTRY_PATH = '/__access'

export const name = 'dsh-fnos-panel'

/** 前端需要注入的 DSH 客户端包（缺了会加载失败）。 */
export const inject = ['webServer', 'credentials']

/**
 * 读访问令牌文件。
 * 与网关共用同一份 @appdata/access-token.env，两边永远一致。
 */
/**
 * 定位 @appdata 目录。解析顺序必须与网关**完全一致**，否则面板会读到
 * 另一个文件、改令牌也不生效：
 *   TRIM_PKGVAR → DSH_PKGVAR → DSH_VAR → <APPDEST>/../var
 * 最后一项是兜底（fnOS 变量缺失时的等价推导）。
 */
async function resolveVarDir(pathMod) {
  const direct =
    process.env.TRIM_PKGVAR || process.env.DSH_PKGVAR || process.env.DSH_VAR || ''
  if (direct !== '') return direct
  const appdest = process.env.TRIM_APPDEST || ''
  if (appdest !== '') {
    // <卷>/@appcenter/<app> 的同级 var 目录是 <卷>/@appdata/<app>，
    // 和网关的 path.join(APPDEST, '..', 'var') 保持同一算法。
    return pathMod.join(appdest, '..', 'var')
  }
  return ''
}

async function readAccessToken(ctx, fsPromises, pathMod) {
  const varDir = await resolveVarDir(pathMod)
  if (varDir === '') return undefined
  try {
    const raw = await fsPromises.readFile(pathMod.join(varDir, ACCESS_TOKEN_ENV), 'utf8')
    const parsed = JSON.parse(raw)
    if (
      typeof parsed?.token === 'string' &&
      typeof parsed?.expiresAt === 'number' &&
      parsed.expiresAt > Date.now()
    ) {
      return { token: parsed.token, expiresAt: parsed.expiresAt }
    }
  } catch {
    // 文件不存在/格式不对都当作「暂无令牌」，前端会提示重新安装或重启
  }
  return undefined
}

/** 服务端口：优先环境变量，用户改端口后这里会自动变。 */
function readServicePort() {
  const candidates = [
    process.env.DSH_SERVICE_PORT,
    process.env.TRIM_SERVICE_PORT,
  ]
  for (const c of candidates) {
    const n = Number(String(c ?? '').trim())
    if (Number.isFinite(n) && n > 0 && n <= 65535) return n
  }
  return 3080
}

/**
 * 读内置 dsh 的版本号。
 *
 * 0.3 起 `account.startSignIn` 的 client 参数必须带 version（用来生成客户端
 * 标识请求头）。0.2.2 时这里是写死的 '0.2.2-rc.5'，升级内核后就不对了。
 * 按以下顺序取，全部失败时退回包内记录的基线版本：
 *   1. cmd/main 导出的 DSH_APP_VERSION（每次启动时从内核 package.json 读）
 *   2. TRIM_APPDEST/dsh/node_modules/@deepseek-ai/dsh/package.json
 */
async function readDshVersion() {
  const fromEnv = String(process.env.DSH_APP_VERSION ?? '').trim()
  if (fromEnv !== '') return fromEnv
  try {
    const fsPromises = await import('node:fs/promises')
    const pathMod = await import('node:path')
    const appdest = process.env.TRIM_APPDEST || process.env.DSH_APPDEST || ''
    if (appdest !== '') {
      const pkgPath = pathMod.join(appdest, 'dsh', 'node_modules', '@deepseek-ai', 'dsh', 'package.json')
      const pkg = JSON.parse(await fsPromises.readFile(pkgPath, 'utf8'))
      if (typeof pkg?.version === 'string' && pkg.version !== '') return pkg.version
    }
  } catch {
    // 读不到就用兜底版本
  }
  return '0.3.0-rc.4'
}

/** 拼一个 JSON 响应。 */
function json(res, status, body) {
  const text = JSON.stringify(body)
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'content-length': String(Buffer.byteLength(text)),
  })
  res.end(text)
}

/**
 * 把用户粘贴的回调地址里的 code/state 转给 DSH 自己的 /oauth/callback。
 *
 * 为什么要中转：DSH 的回调处理在内部端口上，只认 code+state，不看来源。
 * 面板拿到用户粘贴的地址后，由 Host 代发一次请求，登录即在服务端完成。
 */
async function relayCallback(ctx, code, state) {
  const httpMod = await import('node:http')
  const port = Number(process.env.DSH_INTERNAL_PORT || 0)
  if (!Number.isFinite(port) || port <= 0) {
    return { ok: false, reason: '无法确定内部端口，请重启应用后重试' }
  }
  const qs = `?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}`
  return await new Promise((resolve) => {
    const req = httpMod.request(
      {
        host: '127.0.0.1',
        port,
        method: 'GET',
        path: `/oauth/callback${qs}`,
        headers: { host: `127.0.0.1:${port}` },
        timeout: 15000,
      },
      (r) => {
        r.resume()
        r.on('end', () => {
          if (r.statusCode && r.statusCode >= 200 && r.statusCode < 400) resolve({ ok: true })
          else if (r.statusCode === 400)
            resolve({ ok: false, reason: '登录链接已过期或已被使用，请重新点登录' })
          else if (r.statusCode === 410)
            resolve({ ok: false, reason: '这次登录已经被处理过了，请查看上方状态' })
          else resolve({ ok: false, reason: `登录服务返回 ${r.statusCode}` })
        })
      },
    )
    req.on('timeout', () => {
      req.destroy()
      resolve({ ok: false, reason: '等待登录服务超时，请重试' })
    })
    req.on('error', (e) => resolve({ ok: false, reason: `连接登录服务失败：${e.message}` }))
    req.end()
  })
}

/**
 * 读当前 DeepSeek 账号登录状态。
 *
 * 通过 credentials 服务读 DSH 自己维护的凭据记录：有 deepseek 账号的
 * grant 记录就算已登录。前端定时轮询这里，用户在设置里退出登录后，
 * 面板会在下一次轮询时回到「未登录」提示。
 */

/**
 * 写访问令牌文件（面板「修改/重置令牌」用）。
 *
 * 设计要点：
 *   1. **原子写**：先写同目录 .tmp，chmod 600，再 rename 覆盖。
 *      rename 在同一文件系统内是原子的，中途断电不会留下半个文件。
 *   2. **权限 600**：令牌等价于登录凭证，不能被其他用户读到。
 *   3. **备份旧值**：覆盖前把原文件复制成 .bak，用户忘记新令牌时能找回。
 *   4. **网关会自动重载**：网关按 mtime:size 检测文件变化，无需重启。
 *
 * 参数：
 *   token  自定义令牌；传 undefined 表示随机生成
 *   days   有效期天数；传 undefined 表示沿用 30 天
 *
 * 返回 { ok:true, token, expiresAt } 或 { ok:false, reason }
 */
async function writeAccessToken(token, days) {
  const fsPromises = await import('node:fs/promises')
  const pathMod = await import('node:path')
  const cryptoMod = await import('node:crypto')

  const varDir = await resolveVarDir(pathMod)
  if (varDir === '') return { ok: false, reason: '无法定位数据目录' }

  const file = pathMod.join(varDir, ACCESS_TOKEN_ENV)
  const tmp = file + '.tmp'
  const bak = file + '.bak'

  // ── 令牌取值 ──────────────────────────────────────────────────────────
  let value
  if (typeof token === 'string' && token.trim() !== '') {
    value = token.trim()
    // 只允许 URL 安全字符：令牌要能直接放进链接的查询参数里。
    if (!TOKEN_PATTERN.test(value)) {
      return { ok: false, reason: '令牌只能包含字母、数字、下划线和连字符' }
    }
    if (value.length < 16) {
      return { ok: false, reason: '令牌太短，至少 16 个字符（太短等于没有保护）' }
    }
    if (value.length > 128) {
      return { ok: false, reason: '令牌太长，最多 128 个字符' }
    }
  } else {
    value = cryptoMod.randomBytes(32).toString('base64url')
  }

  // ── 有效期 ────────────────────────────────────────────────────────────
  let d = Number(days)
  if (!Number.isFinite(d) || d <= 0) d = 30
  if (d > 3650) d = 3650
  const expiresAt = Date.now() + Math.round(d) * 24 * 60 * 60 * 1000

  const record = { token: value, expiresAt, createdAt: Date.now() }

  try {
    // 备份旧文件（存在才备份，失败不影响主流程）
    try {
      const old = await fsPromises.readFile(file, 'utf8')
      await fsPromises.writeFile(bak, old, { mode: 0o600 })
      await fsPromises.chmod(bak, 0o600)
    } catch {
      // 没有旧文件是最常见的情况，忽略
    }

    await fsPromises.writeFile(tmp, JSON.stringify(record, null, 2) + '\n', { mode: 0o600 })
    await fsPromises.chmod(tmp, 0o600)
    await fsPromises.rename(tmp, file)
    await fsPromises.chmod(file, 0o600)
  } catch (error) {
    try { await fsPromises.unlink(tmp) } catch {}
    return { ok: false, reason: '写令牌文件失败：' + (error?.message ?? '未知错误') }
  }

  return { ok: true, token: value, expiresAt }
}

export function apply(ctx) {
  ctx.effect(() => {
    const off = ctx.webServer.register({
      kind: 'exact',
      path: '/plugins/dsh-fnos-panel/access-info',
      handler: async (req, res) => {
        const fsPromises = await import('node:fs/promises')
        const pathMod = await import('node:path')
        const info = await readAccessToken(ctx, fsPromises, pathMod)
        if (info === undefined) {
          json(res, 200, { ok: false, reason: 'no-token' })
          return
        }
        json(res, 200, {
          ok: true,
          token: info.token,
          expiresAt: info.expiresAt,
          port: readServicePort(),
          entryPath: ENTRY_PATH,
        })
      },
    })
    return () => off?.()
  })

  // ── 修改 / 重置访问令牌 ─────────────────────────────────────────────────
  //
  // POST /plugins/dsh-fnos-panel/set-token
  //   body: { token?: string, days?: number }
  //     token 不传 → 随机生成 43 位
  //     days  不传 → 30 天
  //
  // 安全：只允许「飞牛桌面转发」或「持有当前有效令牌」的请求调用。
  // 否则局域网内任何人只要摸到端口就能改令牌、把主人锁在门外 ——
  // 那会是把一个安全功能做成后门，宁可严格。
  //
  // 注意：网关按文件 mtime:size 自动重载令牌，所以改完立即生效，
  // 不需要重启服务，旧链接/旧 cookie 也会立刻失效。
  ctx.effect(() => {
    const off = ctx.webServer.register({
      kind: 'exact',
      path: '/plugins/dsh-fnos-panel/set-token',
      handler: async (req, res) => {
        if (req.method !== 'POST') {
          json(res, 405, { ok: false, reason: '请使用 POST' })
          return
        }

        // ① 读请求体（限制 8KB，防止被塞大包）
        let raw = ''
        try {
          for await (const chunk of req) {
            raw += chunk
            if (raw.length > 8192) {
              json(res, 413, { ok: false, reason: '请求体过大' })
              return
            }
          }
        } catch {
          json(res, 400, { ok: false, reason: '读取请求体失败' })
          return
        }

        let body = {}
        if (raw.trim() !== '') {
          try {
            body = JSON.parse(raw)
          } catch {
            json(res, 400, { ok: false, reason: '请求体不是合法 JSON' })
            return
          }
        }

        // ② 鉴权：飞牛桌面转发（有 X-Trim-Userid）才算可信
        const uid = req.headers['x-trim-userid']
        const fromDesktop = typeof uid === 'string' && uid.trim() !== ''
        if (!fromDesktop) {
          json(res, 403, {
            ok: false,
            reason: '只能从飞牛桌面里修改令牌（避免局域网内他人改动）',
          })
          return
        }

        // ③ 写文件
        const result = await writeAccessToken(body?.token, body?.days)
        if (!result.ok) {
          json(res, 200, result)
          return
        }

        json(res, 200, {
          ok: true,
          token: result.token,
          expiresAt: result.expiresAt,
          port: readServicePort(),
          entryPath: ENTRY_PATH,
        })
      },
    })
    return () => off?.()
  })

  // ── 开始登录 ────────────────────────────────────────────────────────────
  // 由插件自己发起登录尝试，而不是让用户去设置里点。
  //
  // 为什么必须这样：
  //   实测 DSH 的 /oauth/callback 路由**只在登录尝试进行中存在**
  //     · 未发起登录 → 请求回调得到 404（路由不存在）
  //     · 发起登录后 → 请求回调得到 400（路由存在，state 不匹配）
  //   而登录尝试存活时间只有 10~18 秒（DeepSeek 返回的 expires_in 很短）。
  //   如果让用户去设置里登录，等完成授权回来，尝试早已过期、路由早没了，
  //   粘贴就必然 404 —— 这正是之前踩到的坑。
  //
  //   所以：面板自己发起 → 立刻把授权链接给用户 → 用户就地授权 →
  //   回来后路由仍在，粘贴即可完成。
  ctx.effect(() => {
    const off = ctx.webServer.register({
      kind: 'exact',
      path: '/plugins/dsh-fnos-panel/start-login',
      handler: async (req, res) => {
        const account = ctx.get('deepseekAccount')
        if (account === undefined || typeof account.startSignIn !== 'function') {
          json(res, 200, { ok: false, reason: '账号登录服务未就绪，请稍后重试' })
          return
        }
        const internalPort = Number(process.env.DSH_INTERNAL_PORT || 0)
        if (!Number.isFinite(internalPort) || internalPort <= 0) {
          json(res, 200, { ok: false, reason: '无法确定内部端口，请重启应用后重试' })
          return
        }
        try {
          // 与官方前端一致的参数：client 元信息 + 回环 callbackOrigin + web 来源。
          // callbackOrigin 必须是回环地址，否则被 loginOrigin() 拒绝。
          const result = await account.startSignIn(
            {
              version: await readDshVersion(),
              locale: 'zh-CN',
              timezoneOffsetSeconds: -new Date().getTimezoneOffset() * 60,
            },
            `http://127.0.0.1:${internalPort}`,
            'web',
          )
          // startSignIn 返回时 phase 还是 initializing，authorizeUrl 尚未生成
          // （它要等 DeepSeek 的 auth_init 返回）。所以这里轮询 getState()，
          // 最多等 15 秒拿到 authorizeUrl 再返回给前端。
          let attempt = result?.attempt ?? {}
          let authorizeUrl =
            typeof attempt.authorizeUrl === 'string' ? attempt.authorizeUrl : ''
          const deadline = Date.now() + 15000
          while (
            authorizeUrl === '' &&
            Date.now() < deadline &&
            typeof account.getState === 'function'
          ) {
            await new Promise((r) => setTimeout(r, 400))
            try {
              const st = await account.getState()
              attempt = st?.attempt ?? attempt
              if (typeof attempt.authorizeUrl === 'string') authorizeUrl = attempt.authorizeUrl
              // 已经失败/过期就别再等
              if (attempt.phase === 'failed' || attempt.phase === 'expired') break
            } catch {
              break
            }
          }
          if (authorizeUrl === '') {
            json(res, 200, {
              ok: false,
              reason: '没能拿到授权链接，请稍后重试',
              phase: attempt.phase,
            })
            return
          }
          json(res, 200, {
            ok: true,
            authorizeUrl,
            expiresAt: typeof attempt.expiresAt === 'number' ? attempt.expiresAt : undefined,
          })
        } catch (error) {
          json(res, 200, { ok: false, reason: `发起登录失败：${error?.message ?? error}` })
        }
      },
    })
    return () => off?.()
  })

  ctx.effect(() => {
    const off = ctx.webServer.register({
      kind: 'exact',
      path: '/plugins/dsh-fnos-panel/complete-login',
      handler: async (req, res) => {
        if (req.method !== 'POST') {
          json(res, 405, { ok: false, reason: 'method not allowed' })
          return
        }
        const chunks = []
        let size = 0
        req.on('data', (c) => {
          size += c.length
          if (size <= 64 * 1024) chunks.push(c)
        })
        req.on('end', async () => {
          let body
          try {
            body = JSON.parse(Buffer.concat(chunks).toString('utf8'))
          } catch {
            json(res, 400, { ok: false, reason: '请求格式不正确' })
            return
          }
          const code = typeof body?.code === 'string' ? body.code.trim() : ''
          const state = typeof body?.state === 'string' ? body.state.trim() : ''
          if (code === '' || state === '') {
            json(res, 400, { ok: false, reason: '没识别出 code 或 state，请粘贴完整地址' })
            return
          }
          json(res, 200, await relayCallback(ctx, code, state))
        })
      },
    })
    return () => off?.()
  })
}
