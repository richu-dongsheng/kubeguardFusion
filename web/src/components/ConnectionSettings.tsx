import { useEffect, useRef, useState } from 'react'
import { formatTime } from '../format'

interface Selection {
  connection_id: string
  config_version: string
}

interface Validation {
  state: string
  authentication: string
  code?: string
  server_version?: string
  checked_at: string
  permissions: Array<{ group: string; resource: string; verb: string; state: string; required: boolean }> | null
}

interface Profile extends Selection {
  display_name: string
  context_name: string
  cluster_endpoint: string
  validation: Validation
}

interface SwitchState {
  id: string
  state: string
  code?: string
  cancelled_runs: number
}

interface Status {
  active: Selection
  profiles: Profile[]
  switch: SwitchState
  read_plane: string
}

const switching = new Set(['DRAINING', 'RESTARTING', 'STARTING', 'ROLLING_BACK'])
const messages: Record<string, string> = {
  DRAINING: '正在等待在途分析',
  RESTARTING: '正在重启服务',
  STARTING: '正在检查新连接',
  ROLLING_BACK: '正在恢复上一连接',
  APPLIED: '新连接已生效',
  ROLLED_BACK: '已恢复上一连接',
  FAILED: '切换失败',
  CONNECTED: '连接验证通过',
  PERMISSION_INCOMPLETE: '读取权限覆盖不完整',
  EXPIRED: '凭据已过期',
  AUTHENTICATION_FAILED: 'Kubernetes 认证失败（HTTP 401），请重新导入凭据',
  PROBE_PERMISSION_DENIED: 'Kubernetes 拒绝权限探测（HTTP 403）',
  UNREACHABLE: 'API Server 不可达',
  TLS_ERROR: 'TLS 验证失败',
  UNKNOWN: '未能确认',
  OPERATOR_UNAUTHORIZED: '本机管理会话已过期或尚未建立。请双击「启动 Live.cmd」重新打开工作台。',
  OPERATOR_ORIGIN_REJECTED: '请从启动器打开的本机地址访问设置',
  KUBECONFIG_INVALID: 'kubeconfig 格式无效',
  KUBECONFIG_UNSUPPORTED: 'kubeconfig 包含首期不支持的认证或连接选项',
  CONTEXT_NOT_FOUND: 'Context 不存在或引用不完整',
  CONNECTION_REVALIDATION_REQUIRED: '候选连接需要重新验证',
  CONNECTION_SWITCH_PENDING: '已有连接切换正在进行',
  RESOURCE_PERMISSIONS_INCOMPLETE: '所需读取权限不足，详情见权限覆盖表',
  CREDENTIAL_EXPIRED: '请重新导入只读凭据',
  AUTHENTICATION_REJECTED: 'HTTP 401',
  CONNECTION_IDENTITY_CHANGED: '续期文件的 Endpoint、CA 或 Context 与原连接不一致',
}

class ConnectionRequestError extends Error {
  readonly code: string

  constructor(code: string) {
    super(messages[code] ?? code)
    this.code = code
  }
}

async function connectionRequest<T>(route = '', data?: object): Promise<T> {
  const response = await fetch('/api/v1/connections' + route, {
    method: data ? 'POST' : 'GET',
    headers: {
      'Content-Type': 'application/json',
      'X-KGF-Connection-Request': 'settings',
    },
    body: data ? JSON.stringify(data) : undefined,
    cache: 'no-store',
    credentials: 'same-origin',
    redirect: 'error',
  })
  if (!response.ok) {
    const body = await response.json() as { code?: string }
    throw new ConnectionRequestError(body.code ?? '连接管理请求失败')
  }
  return response.json() as Promise<T>
}

function ValidationDetails({ profile }: { profile: Profile }) {
  const info = profile.validation
  return <>
    <dl className="connection-facts">
      <dt>集群名称</dt><dd>{profile.display_name}</dd>
      <dt>Context</dt><dd>{profile.context_name}</dd>
      <dt>API Server</dt><dd>{profile.cluster_endpoint}</dd>
      <dt>Kubernetes 版本</dt><dd>{info.server_version || '未知'}</dd>
      <dt>身份认证</dt><dd>{info.authentication || '未知'}</dd>
      <dt>最近探测</dt><dd>{formatTime(info.checked_at)}</dd>
      <dt>连接验证</dt><dd>{messages[info.state] ?? info.state}{info.code && <small> · {messages[info.code] ?? info.code}</small>}</dd>
    </dl>
    {!!info.permissions?.length && <details open={info.state === 'PERMISSION_INCOMPLETE'}>
      <summary>资源读取权限覆盖（{info.permissions.filter((p) => p.state === 'ALLOWED').length}/{info.permissions.length}）</summary>
      <div className="connection-table"><table>
        <thead><tr><th>API 组 / 资源</th><th>操作</th><th>结果</th><th>运行依赖</th></tr></thead>
        <tbody>{info.permissions.map((p) => <tr key={p.group + p.resource + p.verb}>
          <td>{p.group ? p.group + ' / ' : ''}{p.resource}</td><td>{p.verb.toUpperCase()}</td><td>{p.state}</td><td>{p.required ? '必需' : '可选'}</td>
        </tr>)}</tbody>
      </table></div>
    </details>}
  </>
}

export function ConnectionSettings({ available, localSwitch }: { available: boolean; localSwitch: { current: boolean } }) {
  const [status, setStatus] = useState<Status>()
  const [activeCheck, setActiveCheck] = useState<Profile>()
  const [contexts, setContexts] = useState<string[]>([])
  const [context, setContext] = useState('')
  const [name, setName] = useState('')
  const [renew, setRenew] = useState(false)
  const [candidate, setCandidate] = useState<Profile>()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState('')
  const [change, setChange] = useState<SwitchState>()
  const imported = useRef('')
  const active = activeCheck?.config_version === status?.active.config_version && activeCheck
    ? activeCheck : status?.profiles.find((p) => p.config_version === status.active.config_version)
  const pending = !!change && switching.has(change.state)
  const changeID = change?.id

  useEffect(() => () => { localSwitch.current = false }, [localSwitch])

  useEffect(() => {
    if (!available) return
    let active = true
    connectionRequest<Status>().then((next) => {
      if (!active) return
      setStatus(next)
      if (switching.has(next.switch.state) || next.switch.state === 'ROLLED_BACK' || next.switch.state === 'FAILED') {
        setChange(next.switch)
      }
      if (next.active.connection_id) {
        void connectionRequest<Profile>('/recheck', {}).then((checked) => {
          if (active) setActiveCheck(checked)
        }).catch((err: Error) => { if (active) setError(err.message) })
      }
    }).catch((err: Error) => { if (active) setError(err.message) })
    return () => { active = false }
  }, [available])

  useEffect(() => {
    if (!pending || !changeID) return
    let active = true
    let timer: ReturnType<typeof setTimeout>
    const started = Date.now()
    async function poll() {
      try {
        const next = await connectionRequest<Status>()
        if (!active) return
        if (next.switch.id === changeID) {
          setStatus(next)
          setChange(next.switch)
          if (!switching.has(next.switch.state)) {
            if (next.switch.state !== 'APPLIED') localSwitch.current = false
            return
          }
        }
      } catch (err) {
        if (active && err instanceof ConnectionRequestError && err.code === 'OPERATOR_UNAUTHORIZED') {
          localSwitch.current = false
          setError(err.message)
          return
        }
      }
      if (!active) return
      if (Date.now() - started >= 180_000) {
        localSwitch.current = false
        setError('等待切换结果超时，请重新查询连接状态。')
        return
      }
      timer = setTimeout(poll, 800)
    }
    timer = setTimeout(poll, 600)
    return () => { active = false; clearTimeout(timer) }
  }, [pending, changeID, localSwitch])

  // Reload after React has displayed the terminal success state.
  useEffect(() => {
    if (change?.state !== 'APPLIED') return
    const timer = setTimeout(() => window.location.reload(), 1250)
    return () => clearTimeout(timer)
  }, [change?.state])

  async function perform(label: string, action: () => Promise<void>) {
    setBusy(label)
    setError('')
    try { await action() }
    catch (err) { setError(err instanceof Error ? err.message : '连接管理请求失败') }
    finally { setBusy('') }
  }

  return <section className="connection-settings" aria-labelledby="connection-title">
    <h3 id="connection-title">Kubernetes 集群连接</h3>
    {!available ? <div>
      <p>此工作台使用开发或旧版服务。请双击新版 Windows 运行包内的「启动 Live.cmd」打开集群设置。</p>
      <a href="http://127.0.0.1:18087/" rel="noreferrer">打开已启动的 Live 工作台</a>
    </div> : <>
      {status && <>
        <p>Read Plane <strong>{active && active.validation.state !== 'CONNECTED' ? messages[active.validation.state] ?? active.validation.state : status.read_plane}</strong></p>
        {active ? <ValidationDetails profile={active} /> : <p className="muted">当前无活动连接。</p>}
      </>}
      <div className="connection-fields">
        <label htmlFor="connection-file">导入 kubeconfig</label>
        <input id="connection-file" type="file" accept=".yaml,.yml,.json,.conf,.kubeconfig"
          disabled={!status || pending || !!busy}
          onChange={(event) => {
            const file = event.target.files?.[0]
            imported.current = ''
            setCandidate(undefined)
            setContexts([])
            setContext('')
            event.target.value = ''
            if (!file) return
            void perform('正在解析 kubeconfig', async () => {
              if (file.size > 256 * 1024) throw new Error('kubeconfig 超过 256 KiB')
              const kubeconfig = await file.text()
              const info = await connectionRequest<{ contexts: string[]; current_context: string }>('/inspect', { kubeconfig })
              imported.current = kubeconfig
              setContexts(info.contexts)
              const selected = info.current_context || info.contexts[0] || ''
              setContext(selected)
              setName(Array.from(selected).slice(0, 40).join(''))
            })
          }} />
        <label htmlFor="connection-name">连接显示名称</label>
        <input id="connection-name" value={name} maxLength={60} disabled={pending || !!busy}
          onChange={(e) => { setName(e.target.value); setCandidate(undefined) }} />
        <label htmlFor="connection-context">Kubernetes Context</label>
        <select id="connection-context" value={context} disabled={!contexts.length || pending || !!busy}
          onChange={(e) => { setContext(e.target.value); setCandidate(undefined) }}>
          {!contexts.length && <option value="">等待导入</option>}
          {contexts.map((item) => <option key={item}>{item}</option>)}
        </select>
      </div>
      {active && <label className="connection-renew"><input type="checkbox" checked={renew}
        disabled={pending || !!busy} onChange={(e) => { setRenew(e.target.checked); setCandidate(undefined) }} /> 续期当前连接凭据并保留其数据</label>}
      <div className="row row-wrap">
        <button type="button" className="secondary" disabled={!status || !context || pending || !!busy}
          onClick={() => void perform('正在验证连接', async () => {
            const selected = renew && active ? { connection_id: active.connection_id, config_version: active.config_version } : undefined
            const result = await connectionRequest<Profile>('/validate', {
              kubeconfig: imported.current, display_name: name.trim() || Array.from(context).slice(0, 40).join(''), context_name: context, renew: selected,
            })
            setCandidate(result)
          })}>验证连接</button>
        <button type="button" disabled={candidate?.validation.state !== 'CONNECTED' || pending || !!busy}
          onClick={() => candidate && void perform('正在提交已验证版本', async () => {
            localSwitch.current = true
            let result: SwitchState
            try {
              result = await connectionRequest<SwitchState>('/apply', {
                connection_id: candidate.connection_id, config_version: candidate.config_version,
              })
            } catch (err) {
              localSwitch.current = false
              throw err
            }
            imported.current = ''
            setContexts([])
            setContext('')
            setCandidate(undefined)
            setChange(result)
          })}>应用配置</button>
      </div>
      {candidate && <div className="connection-candidate"><h4>候选连接</h4><ValidationDetails profile={candidate} /></div>}
      {busy && <p role="status">{busy}</p>}
      {change && <p role="status">{messages[change.state] ?? change.state}
        {change.code && <small> · {change.code}</small>}
        {change.cancelled_runs > 0 && <span> · 排空超时时在途 Run {change.cancelled_runs} 个</span>}
      </p>}
      {error && <p className="error-text" role="alert">{error}</p>}
    </>}
  </section>
}
