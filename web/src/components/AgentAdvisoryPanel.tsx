import { useState, type FormEvent } from 'react'
import { analyzePostureWithAgent } from '../api/client'
import type { AgentRunResponse } from '../api/types'

interface Props {
  analysisRunId?: string
  analysisRunStatus?: string
  hasWorkload: boolean
  agentToken: string
  providerAPIKey: string
  onOpenSettings: () => void
}

const advisoryNotice =
  '以下内容由 AI 根据当前授权分析快照生成，仅供安全分析与整改参考，未经事实审核，可能存在错误或遗漏。权威风险状态以平台确定性分析结果为准，整改操作需要人工确认。'

function agentFailureMessage(code?: string): string {
  switch (code) {
    case 'PROVIDER_AUTHENTICATION_FAILED':
      return '模型提供方拒绝了 API Key，请确认密钥有效。'
    case 'PROVIDER_CREDENTIALS_MISSING':
      return '没有可用的模型 API Key，请到设置中输入。'
    case 'PROVIDER_EMPTY_FINAL_CONTENT':
      return '模型没有返回可展示的最终文本。'
    case 'PROVIDER_OUTPUT_CREDENTIAL_LEAK':
      return '模型响应触发凭据泄露防护，系统已阻止展示并记录失败。'
    case 'PROVIDER_OUTPUT_SIZE_EXCEEDED':
      return '模型输出超过允许大小，未返回 Advisory。'
    case 'TOOL_OUTPUT_LIMIT_EXCEEDED':
      return '只读工具数据超过单次输出上限；请检查 AnalysisRun 数据量或稍后重试。'
    case 'CONTEXT_BUDGET_EXCEEDED':
      return '授权快照与工具结果超过 Agent 上下文上限，分析已安全停止。'
    default:
      return 'AI 分析未完成；没有返回成功的 Agent 结果。'
  }
}

export function AgentAdvisoryPanel({
  analysisRunId,
  analysisRunStatus,
  hasWorkload,
  agentToken,
  providerAPIKey,
  onOpenSettings,
}: Props) {
  const [record, setRecord] = useState<AgentRunResponse>()
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string>()
  const isRunning = analysisRunStatus === 'PENDING' || analysisRunStatus === 'RUNNING'
  const hasCredentials = Boolean(agentToken.trim() && providerAPIKey.trim())
  const canRun = Boolean(analysisRunId && !isRunning && hasCredentials && !loading)

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    if (!analysisRunId || !hasCredentials || loading || isRunning) return
    setLoading(true)
    setError(undefined)
    setRecord(undefined)
    try {
      const response = await analyzePostureWithAgent(analysisRunId, agentToken.trim(), providerAPIKey.trim())
      setRecord(response)
      if (response.status !== 'SUCCEEDED' || !response.result) {
        setError(agentFailureMessage(response.error_code))
      }
    } catch (requestError: unknown) {
      setError(requestError instanceof Error ? requestError.message : 'AI 请求失败')
    } finally {
      setLoading(false)
    }
  }

  const result = record?.status === 'SUCCEEDED' ? record.result : undefined
  const advisory = result?.ai_advisory
  const displayTrustedResult = Boolean(record?.ai_generated && record.non_authoritative && result)
  const claims = Array.isArray(result?.claims) ? result.claims : []

  return (
    <section className="agent-advisory-panel" aria-labelledby="agent-advisory-heading">
      <div className="row row-between row-wrap">
        <div>
          <p className="eyebrow">AI-GENERATED · UNVERIFIED · NON-AUTHORITATIVE</p>
          <h2 id="agent-advisory-heading">AI 智能分析</h2>
        </div>
        <span className="badge badge-neutral">只读分析</span>
      </div>
      <p className="advisory-disclaimer">{advisoryNotice}</p>
      <p className="muted">
        Agent 只读取当前授权 AnalysisRun 快照，不执行修复或 Kubernetes 写操作。API 凭据只保存在当前页面会话内存中，刷新页面后需要重新输入。
      </p>

      {!hasWorkload ? <p className="muted" role="status">请先选择 Workload。AI 分析入口会一直保留。</p> : !analysisRunId ? (
        <p className="muted" role="status">请先创建或选择一个 AnalysisRun。尚无历史分析不代表安全。</p>
      ) : isRunning ? (
        <p className="warn-text" role="status">AnalysisRun 正在执行；完成后可基于其授权快照发起 AI 分析。</p>
      ) : (
        <p className="muted" role="status">当前授权快照：<span className="mono">{analysisRunId}</span> · 状态 {analysisRunStatus ?? 'UNKNOWN'}。最终是否允许使用此快照由后端再次验证。</p>
      )}

      {!hasCredentials && <p className="warn-text">请先在“设置 → AI 模型接入”中配置会话凭据。</p>}
      <form className="agent-action-form" onSubmit={(event) => void handleSubmit(event)}>
        <button type="button" className="secondary" onClick={onOpenSettings}>打开 AI 设置</button>
        <button type="submit" disabled={!canRun} aria-busy={loading}>
          {loading ? 'AI 正在分析…' : '生成 AI 分析'}
        </button>
      </form>

      {error && <p className="error-text" role="alert">{error}{record?.error_code ? `（${record.error_code}）` : ''}</p>}

      {record?.status === 'SUCCEEDED' && displayTrustedResult && result && (
        <>
          <section className="trusted-agent-result" aria-label="可信安全分析">
            <p className="eyebrow">可信安全分析 · 后端确定性结果</p>
            <p className="agent-result-text">{result.summary}</p>
            <h3>Trusted Facts</h3>
            {claims.length > 0 ? <ul className="agent-result-list">{claims.map((claim, index) => (
              <li key={`${claim.assertion_level}-${index}`}>
                <span className="badge badge-neutral">{claim.assertion_level}</span>{' '}{claim.text}
                <div className="muted small">{Array.isArray(claim.citations) ? claim.citations.map((citation) => `${citation.kind}:${citation.id}`).join(' · ') : ''}</div>
              </li>
            ))}</ul> : <p className="muted">当前快照没有可展示的 Trusted Facts。</p>}
          </section>
          {advisory && (advisory.status === 'UNVERIFIED' || advisory.status === 'INCOMPLETE') && advisory.language === 'zh-CN' ? (
            <section className="unverified-agent-result" aria-label="AI 未验证分析">
              <div className="row row-wrap"><h3>AI 分析文本</h3><span className="badge badge-warn">AI-GENERATED</span><span className="badge badge-warn">{advisory.status}</span><span className="badge badge-neutral">NON-AUTHORITATIVE</span></div>
              {advisory.status === 'INCOMPLETE' && <p className="warn-text">模型输出被截断，以下文本可能不完整。</p>}
              <AIAdvisoryText text={advisory.text} />
              <p className="muted small">请求执行状态为 SUCCEEDED 只表示 Agent 请求完成，不表示 AI 文本事实已验证。Token 来源：{record.usage.token_source}；输入/输出 Token：{record.usage.input_tokens}/{record.usage.output_tokens}。</p>
            </section>
          ) : <p className="warn-text" role="alert">Agent 响应缺少有效的 UNVERIFIED Advisory，未展示模型文字。</p>}
        </>
      )}
    </section>
  )
}

export function AIAdvisoryText({ text }: { text: string }) {
  return <p className="agent-result-text">{text}</p>
}
