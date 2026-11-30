import { useEffect, useRef, useState, type FormEvent, type KeyboardEvent, type ReactNode } from 'react'
import { analyzePostureWithAgent, chatWithAgent } from '../api/client'
import type { AgentChatMessage, AgentCitation, AgentRunResponse } from '../api/types'
import { shouldSubmitChatOnEnter } from '../agentInput'

interface Props {
  analysisRunId?: string
  analysisRunStatus?: string
  hasWorkload: boolean
  providerAPIKey: string
  onOpenSettings: () => void
}

interface ChatEntry extends AgentChatMessage {
  id: string
  citations?: AgentCitation[]
  scopeNotice?: string
}

const advisoryNotice =
  'KubeGuard-Fusion 面向合法授权的 Kubernetes 安全研究与防护分析。禁止利用本工具从事未授权访问、网络攻击、窃取数据或其他违法行为。AI 生成内容可能存在错误，仅供参考，不代表经过安全验证。实际整改与生产操作必须经过人工审核和授权，使用者须对自身行为承担责任。'

function agentFailureMessage(code?: string): string {
  switch (code) {
    case 'PROVIDER_AUTHENTICATION_FAILED':
      return '模型提供方拒绝了 API Key，请确认密钥有效。'
    case 'PROVIDER_CREDENTIALS_MISSING':
      return '没有可用的模型 API Key，请先在设置中输入。'
    case 'PROVIDER_EMPTY_FINAL_CONTENT':
      return '模型没有返回可展示的最终文本。'
    case 'PROVIDER_OUTPUT_CREDENTIAL_LEAK':
      return '模型响应触发凭据保护，系统已阻止展示。'
    case 'PROVIDER_OUTPUT_SIZE_EXCEEDED':
      return '模型输出超过允许大小，未返回 Advisory。'
    case 'TOOL_OUTPUT_LIMIT_EXCEEDED':
      return '只读工具数据超过单次输出上限，请检查 AnalysisRun 数据量或稍后重试。'
    case 'CONTEXT_BUDGET_EXCEEDED':
      return '授权快照超过 Agent 上下文上限，分析已安全停止。'
    case 'CHAT_CITATION_REJECTED':
      return '模型引用了当前授权快照无法核验的对象，回答未展示，请重试。'
    case 'CHAT_NONAUTHORITATIVE_SAFETY_CLAIM':
      return '当前覆盖或 Q5 权威性不足以支持安全结论，模型回答未展示。'
    default:
      return 'AI 请求未完成；可信 Q1–Q5 分析仍可独立查看。'
  }
}

export function AgentAdvisoryPanel({
  analysisRunId,
  analysisRunStatus,
  hasWorkload,
  providerAPIKey,
  onOpenSettings,
}: Props) {
  const [record, setRecord] = useState<AgentRunResponse>()
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string>()
  const [chatEntries, setChatEntries] = useState<ChatEntry[]>([])
  const [chatDraft, setChatDraft] = useState('')
  const [chatLoading, setChatLoading] = useState(false)
  const [chatError, setChatError] = useState<string>()
  const [retryQuestion, setRetryQuestion] = useState<string>()
  const retryHistory = useRef<AgentChatMessage[]>([])
  const messageID = useRef(0)
  // A synchronous lock prevents double submissions before React re-renders.
  const requestInFlight = useRef(false)
  const chatEnd = useRef<HTMLDivElement>(null)
  const isRunning = analysisRunStatus === 'PENDING' || analysisRunStatus === 'RUNNING'
  const hasProviderKey = Boolean(providerAPIKey.trim())
  const canRun = Boolean(analysisRunId && !isRunning && hasProviderKey && !loading && !chatLoading)
  const canChat = Boolean(analysisRunId && !isRunning && hasProviderKey && !chatLoading && !loading)

  useEffect(() => {
    chatEnd.current?.scrollIntoView({ behavior: 'smooth', block: 'end' })
  }, [chatEntries.length, chatLoading])

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    if (!analysisRunId || !canRun || requestInFlight.current) return
    requestInFlight.current = true
    setLoading(true)
    setError(undefined)
    setRecord(undefined)
    try {
      const response = await analyzePostureWithAgent(analysisRunId, providerAPIKey.trim())
      setRecord(response)
      if (response.status !== 'SUCCEEDED' || !response.result) {
        setError(agentFailureMessage(response.error_code))
      }
    } catch (requestError: unknown) {
      setError(requestError instanceof Error ? requestError.message : 'AI 请求失败')
    } finally {
      requestInFlight.current = false
      setLoading(false)
    }
  }

  const sendChat = async (text: string, retry = false) => {
    const question = text.trim()
    if (!analysisRunId || !question || !canChat || requestInFlight.current) return
    requestInFlight.current = true
    let history: AgentChatMessage[]
    if (retry) {
      history = retryHistory.current
    } else {
      history = boundedChatHistory(chatEntries, question)
      retryHistory.current = history
      setChatEntries((entries) => [...entries, { id: `chat-${++messageID.current}`, role: 'user' as const, content: question }].slice(-40))
    }
    setChatDraft('')
    setChatError(undefined)
    setChatLoading(true)
    setRetryQuestion(question)
    try {
      const response = await chatWithAgent(analysisRunId, question, history, providerAPIKey.trim())
      if (response.status !== 'SUCCEEDED' || !response.answer) {
        setChatError(agentFailureMessage(response.error_code))
        return
      }
      setChatEntries((entries) => [...entries, {
        id: `chat-${++messageID.current}`,
        role: 'assistant' as const,
        content: response.answer ?? '',
        citations: response.citations,
        scopeNotice: response.scope_notice,
      }].slice(-40))
      retryHistory.current = []
      setRetryQuestion(undefined)
    } catch (requestError: unknown) {
      setChatError(requestError instanceof Error ? requestError.message : 'AI 对话请求失败')
    } finally {
      requestInFlight.current = false
      setChatLoading(false)
    }
  }

  const submitChat = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    void sendChat(chatDraft)
  }

  const handleChatKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if (shouldSubmitChatOnEnter(event)) {
      event.preventDefault()
      void sendChat(chatDraft)
    }
  }

  const clearChat = () => {
    setChatEntries([])
    setChatDraft('')
    setChatError(undefined)
    setRetryQuestion(undefined)
    retryHistory.current = []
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
      <aside className="advisory-disclaimer" aria-label="安全使用声明">
        <strong>安全使用声明</strong>
        <p>{advisoryNotice}</p>
      </aside>
      <p className="muted">
        Agent 只读取当前授权 AnalysisRun 快照，不执行修复或 Kubernetes 写操作。对话历史仅保留在当前页面内存中，切换 Workload/Run 或刷新页面后清空。
      </p>

      {!hasWorkload ? <p className="muted" role="status">请先选择 Workload。AI 分析入口会一直保留。</p> : !analysisRunId ? (
        <p className="muted" role="status">请先创建或选择一个 AnalysisRun。尚无历史分析不代表安全。</p>
      ) : isRunning ? (
        <p className="warn-text" role="status">AnalysisRun 正在执行；完成后可基于其授权快照发起 AI 分析。</p>
      ) : (
        <p className="muted" role="status">当前授权快照：<span className="mono">{analysisRunId}</span> · 状态 {analysisRunStatus ?? 'UNKNOWN'}。后端会再次校验运行与 Workload 身份。</p>
      )}

      {!hasProviderKey && <p className="warn-text">请先在“设置 → AI 模型接入”中配置模型 API Key。</p>}
      <form className="agent-action-form" onSubmit={(event) => void handleSubmit(event)}>
        <button type="button" className="secondary" onClick={onOpenSettings}>打开 AI 设置</button>
        <button type="submit" disabled={!canRun} aria-busy={loading}>
          {loading ? 'AI 正在分析…' : '生成快照分析'}
        </button>
      </form>

      {error && <p className="error-text" role="alert">{error}{record?.error_code ? `（${record.error_code}）` : ''}</p>}

      <section className="agent-chat" aria-labelledby="agent-chat-heading">
        <div className="row row-between row-wrap">
          <div><p className="eyebrow">RUN-SCOPED · READ-ONLY</p><h3 id="agent-chat-heading">安全对话</h3></div>
          <button type="button" className="secondary" onClick={clearChat} disabled={chatLoading || chatEntries.length === 0}>清空对话</button>
        </div>
        <p className="muted small">每轮都由后端重新读取本次 AnalysisRun 快照。引用只核验其 ID 属于当前快照，不代表 AI 文本结论已经验证；无引用内容均为建议或推断。</p>
        <div className="agent-chat-transcript" aria-live="polite" aria-label="安全对话消息">
          {chatEntries.length === 0 && <p className="muted" role="status">可针对当前快照追问 Findings、证据覆盖或 Gate 阻断原因。</p>}
          {chatEntries.map((entry) => <article key={entry.id} className={`agent-chat-message ${entry.role}`} aria-label={entry.role === 'user' ? '用户消息' : 'AI 非权威建议'}>
            <p className="agent-chat-role">{entry.role === 'user' ? '你' : 'AI · UNVERIFIED · NON-AUTHORITATIVE'}</p>
            {entry.scopeNotice && <p className="agent-chat-scope-notice">{entry.scopeNotice}</p>}
            <SafeAdvisoryText text={entry.content} />
            {entry.role === 'assistant' && Array.isArray(entry.citations) && entry.citations.length > 0 && <div className="agent-chat-citations"><span>本快照中存在的引用（仅验证 ID）：</span>{entry.citations.map((citation) => <code key={`${citation.kind}:${citation.id}`}>{citation.kind}:{citation.id}</code>)}</div>}
          </article>)}
          {chatLoading && <p className="agent-chat-loading" role="status" aria-busy="true">AI 正在基于当前授权快照生成建议…</p>}
          <div ref={chatEnd} />
        </div>
        {chatError && <div className="agent-chat-error" role="alert"><span>{chatError}</span>{retryQuestion && <button type="button" className="secondary" disabled={chatLoading} onClick={() => void sendChat(retryQuestion, true)}>重试</button>}</div>}
        <form className="agent-chat-form" onSubmit={submitChat}>
          <label htmlFor="agent-chat-input">输入安全问题</label>
          <textarea id="agent-chat-input" value={chatDraft} onChange={(event) => setChatDraft(event.target.value)} onKeyDown={handleChatKeyDown} maxLength={maxChatQuestionChars} rows={3} placeholder="例如：哪些证据不足以支持权威结论？（Enter 发送，Shift+Enter 换行）" disabled={!canChat} />
          <div className="row row-between row-wrap"><span className="muted small">最多 1,200 字；最近 8 条消息作为不可信上下文。</span><button type="submit" disabled={!canChat || !chatDraft.trim()} aria-busy={chatLoading}>{chatLoading ? '正在发送…' : '发送'}</button></div>
        </form>
      </section>

      {record?.status === 'SUCCEEDED' && displayTrustedResult && result && (
        <details className="agent-snapshot-report">
          <summary>快照分析 · 展开 Trusted Facts 与 AI 解读</summary>
          <section className="trusted-agent-result" aria-label="可信安全分析">
            <p className="eyebrow">可信安全事实 · 后端确定性投影</p>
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
              <div className="row row-wrap"><h3>AI 快照分析</h3><span className="badge badge-warn">AI-GENERATED</span><span className="badge badge-warn">{advisory.status}</span><span className="badge badge-neutral">NON-AUTHORITATIVE</span></div>
              {advisory.status === 'INCOMPLETE' && <p className="warn-text">模型输出被截断，以下文本可能不完整。</p>}
              <AdvisoryReport text={advisory.text} />
              <p className="muted small">请求状态 SUCCEEDED 只表示 Agent 调用完成，不表示 AI 文本已验证。Token 来源：{record.usage.token_source}；输入/输出 Token：{record.usage.input_tokens}/{record.usage.output_tokens}。</p>
            </section>
          ) : <p className="warn-text" role="alert">Agent 响应缺少有效的 UNVERIFIED Advisory，未展示模型文字。</p>}
        </details>
      )}
    </section>
  )
}


const maxChatQuestionChars = 1200
const maxHistoryMessages = 8
const maxHistoryItemBytes = 4096
const maxHistoryTotalBytes = 12 * 1024

function utf8Length(value: string): number {
  return new TextEncoder().encode(value).length
}

function truncateUtf8(value: string, byteLimit: number): string {
  const characters = Array.from(value)
  let low = 0
  let high = characters.length
  while (low < high) {
    const middle = Math.ceil((low + high) / 2)
    if (utf8Length(characters.slice(0, middle).join('')) <= byteLimit) low = middle
    else high = middle - 1
  }
  return characters.slice(0, low).join('')
}

function boundedChatHistory(entries: ChatEntry[], question: string): AgentChatMessage[] {
  let remaining = Math.max(0, maxHistoryTotalBytes - utf8Length(question))
  const selected: AgentChatMessage[] = []
  for (const entry of entries.slice(-maxHistoryMessages).reverse()) {
    if (remaining <= 0) break
    const content = truncateUtf8(entry.content, Math.min(maxHistoryItemBytes, remaining))
    if (content.trim()) {
      selected.unshift({ role: entry.role, content })
      remaining -= utf8Length(content)
    }
  }
  return selected
}

function AdvisoryReport({ text }: { text: string }) {
  const previewLimit = 480
  if (Array.from(text).length <= previewLimit) return <SafeAdvisoryText text={text} />
  const preview = `${Array.from(text).slice(0, previewLimit).join('')}…`
  return <>
    <div className="agent-report-preview"><p className="agent-chat-role">简要回复</p><SafeAdvisoryText text={preview} /></div>
    <details className="agent-full-report"><summary>展开完整 AI 分析文本</summary><SafeAdvisoryText text={text} /></details>
  </>
}

type MarkdownBlock =
  | { kind: 'heading'; text: string }
  | { kind: 'paragraph'; text: string }
  | { kind: 'list'; ordered: boolean; items: string[] }
  | { kind: 'code'; text: string }

function markdownBlocks(text: string): MarkdownBlock[] {
  const blocks: MarkdownBlock[] = []
  let paragraph: string[] = []
  let list: { ordered: boolean; items: string[] } | undefined
  let codeLines: string[] | undefined
  let fenceCharacter: string | undefined
  const flushParagraph = () => {
    if (paragraph.length) blocks.push({ kind: 'paragraph', text: paragraph.join('\n') })
    paragraph = []
  }
  const flushList = () => {
    if (list) blocks.push({ kind: 'list', ordered: list.ordered, items: list.items })
    list = undefined
  }
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim()
    const fence = line.match(/^\s*(`{3,}|~{3,})(.*)$/)
    if (fence) {
      if (!codeLines) {
        flushParagraph()
        flushList()
        fenceCharacter = fence[1][0]
        codeLines = []
      } else if (fence[1][0] === fenceCharacter) {
        blocks.push({ kind: 'code', text: codeLines.join('\n') })
        codeLines = undefined
        fenceCharacter = undefined
      } else {
        codeLines.push(line)
      }
      continue
    }
    if (codeLines) {
      codeLines.push(line)
      continue
    }
    if (!trimmed) {
      flushParagraph()
      flushList()
      continue
    }
    const heading = trimmed.match(/^#{1,3}\s+(.+)$/)
    const item = trimmed.match(/^([-*+]|\d+[.)])\s+(.+)$/)
    if (heading) {
      flushParagraph()
      flushList()
      blocks.push({ kind: 'heading', text: heading[1] })
    } else if (item) {
      flushParagraph()
      const ordered = /^\d/.test(item[1])
      if (list && list.ordered !== ordered) flushList()
      list ??= { ordered, items: [] }
      list.items.push(item[2])
    } else {
      flushList()
      paragraph.push(trimmed)
    }
  }
  flushParagraph()
  flushList()
  if (codeLines) blocks.push({ kind: 'code', text: codeLines.join('\n') })
  return blocks
}

function markdownInline(text: string): ReactNode[] {
  const tokens = text.split(/(\*\*[^*\n]+\*\*|`[^`\n]+`)/g)
  return tokens.map((token, index) => {
    if (token.startsWith('**') && token.endsWith('**')) {
      return <strong key={index}>{token.slice(2, -2)}</strong>
    }
    if (token.startsWith('`') && token.endsWith('`')) {
      return <code key={index}>{token.slice(1, -1)}</code>
    }
    return token
  })
}

export function SafeAdvisoryText({ text }: { text: string }) {
  return <div className="agent-markdown">{markdownBlocks(text).map((block, index) => {
    if (block.kind === 'heading') return <h4 key={index}>{markdownInline(block.text)}</h4>
    if (block.kind === 'code') return <pre key={index}><code>{block.text}</code></pre>
    if (block.kind === 'list') {
      const List = block.ordered ? 'ol' : 'ul'
      return <List key={index}>{block.items.map((item, itemIndex) => <li key={itemIndex}>{markdownInline(item)}</li>)}</List>
    }
    return <p key={index}>{markdownInline(block.text)}</p>
  })}</div>
}

export function AIAdvisoryText({ text }: { text: string }) {
  return <SafeAdvisoryText text={text} />
}

export default AgentAdvisoryPanel
