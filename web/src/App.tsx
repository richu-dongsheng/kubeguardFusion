import { useState } from 'react'
import './App.css'
import { createAnalysis, fetchProfile, pollAnalysis } from './api/client'
import type { AnalysisRunResponse, ProfileSkeleton, WorkloadSummary } from './api/types'
import { SourceHealthPanel } from './components/SourceHealthPanel'
import { WorkloadList } from './components/WorkloadList'
import { ProfilePanel } from './components/ProfilePanel'
import { runStatusLabel } from './format'

/**
 * App 是 M1 阶段的最小操作闭环界面。
 *
 * 流程：
 *   查看集群与数据源状态 → 选择 Workload → 点击「分析」
 *   → POST /api/v1/analyses → 轮询 GET /api/v1/analyses/{id}
 *   → 展示 Workload Security Profile 骨架（Q1-Q5 均为「未分析」）
 *
 * 界面语言：中文为主，关键安全术语保留英文 canonical 值。
 */
function App() {
  const [selected, setSelected] = useState<WorkloadSummary | undefined>()
  const [run, setRun] = useState<AnalysisRunResponse | undefined>()
  const [profile, setProfile] = useState<ProfileSkeleton | undefined>()
  const [analyzing, setAnalyzing] = useState(false)
  const [error, setError] = useState<string | undefined>()
  const [refreshToken, setRefreshToken] = useState(0)

  /**
   * 加载某个 Workload 当前的 Profile。
   *
   * 尚未分析时后端返回 404，这属于正常情况，不当作错误展示。
   */
  const loadProfile = async (workload: WorkloadSummary) => {
    try {
      const loaded = await fetchProfile(workload.workload_ref)
      setProfile(loaded)
    } catch {
      setProfile(undefined)
    }
  }

  /** 选择 Workload：清空上一次结果并加载其已有 Profile。 */
  const handleSelect = (workload: WorkloadSummary) => {
    setSelected(workload)
    setRun(undefined)
    setProfile(undefined)
    setError(undefined)
    void loadProfile(workload)
  }

  /** 切换 Workload 后的刷新按钮：重新拉取列表与该 Workload 的 Profile。 */
  const handleRefresh = () => {
    setRefreshToken((token) => token + 1)
    if (selected) {
      void loadProfile(selected)
    }
  }

  /** 发起一次分析并轮询到终态。 */
  const handleAnalyze = async () => {
    if (!selected) {
      return
    }
    setAnalyzing(true)
    setError(undefined)
    setRun(undefined)
    setProfile(undefined)

    try {
      const created = await createAnalysis(selected.workload_ref)
      setRun({
        analysis_run_id: created.analysis_run_id,
        run_type: 'FULL_ANALYSIS',
        workload_ref: created.workload_ref,
        // 创建后为 canonical 的 PENDING。
        status: created.status,
        started_at: created.started_at,
        stage_statuses: [],
      })

      const finished = await pollAnalysis(created.analysis_run_id, (update) => {
        setRun(update)
      })

      if (finished.profile) {
        setProfile(finished.profile)
      } else {
        await loadProfile(selected)
      }

      if (finished.status === 'FAILED') {
        setError(finished.failure_reason ?? '分析失败')
      }
      setRefreshToken((token) => token + 1)
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : '分析请求失败')
    } finally {
      setAnalyzing(false)
    }
  }

  return (
    <main className="app">
      <header className="app-header">
        <h1>KubeGuard Fusion</h1>
        <p className="muted">
          以工作负载为中心的 Kubernetes 全生命周期安全平台 · M1 平台骨架
        </p>
      </header>

      <SourceHealthPanel sourceHealth={profile?.source_health} />

      <WorkloadList
        selected={selected?.workload_ref}
        onSelect={handleSelect}
        refreshToken={refreshToken}
      />

      {selected ? (
        <ProfilePanel
          workload={selected}
          run={run}
          profile={profile}
          analyzing={analyzing}
          error={error}
          onAnalyze={() => void handleAnalyze()}
          onRefresh={handleRefresh}
        />
      ) : (
        <section className="panel">
          <h2>工作负载安全画像 Workload Security Profile</h2>
          <p className="muted">请先在上方列表中选择一个 Workload。</p>
        </section>
      )}

      <footer className="app-footer muted small">
        <p>
          说明：M1 阶段只展示真实采集到的 Workload 上下文与 Profile 骨架。
          Q1-Q5 尚未接入分析器，因此所有阶段统一显示「未分析」，
          统一风险为「未知」——这不代表安全。
        </p>
        {run && <p>当前分析状态：{runStatusLabel(run.status)}</p>}
      </footer>
    </main>
  )
}

export default App
