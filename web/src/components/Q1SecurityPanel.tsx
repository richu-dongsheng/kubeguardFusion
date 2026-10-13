import type { AnalysisRunResponse, ProfileSkeleton, Q1ScanProfile, StageAnalysisState, WorkloadSummary } from '../api/types'
import { riskLevelLabel, stageStateLabel } from '../format'

interface Props { workload: WorkloadSummary; run?: AnalysisRunResponse; profile?: ProfileSkeleton; analyzing: boolean }

export function Q1SecurityPanel({ workload, run, profile, analyzing }: Props) {
  const scan = profile?.q1_scan
  const savedStage = profile?.stage_analysis.find((stage) => stage.stage === 'Q1')
  const runningStage = run?.stage_statuses.find((stage) => stage.stage === 'Q1')
  const stageState = (analyzing
    ? runningStage?.status ?? 'RUNNING'
    : savedStage?.state ?? runningStage?.status ?? 'NOT_ANALYZED') as StageAnalysisState
  const uid = workload.uid || workload.workload_ref.uid
  const identityChanged = Boolean(uid && scan?.workload_uid && uid !== scan.workload_uid)
  return (
    <section className="q2-panel q1-panel" aria-labelledby="q1-security-title">
      <div className="row row-between">
        <h3 id="q1-security-title">Q1 镜像供应链 Artifact Trust</h3>
        <div className="row row-wrap">
          <span className={`badge ${q1StageBadgeClass(stageState)}`}>Stage：{stageStateLabel(stageState)}</span>
          {scan && <span className={`badge ${scan.scan_status === 'FAILED' ? 'badge-bad' : scan.scan_status === 'PARTIAL' || !scan.complete_coverage ? 'badge-warn' : 'badge-ok'}`}>Trivy：{scan.scan_status}</span>}
        </div>
      </div>
      {!scan ? (
        stageState === 'PENDING' || stageState === 'RUNNING' ? (
          <p className="muted">Q1 正在解析镜像身份并运行 Trivy/Cosign。</p>
        ) : stageState === 'FAILED' || stageState === 'STALE' ? (
          <p className="error-text">Q1 未能产生可展示的扫描证据。{savedStage?.note || runningStage?.error || '不能据此判断镜像无漏洞。'}</p>
        ) : (
          <p className="muted">NOT_ANALYZED；当前 AnalysisRun 尚无 Q1 镜像扫描证据。</p>
        )
      ) : (
        <>
          <p className="muted small">AnalysisRun 历史扫描快照：<span className="mono">{scan.analysis_run_id}</span>。Finding 不等于融合 RiskDecision。</p>
          {identityChanged && <p className="warn-text">Workload UID 已变化，以下镜像证据属于历史对象实例。</p>}
          <div className="row row-wrap">
            {scan.scanner_version && <span className="badge badge-neutral">Trivy {scan.scanner_version}</span>}
            {scan.database_version && <span className="badge badge-neutral">DB Schema {scan.database_version}</span>}
            <span className="badge badge-neutral">Evidence {scan.evidence_id}</span>
          </div>
          <p className="small">{scan.evidence_summary}</p>
          <p className="muted small">漏洞 {scan.vulnerability_count} 条；Fusion Finding {scan.findings.length} 条；覆盖 {scan.complete_coverage ? '完整' : '不足'}。零 Finding 不代表 SAFE。</p>
          <div className="q1-images">
            {scan.images.map((image) => (
              <article className="q1-image" key={`${image.digest}-${image.identity_source}`}>
                <strong className="mono q1-reference">{image.reference}</strong>
                <div className="small">Digest：<span className="mono">{image.digest}</span></div>
                <div className="small">身份：{image.identity_source}{image.runtime_confirmed ? '（运行时已确认）' : '（未能确认运行时身份）'} · 扫描：{image.scan_status}</div>
                <div className="small">Cosign：<strong>{signatureLabel(image.signature_status)}</strong>{image.signature_reason ? ` · ${image.signature_reason}` : ''}</div>
                {(image.signature_identity || image.signature_issuer) && <div className="muted small">验证依据：{image.signature_identity || '—'} / {image.signature_issuer || '—'}</div>}
              </article>
            ))}
          </div>
          {scan.findings.length > 0 && (
            <div className="q1-findings">
              <strong>镜像漏洞 Findings</strong>
              <ul>
                {scan.findings.map((finding) => (
                  <li key={finding.finding_id}>
                    <span className={`badge ${finding.severity === 'CRITICAL' || finding.severity === 'HIGH' ? 'badge-bad' : 'badge-warn'}`}>{riskLevelLabel(finding.severity)}</span>{' '}
                    <strong>{finding.cve}</strong> · {finding.package} {finding.installed_version}{finding.fixed_version ? ` → 修复版本 ${finding.fixed_version}` : ''}
                    <span className="muted small"> · {finding.image_digest}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
          {scan.diagnostics.length > 0 && <div className="q2-diagnostics"><strong>覆盖不足 / 安全诊断</strong><ul>{scan.diagnostics.map((item, index) => <li key={`${item.code}-${index}`}>{item.message}</li>)}</ul></div>}
          {scan.scan_status === 'COMPLETED' && scan.complete_coverage && scan.findings.length === 0 && scan.unknown_severity_count === 0 && (
            <p className="success-text">本次 Q1 完整覆盖范围内未发现可归一化漏洞 Finding；这不构成融合 RiskDecision。</p>
          )}
          {scan.scan_status === 'PARTIAL' && <p className="warn-text">Q1 覆盖不完整；未能解析、获取或验证的镜像不代表安全。</p>}
          {scan.scan_status === 'FAILED' && <p className="error-text">Q1 扫描失败，不能解释为零漏洞。</p>}
        </>
      )}
    </section>
  )
}

function q1StageBadgeClass(state: StageAnalysisState): string {
  if (state === 'SUCCEEDED') return 'badge-ok'
  if (state === 'FAILED') return 'badge-bad'
  if (state === 'STALE') return 'badge-warn'
  return 'badge-neutral'
}

function signatureLabel(status: Q1ScanProfile['images'][number]['signature_status']): string {
  switch (status) {
    case 'VERIFIED': return '可信验证通过'
    case 'VERIFY_FAILED': return '可信验证失败'
    case 'NOT_CONFIGURED': return 'NOT_VERIFIED（信任策略未配置）'
    default: return '工具错误 / 未验证'
  }
}
