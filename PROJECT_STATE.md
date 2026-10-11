# PROJECT_STATE.md — KubeGuard Fusion

> 本文件只记录后续 Coding Agent 真正需要知道的长期有效当前状态。
> 不记录临时日志、实现细节或历史 Debug 过程。
> 本文件不得覆盖 architecture docs 或 agent.md 中的冻结规则；
> 若与 architecture docs 冲突，以 architecture docs 为准。

---
## 1.Current Milestone: M2 Preventive Security Loop
Status: IN PROGRESS（TASK-M2-001B 已实现，等待人工审查）

Previous Milestone: M1 Platform Skeleton — PASS / FROZEN

TASK-M1-005: PASS
Real K3s Gate: PASS
Frontend Gate: PASS
Runtime Health Positive/Negative Tests: PASS

Next Milestone: M3 Attack Surface

---

## 2. Task Status Summary

| Task | 状态 |
|---|---|
| M0 Infrastructure Foundation | PASS |
| TASK-M1-001 Domain / Persistence / Cluster Foundation Skeleton | PASS |
| TASK-M1-002 Workload Discovery → WorkloadContext → Analysis Job → Profile Skeleton | PASS |
| TASK-M1-003 M1 Closeout Fixes（PENDING / nullable 风险字段 / 依赖对齐） | PASS |
| TASK-M1-004 M1 Final Freeze & UX Closeout | **PASS** |
| TASK-M1-005 Runtime Health Semantics Final Fix | **PASS** |
| **M1 Platform Skeleton** | **PASS / FROZEN**（待人工回归确认） |
| TASK-M2-001B KubeGuard-Lite v0.2.0 Go Adapter | PASS（真实 Python Contract 测试 4/4；Codex 本地验收，待人工审查） |

M1 三级状态（全部达成）：

```text
IMPLEMENTED
  WorkloadDiscovery / WorkloadResolver(OwnerResolver) / PodOwnerCache
  WorkloadContext + canonical image identity parser
  AnalysisBasis + Freshness(BasisChecker/Builder)
  AnalysisService + bounded worker pool + startup reconciliation
  HTTP API (4 endpoints) + Profile Skeleton
  Frontend minimal M1 UI（中文界面）

LOCALLY_TESTED
  gofmt -l ./cmd ./internal                     无输出
  go vet ./...                                  exit 0
  go test -count=1 ./cmd/... ./internal/...      exit 0
  go test -race -count=1 ./cmd/... ./internal/... exit 0
  cd web && npm run lint                        exit 0
  cd web && npm run build                       exit 0（tsc -b && vite build）
  scripts/verify/environment-smoke.ps1          PASSED
  config loader smoke（相对路径语义）             PASS

REAL_K3S_GATE_PASS
  真实 K3s 1.35.9 端到端验收通过，13 项 Gate 检查全部 PASS。
  认证使用只读 ServiceAccount kubeguard-fusion-system/kgf-readonly；
  get Secrets = DENIED 属于正向证据。
  记录见 docs/experiments/m1-real-k3s-gate.md（不含任何凭据内容）。

  Gate 期间暴露的运行期健康语义 Bug 已由 TASK-M1-005 修正：
  credential 过期时 /health 曾错误返回 read_plane = AVAILABLE。
  该 Gate 结论在修正后仍成立（修正只影响健康上报，不改变 Read Plane 能力本身）。
```

---

## 3. Current Infrastructure (M0 Spike 结果)

| Component | Chart Version | App Version |
|---|---|---|
| K3s | - | 1.35.9+k3s1 |
| Kubernetes | - | provided by K3s |
| Cilium | 1.20.2 | 1.20.2 |
| Hubble | 1.19.4 | 1.19.4 |
| Kyverno | 3.9.1 | v1.19.1 |
| Falco | 9.2.0 | 0.45.0 |
| Tetragon | 1.7.1 | 1.7.1 |
| Trivy | - | 0.75.0 |
| Cosign | - | 3.1.3 |
| kube-bench | - | 0.16.0 |

平台运行模型：Windows 开发机 → kubeconfig → Ubuntu VM K3s API Server（Out-of-Cluster）。

---

## 4. Current Implementation Status

### 已实现并可本机验证

```text
internal/domain/                      Canonical Domain Model（冻结字段与枚举）
internal/platform/{clock,idgen}       Clock + 集中式 ULID 前缀 ID
internal/config/                      应用配置加载与校验（含 Redacted 日志视图）
internal/storage/                     repository 端口 + SQLite 实现 + 迁移 v1/v2
internal/foundation/cluster/          Kubernetes Read Plane 端口（client-go 隔离在 adapter）
internal/foundation/evidence/         文件系统 Raw Evidence Store
internal/foundation/sourcehealth/     SourceHealth（HEALTHY/DEGRADED/UNAVAILABLE/UNKNOWN）
internal/foundation/workload/         WorkloadDiscovery / OwnerResolver / PodOwnerCache
internal/foundation/context/          WorkloadContext + imageID digest 解析
internal/foundation/freshness/        AnalysisBasis Builder + BasisChecker
internal/app/analysis/                AnalysisService + 有界 worker pool + reconciliation
internal/api/http/                    HTTP Transport（4 个端点）
internal/app/bootstrap/               Composition Root
cmd/server/                           Server 入口（/health + /api/v1）
web/                                  React + TS + Vite 最小 M1 UI（中文界面）
```

### HTTP API（当前）

```text
GET  /health
GET  /api/v1/workloads
POST /api/v1/analyses
GET  /api/v1/analyses/{id}
GET  /api/v1/workloads/{cluster}/{namespace}/{kind}/{name}/profile
     （可加 ?analysis_run_id={id} 读取指定运行的 Profile）
```

### 尚未实现（后续 Milestone）

```text
Q1 Trivy / Cosign / SBOM / CI evidence
Q2 KubeGuard-Lite / PSA / Kyverno / 候选补丁
Q3 RBAC / NetworkPolicy / AttackPath / CIS
Q4 Falco / Tetragon / Hubble / Audit ingestion + Incident Correlator
Q5 Risk Engine / Amplification / Risk Graph / Decision
Response Workflow / Security Agent / LLM Provider
PodOwnerCache 的 SQLite 持久化
SourceHealth 持久化
```

---

## 5. Important Decisions（已批准）

```text
1. SourceHealthState 正式允许 UNKNOWN
   语义：尚无足够健康信息。UNKNOWN ≠ CLEAN / SAFE。
   已同步到 docs/architecture/03-cross-module-dataflow-and-freshness.md §3。

2. Deployment 是 M1 阶段唯一 P0 Workload kind
   StatefulSet / DaemonSet / Job / CronJob 显式报“不支持”，不猜测。

3. Pod → Workload 归属解析只允许使用 metadata.ownerReferences
   禁止 Pod 名字前缀/截断/"-xxxxx"/正则猜测。
   因此 Read Plane 必须提供至少以下读取能力：
   ListWorkloads / ListReplicaSets / ListPods。

4. Profile 未分析阶段必须显示 NOT_ANALYZED，风险字段使用 nullable 语义
   Q5 尚未运行时 UnifiedRiskLevel / PriorityScore / Confidence / DecisionState
   以及每个 StageAnalysis.RiskLevel 一律为 **nil**（Go 指针，JSON null / 缺失）。
   语义：nil = 尚无风险结论。绝不允许 LOW / NORMAL / 空字符串 pseudo-enum。
   RiskLevel / Confidence / DecisionState 的 canonical 枚举**未做任何修改**。
   为此引入独立的阶段视图状态 stage_analysis[].state：
     NOT_ANALYZED / PENDING / RUNNING / SUCCEEDED / FAILED / STALE / SKIPPED
   它描述"某一个阶段是否已产出结论"，与运行状态是不同层次的事实，不是重复真相。

5. AnalysisRunStatus 正式增加 PENDING（TASK-M1-003 批准）
   生命周期：PENDING → RUNNING → SUCCEEDED / PARTIAL / FAILED（或 INVALIDATED）
   PENDING：已创建并持久化，但 bounded worker pool 尚未真正开始执行。
   RUNNING：worker 已取得任务并开始执行。
   PENDING 与 RUNNING 都是非终态，startup reconciliation 必须把两者都收尾为 FAILED。
   已同步到 docs/architecture/03-cross-module-dataflow-and-freshness.md §4。

6. 同一次 AnalysisRun 只有一份运行状态真相
   已删除重复的 view-layer AnalysisState 与 API 字段 analysis_state，
   也删除了 SQLite 的 analysis_state 列（migration v3）。
   API / UI 一律从 canonical AnalysisRunStatus 派生显示。

7. Kubernetes Go 依赖与实验集群对齐
   k8s.io/api、k8s.io/apimachinery、k8s.io/client-go 统一固定为 **v0.35.9**
   （对应 Kubernetes 1.35 系列，与 K3s 1.35.9 对齐）。
   禁止混用不同 minor，禁止升级到 0.36/0.37。
   注意：v0.35.x 的 discovery.DiscoveryInterface 没有 ServerVersionWithContext，
   adapter 使用 ServerVersion()，调用超时由 rest.Config.Timeout 保证。

8. 前端语言：中文主界面 + 英文关键专业术语
   canonical enum 内部英文值不翻译（CRITICAL / ACTIVE / PREVENTED 等）。
   代码标识符全部英文。
   风险字段缺失时前端显示“未知（尚未分析）”，并明确“当前尚无风险结论，这不代表安全”。

9. 代码注释：中文为主 + 英文专业术语保留
   重点覆盖 Domain 语义、安全状态差异、Kubernetes 特殊行为、
   不直观的设计决策与容易被误改的架构边界。

10. 配置文件相对路径语义（TASK-M1-004 冻结）
    配置文件内部的相对文件路径一律相对于**配置文件所在目录**解析，
    而不是相对于 process current working directory。
    configs/local/app.yaml 中的
      read_kubeconfig_path: "./kubeconfig-readonly.yaml"
    解析为 configs/local/kubeconfig-readonly.yaml，与启动目录无关。
    同一规则适用于 storage.sqlite_path / storage.evidence_dir /
    cluster.write_kubeconfig_path。路径解析发生在校验之前。
    实现：filepath.Abs → filepath.Dir → filepath.Join → filepath.Clean。

11. Image reference 只有一个 normalizer（TASK-M1-004 冻结）
    domain.ParseImageRef / domain.ParseResolvedImageID 是唯一实现。
    adapters/kubernetes 与 foundation/context 只保留薄封装，禁止各自再实现。
    规范化规则（与 Docker reference 语义一致）：
      隐式 registry        → docker.io
      隐式 registry + 单段 repository → 补 library/
      显式 registry（含 docker.io/repo） → 只补 registry，不改 repository 结构
    digest 是唯一 immutable 身份；tag 绝不能被当成 digest，
    且 resolved digest 不得被规范化改写。

12. 前端按钮交互状态统一（TASK-M1-004）
    所有主要按钮共用 normal / hover / active / focus-visible / disabled / selected。
    selected 由 React selection state 通过 aria-pressed 驱动（配合 aria-selected 行高亮），
    禁止用 :active 表达持续选择；禁止 outline:none 删除键盘焦点反馈。

13. Runtime health semantics：configured != healthy（TASK-M1-005 正式原则）
    "ClusterReader 已构造 / kubeconfig 已配置" **绝不等于** "Kubernetes API 当前可访问"。
    /health 表达的是**运行健康**，因此 read_plane 只有真实探测成功（HEALTHY）
    才是 AVAILABLE。

    状态映射（复用 canonical SourceHealthState，未新增健康枚举）：
      HEALTHY     → AVAILABLE
      DEGRADED    → DEGRADED
      UNAVAILABLE → UNAVAILABLE
      UNKNOWN     → UNKNOWN      （认证失败 / RBAC 不足 / 超时 / 网络不可达）

    绝不允许：UNKNOWN 或 probe failure 被解释成 AVAILABLE。

    analysis 可用性跟随 Read Plane：M1 的 AnalysisService 依赖 Kubernetes Read Plane，
    因此 Read Plane 不 HEALTHY 时 analysis 一并降级，不得显示 AVAILABLE。

    health truth source：
      - 真值仍是 SourceHealth registry（KUBERNETES_API 源）；
      - App 缓存一份快照供 HTTP 读取，后台探测器定期刷新；
      - GET /health 只读缓存，**永不**访问 Kubernetes（健康检查本身不能成为故障点）；
      - 缓存超过 healthStaleAfter（3 分钟）未刷新 → 降级为 UNKNOWN，
        而不是继续沿用旧的 AVAILABLE。

14. 探测错误文本一律分类后输出（TASK-M1-005 安全边界）
    sourcehealth.sanitizeError 只做"截断成一行 + 限长"，**不做内容脱敏**。
    因此 bootstrap 绝不把上游 reader 的原始错误文本写进 SourceHealth 或日志：
    一律经 SafeProbeError 映射为固定白名单文案
    （权限不足 / API 不可达 / 未配置 / 通用失败）。
    未知错误不复述原文。
```

---

## 6. Known Debt / Risks

```text
[环境] DSH workspace-write 沙箱在该仓库路径上无法初始化 ACL
       （SetNamedSecurityInfoW Win32 5），所有 shell 命令需在沙箱外执行
[健康] /health 的 read_plane/analysis 现在是运行健康，依赖后台探测器刷新。
       HealthProbeInterval 默认 15s；缓存超过 3 分钟未刷新会降级为 UNKNOWN。
       如果有环境长期阻断对集群的访问，/health 会显示 UNKNOWN 而非 AVAILABLE
       —— 这是有意的，不要为了"看起来正常"放宽该逻辑。
[测试] 真实集群元数据语义由 adapter/foundation 的 fake clientset 单元测试 +
       真实 K3s Gate（docs/experiments/m1-real-k3s-gate.md）共同覆盖。
       进程内 fake API server 集成测试已放弃并删除，不要重建。
[依赖] k8s.io v0.35.9 的 discovery 接口没有 ServerVersionWithContext；
       若未来升级 client-go，需要重新评估 adapter 的超时实现方式。
[持久化] SourceHealth 未持久化（重启后健康状态重置）
[持久化] PodOwnerCache 仅内存实现（TTL + 有界容量），未持久化
[持久化] 仅 AnalysisRun / Evidence / Finding / WorkloadContext / WorkloadProfile 有表；
         其余 Canonical 对象（AttackPath / RuntimeIncident / RiskDecision /
         ResponseAction / SecuritySnapshot 等）表结构随各自模块补齐
[读平面] ListWorkloads 只返回 Deployment；ListNamespaces 已实现但 UI 未使用
[前端] package.json 未配置 test 脚本，因此前端没有自动化测试；
       按钮交互状态与 nullable 展示逻辑目前由 eslint + tsc 保障
[前端] 尚无 Dev proxy 之外的生产托管方案（dist 由 Go 服务托管尚未接线）
[前端] 按钮 selected 状态依赖 aria-pressed，样式全部在 web/src/index.css；
       若新增按钮，请复用同一套状态，不要单独造样式
```

---

## 7. Current Task

```text
TASK-M2-001B KubeGuard-Lite v0.2.0 Go Adapter —— 实现与最终验收完成，等待人工审查。
M0/M1 的 PASS / FROZEN 状态保持不变。
go fmt ./...、go vet ./...、go test -count=1 ./cmd/... ./internal/...、
go test -race -count=1 ./internal/adapters/kubeguard、git diff --check 均通过。
真实 Python 子进程 Contract 测试 4/4 通过：COMPLETED/0 Findings、COMPLETED/有 Findings、
PARTIAL、结构化 FAILED/非零退出码；schema_version=1.0、scanner_version=0.2.0。
```

---

## 8. Next Task

```text
TASK-M2-002 建议：Live Workload Manifest Normalizer → KubeGuard Adapter 编排。
  Adapter 已准备好受控 YAML 文件/目录扫描接口；下一步只负责从现有 Workload 模型生成临时、只读候选 YAML 并接入 Q2 分析端口。
  集成测试优先使用 KUBEGUARD_LITE_PYTHON；未设置时自动发现仓库内 var/venvs/kgl。当前本机真实集成验收已通过。

建议顺序（`06` §1 的 vertical slice 原则，不要"模块学完再集成"）：
  1. 完成 M2-002 Manifest Normalizer 与 Q2 Analyzer 接口
     → 产出 Finding + ControlDecision，进入 Scenario A
  2. Q1 Trivy / Cosign（供应链证据）
  3. Scenario A 端到端：unsafe candidate → detect → deny/prevent → fix → verify

M2 开始前需要留意的 M1 遗留接口：
  - Finding / ControlDecision 的 SQLite 表已存在，repository 端口已就绪
  - Q1-Q5 阶段状态当前恒为 SKIPPED，接入分析器后需要改为真实状态
  - Profile.StageAnalysis 已具备完整状态词表，可直接承载真实阶段结果
```

---

## 9. Operational Notes for the Next Coding Agent

```text
- 开始任何任务前先读：agent.md → PROJECT_STATE.md → 相关 architecture docs → 相关代码。
- 不要用 PowerShell 改写含中文的源码文件：
  本仓库已出现过两次 UTF-8 损坏事故（PS 5.1 默认编码 + 中文注释）。
  源码修改一律使用可靠的 Edit/Write 文件工具；
  PowerShell 只用于执行测试、构建、查看状态等只读操作。
- 质量门（当前全部通过）：
  gofmt -l ./cmd ./internal    → 无输出
  go vet ./...                 → exit 0
  go test ./cmd/... ./internal/... → exit 0
  go test -race ./cmd/... ./internal/... → exit 0
  cd web && npm run lint && npm run build → exit 0
  scripts/verify/environment-smoke.ps1 → PASSED
- 新增依赖必须经项目负责人批准；当前直接依赖：
  gopkg.in/yaml.v3, k8s.io/api, k8s.io/apimachinery, k8s.io/client-go（均 v0.35.9）, modernc.org/sqlite
- 数据库迁移版本：v1（canonical metadata）→ v2（workload_contexts / workload_profiles）
  → v3（删除 analysis_state 列、风险列改为 nullable）。
  迁移必须能在既有库上增量执行，不要要求重建数据库。
- AnalysisRunStatus 的终态判定统一使用 domain.AnalysisRunStatus.IsTerminal()，
  前端对应 isTerminalRunStatus()；不要在别处硬编码终态列表。
- 配置文件里的相对路径由 config.Load 相对配置文件目录解析；
  新增配置路径字段时必须走 resolvePaths，不要直接用裸相对路径调 os.Stat / os.Open。
- 镜像引用的解析/规范化只允许调用 domain.ParseImageRef / ParseResolvedImageID；
  禁止在任何 adapter 或 foundation 包里再写一份解析逻辑。
- 前端按钮样式集中在 web/src/index.css 的 button 规则里
  （hover / active / focus-visible / disabled / aria-pressed='true'）。
  新增可交互控件请复用，不要新造一套状态。
- /health 的运行健康只来自 app.KubernetesHealth()（缓存的 SourceHealth 快照）。
  绝对不要在 HTTP handler 里直接调用 Cluster.Health：
  健康检查不能因为集群不可达而挂住。
  新增依赖 Read Plane 的能力时，必须在 /health 中跟随 Read Plane 降级。
- 任何要写入 SourceHealth 或日志的探测失败原因都必须经 bootstrap.SafeProbeError 分类；
  不要把上游 error 原文透传（sourcehealth 的 sanitizeError 不脱敏，只截断）。
```
