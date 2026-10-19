# PROJECT_STATE.md — KubeGuard Fusion

> 本文件只记录后续 Coding Agent 真正需要知道的长期有效当前状态。
> 不记录临时日志、实现细节或历史 Debug 过程。
> 本文件不得覆盖 architecture docs 或 agent.md 中的冻结规则；
> 若与 architecture docs 冲突，以 architecture docs 为准。

---
## 1.Current Milestone: M3 Attack Surface
Status: IN PROGRESS（Q3-001 RBAC 与 Q3-002 Network/Exposure/Potential Path 后端已实现并通过本地质量门；等待真实 K3s 网络资源只读验收。Q1 真实 CLI/K3s 联合验收仍待 Owner。）

Previous Milestone: M1 Platform Skeleton — PASS / FROZEN

TASK-M1-005: PASS
Real K3s Gate: PASS
Frontend Gate: PASS
Runtime Health Positive/Negative Tests: PASS

Next Milestone: M4 Runtime Incident

TASK-M2-Q1-FIX：Trivy 合法 `UNKNOWN` Severity 兼容修复已实现。UNKNOWN 保留在白名单 Evidence 并计数，已知 Severity Finding 正常持久化，Q1 覆盖标为不完整；未知等级不再触发映射错误或把 AnalysisRun 标成 FAILED。超出 Trivy 合法 Severity 集合的值仍按无效扫描结果失败。针对性及全量 Go 测试、`go vet ./...` 和 Q1/Trivy/Analysis/Profile race 测试通过；全量测试串行执行以避免既有 Cosign 短超时用例的并行负载抖动。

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
| TASK-M2-002 Live Workload Manifest Normalizer | IMPLEMENTED（Normalizer 与真实 KubeGuard-Lite 扫描测试通过，待人工审查） |
| TASK-M2-003A Live Q2 Scanning Orchestration | IMPLEMENTED（假 Read Plane + 真实 Normalizer/Go Adapter/Python 扫描通过，待人工审查） |
| TASK-M2-003B1 Q2 Evidence/Finding Mapper and Persistence | IMPLEMENTED（UNKNOWN Severity 整批拒绝；脱敏 Evidence + Findings 单事务写入；真实 Adapter 集成通过，待人工审查） |
| TASK-M2-003B2A AnalysisRun Worker 与 Q2 Stage 集成 | IMPLEMENTED（现有 Worker 接入 LiveScan/ResultService；原子 Claim、取消收尾、Q2 状态与整体 PARTIAL/FAILED 语义覆盖，待人工审查） |
| TASK-M2-003B2B Q2 Web Vertical Slice | IMPLEMENTED（复用现有 Profile API 展示已持久化 Q2 Evidence/Finding 与覆盖状态；本地 Go/前端/真实 KGL Contract 检查通过，等待人工真实 K3s UI 验收） |
| TASK-M2-Q1-001 镜像供应链安全 Vertical Slice | IMPLEMENTED（Trivy/Cosign Adapter、Q1 Evidence/Finding、AnalysisRun Worker、Profile API/UI 与自动化测试通过；真实 digest 扫描留给 Project Owner 隔离验收） |
| TASK-M3-Q3-001 Workload Identity & RBAC Risk Analyzer | IMPLEMENTED（只读 RBAC 分析、Evidence/Finding、Worker 与 Profile DTO 已接入；等待 Project Owner 真实 K3s 只读验收） |
| TASK-M3-Q3-002 Network Exposure / NetworkPolicy / Potential Attack Path | IMPLEMENTED（确定性后端分析、独立 Network Evidence/Finding、同 Run RBAC 共存；等待 Project Owner 真实网络资源只读验收） |

M1 三级状态（全部达成）：

```text
IMPLEMENTED
  WorkloadDiscovery / WorkloadResolver(OwnerResolver) / PodOwnerCache
  WorkloadContext + canonical image identity parser
  AnalysisBasis + Freshness(BasisChecker/Builder)
  AnalysisService + bounded worker pool + startup reconciliation
  HTTP API (4 endpoints) + Profile Skeleton + Q2 Evidence/Finding 只读投影
  React Workload Profile（中文界面）+ Q2 Deployment Security 卡片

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

## TASK-M3-Q3-001 进度

Q3 P0 后端链路已接入现有 AnalysisRun Worker：从 Deployment WorkloadContext 的 ServiceAccount（缺省 default）出发，使用只读 RBACReader 关联 RoleBinding / ClusterRoleBinding 与 Role / ClusterRole。权限逐条保留 API Group、Resource、Verb、resourceNames、Binding 来源及 namespace/cluster 范围；RoleBinding 引用 ClusterRole 仍按其 namespace 限定。ServiceAccount subject、标准 ServiceAccount groups 与等价 User principal 均参与计算。

新增确定性高风险规则（Secret 读取、工作负载变更、RBAC 管理、Token 创建、身份模拟及 wildcard），并校验 API Group 与 `resourceNames` 对 create 的限制。Finding 使用冻结 Domain，AssertionLevel 为 POTENTIAL；不创建 RiskDecision。脱敏 Q3 Evidence 记录完整/不完整覆盖、版本化权限矩阵、来源 AnalysisBasis 与诊断；EvidenceFS 先写，SQLite 单事务保存 Evidence/Finding，migration v6 限制每个 AnalysisRun 一份 Q3 Evidence，并在事务失败时清理本次新文件。

Worker 已记录 SA/RBAC UID 与 resourceVersion，并在持久化后重新只读核验相关依赖：变化时 Q3 Stage 标为 STALE，读取失败时 Freshness 为 UNKNOWN；结果保留为绑定原 Basis 的历史 Evidence。现有 Profile 查询新增只读 Q3 DTO，校验 Evidence 摘要、artifact 完整性、Workload UID/Basis 与 Finding-Evidence 关系；未开发 Q3 React 页面。Aggregated ClusterRole 明确标记覆盖不足。Fake Reader、临时 SQLite/EvidenceFS 单测已覆盖命名空间/集群绑定、Group/User subject、跨 namespace 拒绝、resourceNames、wildcard、读失败、Basis 变化、Evidence/Finding 持久化、事务回滚、零 Finding Evidence 与 Profile 投影。未访问真实 K3s/kubeconfig；人工只读验收待 Project Owner 执行。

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
internal/storage/                     repository 端口 + SQLite 实现 + 迁移 v1-v7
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
Q1 Trivy/Cosign 镜像扫描与 Profile 展示已实现；SBOM / CI evidence 未实现
Q2 PSA / Kyverno / 候选补丁（KubeGuard-Lite LiveScan 已接入现有 AnalysisRun）
Q3 RBAC 与 Network Exposure / NetworkPolicy / Potential Attack Path 后端已接入现有 AnalysisRun；真实 K3s 网络资源验收待 Owner。React、CIS 与 Hubble Flow 接入仍未实现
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
TASK-M2-003B1 Q2 Evidence / Finding 归一化与持久化 —— 实现和验收完成，等待人工审查。
按 Owner 决策接受合法 UNKNOWN 来源 Severity；任一 UNKNOWN 使整批 canonical Finding 映射失败，返回 UNKNOWN_SEVERITY，保留原 KGL 状态并尽可能持久化带诊断的脱敏 Evidence，不生成 SAFE / LOW。
实现 LiveScanOutcome → 冻结 Evidence / Finding 映射：校验 AnalysisRun、Workload、UID / Generation / ResourceVersion、KGL 版本、覆盖计数及 Finding 资源身份；保留容器定位和 Evidence 关联。
Evidence 内容使用白名单 JSON 投影，记录 Basis、scanner/schema 版本、扫描状态、覆盖、Finding、跳过项、诊断和 SHA-256；不序列化原始 Deployment 或 KGL 总评分。
新增 SQLite Q2 批量事务写入端口，复用 Evidence / Finding 表与插入校验；migration v4 对每个 AnalysisRun 的 KUBEGUARD SCAN_RESULT 增加唯一索引，重复结果受控冲突。
先写 EvidenceFS，再单事务写 Evidence 元数据与全部 Findings；SQLite 失败时回滚并清理本次独有 artifact。没有 SQLite 元数据的孤立文件不会被 repository 视作 Evidence。
单元/持久化测试覆盖 COMPLETED 零/多 Finding、PARTIAL 零/有 Finding、FAILED 诊断、UNKNOWN 与混合批次拒绝、身份绑定、容器身份、幂等冲突、SQLite 回滚、EvidenceFS 超限、重启读取及脱敏。
真实 Go Adapter + Python KubeGuard-Lite 测试实际执行并通过安全 Deployment 和 privileged / hostNetwork Deployment；另有 M2-003A 的真实 PARTIAL、结构化 FAILED 合约扫描测试通过。
`go test -count=1 ./cmd/... ./internal/...`、`go vet ./...`、`go test -race -count=1 ./internal/q2 ./internal/storage/sqlite ./internal/adapters/kubeguard`、`gofmt -l ./cmd ./internal`、`git diff --check` 均通过。
兼容说明：KGL 子模块当前 Contract 文档未声明 CRITICAL 计数；按 Owner 已批准的合法 Severity 策略，Go Contract 接受可选 CRITICAL 计数字段并校验一致性；未修改子模块。

TASK-M2-003A Live Q2 Scanning Orchestration —— 实现与真实 Python 子进程集成验收完成，等待人工审查。
M0/M1 的 PASS / FROZEN 状态保持不变。
TASK-M2-002 Normalizer 与 M2-001 Go Adapter 的实现和真实 Python 兼容性验收结果保留如上任务记录。
本轮新增最小只读 Deployment 读取与应用层编排：WorkloadRef → GetDeployment → identity / AnalysisBasis 校验
→ Manifest Normalizer → 受控临时 YAML → KubeGuard Adapter → 原样保留 KGL COMPLETED / PARTIAL / FAILED。
真实 Go Adapter + Python 集成测试通过：安全 Deployment 为 COMPLETED / 0 Findings；privileged + hostNetwork Deployment 返回真实 Finding，
schema_version=1.0、scanner_version=0.2.0；临时快照在成功和超时路径均清理。
单元测试覆盖读失败分类、UID / generation / resourceVersion 不匹配、PARTIAL、结构化 FAILED 诊断保留、取消/超时、敏感字段剔除及只读操作。
gofmt（修改文件）、go vet ./...、go test -count=1 ./cmd/... ./internal/...、
go test -race -count=1 ./internal/q2 ./internal/adapters/kubeguard ./internal/adapters/kubernetes 已通过。
架构注意：为复用当前 M2-002 的 `*appsv1.Deployment` Normalizer 输入，Kubernetes Reader 增加了不扩展 foundation `cluster.Reader` 的 Q2 专用只读方法；该窄接口传递 client-go Deployment 类型，需人工审查其与 `agent.md` client-go 隔离规则的边界一致性。
已知 Normalizer 限制仍有效：client-go PodSpec 将 hostNetwork/hostPID/hostIPC 表示为 bool，无法区分 API 对象中的缺失与显式 false；Normalizer 不补写 false。
```

TASK-M2-003B2A AnalysisRun Worker 与 Q2 Stage 集成 —— 实现完成，等待人工审查。
本轮在现有 bounded Worker Pool 的 `Service.execute` 中接入 LiveQ2Scanner 与 Q2ResultProcessor：
先采集并持久化 AnalysisBasis，再执行只读 Deployment → Normalizer → KubeGuard 扫描，最后以受控顺序写入 Profile 与 AnalysisRun 终态。
Q2 `COMPLETED` / `PARTIAL` / `FAILED`、UNKNOWN_SEVERITY、读取失败、Basis 不匹配、SQLite/EvidenceFS 失败保持独立诊断；未实现的 Q1/Q3/Q4 继续保持 SKIPPED / NOT_ANALYZED，启用 Q2 的整体 Run 不伪装为 SUCCEEDED。
AnalysisRun Repository 新增 SQLite compare-and-set `ClaimPending`，重复投递只允许一个 worker 执行；Pool Close 取消活动扫描，使用短超时上下文记录终态。Q2 Python 配置为可选 `q2.python_executable / engine_dir / snapshot_dir`，相对路径按配置文件目录解析，缺省时安全退化为 M1 行为。
新增 Worker、SQLite claim、配置和 Q2 状态测试；未访问真实 K3s、kubeconfig 或 Kubernetes Write Plane。
复验补充：首轮真实集成测试因 Windows Python 冷启动时导入依赖超过 5 秒，被 readiness 检查误报为 SKIP；将两个真实集成测试的有界依赖预检放宽至 20 秒后，使用 `var/venvs/kgl/Scripts/python.exe` 实际复跑，KubeGuard Contract（安全、风险、混合 Kind、无效输入）及 LiveScan 安全/风险 Deployment 均 PASS，无 SKIP。全量 `go test -count=1 ./cmd/... ./internal/...` 与 `go vet ./...` 通过；`go test -race -count=1` 对 analysis、q2、sqlite、Kubernetes 和 KubeGuard Adapter 通过；`gofmt -l ./cmd ./internal` 与 `git diff --check` 均 clean。

TASK-M2-003B2B Q2 Web Vertical Slice —— 实现完成，等待人工真实 K3s UI 验收。
复用现有 Profile API、AnalysisRun Worker、SQLite Evidence/Finding 查询与 React Workload Profile；不增加扫描流程或 HTTP 端点。Profile 投影按 AnalysisRun、Workload UID 与 AnalysisBasis 校验，只返回白名单字段及安全诊断，不返回 EvidenceFS 磁盘引用、原始 Deployment 或进程 stderr。
Q2 卡片独立展示 Stage 状态、KGL COMPLETED/PARTIAL/FAILED、覆盖和跳过原因、版本、Evidence ID、Finding 定位/建议及 UNKNOWN_SEVERITY；整体 AnalysisRun PARTIAL 不会覆盖 Q2 自身状态，零 Finding 不生成 SAFE/LOW 文案，未接入阶段保持 NOT_ANALYZED。
本地验证：`gofmt -l ./cmd ./internal` 无输出；`go test -count=1 ./cmd/... ./internal/...`、`go vet ./...`、`go test -v -count=1 ./internal/adapters/kubeguard`、`npm run lint`、`npm exec -- tsc -b`、`npm run build` 与 `git diff --check` 通过。真实 KubeGuard Contract 的安全、风险、混合 Kind、无效输入四项子测试实际执行 PASS；未访问真实 K3s 或 kubeconfig。
人工验收剩余：在 Windows PowerShell 配置本机 KGL Python/engine/snapshot 路径，启动 Go 与 React，选择真实 Deployment 并确认 Profile 与 SQLite 记录。PARTIAL 可由显式声明 `spec.template.spec.os.name: windows` 的现有 Deployment 触发；若目标集群没有此对象，需由 Project Owner 决定后续测试数据安排。

TASK-M2-Q1-001 镜像供应链安全 Vertical Slice —— 代码与自动化验证完成，等待 Project Owner 手动 Trivy 与真实 K3s UI 验收。
Q1 复用既有 AnalysisRun Worker、AnalysisBasis、EvidenceFS/SQLite 与 Profile API；只扫描运行时 ImageID 确认的不可变 digest，声明 digest 会显式标记为未确认，只有可变 Tag 则记录覆盖不足。
新增受限 Trivy 0.75 Adapter（固定 JSON/vulnerability-only/skip-db-update 参数、digest 绑定、超时、stdout/stderr 限额、并发限额和诊断脱敏）及只读 Cosign verify Adapter；Cosign 只接受显式公钥或精确证书身份 + issuer，未配置策略显示 NOT_CONFIGURED。
Q1 结果以脱敏白名单 Evidence 文件和 SHA-256 完整性摘要保存，Evidence 元数据及全部 Finding 由单个 SQLite 事务提交，并按每个 AnalysisRun 的唯一 Trivy SCAN_RESULT 索引拒绝重复写入；Profile 查询校验 AnalysisRun、Workload UID/Basis 与 Finding-Evidence 关联，只输出安全字段。
AnalysisRun 同时执行已配置的 Q1/Q2；Stage 状态、Trivy 扫描状态、Cosign 结论、Finding Severity 与 RiskDecision 分开显示。未执行阶段保持未分析，漏洞 Findings 不生成 RiskDecision。
自动化验证：`go test -count=1 ./cmd/... ./internal/...`、`go vet ./...`、相关 `go test -race`、`web` ESLint、`tsc -b`、Vite production build 与 `git diff --check` 通过。Trivy/Cosign Adapter、Mapper、SQLite 重复写入/回滚/重启关系、Worker 与 Profile 查询有本地假 CLI/Fixture 覆盖。
真实 CLI 限制：Trivy 真实版本与漏洞库元数据曾经由 Adapter 读取通过；本轮未运行公共 Registry digest 扫描，沙箱对用户 Trivy 缓存/凭据配置访问受限。真实 digest 测试保留为 opt-in，需 Project Owner 在临时 USERPROFILE/无 Docker 凭据配置的 PowerShell 会话中执行。真实 Cosign 信任策略验签与真实 K3s/UI 验收尚未由本轮执行。

TASK-M3-Q3-002 Network Exposure / NetworkPolicy / Potential Attack Path —— P0 后端实现与自动化测试完成，等待 Project Owner 在真实 K3s 执行网络资源只读验收。
复用现有 Kubernetes Read Plane、AnalysisRun、AnalysisBasis、Q3-001 Effective Permissions、EvidenceFS、SQLite 与 Profile DTO；新增可选 NetworkReader，分别记录 Deployment、Namespace、Pod、ReplicaSet、Service、EndpointSlice、NetworkPolicy 与 Cilium 策略资源读取完整度。读取拒绝、分页上限、对象身份变化和不支持策略语义均保留为覆盖诊断，不能解释成零暴露或零策略。
分析 Service 类型、selector / EndpointSlice Pod 身份、端口与 NetworkPolicy ingress/egress；脱敏 Evidence 保留策略 selector、peer、端口、IPBlock、策略类型及来源 UID/resourceVersion，规则按允许并集计算，Pod-to-Pod 结果同时要求源 Egress 与目标 Ingress。潜在路径只在 Kubernetes 配置和 Q3-001 Secret-read / ServiceAccount-token 能力足够时生成，保持 POTENTIAL / UNKNOWN，不证明外部路由、真实流量、失陷或 Secret 已读取。Cilium 策略存在时不把标准 NetworkPolicy 结果冒充最终数据面结论；Hubble 未接入。
新增 SQLite migration v7 `NETWORK_ANALYZER` 来源级 AnalysisRun 唯一约束，与 v6 RBAC Evidence 并存；网络 Evidence/Finding 独立事务写入，失败清理本次新 artifact，不损坏 RBAC 事实。Profile Reader 校验两类 Evidence、Finding 和 AnalysisBasis 关联。
测试：Fake client-go Reader 覆盖资源读取与权限诊断；q3 分析覆盖 Service/EndpointSlice、NodePort/LoadBalancer 分类、Default Deny、规则并集、双向策略、selector AND、IPBlock/except、未读权限与 Cilium 覆盖；临时 SQLite/EvidenceFS 覆盖同 Run RBAC + Network 共存、重复写入冲突、事务回滚、迁移升级、Evidence 关联与脱敏。完整 Go 测试、go vet 与 Q3 相关 race 测试通过。真实 K3s、kubeconfig 和 Hubble 均未由本轮访问。

---

## TASK-M4-Q4-002：Runtime Incident Correlation + AnalysisRun 集成

截至 2026-10-14，已完成基于已持久化 Q4 Runtime Evidence 的确定性 Incident 关联，并接入现有 AnalysisRun Worker、Profile DTO 和只读查询 `GET /api/v1/analyses/{id}/incidents`。不新增 Worker/Queue；Q4 失败单独记录，不删除或覆盖 Q1–Q3 结果。Q4 Stage 表示关联执行情况，来源真实性和采集覆盖仍由独立字段/诊断表达；未覆盖、无事件和未连接来源均不表示安全。

关联采用半开分析窗口 `[AnalysisAt - 24h, AnalysisAt)`。只有 Event Time 精确、归属已解析、Cluster/Namespace/Workload UID 一致、Pod UID 非空且 Event Evidence 匹配的事件可参与。Falco 按同 Pod UID、同 Rule 在最多 5 分钟跨度内去重聚合；Tetragon 仅作为辅助证据，要求同 Cluster/Workload/Pod UID、与 Falco 相差不超过 5 分钟，并至少有可比的 Container ID 或 Process 身份；相互冲突的身份拒绝关联，每条 Tetragon 事件只匹配最近的候选。Falco Priority 原值保留于 Timeline；Q4 Runtime Threat Severity 采用文档化的保守映射并带未知 Priority 诊断，不作为 Q5 Unified Risk。未验证导入保持 POTENTIAL、LOW Confidence、OPEN，不断言入侵。

RuntimeIncident 保留 Workload、Pod UID、时间线、Evidence 引用、Provenance、覆盖摘要、关联理由、断言层级、Basis 与历史版本未知诊断。完整来源哈希/采集窗口放在 Analysis 级 DTO；每个 Incident 只重复有界覆盖摘要，避免放大持久化/API 内容。Q4 不新增 Finding 或 RiskDecision。migration v9 在现有 SQLite 中以事务保存每 Run 的分析快照、Incident、Run/Incident 与事件/Evidence 关系；同一 Run 且 Workload/Basis 相同的重试读取既有快照，身份或 Basis 改变则冲突；跨 Run 按稳定关联键复用 Incident ID，事件不能关联到多个 Incident。v7→v9 增量迁移与旧 Q4 Evidence 保留有测试。

验证：最新 `go test -p 1 -count=1 ./cmd/... ./internal/...`、`go vet ./...`、Q4 Runtime/Incident、SQLite 与 Analysis Worker 的 `go test -race`、`gofmt -l ./cmd ./internal` 和 `git diff --check` 通过。测试覆盖 Falco-only、双源严格匹配、跨 Pod/容器/进程隔离、分析窗口边界、Basis 重试、覆盖不足、SQLite 幂等/事务/重启、Worker 状态和 API。真实 Falco/Tetragon 传感器导出尚未验收；仅有真实格式 Fixture/本地导入测试。人工步骤见 `docs/testing/q4-002-acceptance.md`。

## 8. Next Task

```text
TASK-M4-Q5-001：确定性 Risk Engine、Q1–Q4 Freshness/Coverage Gate、AnalysisRun Worker 接线、RiskDecision SQLite 原子持久化及 Profile 读取已实现，等待 Project Owner 审查。
Golden Fixture 覆盖完整决策路径；当前人工 Q1–Q4 来源尚未全部满足权威 Gate，因此真实数据可能只产生非权威阶段摘要与阻断诊断。

Project Owner 的真实验收仍包括：Q1 Trivy digest/Cosign 策略与 UI、Q3 Network 资源只读权限、Q4 Falco/Tetragon JSONL 导出及 API 关系。Q4 验收步骤见 `docs/testing/q4-002-acceptance.md`；Fixture PASS 不代表传感器真实性，未观察到事件不代表没有事件。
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
  → v3（删除 analysis_state 列、风险列改为 nullable）→ v4（Q2 run uniqueness）
  → v5（Q1 Trivy run uniqueness）→ v6（Q3 RBAC Evidence）→ v7（Q3 Network Analyzer）
  → v8（Q4 Runtime Events）→ v9（Q4 Runtime Incidents）→ v10（Q4 Attribution Audit）
  → v11（Q5 RiskDecision per AnalysisRun）→ v12（Read-only Agent audit）
  → v13（ResponseAction Policy Gateway 与追加式审计）。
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

## TASK-M4-Q4-001：运行时事件导入与 Evidence 闭环

截至 2026-10-14，已实现本地受控 JSONL 导入 MVP：Falco JSON（time/rule/priority/tags/hostname/output_fields）与 Tetragon JSON（process_exec/process_exit）经独立解析器形成白名单 DTO；文件大小、行大小、事件数和解析时间均受限。来源事件 ID 以稳定 SHA-256 指纹保存，命令行仅保留参数数量，凭据样式字段脱敏。导入记录保留来源文件哈希、规范化 artifact 哈希、采集/导入时间、采集窗口、分析窗口及 FIXTURE/MANUAL_IMPORT 来源类型，真实性验证保持 false。

事件优先按 Cluster + Namespace + Pod UID 查找当前 Pod，再复用 OwnerResolver 的 Pod→ReplicaSet→Deployment 链；删除 Pod 可使用按 UID 缓存的历史 owner。无法确定归属的事件留在 Q4 专用事件表并标记诊断；具备 Pod 对象身份时可保存 Pod 级 Evidence，不凭 Pod 名称猜 Deployment。SQLite migration v8 在原 SQLite 连接中新增导入、事件与关联表；每次导入的元数据、事件、Domain Evidence 在单事务提交，EvidenceFS 先写规范化脱敏 artifact，事务失败时清理新文件。事件按 source + 确定性事件键去重，跨 Falco/Tetragon 不合并。

验证：`go test -p 1 -count=1 ./...`、`go vet ./...`、Q4/SQLite `go test -race`、gofmt 与 `git diff --check` 通过。Migration v8 的 v7 升级和已有 Evidence 保留测试通过。当前没有真实 Falco/Tetragon 传感器导出验收；Fixture PASS 不代表传感器真实性。导入事件不生成 Finding、Incident 或 RiskDecision。Q4 独立导入不是 AnalysisRun，因此不会伪造完整的事件时刻 AnalysisBasis；归属时间、Pod UID 和 Workload UID 会记录，Deployment 历史 generation/resourceVersion 仍待后续历史快照能力支持。

## TASK-M4-Q5-001：确定性统一风险引擎

截至 2026-10-15，已按 Owner 批准的 `heuristic-v1.0.0` 实现 Q5 风险引擎及 AnalysisRun 接线。引擎只消费本 Run 内经过 Workload UID、AnalysisBasis、时间、来源及 OutputRef 校验的 Q1–Q4 Evidence/Finding/RuntimeIncident；Gate 不通过时返回 blockers、阶段摘要与 refresh recommendations，不生成 RiskDecision、UnifiedRiskLevel 或 PriorityScore。Worker 先确定 Q1–Q4 和整体 AnalysisRun 终态，再执行 Q5；PARTIAL/FAILED/INVALIDATED 不生成权威结论。SUCCEEDED 仍需独立通过每个阶段 Gate。

评分使用冻结的 Q1–Q3 Posture Max、Q4 Runtime Max、20 分总放大上限及 RISK.AMP.01/.02/.03；无风险驱动完整扫描为 0/LOW/NORMAL，Confidence 使用 Owner 确认的 MEDIUM。Cosign NOT_CONFIGURED、Trivy UNKNOWN Severity、Q3 覆盖不足、Q4 来源/归属不完整均阻断权威决策。Q4 没有来源完整性与事件真实性依据时，不推断运行时无风险。无明确可验证隔离条件时，高危结果保持 INVESTIGATE，不发出 CONTAINMENT_RECOMMENDED。

RiskDecision、终态 AnalysisRun、最终 Profile 在现有 SQLite 上由单事务提交；migration v11 每个 AnalysisRun 仅允许一条决策。Evidence/Finding/Incident 引用仍通过冻结 Domain 关系追溯。Evidence 与扫描器结果不被 Q5 重写。终态 AnalysisRun 不允许状态转移或被后续失败处理降级，避免 SQLite Commit 结果不确定时出现已提交 RiskDecision 与 FAILED Run 并存。重复 finalization 返回受控冲突。

Owner 确认无驱动时 Unified RiskDecision 与无驱动 StageRisk 的 Confidence 为 MEDIUM；该决策仅记录于本任务实现，不修改已批准的 07 校准文档。自动化测试包括完整无风险、Q1/Q2 Max、AMP.01/.02/.03、放大抑制与封顶、UNKNOWN/Cosign/Q3/Q4 Gate、身份与跨 Run 拒绝、Worker PARTIAL 不生成权威决策、SQLite 原子提交/回滚/重启和重复调用。Fixture 覆盖完整评分；真实 K3s 数据未由 Codex 访问，Owner 仍需运行 Q1–Q4 联合验收，并确认真实来源满足 Gate 后再审查 RiskDecision。

Q4 Gate 额外校验 Runtime Evidence 的 `source_file_sha256` 与同一 Incident 的真实性声明、Analysis 来源覆盖文件摘要一致，并拒绝格式错误或重复的来源文件 SHA-256；这保证扫描事件、Incident 与来源证明保持可追溯绑定。Golden 测试覆盖 Evidence 哈希不匹配、Evidence 来源真实性不匹配及非法文件摘要。

## TASK-M5-Q5-002：安全分析 Agent 核心

## TASK-M5-Q5-003A: Policy Gateway

2026-10-15: Added deterministic server-side action policy evaluation and SQLite response-action/audit persistence (migration v13). Risk classes are recomputed from frozen action types; R2/R3 remain preview/denied and R1 execution remains fail-closed because no independent Write Plane adapter, lab allowlist, or typed Kubernetes patch executor exists. Agent credentials are not accepted as operator authorization. Existing Q1-Q5 and Agent flows are unchanged.

## TASK-M5-Q5-003A-2: R1 Write Plane

2026-10-16: Added an independent typed Kubernetes Write Plane and `ADD_REVIEW_LABEL` executor. It is disabled unless a separate kubeconfig, cluster identity, lab namespace/name/UID allowlist, and explicit policy switches are configured. The executor performs Deployment GET + UID/ResourceVersion checks, fixed top-level label merge patch, independent verification, persisted original-label state, and compare-and-swap rollback. Unknown actions are classified R3 and hard-denied. No real cluster or kubeconfig was accessed; Owner must perform the lab write acceptance manually.

截至 2026-10-15，已完成只读 Security Agent 的后端 MVP。Agent 只消费指定终态 AnalysisRun 的脱敏 Profile 投影，通过五个白名单只读工具完成有界 Tool Calling 循环；每次请求绑定 AnalysisRun、Workload UID、AnalysisBasis、Request ID，并保留 AI-generated / non-authoritative 审计记录。Agent 不计算、不写入或修改 RiskDecision，也不具备 Shell、kubectl、SQL、任意 URL、Kubernetes Write Plane 或原始 Evidence 读取能力。

新增 OpenAI-compatible Provider Adapter：仅允许配置的精确公网 HTTPS DNS 主机，关闭代理和重定向，DNS 解析结果必须全部为公网地址，限制请求/响应体、超时、重试和错误泄露。Provider API Key 与 Agent API Bearer Token 使用不同环境变量；Agent 默认关闭，Agent 配置或凭据不可用只使 Agent 降级，不影响 Q1-Q5 核心服务。

Agent Context 对 Evidence/Finding/RuntimeIncident 做字段白名单和敏感文本、命令、路径、Token 脱敏；工具结果附带采样时间、SourceHealth 和阶段状态。Q4 Incident 逐条校验 AnalysisRun、Workload UID、Incident/Evidence OutputRef、Timeline EventKey、Provenance 与 EvidenceRefs 一致，拒绝跨 Run、跨 Workload、重复或无支撑的运行时引用。结构化输出拒绝未知字段、重复 JSON key、越权引用、未有可信证据的 OBSERVED/CONFIRMED、缺少人工确认的建议，以及在没有权威 RiskDecision 时的 LOW/SAFE 结论；不完整、历史或未归属事件保持不确定性。

SQLite migration v12 新增 Agent 审计表和成功结果幂等索引；事务保存成功与失败尝试，重启后可读取，当前策略版本为 `readonly-agent-v2`，旧 v1 审计记录仍可读取但不用于新执行结果复用。相关测试覆盖 Mock Provider、工具循环、身份隔离、Prompt Injection/敏感信息防泄露、预算/超时/取消、重复 JSON、Q4 引用校验、Provider 网络策略、SQLite 幂等/回滚/重启和 Agent 配置降级。

本地验证：`gofmt -l ./cmd ./internal` 无输出；`go test -p 1 -count=1 ./...`、`go vet ./...`、Agent/OpenAI/API/Config/SQLite/Bootstrap/Server `go test -race` 与 `git diff --check` 通过。未读取真实 kubeconfig、Docker 凭据或外部 Provider；真实模型调用仍待 Project Owner 手动执行。HTTP 入口为 `POST /api/v1/analyses/{analysis_run_id}/agent`，要求独立 Agent Bearer Token；Provider 使用配置的 `provider_url`、`provider_model`、`provider_allowed_domains` 和两个环境变量注入密钥。

## TASK-M5-Q5-003A-3：Operator 执行入口与 Lab 验收准备

补充：Write Plane 使用独立的 `cluster.write_context`（留空时仅使用 Write kubeconfig 自身 current-context），不会复用 Read Plane 的 `cluster.context`。本轮验证使用工作区临时 GOCACHE/GOTMPDIR；全量 Go 测试、go vet、响应/HTTP/SQLite/Bootstrap 定向 race、gofmt 与 `git diff --check` 已通过。真实 K3s 写入仍未由本地执行，等待 Owner 在隔离 Lab 手动验收。

截至 2026-10-16，已将现有 ResponseAction Policy Gateway、SQLite v13 审计和独立 Write Plane 接入受保护的 Operator HTTP 入口。新增 `POST /api/v1/response-actions/preview`、`GET /api/v1/response-actions/{id}`、`GET .../{id}/audit`、`POST .../{id}/approve`（同时兼容 `authorize`）、`reject`、`execute`、`verify` 与 `rollback`。所有入口要求独立 Operator Bearer Token、loopback 来源和服务端固定身份；Agent Token 不被接受，缺少配置时返回不可用并保持写入关闭。请求只接受固定 Action/Deployment/UID/Scope/SourceRefs 字段，不接受 Patch、命令、URL 或任意资源参数。

R1 `ADD_REVIEW_LABEL` 仍由 Policy Gateway 重算风险等级，并要求显式 Response/Delegated/Write 开关、精确 Cluster/Namespace/Deployment/UID allowlist、短租约和 Operator 绑定。Preview 通过独立 Write Plane GET 固化目标 UID、ResourceVersion 与原始固定标签状态；执行前再次校验，写入后 GET 验证。`EXECUTING`/`SUCCEEDED` 可由只读 Verify 恢复，未知结果不重复 Patch；Rollback 使用 ResourceVersion 与原标签值 CAS。R2 只允许 Preview/Approval 状态且无执行器，R3 永久拒绝授权和执行。新增 `write_cluster_server` 精确 HTTPS 绑定，防止只依赖 kubeconfig Context 别名选择错误 API Server。Agent 当前仍只有非权威只读 Recommendation，未获得 ResponseAction 执行能力。

本地验证覆盖 Operator Token/loopback 隔离、Agent Token 拒绝、固定请求字段、R2/R3 拒绝、R1 Preview TOCTOU、执行恢复、回滚 CAS、SQLite Action payload 冲突/审计、精确 Write Plane API Server 绑定；相关 Go 测试通过。未访问真实 K3s、真实 kubeconfig 或执行 Kubernetes 写操作。Project Owner 需在隔离 Lab 手动配置独立 Write kubeconfig、最小 Role/RoleBinding、`cluster.write_cluster_server`、Deployment UID 白名单、`KGF_OPERATOR_TOKEN` 和两个开关后验收。

## BUGFIX: Q5-002 Agent ��ʼ����ϣ�2026-10-16��

���ֶ�λ��Agent ����ʱ `AgentConfig.Validate` Ҫ������һ�� token �ɱ��ֶη��㣬ͬʱ Provider �������뾫ȷ���� `provider_allowed_domains`����ǰ `configs/local/app.yaml` ʵ��ȱ����Щ��Чֵ����˳�ʼ��������У��׶�ʧ�ܡ�Bootstrap ԭ�Ƚ�����ʧ��ѹ��ͨ�ô��󲢶�������־�޷��������á�ƾ�ݡ�Provider ���������⡣

�޸������ӹ̶��Ҳ���������Ϣ�� Agent ��ʼ������룬Bootstrap �ṹ����¼ `AGENT_CONFIG_INVALID`��`AGENT_CREDENTIAL_MISSING`��`AGENT_CREDENTIALS_NOT_INDEPENDENT`��`AGENT_PROVIDER_INVALID`��`AGENT_DEPENDENCY_UNAVAILABLE`��`AGENT_INIT_FAILED`��`/health` ���� Agent ����״̬������롣�ɹ��� Mock Provider ���ó�ʼ������ͨ����ƾ��ȱʧ�������������ͨ����Read Plane/Analysis ���ɶ��� Kubernetes ̽���װ��״̬������� Agent ��������

δ������ʵ API��K3s��kubeconfig ��ƾ�ݣ�Owner ���ڱ��������в��� `provider_allowed_domains`��`input_cost_per_million_micros`��`output_cost_per_million_micros` ���ֶ����顣

## TASK-Q5-002-PATCH: Token Budget ���ѡ Cost Estimation��2026-10-16��

����ǿ�Ƶĵ�������/�����Run �ۼ� Token�����衢���ߵ��á�Context����ʱ��ȡ���Ž���Provider �������� usage ʱʹ��ʵ�ʼ�����Provider usage ȱʧʱʹ�ñ��ع��㣬���� Agent ��� Usage �б�� `TokenSource=UNKNOWN`������������������

Cost Estimation ��Ϊ��ѡ��`input_cost_per_million_micros` �� `output_cost_per_million_micros` ��ͬʱΪ 0����ʱ�ɱ�Ϊ 0 ��״̬Ϊ `NOT_CONFIGURED`����ִ�л���Ԥ���Ž���������һ���ۺ�ʹ��΢����/���� Token ��ȷ���Թ��㣬����� `CostStatus=ESTIMATED`��δ�޸� SQLite schema�������ֶ������� JSON ��Ƽ�¼�־û���

������ȫ�� Go ���ԡ����� race��go vet��gofmt��git diff --check ��ͨ����δ������ʵ Provider��K3s ��ƾ�ݡ�

## BUGFIX-Q5-AGENT-REAL-001: DeepSeek Tool Calling Э����ݣ�2026-10-16��

Agent ��ֹ�����ϸ��Ϊ `PROVIDER_OUTPUT_TRUNCATED`��`PROVIDER_EMPTY_FINAL_CONTENT`��`PROVIDER_UNEXPECTED_FINISH_REASON`��`PROVIDER_PROTOCOL_ERROR`������ Token/Step/Tool �Ž���`ProviderMessage` ��֧�� DeepSeek/OpenAI-compatible �� `reasoning_content` �� assistant `content:null`������ assistant ��ʷ���������ڴ��������лش� reasoning �ֶΣ����ֶβ����� Agent Record��SQLite ��ƻ��û���Ӧ��

Adapter ��ȱʧ������ usage ���� UNKNOWN usage ���塣���� Mock ���� length���� final���쳣 finish��reasoning ���֡�content=null��ͨ���� reasoning Provider ��������Ϣ���־û���ȫ�� Go tests������ race��go vet��gofmt��git diff --check ͨ������ʵ DeepSeek �ľ�����ֹԭ����δ�ɱ��ػ������֣�Owner ���ֶ��ع�ȷ�ϡ�


## BUGFIX-Q5-AGENT-REAL-002: Structured output diagnostics (2026-10-16)

The agent now exposes only stable, non-sensitive validation diagnostics for rejected provider output: `OUTPUT_VALIDATION_SIZE`, `OUTPUT_VALIDATION_JSON`, `OUTPUT_VALIDATION_TRAILING_DATA`, `OUTPUT_VALIDATION_DUPLICATE_KEYS`, `OUTPUT_VALIDATION_SCHEMA`, `OUTPUT_VALIDATION_CITATION`, `OUTPUT_VALIDATION_SEMANTICS`, and `OUTPUT_VALIDATION_SAFETY`. Provider text, citation values, decoder details, reasoning content, and secrets are not included in errors or audit records. JSON framing is checked before duplicate-key scanning so malformed JSON is not misreported as an ambiguity; whitespace-only final content is classified as empty.

The final-output prompt now requires one plain JSON object, the six documented top-level fields, exact authorized citation IDs/kinds, explicit empty arrays, schema version `1.0`, and human confirmation on recommendations. Strict citation, assertion-level, coverage, and no-authoritative-risk safety gates remain unchanged. Local agent/OpenAI/API tests pass; real DeepSeek output has not been replayed locally, so the concrete cause of the Owner's historical `OUTPUT_VALIDATION_FAILED` remains unconfirmed until a manual regression captures the new code.

## BUGFIX-Q5-AGENT-REAL-003: Citation Contract audit and repair (2026-10-17)

Trusted Citation Catalog is now generated from authorized Q1-Q5 projections and scoped to the current AnalysisRun and Workload UID. Q3 NetworkFindings are explicitly projected with their real Finding IDs. Citation kinds are typed (ANALYSIS_RUN, EVIDENCE, FINDING, INCIDENT, ATTACK_PATH); Rule IDs, CVEs, package names, service names, and severity labels cannot be used as Finding IDs. Validator diagnostics distinguish required, count, type, not-found, unexposed, scope, unsupported, and assertion-support failures without recording model output or secrets. Incomplete EXPLAIN_POSTURE results may cite stage evidence and gate diagnostics without fabricating a RiskDecision. Golden fixture tests cover tool projection, catalog consistency, incomplete Q5 gate, cross-run/workload rejection, type confusion, and unsupported citations. Full local tests, vet, race, gofmt, and diff checks pass; no real DeepSeek/K3s replay was performed.

## BUGFIX-Q5-AGENT-REAL-004: Summary citation assertion contract (2026-10-17)

Summary assertion classification now handles negated observed/confirmed phrases as uncertainty, supports DERIVED static findings, and keeps AnalysisRun citations limited to scope/coverage claims. Authentic OBSERVED/CONFIRMED Evidence or Incident citations remain required for stronger assertions. The prompt now exposes citation level/authenticity and permits additional supporting catalog references while retaining the authorized AnalysisRun scope reference. Added Golden Fixture coverage for analysis-state summaries, derived findings, authentic runtime evidence, unsupported stronger claims, negated language, and unknown citation kinds. Token semantics unchanged: MaxInputTokens and MaxOutputTokens are per provider call guards; MaxTotalTokens covers the Agent run. Full tests, race, vet, gofmt, and diff checks pass; no real provider or cluster was accessed.

## BUGFIX-Q5-AGENT-REAL-004: Summary citation assertion contract (2026-10-17)

Summary validation now distinguishes scope/coverage summaries from derived static findings and runtime observations. Negated observed/confirmed wording is treated as uncertainty. DERIVED summaries require a DERIVED Finding; OBSERVED/CONFIRMED summaries require authentic OBSERVED/CONFIRMED Evidence or Incident. AnalysisRun references remain mandatory for summary scope and cannot support runtime facts alone. The trusted catalog exposes citation level and authenticity. Golden tests cover analysis state, derived finding, authentic Falco evidence, unsupported stronger claims, negated Chinese/English phrases, no runtime incident, and unsupported citation kinds. Token budget semantics are unchanged: MaxInputTokens and MaxOutputTokens guard each Provider call, MaxTotalTokens guards the Agent run. Full tests, race, vet, gofmt, and diff checks pass; no real provider or cluster was accessed.

## BUGFIX-Q5-AGENT-REAL-005��Claim Assertion �� Citation Contract ������2026-10-17��

���ȷ�� Q2/Q3 ���� Finding �ڶ��� Domain ��Ϊ POTENTIAL������Ӧɨ��/���� Evidence Ϊ DERIVED����ǰ Agent Validator �� DERIVED ֻ���� Finding������ģ�����úϷ����� Evidence ʱ���ܾ�����ͳһ�ɷ���� Citation Catalog ���� supports ������DERIVED Finding/Evidence ��֧�� DERIVED ��̬��ʵ��POTENTIAL Q3 Finding ���ᱻ������Q4 ����ʱ Incident �� OBSERVED/CORROBORATED/CONFIRMED ֧����Ҫ�������Դ��AnalysisRun ��֧�ַ�Χ�븲��˵����

Claim ����Ѱ� Owner ��׼��չΪ���� AssertionLevel �� CORROBORATED����Ҫ����ʵ���� CORROBORATED Incident/Evidence����ͨ OBSERVED ��������Validator ������� validation_stage��field_path��claim_index��claimed_assertion_level��citation_kinds��required_evidence_level��actual_supported_levels��failure_rule_id����Ϊ�̶�ֵ/λ��/ͳ�ƣ�����¼ģ��ԭ�ġ�Citation ID���������ݻ���Կ���������� Agent Service Golden Fixture ��ڶ� Claim ʧ�ܶ�λ���ԡ�

������֤��`go test -count=1 ./internal/agent`��`go vet ./internal/agent`��`gofmt`��`git diff --check` ͨ����ȫ�� `go test ./...` ������ `internal/adapters/cosign` �� `TestVerifierDistinguishesVerificationAndExecutionResults` �ڻ�����ʱʧ�ܣ������ͨ����δ������ʵ DeepSeek��K3s ��ƾ�ݡ�

本轮收敛补充：Q4 Timeline Evidence 保留导入器的 POTENTIAL/未认证语义，不再继承 Incident 的高等级或真实性；OBSERVED/CORROBORATED/CONFIRMED 只可由对应可信 Incident/Evidence 投影支持。重复 Citation 投影若等级、真实性或作用域不一致，将该引用从可用 Catalog 撤销，不按最强等级合并。Claim 的 CORROBORATED 已获 Owner 批准并要求可信 CORROBORATED Incident/Evidence；DERIVED Evidence 可支持 DERIVED 静态说明。缺失/超量 Citation 和语义诊断统一带固定阶段、字段路径、Claim 序号及支持等级元数据。Golden Fixture 已覆盖无有效 Runtime Incident、Q2/Q3 DERIVED Evidence、可信双源 CORROBORATED Incident、跨类型/跨范围/错误 Claim。`go test -p 1 -count=1 ./...` 本轮通过；未访问真实 DeepSeek、K3s 或凭据。
## BUGFIX-Q5-AGENT-REAL-006：Claim 自然语言与证据等级一致性（2026-10-17）

修复 Agent Claim 语义分类：按句子/分句识别静态分析、运行时行为、条件/不确定及中英文否定表达，静态扫描的“发现/检测/确认”保持 DERIVED，具体运行时行为不能借静态前缀降级；未观测/尚未确认不再被关键词提升。保留 OBSERVED、CORROBORATED、CONFIRMED 的可信 Evidence/Incident 门槛，未修改 Token Budget、Risk Engine、权限边界或冻结 Domain。Prompt 补充中英文安全表述示例。

新增完整 Agent Service 语义 Golden 用例：Q1/Q2/Q3 静态事实、NetworkPolicy 潜在路径、可信 Falco OBSERVED、可信双源 CORROBORATED、CONFIRMED、否定/条件/多语句、能力描述与过度断言。`go test -p 1 -count=1 ./...`、Agent/OpenAI 定向 race、`go vet ./...`、gofmt、`git diff --check` 通过；未访问真实 DeepSeek、K3s 或凭据。本次真实失败原始 Claim 未持久化，无法确认具体原句；同类误判路径已离线复现并修复。

 # #   T A S K - Q 5 - A G E N T - S T A B I L I Z A T I O N �2 0 2 6 - 1 0 - 1 7 	�
 
 E X P L A I N _ P O S T U R E   �v  T r u s t e d   F a c t s   1uT�z�N�cCg  A n a l y s i s R u n 0Q 1 - Q 4   P r o f i l e 0E v i d e n c e 0F i n d i n g 0R u n t i m e I n c i d e n t   �T  G a t e   �bq_ub�F a c t   �v  C i t a t i o n 0A s s e r t i o n L e v e l 0A u t h e n t i c i t y 0��V�S  s u p p o r t s   ���R1ug�R�z�Q�[�!j�WN��9e�S  C l a i m s   bub  R i s k D e c i s i o n 0!j�W�~�~�#�  S u m m a r y 0R e c o m m e n d a t i o n s 0C a v e a t s   �TNnx�['`�f�@b	g���Q�~ǏOea�Oo`0C i t a t i o n 0��V�S�[hQ�IN!h��0
 
 C i t a t i o n   C a t a l o g   �]�f2�{|�W0B\�~0w�['`�T/ecI{�~0Q 2 / Q 3   D E R I V E D   E v i d e n c e   �S/ec  D E R I V E D   Y�`�N�[�*g����  Q 4   T i m e l i n e   E v i d e n c e   �Oc  P O T E N T I A L ��S�O  I n c i d e n t   Mb/ec  O B S E R V E D / C O R R O B O R A T E D / C O N F I R M E D 0�  R u n / W o r k l o a d 0��{|�W�S*g�f2�_(u  f a i l - c l o s e d 0A g e n t   ���Q1Y%��N��U_  F A I L E D �nx�['`  F a c t s   N*Oňbb�R  A I   �~�g0
 
 �����` g o   t e s t   - p   1   - c o u n t = 1   . / . . . `   �Ǐ�A g e n t   G o l d e n / C i t a t i o n / �[hQKmՋ�Ǐ�*g���w�[  P r o v i d e r 0A P I   K e y 0K 3 s   b  k u b e c o n f i g 0�s�X-N�v  G o   t e l e m e t r y   
N O�V,g0WCgP��c:yf�JTFONq_�TKmՋ0w�[  D e e p S e e k   �N �  O w n e r   Kb�Rnx�� g�~�ʑ�e,gN���{L�:N0 
 
 # #   B U G F I X - Q 5 - A G E N T - R E A L - 0 0 7 �T r u s t e d   F a c t s   gbL����6e[e�2 0 2 6 - 1 0 - 1 7 	�
 
 nx��dkMRw�[1Y%��S�V�E X P L A I N _ P O S T U R E   (W  ` s e r v i c e . g o `   -NHQ�(u  ` d e c o d e R e s u l t ` ��  ` d e c o d e R e s u l t `   O�[  P r o v i d e r   �S�Y  C l a i m s   gbL��[te  A s s e r t i o n / C i t a t i o n   !h���KNTMb���v  ` s n a p s h o t . t r u s t e d F a c t s ` ��Vdk��"N_�v!j�W  C l a i m   �N�SOte*N  A g e n t   R u n   1Y%�0�s�X�R�Q�  A I   D r a f t   Yt�(WqQ�N  V a l i d a t o r   MR��N�[  C l a i m s   ZP�~�gS/ ��V/ C i t a t i o n   X[(W'`�h�g��INI{�~Ǐ�^�v!j�W  C l a i m   ��"N_�vQ�N!j�W  C l a i m   �NN�_�~Ǐ  C i t a t i o n   �[hQ�h�g� g�~lQ _  R e s u l t   �v  C l a i m s   1uT�z  T r u s t e d   F a c t s   ub�v^�Q!k����  T r u s t e d   F a c t   �v�~�gSI{�~N_(u0
 
 �e�X  S e r v i c e   G o l d e n   KmՋ���v�!j�W  D E R I V E D   �e,gtS�Xf  P O T E N T I A L   �v  C l a i m   N�Q;��e�N�RNNۏeQ g�~�~�g�T�z�~�gS  P O T E N T I A L   F a c t   N1u�e,gsQ.�͋͑�eR�~0�e	g*O �eQ�O0�]gbL�te9e0��Cg  C i t a t i o n 0*g����  R u n t i m e   C O N F I R M E D   ��O�~�~�S�[hQ!h���O�b0` g o   t e s t   . / i n t e r n a l / a g e n t ` 0A g e n t / O p e n A I   r a c e 0` g o   v e t `   �Ǐ�*g���w�[  D e e p S e e k 0K 3 s   b�Qnc0` g i t   d i f f   - - c h e c k `   �N�bJT�]\O:S�S�S  P R O J E C T _ S T A T E   x/ >\��zz}v0 
 