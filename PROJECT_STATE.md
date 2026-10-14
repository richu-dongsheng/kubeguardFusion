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

## 8. Next Task

```text
TASK-M2-Q1-001 代码与自动化测试完成，等待 Project Owner 手动运行隔离 Trivy digest 集成测试，并执行真实 K3s → Go → SQLite → React UI 验收。
隔离 Trivy 测试变量为 `KUBEGUARD_Q1_REAL_SCAN=1`、`KUBEGUARD_TRIVY_EXECUTABLE`、`KUBEGUARD_TRIVY_CACHE_DIR`；运行方式见最终交付报告。Cosign 只有在本地配置明确的可信公钥或精确证书身份/issuer 后才会验签；未配置时如实显示 NOT_CONFIGURED。
完成真实验收后由 Project Owner 审查 Q1/Q2 结果与数据关系，再确定后续 M2 范围；不从扫描结果推导 RiskDecision，不改动冻结模型。

Q1 的隔离 Trivy digest、Cosign 信任策略和真实 K3s/UI 联合验收，以及 Q3-001/Q3-002 的真实 K3s 只读验收仍待 Project Owner 执行。Q3 网络只读实验还需分别验证 services、endpointslices、networkpolicies、pods、namespaces 及 Cilium CRD 的权限；RBAC 读取授权不代表这些资源已授权。
进入 Q4 前可复用 Q3 的版本化资源快照、AnalysisRun/Evidence 关联与安全诊断；Q4 应另行定义具备时间范围和来源身份的结构化 Hubble/Falco/Tetragon Flow 接口。当前没有运行时 Flow 接入，未观察到流量不得解释为不存在路径。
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
  → v5（Q1 Trivy run uniqueness）→ v6（Q3 RBAC Evidence run uniqueness）。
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
