# KubeGuard Fusion — 05 Module Design & Repository Layout

> 文档版本：v0.1  
> 文档状态：**比赛版模块边界与仓库结构冻结候选版**  
> 适用基线：总体架构规划 + `01` Domain Model + `02` State Semantics + `03` Dataflow/Freshness + `04` Golden Scenario/Lab  
> 目标：把已经冻结的架构正式切成可编码模块，定义模块职责、依赖方向、接口边界、运行进程、持久化策略、HTTP/API 边界、前端页面和 Repo Layout，避免 Vibe Coding 后形成“每个模块自己长一套结构”的失控局面。  
> 说明：本文冻结“代码放哪里、谁依赖谁、谁拥有真值、进程如何协作”。具体每日开发排期由 `06-one-month-implementation-roadmap.md` 决定。

---

# 0. 总体工程形态

比赛版采用：

> **Go Modular Monolith + Web Frontend + Vendored KubeGuard Engine + External Security Tool Adapters**

不是微服务系统。

整体运行形态：

```text
Browser
   ↓ HTTP/JSON
KubeGuard Fusion Server (single Go process)
   ├── API / Application Orchestration
   ├── Platform Foundation
   ├── Q1-Q5 Domain Modules
   ├── Runtime Ingestion / Incident
   ├── Risk Engine
   ├── Agent / Policy Gateway
   ├── SQLite Metadata Store
   └── Evidence File Store
        │
        ├── local subprocess adapters
        │     ├── KubeGuard-Lite
        │     ├── Trivy
        │     └── Cosign
        │
        └── Kubernetes / command-stream adapters
              ├── Kubernetes API
              ├── Kyverno / PSA
              ├── Hubble
              ├── Falco
              ├── Tetragon
              ├── Audit
              └── kube-bench
```

核心原则：

```text
一个部署单元
≠ 一个巨大 main.go
```

内部仍按清晰模块隔离。

---

# 1. 为什么比赛版采用 Modular Monolith

当前项目需要的是：

```text
统一 WorkloadContext
统一 Domain Model
统一 RiskDecision
统一 Evidence Store
统一 Response Workflow
```

如果拆成多个微服务，会额外引入：

```text
服务发现
RPC contract
分布式追踪
跨服务重试
部署编排
版本兼容
更多故障点
```

这些不是比赛创新点。

因此冻结：

> **比赛版所有自研后端模块运行在同一个 Go 进程中，通过 Go Interface / Domain Object 协作；外部安全工具只通过 Adapter 接入。**

后续项目升级时，再根据真实性能与团队边界拆服务。

---

# 2. 顶层分层

代码依赖方向：

```text
Transport / HTTP
        ↓
Application Orchestration
        ↓
Domain Modules (Q1-Q5 / Response / Agent Policy)
        ↓
Domain Model + Consumer-owned Interfaces
        ↑
Infrastructure Adapters / Persistence
```

更具体：

```text
cmd/server
   ↓
internal/api
   ↓
internal/app
   ↓
┌────────────────────────────────────┐
│ foundation                         │
│ q1 / q2 / q3 / q4 / q5           │
│ response / agent                  │
└────────────────────────────────────┘
   ↓
internal/domain

adapters/storage 在启动时被注入上述模块
```

禁止反向依赖：

```text
Domain → HTTP
Risk Engine → Kubernetes Client
Agent → raw kubeconfig
Q1 Analyzer → UI
Q4 Correlator → LLM
```

---

# 3. `internal/domain`：全平台统一语言

## 3.1 职责

这里只放已经由 01/02 冻结的通用类型与枚举：

```text
WorkloadRef
K8sResourceRef
ImageRef
ObjectRef
Evidence
Finding
ControlDecision
AttackPath
RuntimeIncident
RiskDecision
ResponseAction
SecuritySnapshot
WorkloadSecurityProfile

RiskEffectState
AssertionLevel
Confidence
RiskLevel
ControlOutcome
ReachabilityState
IncidentState
ResponseActionState
ActionRiskClass
DecisionState
```

以及 03 引入的编排元数据类型：

```text
FreshnessState
SourceHealth
AnalysisRun
AnalysisBasis
```

---

## 3.2 目录建议

```text
internal/domain/
├── refs.go
├── evidence.go
├── finding.go
├── control.go
├── attackpath.go
├── incident.go
├── risk.go
├── response.go
├── snapshot.go
├── profile.go
├── analysis.go
├── freshness.go
└── state.go
```

比赛版不追求“一个 struct 一个 package”。

目标是：

> **Domain package 稳定、无外部基础设施依赖、可被所有模块复用。**

---

# 4. `internal/app`：应用编排层

`app` 不负责发现安全规则，也不拥有底层工具逻辑。

它负责：

> **把多个领域模块按已经冻结的数据流串起来。**

建议：

```text
internal/app/
├── analysis/
├── runtime/
├── response/
└── bootstrap/
```

---

# 5. `app/analysis`：Full Analysis Orchestrator

核心服务：

```text
AnalysisService
```

职责：

```text
Create AnalysisRun
→ Resolve Workload
→ Collect WorkloadContext
→ Q1 Analyze
→ Q2 Analyze
→ Q3 Analyze
→ Load Q4 Current Incident State
→ Freshness Gate
→ Basis Re-check
→ Q5 Risk Engine
→ Snapshot
→ Profile Build
```

它不直接：

```text
解析 Trivy JSON
计算 RBAC
计算 NetworkPolicy
调用 LLM
```

这些由对应模块完成。

---

## 5.1 AnalysisJob

HTTP 请求不建议一直阻塞等待 Trivy/Q1-Q3 完成。

比赛版采用轻量异步 Job：

```text
POST Analyze
→ return analysis_run_id
→ in-process worker executes
→ UI polls run status/profile
```

不引入 Redis / RabbitMQ / Kafka。

允许：

```text
bounded goroutine worker pool
```

比赛版默认并发数可以很小，例如 1~2 个 Full Analysis。

进程异常重启后：

```text
RUNNING AnalysisRun
→ mark FAILED / interrupted on startup reconciliation
```

不建设分布式任务恢复。

---

# 6. `app/runtime`：Runtime Orchestration

核心组件：

```text
RuntimeSupervisor
IncidentRefreshCoordinator
```

职责：

```text
启动/停止 RuntimeEventSource
维护 SourceHealth
接收标准化 Evidence
调用 Workload Resolver
调用 Q4 Incident Correlator
HIGH/CRITICAL Incident
→ 触发 INCIDENT_CONTEXT_REFRESH
```

Q4 可以先生成 Incident；
Q5 风险刷新仍必须经过 03 定义的 Freshness Gate。

---

# 7. `app/response`：统一响应编排

核心服务：

```text
ResponseService
```

负责：

```text
Create ResponseAction
→ Preview
→ Policy Gateway
→ Approval
→ precondition re-check
→ Executor
→ Verification
→ Snapshot / Risk refresh
→ Rollback when requested
```

它调用各领域 Executor，不复制修复算法。

---

# 8. Platform Foundation 模块

目录：

```text
internal/foundation/
├── cluster/
├── workload/
├── context/
├── freshness/
├── sourcehealth/
├── graph/
└── evidence/
```

---

# 9. `foundation/cluster`

职责：

```text
Cluster Registry
kubeconfig/context selection
Read Plane connection health
Write Plane connection health
```

暴露高层能力，而不是把 `*kubernetes.Clientset` 到处传。

概念接口：

```go
type ClusterReader interface {
    GetWorkload(...)
    ListWorkloads(...)
    GetPods(...)
    GetRBACContext(...)
    GetNetworkContext(...)
}
```

写端独立：

```go
type ClusterWriter interface {
    ApplyApprovedPatch(...)
    AddApprovedLabel(...)
    RemoveApprovedLabel(...)
}
```

Read/Write credential 不共用一个全局 client。

---

# 10. `foundation/workload`

包含：

```text
WorkloadDiscovery
WorkloadResolver
OwnerResolver
PodOwnerCache
```

真值来源：

```text
selector / labels
OwnerReference
UID
Namespace
Pod UID / Container ID
```

禁止通过 Pod name 前缀猜 Deployment。

PodOwnerCache：

```text
Pod UID → WorkloadRef
```

只用于 Resolution，不进入 Risk Engine。

---

# 11. `foundation/context`

核心：

```text
ContextCollector
WorkloadContext
AnalysisBasisBuilder
```

`WorkloadContext` 是一次 AnalysisRun 的临时对象：

```text
Workload revision
Pods / Containers
ActiveImageDigestSet
ServiceAccount / RBAC
Service / EndpointSlice
NetworkPolicy
Namespace / Node metadata
```

不直接持久化成第二套“万能 JSON 真值库”。

需要长期保存的事实转换成 Canonical Domain Objects / Snapshot。

---

# 12. `foundation/freshness`

核心：

```text
FreshnessEvaluator
FreshnessGate
BasisChecker
RefreshPlanner
```

职责：

```text
判断 FRESH / STALE / UNKNOWN
计算哪些 Stage 需要刷新
Analysis 结束前 Basis Re-check
阻止 PARTIAL/INVALIDATED run 生成新 RiskDecision
```

配置来自：

```text
configs/freshness.yaml
```

而不是散落在代码中的 `time.Hour * 24`。

---

# 13. `foundation/sourcehealth`

职责：

```text
register source
record healthy/degraded/unavailable
last_success_at
last_error
```

它不是 Prometheus 替代品。

主要为了保证：

```text
Sensor unavailable
≠ runtime clean
```

---

# 14. `foundation/graph`

定义：

```text
GraphRepository
GraphBuilder
```

比赛实现：

```text
InMemoryGraphRepository
```

接口按需要最小化：

```go
type GraphRepository interface {
    ResetScope(scope WorkloadRef) error
    AddNode(...)
    AddEdge(...)
    Neighbors(...)
    FindReachable(...)
    FindPaths(...)
}
```

原则：

- Graph 是确定性事实的投影；
- 每次 Q3 Full/Targeted Analysis 可重建当前 Workload Neighborhood；
- Analyzer 不感知未来是内存实现还是 Neo4j；
- 不为了“未来 Neo4j”提前做复杂 ORM 式抽象。

---

# 15. `foundation/evidence`

定义：

```text
EvidenceRepository
RawEvidenceStore
```

职责分开：

```text
EvidenceRepository
→ 保存 Canonical Evidence metadata / refs

RawEvidenceStore
→ 保存工具原始 JSON / JSONL / report artifacts
```

Raw Evidence 默认不可变。

---

# 16. Q1 模块：`internal/q1`

目录：

```text
internal/q1/
├── analyzer.go
├── model.go
├── ports.go
├── normalize.go
└── rules.go
```

注意：

> `rules.go` 只包含平台自己的 Q1 组合/语义规则，不复制 Trivy 漏洞数据库或 Cosign 逻辑。

Q1 Consumer-owned ports：

```text
ImageScanner
SignatureVerifier
SupplyChainEvidenceReader
```

外部实现：

```text
adapters/trivy
adapters/cosign
adapters/cievidence
```

输出：

```text
Evidence
Finding
ControlDecision
Q1 stage assessment metadata
```

---

# 17. Q2 模块：`internal/q2`

目录：

```text
internal/q2/
├── analyzer.go
├── manifest.go
├── remediation.go
├── ports.go
└── admission.go
```

职责：

```text
Live Workload → normalized manifest
→ KubeGuard Adapter
→ Q2 Finding/Evidence
→ PSA/Kyverno ControlDecision
```

Remediation 规则：

- Field-level deterministic fix 仍属于 KubeGuard-Lite；
- Q2 `remediation.go` 只负责候选 Patch 治理、Diff、Action 创建、重扫与验证编排；
- 不在 Go 中复制 KubeGuard Fixer。

---

# 18. Q3 模块：`internal/q3`

目录：

```text
internal/q3/
├── identity/
│   ├── analyzer.go
│   ├── effective_permissions.go
│   └── risk.go
├── network/
│   ├── analyzer.go
│   ├── connectivity.go
│   └── intent.go
├── attackpath/
│   ├── analyzer.go
│   ├── graphbuilder.go
│   └── path.go
└── clustercontext/
    └── cis.go
```

---

## 18.1 Identity

自己计算：

```text
Workload
→ SA
→ Binding
→ Role/ClusterRole
→ Effective Permission
```

关键权限可以调用 Kubernetes Ground Truth 验证。

不能：

```text
for each permission:
  kubectl auth can-i
```

然后假装这是自研 Analyzer。

---

## 18.2 Network

自己解析：

```text
Pod/Workload labels
Namespace
Service/EndpointSlice
NetworkPolicy
```

输出：

```text
Connectivity Matrix
Effective Ingress/Egress
Reachability relation
```

Hubble 只负责 Observed Evidence。

---

## 18.3 Attack Path

消费 Identity + Network 结果：

```text
Derived capability edges
+
Derived reachability edges
→ InMemoryGraphRepository
→ Exposure Path
```

它不消费 LLM，也不做 CVE exploit。

---

# 19. Q4 模块：`internal/q4`

目录：

```text
internal/q4/
├── runtime/
│   ├── event.go
│   ├── normalize.go
│   ├── dedup.go
│   └── resolve.go
├── incident/
│   ├── correlator.go
│   ├── patterns.go
│   ├── timeline.go
│   └── severity.go
└── response/
    └── planner.go
```

---

## 19.1 Runtime pipeline

```text
External Runtime Source
→ Adapter
→ NormalizedRuntimeEvent
→ Domain Evidence
→ Workload Resolution
→ source-level dedup
→ Incident Correlator
```

`NormalizedRuntimeEvent` 是内部 DTO，不是新的持久化安全真值对象。

---

## 19.2 Incident Correlator

固定三层：

```text
Deduplicate
→ Group
→ Classify
```

根据：

```text
Workload / Pod UID
Time Window
Behavior Category
Process Lineage
Evidence Source
```

输出：

```text
RuntimeIncident
Runtime Threat Severity
Timeline
Correlation Reason
```

---

# 20. Q5 模块：`internal/q5`

目录：

```text
internal/q5/
├── risk/
│   ├── engine.go
│   ├── stage.go
│   ├── amplification.go
│   └── calibration.go
├── profile/
│   ├── builder.go
│   └── diff.go
├── riskgraph/
│   └── builder.go
└── decision/
    └── engine.go
```

---

## 20.1 Risk Engine

唯一输入：

```text
Canonical Domain Objects
+
Freshness Gate result
```

禁止依赖：

```text
Kubernetes client
raw Trivy/Falco/Tetragon JSON
LLM
HTTP request
```

核心：

```text
Stage Risk
→ Max
→ Amplification
→ Unified Risk
→ Priority Score
→ Confidence
```

---

## 20.2 Profile Builder

生成：

```text
WorkloadSecurityProfile
```

只做 Read Model 聚合，不重算风险。

---

## 20.3 Risk Graph Builder

消费：

```text
Finding
AttackPath
Incident
RiskDecision
ResponseAction
```

生成选定 Workload Security Neighborhood。

不重新计算 Q3 Path。

---

# 21. `internal/response`

虽然 Q4 有 Runtime Response Planner，但实际执行安全边界属于平台级 Response 模块。

目录：

```text
internal/response/
├── registry.go
├── policy.go
├── preview.go
├── executor.go
├── verify.go
├── rollback.go
└── audit.go
```

核心对象：

```text
ActionRegistry
SecurityPolicyGateway
ExecutorRegistry
VerifierRegistry
AuthorizationService
```

---

## 21.1 ActionRegistry

每一种 Action 都必须注册：

```text
action_type
risk_class
allowed_scope
requires_approval
executor
verifier
rollback capability
```

LLM 不决定 `risk_class`。

---

## 21.2 Executor

比赛版至少：

```text
ManifestPatchExecutor
LabelExecutor
QuarantineExecutor
```

注意：

```text
QuarantineExecutor
```

只能执行预定义隔离方案，不接受 LLM 自由生成任意 NetworkPolicy 后直接 apply。

---

# 22. `internal/agent`

目录：

```text
internal/agent/
├── orchestrator.go
├── context.go
├── sanitizer.go
├── tools.go
├── validator.go
├── scopeguard.go
├── fingerprint.go
└── provider.go
```

职责：

```text
Context Selector
→ Sensitive Data Redaction
→ Freshness Annotation
→ Tool Registry
→ LLM Provider
→ Structured Output Validation
```

Agent 不是 Response Executor。

---

# 23. Agent Tool 代码边界

工具不是：

```text
shell
kubectl
SQL
```

而是平台服务的强类型 facade：

```text
get_workload_profile
get_stage_findings
get_attack_paths
get_runtime_incident
get_evidence
get_response_plan
compare_security_state
```

未来 R1/R2 action tool 也只能：

```text
request_action(action_type, target, parameters)
```

然后进入：

```text
Policy Gateway
```

Agent Tool 不直接调用 Kubernetes Writer。

---

# 24. LLM Provider

接口：

```text
LLMProvider
```

实现放在：

```text
internal/adapters/llm/
├── openai_compatible/
├── deepseek/
└── mock/
```

其中 `deepseek` 可以复用 OpenAI-compatible transport，但配置层保持 provider 名称。

用户配置：

```text
endpoint
model
api key
```

API Key：

- 不提交 Git；
- 默认不写 SQLite 明文；
- 比赛版优先通过环境变量或 UI 输入后只保存在当前进程内存；
- Provider 断开不影响确定性系统。

---

# 25. External Adapters 总目录

```text
internal/adapters/
├── kubernetes/
├── kubeguard/
├── trivy/
├── cosign/
├── cievidence/
├── kyverno/
├── psa/
├── kubebench/
├── hubble/
├── audit/
├── falco/
├── tetragon/
├── runtimecmd/
└── llm/
```

Adapter 只做：

```text
invoke / receive
parse
normalize
map to canonical structures
```

Adapter 不拥有 Unified Risk。

---

# 26. Local subprocess 与安全边界

平台内部需要运行：

```text
KubeGuard
Trivy
Cosign
sensor stream commands
```

因此可以存在一个**仅供可信 Adapter 使用**的 process helper：

```text
internal/platform/process/
```

职责：

```text
run configured binary
capture stdout/stderr
stream JSONL
apply timeout
collect exit code
```

关键规则：

> **它绝不能注册成 Agent Tool。**

也就是说：

```text
内部可信 Adapter 可 subprocess
≠ Agent 拥有 run_command
```

---

# 27. Runtime Stream 跨 Windows / Linux Lab 的实现边界

平台运行在 Windows Host，Falco/Tetragon/Hubble/Audit 位于 Linux Lab。

比赛版不新增独立 Collector 微服务。

采用：

> **CommandStream Adapter + Kubernetes/SSH/CLI transport**

抽象：

```text
RuntimeEventSource
  ├── LiveCommandStreamSource
  └── FixtureReplaySource
```

实际命令由：

```text
configs/runtime-sources.yaml
```

配置并在 Infrastructure Spike 中验证。

例如可以通过受控：

```text
kubectl logs -f
kubectl exec / sensor CLI
hubble CLI
ssh tail -F audit.log
```

获得 JSON/JSONL 流。

核心 Q4 不知道底层到底用了 `kubectl`、SSH 还是本地 fixture。

`FixtureReplaySource` 仅用于：

```text
unit/integration test
离线开发
可重复回放
```

正式 Demo 若使用 Replay，必须明确标识为 Replay，不能冒充实时检测。

---

# 28. Persistence 设计

比赛版采用：

> **SQLite + Filesystem Evidence Store**

SQLite 保存可查询的 Canonical metadata / state：

```text
AnalysisRun
Finding
Evidence metadata
ControlDecision
AttackPath
RuntimeIncident
RiskDecision
ResponseAction
SecuritySnapshot
SourceHealth
```

文件系统保存：

```text
raw Trivy JSON
KubeGuard JSON/report
Falco/Tetragon raw event fixture
Hubble/Audit raw snippets
SBOM
exported report
```

通过：

```text
raw_ref
```

关联。

---

## 28.1 为什么不全部塞 JSON 文件

因为平台需要：

```text
按 Workload 查询
按 Incident 查询
取 latest RiskDecision
Before/After Snapshot
Action audit
Dashboard aggregation
```

SQLite 更适合。

---

## 28.2 为什么不全部塞 SQLite blob

原始工具输出可能较大，且比赛需要：

```text
直接查看 / 导出 / 放进报告
```

Filesystem 更简单。

---

## 28.3 SQLite Driver

实现阶段优先选择：

> **Windows 友好的纯 Go SQLite driver**

以减少 CGO / 编译环境问题。

具体库版本不在架构层写死。

---

# 29. Repository Interfaces

Repository Interface 放在消费它的模块附近或 `internal/storage/ports.go` 中，避免业务依赖 SQLite。

需要的最小 Repository：

```text
EvidenceRepository
FindingRepository
ControlDecisionRepository
IncidentRepository
RiskDecisionRepository
ResponseActionRepository
SnapshotRepository
AnalysisRunRepository
SourceHealthRepository
```

比赛版可以由一个：

```text
SQLiteStore
```

同时实现多个小接口。

业务代码只依赖小接口。

---

# 30. HTTP Transport

目录：

```text
internal/api/http/
├── router.go
├── middleware.go
├── handlers/
├── dto/
└── errors.go
```

API 只调用 Application Service。

禁止：

```text
HTTP Handler → Trivy Adapter
HTTP Handler → Kubernetes Client
HTTP Handler → SQLite SQL
```

---

# 31. 比赛版 HTTP API 粗粒度边界

不在 05 中冻结每个 JSON 字段，但冻结资源边界：

```text
GET  /api/v1/clusters
GET  /api/v1/workloads
POST /api/v1/analyses
GET  /api/v1/analyses/{id}
GET  /api/v1/workloads/{...}/profile
GET  /api/v1/workloads/{...}/findings
GET  /api/v1/workloads/{...}/attack-paths
GET  /api/v1/incidents/{id}
GET  /api/v1/evidence/{id}
POST /api/v1/actions/preview
POST /api/v1/actions/{id}/approve
POST /api/v1/actions/{id}/rollback
POST /api/v1/agent/analyze
GET  /api/v1/source-health
```

后续可调整 URL 细节，但职责边界不应改变。

---

# 32. 实时 UI 更新策略

比赛版默认：

> **HTTP polling 优先，SSE 作为 P1 优化。**

理由：

- Full Analysis 是秒级任务；
- UI 每 1~2 秒轮询 `AnalysisRun` / `Incident` 足够比赛演示；
- 避免提前建设 WebSocket 状态管理；
- Runtime ingestion 在后端持续运行，不要求浏览器直接接传感器。

若时间允许，可对：

```text
analysis progress
new incident
response state
```

加入 SSE。

---

# 33. Web Frontend

比赛版建议：

> **React + TypeScript + Vite**

原因：

- 适合 AI 辅助快速生成；
- Dashboard/表格/图组件生态成熟；
- 与 Go 后端彻底分离；
- 比 Streamlit 更适合统一平台产品界面。

具体 UI library 不作为架构不变量。

---

# 34. 前端页面结构

```text
/
Dashboard

/workloads
Workload List

/workloads/:id
Workload Security Profile
├── Overview
├── Supply Chain
├── Deployment
├── Identity & Network
├── Attack Paths
├── Runtime Incidents
├── Risk Graph
└── Response / History

/incidents/:id
Incident Detail / Timeline

/settings
Cluster / LLM Provider / Freshness config
```

页面以 Workload 为中心，而不是：

```text
/trivy
/falco
/tetragon
```

否则会退回 Tool-centric 产品。

---

# 35. P0 前端组件

必须优先：

```text
Cluster status
Workload table
Risk badge
Stage Risk cards
Top Risk Drivers
Finding table
RBAC summary
Connectivity summary
Attack Path visualization
Incident Timeline
Agent Analysis panel
Response Preview/Approve/Rollback modal
Before/After comparison
Source Health indicator
```

Risk Graph P0 可以先使用：

```text
Mermaid / 简化节点边视图
```

P1 再升级交互图组件。

---

# 36. 配置系统

目录：

```text
configs/
├── app.example.yaml
├── freshness.example.yaml
├── runtime-sources.example.yaml
├── risk-policy.example.yaml
└── agent-policy.example.yaml
```

本地用户复制成：

```text
configs/local/*.yaml
```

`configs/local/` 加入 `.gitignore`。

敏感项：

```text
API key
write-plane credential
private signing key
```

不进入 committed YAML。

---

# 37. Kubeconfig / Read Plane / Write Plane 配置

建议：

```text
read_kubeconfig_path
write_kubeconfig_path
cluster_context
```

比赛环境可以先指向不同凭据。

如果基础设施暂时只能提供同一 kubeconfig：

> 代码接口仍保持 Reader / Writer 分离，后续再收紧 RBAC；不得因为实验方便把整个系统设计成 cluster-admin singleton client。

---

# 38. Vendored KubeGuard-Lite

仓库固定保留：

```text
engines/kubeguard-lite/
├── package-or-executable/
├── VERSION
├── engine-manifest.json
└── SOURCE.md
```

平台只依赖：

```text
CLI/subprocess
+
versioned JSON contract
```

禁止：

```text
Go import Python internals
复制 KubeGuard rule implementation
把 Streamlit/PySide UI 嵌进平台
```

---

# 39. Policy Assets

策略与代码分开：

```text
policies/
├── kyverno/
│   ├── q1-image/
│   └── q2-workload/
├── network/
│   ├── normal/
│   └── quarantine/
├── falco/
├── tetragon/
└── audit/
```

好处：

- Demo 可直接查看；
- 报告可引用；
- 版本可追踪；
- 不把 YAML 字符串散落在 Go 代码。

---

# 40. Lab Assets

正式冻结 04 的概念目录为：

```text
lab/
├── apps/
│   ├── frontend/
│   ├── payment-api/
│   └── demo-db/
├── manifests/
│   ├── safe/
│   └── insecure/
├── rbac/
│   ├── secure/
│   └── insecure/
├── network/
│   ├── normal/
│   └── quarantine/
├── supply-chain/
├── triggers/
├── fixtures/
└── reset/
```

必须能够从这里看懂：

```text
Scenario A 用什么
Scenario B 用什么
如何触发
如何恢复
```

---

# 41. Scripts

```text
scripts/
├── dev/
├── setup/
├── demo/
├── reset/
└── verify/
```

至少需要：

```text
setup-lab
start-server
run-scenario-a
run-scenario-b
lab-reset
verify-environment
```

由于开发主机是 Windows，P0 建议同时提供：

```text
.ps1
```

对 Linux Lab 操作提供：

```text
.sh
```

脚本只做固定实验/启动动作，不成为 Agent 的任意执行入口。

---

# 42. Docs

正式文档结构：

```text
docs/
├── architecture/
│   ├── 00-project-architecture.md
│   ├── 01-domain-model-and-schema.md
│   ├── 02-security-state-semantics.md
│   ├── 03-cross-module-dataflow-and-freshness.md
│   ├── 04-golden-scenarios-and-lab-environment.md
│   ├── 05-module-design-and-repository-layout.md
│   ├── 06-one-month-implementation-roadmap.md
│   ├── 07-risk-model-calibration.md
│   └── 08-agent-security-policy.md
├── deployment/
├── experiments/
├── testing/
└── competition/
```

Competition 目录后续放：

```text
作品报告素材
PPT 素材
Demo script
截图索引
量化实验结果
```

---

# 43. Tests

测试分三层：

## Unit

跟随 Go package：

```text
*_test.go
```

重点：

```text
RBAC permission derivation
NetworkPolicy evaluation
Attack Path
Incident correlation
Max + Amplification
Freshness Gate
Policy Gateway
Semantic dedup
```

## Integration

```text
tests/integration/
```

重点：

```text
Adapter → Canonical Model
SQLite Repository
KubeGuard subprocess
Trivy/Cosign adapters
Runtime fixture replay
```

## E2E / Lab

```text
tests/e2e/
```

重点：

```text
Scenario A
Scenario B
Quarantine verification
Rollback
failure cases
```

---

# 44. Test Fixtures

固定 fixture 不和真实运行 Evidence 混在一起：

```text
tests/fixtures/
├── trivy/
├── kubeguard/
├── falco/
├── tetragon/
├── hubble/
├── audit/
└── kubernetes/
```

它们用于：

```text
Parser tests
Normalizer tests
Incident tests
Offline dev
```

不能在正式 Demo 中冒充 live source。

---

# 45. Generated Runtime Data

仓库根目录预留但默认 gitignore：

```text
var/
├── kube-guard-fusion.db
├── evidence/
├── exports/
├── reports/
└── logs/
```

原则：

```text
source code / fixture 可提交
runtime-generated user data 不提交
```

比赛提交若需要样例结果，复制到：

```text
docs/competition/samples/
```

并明确它是 Sample。

---

# 46. Logging

后端统一结构化日志。

至少字段：

```text
time
level
component
analysis_run_id?
workload?
incident_id?
action_id?
message
error?
```

禁止日志打印：

```text
Secret value
API key
ServiceAccount token
private key
```

---

# 47. Startup 顺序

```text
1. Load config
2. Init logging
3. Open SQLite / run migrations
4. Init repositories
5. Init Read Plane / Write Plane clients
6. Init adapters
7. Init Q1-Q5 modules
8. Init Policy Gateway / Executor Registry
9. Init Agent Provider (optional)
10. Start RuntimeSupervisor
11. Start HTTP server
```

如果 Agent Provider 初始化失败：

```text
Server 仍启动
Agent health = unavailable
```

如果 Write Plane 初始化失败：

```text
Read-only analysis 仍可启动
Response write actions disabled
```

如果 Read Plane 完全失败：

```text
Server 可以启动到 degraded state
但 Live Analysis disabled
```

---

# 48. Dependency Rules

必须写进开发规范：

```text
internal/domain
→ 不 import 任何 adapter/api/storage

internal/q1-q5
→ 可 import domain
→ 不 import api
→ 不直接 import sqlite

internal/app
→ 编排 q1-q5/foundation/response/agent

internal/adapters
→ 实现 module-owned interfaces

internal/api
→ 只调用 app services

frontend
→ 只调用 HTTP API
```

---

# 49. 严禁出现的目录/模式

## `utils/` 垃圾桶

禁止把：

```text
RBAC helper
Network helper
risk helper
agent helper
```

全塞入：

```text
utils/
```

应放回拥有该语义的模块。

允许少量无领域语义基础工具放：

```text
internal/platform/
```

例如：

```text
process
clock
id generation
json helper
```

---

## `service/` 万能层

禁止：

```text
service/security_service.go
```

里面同时：

```text
scan image
parse RBAC
call LLM
write DB
apply quarantine
```

---

## Adapter 反客为主

禁止：

```text
falco package decides Unified Risk
trivy package decides Workload Profile
```

---

# 50. 完整 Repo Layout 冻结候选

```text
kubeguard-fusion/
├── cmd/
│   └── server/
│       └── main.go
│
├── internal/
│   ├── domain/
│   │   ├── refs.go
│   │   ├── evidence.go
│   │   ├── finding.go
│   │   ├── control.go
│   │   ├── attackpath.go
│   │   ├── incident.go
│   │   ├── risk.go
│   │   ├── response.go
│   │   ├── snapshot.go
│   │   ├── profile.go
│   │   ├── analysis.go
│   │   ├── freshness.go
│   │   └── state.go
│   │
│   ├── app/
│   │   ├── analysis/
│   │   ├── runtime/
│   │   ├── response/
│   │   └── bootstrap/
│   │
│   ├── foundation/
│   │   ├── cluster/
│   │   ├── workload/
│   │   ├── context/
│   │   ├── freshness/
│   │   ├── sourcehealth/
│   │   ├── graph/
│   │   └── evidence/
│   │
│   ├── q1/
│   ├── q2/
│   ├── q3/
│   │   ├── identity/
│   │   ├── network/
│   │   ├── attackpath/
│   │   └── clustercontext/
│   │
│   ├── q4/
│   │   ├── runtime/
│   │   ├── incident/
│   │   └── response/
│   │
│   ├── q5/
│   │   ├── risk/
│   │   ├── profile/
│   │   ├── riskgraph/
│   │   └── decision/
│   │
│   ├── response/
│   ├── agent/
│   ├── adapters/
│   │   ├── kubernetes/
│   │   ├── kubeguard/
│   │   ├── trivy/
│   │   ├── cosign/
│   │   ├── cievidence/
│   │   ├── kyverno/
│   │   ├── psa/
│   │   ├── kubebench/
│   │   ├── hubble/
│   │   ├── audit/
│   │   ├── falco/
│   │   ├── tetragon/
│   │   ├── runtimecmd/
│   │   └── llm/
│   │
│   ├── storage/
│   │   ├── sqlite/
│   │   └── evidencefs/
│   │
│   ├── api/
│   │   └── http/
│   │
│   ├── config/
│   └── platform/
│       ├── process/
│       ├── clock/
│       └── idgen/
│
├── web/
│   ├── src/
│   ├── public/
│   ├── package.json
│   └── vite.config.*
│
├── engines/
│   └── kubeguard-lite/
│       ├── package-or-executable/
│       ├── VERSION
│       ├── engine-manifest.json
│       └── SOURCE.md
│
├── policies/
│   ├── kyverno/
│   │   ├── q1-image/
│   │   └── q2-workload/
│   ├── network/
│   │   ├── normal/
│   │   └── quarantine/
│   ├── falco/
│   ├── tetragon/
│   └── audit/
│
├── lab/
│   ├── apps/
│   │   ├── frontend/
│   │   ├── payment-api/
│   │   └── demo-db/
│   ├── manifests/
│   │   ├── safe/
│   │   └── insecure/
│   ├── rbac/
│   │   ├── secure/
│   │   └── insecure/
│   ├── network/
│   │   ├── normal/
│   │   └── quarantine/
│   ├── supply-chain/
│   ├── triggers/
│   ├── fixtures/
│   └── reset/
│
├── configs/
│   ├── app.example.yaml
│   ├── freshness.example.yaml
│   ├── runtime-sources.example.yaml
│   ├── risk-policy.example.yaml
│   └── agent-policy.example.yaml
│
├── scripts/
│   ├── dev/
│   ├── setup/
│   ├── demo/
│   ├── reset/
│   └── verify/
│
├── tests/
│   ├── integration/
│   ├── e2e/
│   └── fixtures/
│
├── docs/
│   ├── architecture/
│   ├── deployment/
│   ├── experiments/
│   ├── testing/
│   └── competition/
│
├── var/                         # gitignored runtime data
│   ├── evidence/
│   ├── reports/
│   ├── exports/
│   └── logs/
│
├── migrations/
├── go.mod
├── go.sum
├── README.md
├── LICENSE
└── .gitignore
```

---

# 51. P0 代码路径映射

为了防止目录很漂亮但比赛功能没人负责，P0 与模块映射如下：

| P0 能力 | 主要代码位置 |
|---|---|
| Cluster Connector | `foundation/cluster` + `adapters/kubernetes` |
| Workload Resolver | `foundation/workload` |
| WorkloadContext | `foundation/context` |
| Evidence Store | `foundation/evidence` + `storage/*` |
| Trivy/Cosign | `q1` + `adapters/trivy|cosign` |
| KubeGuard | `q2` + `adapters/kubeguard` |
| RBAC Analyzer | `q3/identity` |
| Network Analyzer | `q3/network` |
| Attack Path | `q3/attackpath` + `foundation/graph` |
| Falco/Tetragon ingest | `adapters/*` + `q4/runtime` |
| Incident | `q4/incident` |
| Max + Amplification | `q5/risk` |
| Workload Profile | `q5/profile` |
| Risk Graph | `q5/riskgraph` |
| Agent | `agent` + `adapters/llm` |
| Quarantine | `response` + Kubernetes Writer + Hubble verifier |
| Dashboard | `web` + `api/http` |

---

# 52. 自研核心代码必须“一眼可见”

因为比赛可能进行源代码核查，以下目录必须保持清晰、可读、可单独讲解：

```text
q3/identity
q3/network
q3/attackpath
q4/incident
q5/risk
response/policy
agent/sanitizer + tools + validator
```

不能把核心算法全部藏到：

```text
handlers
scripts
LLM prompt
```

否则答辩时很难证明自主工作量。

---

# 53. 代码生成 / AI 协作规则

AI 可以大量辅助：

```text
Adapter parser
Repository CRUD
HTTP handler
DTO mapping
Frontend component
Tests
YAML fixture
```

但以下逻辑必须由项目负责人理解、审查并能解释：

```text
Domain Model
State semantics
RBAC effective permission
NetworkPolicy evaluation
Attack Path semantics
Incident correlation
Max + Amplification
Freshness Gate
Policy Gateway
Action Risk Class
Agent security boundary
```

核心原则：

> **AI can implement; project owner owns architecture, semantics and acceptance criteria.**

---

# 54. 05 阶段冻结结论

比赛版代码架构正式采用：

```text
Modular Monolith
+
Canonical Domain Model
+
Application Orchestration
+
Domain Modules Q1-Q5
+
External Adapters
+
SQLite Metadata Store
+
Filesystem Evidence Store
+
React Web Frontend
```

依赖不变量：

```text
Transport → App → Domain Modules → Domain
Adapters/Storage → implement interfaces
Agent → Platform Tools → Policy Gateway
Risk Engine → Canonical Objects only
```

下一阶段进入：

> `06-one-month-implementation-roadmap.md`

按照 04 的 P0/P1/P2 和本文件的模块映射，倒排到比赛提交截止日前的每日/阶段任务。
