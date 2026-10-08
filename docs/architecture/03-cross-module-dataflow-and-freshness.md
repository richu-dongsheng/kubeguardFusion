# KubeGuard Fusion — 03 Cross-module Dataflow & Freshness 规范

> 文档版本：v0.1  
> 文档状态：**编码前冻结候选版**  
> 适用基线：`KubeGuard Fusion 项目架构需求规划 v0.1`、`01-domain-model-and-schema.md`、`02-security-state-semantics.md`  
> 目标：统一 Q1-Q5、Platform Foundation、Runtime Ingestion、Snapshot、Risk Engine、Response Workflow 之间的数据流、分析基线、Freshness、失效与刷新规则。  
> 说明：本文冻结“数据怎样流、什么时候仍可被视为当前、什么时候必须刷新”。数据库表结构、具体 UI、Golden Scenario 与比赛集群拓扑仍放在后续文档。

---

# 0. 本文解决的问题

当前系统同时存在两种完全不同的数据形态：

```text
Q1/Q2/Q3
→ 以扫描、配置、拓扑和策略为主的 Snapshot-style 数据

Q4
→ 持续产生的 Runtime Event / Incident 数据
```

如果没有统一时序规则，会产生典型错误：

```text
14:00 Q3：payment-sa 无 secrets:get
14:30 RBAC 被管理员修改
15:00 Q4：观察到 SA Token Access
15:01 Q5 仍使用 14:00 的旧 RBAC 结果
```

因此平台必须回答：

1. Q1 CI 证据怎样和 Live Workload 的镜像关联？
2. Q2/Q3 的分析结果什么时候失效？
3. Q4 Runtime Event 怎样稳定映射回 Workload？
4. Q5 什么时候允许生成新的权威 `RiskDecision`？
5. Snapshot 什么时候创建？
6. 写操作如何避免“用户批准时还是 A，执行时已经变成 B”的 TOCTOU 问题？
7. 数据源故障时，系统如何避免把“看不到风险”误写成“没有风险”？

---

# 1. 核心时间语义

系统统一区分四个时间：

```text
observed_at
= 事实在源系统中发生的时间

collected_at
= 平台采集/接收该事实的时间

analyzed_at
= 某 Analyzer 基于一组输入完成判断的时间

captured_at
= SecuritySnapshot 固化当前安全视图的时间
```

规则：

- Runtime Timeline 优先使用 `observed_at`；
- 无可靠源时间时才降级使用 `collected_at`；
- Freshness 判断以“当前源对象版本 + collected/analyzed 时间”共同判断；
- 不允许用文件创建时间代替安全事实时间；
- 时间统一 RFC3339，后端内部建议 UTC。

---

# 2. Freshness 与证据状态必须分离

`AssertionLevel` 回答：

> 我们凭什么相信这件事？

`FreshnessState` 回答：

> 这份分析现在还代表当前系统状态吗？

两者不能混合。

新增运行时元数据枚举：

```text
FreshnessState
├── FRESH
├── STALE
└── UNKNOWN
```

## 2.1 FRESH

满足当前 Freshness Policy，且没有发现依赖资源发生变化。

## 2.2 STALE

已知至少发生以下任一情况：

```text
RESOURCE_CHANGED
MAX_AGE_EXCEEDED
IMAGE_DIGEST_CHANGED
POLICY_VERSION_CHANGED
TRUST_POLICY_CHANGED
CONTEXT_CHANGED_DURING_RUN
```

## 2.3 UNKNOWN

平台无法判断它是否仍然代表当前状态，例如：

```text
Kubernetes API 暂时不可达
Sensor 状态未知
数据源采集失败
只有 image tag，无法确定 live digest
```

> `UNKNOWN` 不能自动降级为 `FRESH`，也不能解释成“安全”。

---

# 3. Source Health / Coverage

除了 Freshness，平台必须单独维护数据源健康度：

```text
SourceHealth
├── HEALTHY
├── DEGRADED
├── UNAVAILABLE
└── UNKNOWN
```

`UNKNOWN` 表示“尚无足够健康信息”，典型情况是数据源刚刚注册、还没有完成任何一次探测。
它不是一个“看起来正常”的状态：

```text
UNKNOWN ≠ HEALTHY
UNKNOWN 不得被解释成 CLEAN / SAFE
```

因此只有在 `HEALTHY` 时，平台才可以认为“没有发现风险”是有意义的结论。

适用于：

```text
Kubernetes API
Trivy
Cosign
KubeGuard
kube-bench
Hubble
Audit
Falco
Tetragon
LLM Provider
```

关键原则：

```text
No Alert + Sensor UNAVAILABLE
≠ No Risk
```

例如 Falco/Tetragon 均不可用时，平台不得把 Q4 Runtime Threat 写成 LOW 并声称“运行时安全”。

比赛版不新增复杂可观测平台，只需记录：

```text
source
health
last_success_at
last_error
```

---

# 4. AnalysisRun：统一一次分析的边界

虽然 `AnalysisRun` 在 Domain Model 中已有 ID 前缀，但本规范正式冻结它的运行语义。

一次 `AnalysisRun` 表示：

> 针对某个 Workload，在一个受控时间窗口内收集输入、运行若干 Stage Analyzer、生成结果的一次分析事务边界。

建议字段：

```text
analysis_run_id
run_type
workload_ref
started_at
completed_at?
status
requested_by
stage_statuses[]
input_basis
output_refs[]
```

`run_type`：

```text
FULL_ANALYSIS
TARGETED_REFRESH
PRE_ACTION_VALIDATION
POST_ACTION_VERIFICATION
INCIDENT_CONTEXT_REFRESH
```

`status`：

```text
PENDING
RUNNING
SUCCEEDED
PARTIAL
FAILED
INVALIDATED
```

生命周期：

```text
PENDING
→ RUNNING
→ SUCCEEDED / PARTIAL / FAILED
                ↘ INVALIDATED
```

`PENDING`：AnalysisRun 已创建并持久化，但 bounded worker pool 尚未真正开始执行。
`RUNNING`：worker 已取得任务并开始执行。

这两者都是**非终态**：进程异常重启后必须由 startup reconciliation 收尾为 `FAILED`，
不能停留在 `PENDING` 或 `RUNNING`。

`PARTIAL` 仅表示运行未完整覆盖所有阶段，**不能直接产生新的权威 Unified RiskDecision**。

---

# 5. Analysis Basis：记录“我到底基于什么版本做的判断”

Kubernetes 不提供跨所有资源的一次性事务快照，因此平台采用：

> **Bounded Coherence（有界一致性）**

而不是假装 Q1-Q4 输入发生在绝对同一时刻。

每个 `AnalysisRun` 至少记录：

```text
Workload UID
Workload generation
Workload resourceVersion
Image digest set
ServiceAccount UID/resourceVersion
Role / ClusterRole resourceVersion
RoleBinding / ClusterRoleBinding resourceVersion
NetworkPolicy resourceVersion
Service / EndpointSlice resourceVersion
Namespace labels/resourceVersion（如分析依赖）
collected_at
```

`resourceVersion` 规则：

- 视为 Kubernetes 的**不透明版本令牌**；
- 只用于判断“是否变化”，不把它解析成时间或数值大小；
- UID 变化表示资源被重新创建；
- generation 变化优先表示 Workload desired spec 改变；
- 对比赛版，只要与当前 Analyzer 有关的资源版本变化，就认为该 Stage 旧结果需要重算。

---

# 6. WorkloadContext 的运行时定位

`WorkloadContext` 继续作为 Platform Foundation 的临时聚合上下文，而不是新的持久化真值对象。

数据流：

```text
WorkloadRef
   ↓
Workload Resolver
   ↓
Context Collector
   ↓
WorkloadContext
   ├── Workload revision
   ├── Pods / Containers
   ├── Active Image Digest Set
   ├── ServiceAccount / RBAC
   ├── Service / EndpointSlice
   ├── NetworkPolicy
   ├── Namespace / Node context
   └── Current evidence references
```

Q1-Q3 Analyzer 消费同一次 `AnalysisRun` 的 WorkloadContext 或其子集。

---

# 7. Q1：CI Evidence → Image Digest → Live Workload

这是 Q1 与 Live Cluster 之间最重要的数据链。

## 7.1 唯一可靠关联键

```text
Image Digest
```

而不是：

```text
image tag
```

正确链路：

```text
CI Build
  ↓
Image digest = sha256:abc
  ↓
Trivy / SBOM / Cosign / CI Gate Evidence
  ↓
Evidence Store（subject = ImageRef@sha256:abc）
  ↓
Live Pod status.imageID / registry resolved digest
  ↓
exact digest match
  ↓
关联到 WorkloadContext
```

规则：

1. digest 完全一致，才允许继承该制品的 CI/SBOM/签名证据；
2. tag 相同但 digest 不同，不得关联；
3. 只有 tag、无法获得 digest 时，Q1 Identity Freshness = `UNKNOWN`；
4. Live Cluster Full Analysis 应尽量重新解析 live digest；
5. Workload rollout 期间可能同时存在多个 active digest，必须分析**当前仍在运行的全部 digest**，不能只看 Deployment template 中的新镜像。

---

# 8. Q1 证据的 Freshness 分类

Q1 证据不能简单统一设置一个 TTL。

## 8.1 内容绑定型证据

例如：

```text
SBOM
build provenance
image digest identity
历史 CI Gate result
```

只要 digest 未变化，它们仍是该 artifact 的历史事实。

> 历史事实不等于“当前风险评估永远新鲜”。

例如 CI 当时通过只证明当时发生过，不代表今天漏洞情报没有变化。

## 8.2 当前信任/情报型证据

例如：

```text
Trivy vulnerability result
Cosign trust verification
trust policy evaluation
```

需要重新验证当前性。

比赛版默认 Freshness Policy：

```text
Vulnerability Scan max age: 24h
Cosign verification: 每次 FULL_ANALYSIS 重新验证
SBOM/provenance: digest 不变可复用
CI Gate result: 永久保留为历史 Evidence，不替代当前扫描
```

如果后续记录 Trivy DB version：

```text
DB version changed + no rescan
→ prior vulnerability assessment = STALE
```

以上数值作为**比赛版默认值，可配置，不写死在业务代码中**。

---

# 9. Q2 Live Workload Dataflow

```text
Kubernetes API
  ↓
Get Workload current object
  ↓
record UID / generation / resourceVersion
  ↓
Manifest Normalizer
  ↓
KubeGuard Adapter
  ↓
KubeGuard Findings / Evidence
  ↓
PSA / Kyverno ControlDecision
```

Freshness 规则：

```text
Workload UID changed
→ Q2 INVALIDATE

Workload generation changed
→ Q2 INVALIDATE

Relevant workload resourceVersion changed
→ Q2 refresh required
```

手动 `Analyze` 时，Q2 不直接复用旧结果，优先基于当前 Live Spec 重跑。

---

# 10. Q3 Identity Freshness

Q3 Identity Analyzer 依赖：

```text
Workload → ServiceAccount
Role / ClusterRole
RoleBinding / ClusterRoleBinding
Namespace
```

任意关键依赖发生变化：

```text
ServiceAccount UID/resourceVersion changed
Role/ClusterRole resourceVersion changed
RoleBinding/ClusterRoleBinding resourceVersion changed
Workload ServiceAccountName changed
```

都必须使旧 Identity Attack Surface 进入 `STALE`。

比赛版不做长期权限学习。

---

# 11. Q3 Network Freshness

Network Analyzer 依赖：

```text
Workload / Pod labels
Namespace labels
Service selector
EndpointSlice
NetworkPolicy
```

任意关键输入变化：

```text
NetworkPolicy resourceVersion changed
Service selector changed
EndpointSlice changed
relevant labels changed
```

旧 Connectivity Matrix / AttackPath 必须失效或重算。

注意：

```text
Pod replica number变化
```

不一定改变 Workload-level network policy语义，但会改变当前 Endpoint / runtime instance 集合。

比赛版规则：

> 只要相关 EndpointSlice 或策略版本变化，下一次 Q3 分析重新计算，优先正确而不是过度缓存。

---

# 12. Cluster CIS Context Freshness

CIS / kube-bench 只是 Cluster Context，不是每个 Workload 的主风险真值。

比赛版默认：

```text
max age = 24h
```

以下情况建议立即重新扫描：

```text
实验集群重建
关键 control-plane / kubelet 配置修改
用户主动执行 baseline refresh
```

若 CIS Context 过期：

- Q5 不因它单独阻塞全部 Workload 分析；
- 不允许使用过期 CIS 结果做新的 Context Amplification；
- UI 标记 Cluster Context STALE。

---

# 13. Runtime Event Ingestion 总线

比赛版不引入 Kafka / Flink / Esper。

统一抽象：

```text
RuntimeEventSource
   ↓
Source Adapter
   ↓
Normalized Runtime Evidence
   ↓
Workload Resolution
   ↓
Deduplicate / Correlate
   ↓
RuntimeIncident
```

比赛版优先采用：

> **JSON / JSONL stream + Adapter**

而不是先建设复杂 RPC/Event Bus。

推荐接入方式：

```text
Falco      → JSON alert stream
Tetragon   → JSON event stream
Hubble     → JSON flow / on-demand validation stream
Audit      → JSON audit stream/file tail
```

具体底层可以是 stdout、file tail 或受控 CLI stream，但核心模块只依赖 Adapter 接口，不依赖具体命令。

---

# 14. Runtime Event 最小标准化字段

运行时 Adapter 至少输出：

```text
source
event_type
observed_at
ingested_at
cluster
namespace
pod_name?
pod_uid?
container_id?
process?
parent_process?
binary?
args?
network_target?
file_path?
raw_ref
```

随后转换为 Domain `Evidence`。

事件排序：

```text
primary: observed_at
secondary: ingested_at
```

若 source timestamp 缺失：

```text
observed_at = ingested_at
并降低 correlation confidence
```

---

# 15. Runtime Event → WorkloadRef

映射链：

```text
Runtime Event
  ↓
Pod UID 优先
  ↓
Pod Owner Cache / Kubernetes API
  ↓
OwnerReference
  ↓
ReplicaSet / Controller
  ↓
Deployment / StatefulSet / DaemonSet
  ↓
WorkloadRef
```

优先级：

```text
Pod UID > Pod Name + Namespace > container metadata
```

规则：

1. 不允许仅靠 Pod name 字符串猜 Workload；
2. Pod 已删除时优先使用短期 `PodOwnerCache`；
3. Runtime Adapter 能提供 Kubernetes owner metadata 时应保留；
4. 暂时无法归属的事件不得丢弃，进入 `Unresolved Runtime Evidence`；
5. Unresolved Evidence 不进入某个 Workload 的 RiskDecision，直到归属成功。

---

# 16. PodOwnerCache

为解决 Pod 快速重建/删除导致 Runtime Event 无法回溯，Platform Foundation 维护轻量缓存：

```text
Pod UID
→ WorkloadRef
→ Pod metadata snapshot
→ last_seen_at
```

比赛版：

- 内存实现即可；
- 可选 SQLite 持久化；
- 不建设分布式缓存；
- 只服务 Workload Resolution，不作为安全真值来源。

---

# 17. Runtime Event 去重

分两层：

## 17.1 Source-level duplicate

同一传感器重复发送同一事件。

优先使用 source event ID；没有时计算 fingerprint：

```text
source
+ pod_uid/container_id
+ event_type
+ key payload
+ small timestamp bucket
```

完全重复的 source event 只保留一份主记录，可记录重复次数。

## 17.2 Cross-source corroboration

```text
Falco shell
Tetragon exec /bin/bash
```

不能 source-level dedup 掉其中一个。

它们应：

```text
保留两份 Evidence
→ Incident Correlator 合并同一行为语义
→ AssertionLevel = CORROBORATED
```

---

# 18. Runtime Evidence 不“过期”，Context 会过期

这是本规范的重要原则。

```text
2026-10-04 10:00 发生过 shell exec
```

作为历史事实不会因为 24 小时过去就变成 STALE。

因此：

```text
Raw/Normalized Runtime Evidence
→ immutable historical fact
```

Freshness 主要作用于：

```text
当前 Workload 配置
当前 RBAC
当前 NetworkPolicy
当前镜像信任/漏洞评估
当前 Cluster Context
```

Runtime Incident 是否仍“当前活跃”由 `IncidentState` 表达，而不是用 Freshness 替代。

---

# 19. Q4 → Q5 Event-driven Context Refresh

当出现 HIGH / CRITICAL Runtime Incident：

```text
RuntimeIncident
  ↓
ContextRefreshCoordinator
  ↓
检查当前 Q1/Q2/Q3 Freshness
  ↓
TARGETED_REFRESH
  ↓
Risk Engine
  ↓
新的 RiskDecision
```

最重要的规则：

> **Runtime Incident 可以立即展示；新的 Unified RiskDecision 必须等待所需上下文通过 Freshness Gate。**

如果刷新失败：

```text
Q4 Incident = 当前真实事件，照常展示
Q5 = 保留上一份有效 RiskDecision，并明确标记 Context Refresh Failed / Risk Not Recomputed
```

禁止：

```text
拿过期 RBAC/Network 数据强行做新的 Amplification
```

---

# 20. Freshness Gate：什么时候允许生成 RiskDecision

新的权威 `RiskDecision` 只能在以下条件满足时生成：

```text
Q1 stage input acceptable
Q2 = FRESH
Q3 Identity = FRESH
Q3 Network = FRESH
Q4 current incident/runtime state available
必要 Cluster Context 非 STALE（仅当本次 amplification 依赖它）
```

若运行结果为：

```text
AnalysisRun = PARTIAL / FAILED / INVALIDATED
```

则：

```text
不得生成新的权威 RiskDecision
```

可以：

- 展示阶段性结果；
- 展示旧 RiskDecision；
- 标记缺失/过期阶段；
- 允许用户手动 refresh。

这样避免“数据没采全却产出一个看似精确的 87 分”。

---

# 21. Q1 在 Freshness Gate 中的特殊处理

Q1 由多个子证据组成，不要求所有历史 CI 证据都有 TTL。

进入当前 Unified Risk 的 Q1 Current Assessment 至少必须满足：

```text
live digest 已知
当前 digest 对应的 vulnerability assessment 未过期
当前 Cosign/trust evaluation 有效
```

SBOM / provenance / CI result 可以作为历史上下文复用。

如果 live digest 无法确定：

```text
Q1 current assessment = UNKNOWN
→ 本次 FULL_ANALYSIS 不生成新的完整 Unified RiskDecision
```

用户仍可查看 Q2/Q3/Q4 阶段结果。

---

# 22. Context changed during AnalysisRun

因为 Context Collector 读取多个 Kubernetes 资源时可能发生并发变更，所以运行结束前执行一次轻量 `Basis Check`：

```text
1. Collect inputs + versions
2. Run analyzers
3. Re-check critical versions
```

若关键资源发生变化：

```text
AnalysisRun = INVALIDATED
```

比赛版策略：

```text
自动重试受影响 Stage 1 次
```

若仍在变化：

- 不生成新的 RiskDecision；
- UI 显示 `Context changing; retry later`；
- 不无限重试。

---

# 23. Dashboard Freshness Policy

比赛版不做全量实时 Watch Cache。

推荐简单策略：

```text
用户点击 Analyze
→ 总是发起 FULL_ANALYSIS

Dashboard overview
→ 周期轻量 refresh / manual refresh

HIGH/CRITICAL Incident
→ event-driven targeted refresh
```

默认展示策略：

```text
Live Context max age = 120s
Dashboard lightweight refresh interval = 60s
```

以上均为比赛版配置默认值，可调整，不写死。

> 120s 不是安全真理，只是比赛原型的“当前视图”策略；真正可靠性仍由 resourceVersion/generation 变化检测保证。

---

# 24. SecuritySnapshot 创建时机

比赛版只在有意义的边界创建 Snapshot，避免事件洪水。

固定触发：

```text
1. FULL_ANALYSIS 成功并生成 RiskDecision
2. R2 写动作执行前（Pre-action Snapshot）
3. 写动作完成验证后（Post-action Snapshot）
4. HIGH/CRITICAL Incident 完成 Context Refresh 并生成新 RiskDecision
```

不因每个 Falco/Tetragon Event 创建 Snapshot。

Snapshot 用途：

```text
Before / After
Why now?
风险变化解释
Response verification
比赛 Demo
```

---

# 25. Snapshot 的 Current 与 Historical 语义

历史 Snapshot 不标记为 STALE。

因为它表达的是：

> 某个过去时刻的真实安全视图。

正确表达：

```text
current_snapshot_ref
historical snapshot list
```

Freshness 只用于判断：

> 某份分析能否继续代表“现在”。

不能把历史记录本身叫“过期数据”。

---

# 26. Write Plane：执行前 Freshness / TOCTOU 防护

Human Approval 发生在 Preview 之后，但集群可能在批准和执行之间发生变化。

因此每个可写 `ResponseAction` 必须带：

```text
precondition_basis
```

至少包括：

```text
target UID
target generation/resourceVersion
关键 Policy resourceVersion（如动作依赖）
preview created_at
```

执行路径：

```text
Preview
  ↓
Approval
  ↓
Executor re-fetch current object
  ↓
Compare precondition_basis
  ├── match → execute
  └── changed → abort, require new preview
```

若 precondition 变化：

```text
Action 不产生写入副作用
ActionState = FAILED
reason = PRECONDITION_CHANGED
```

然后重新生成 Preview。

这用于防止：

> 用户批准的是旧对象，但 Executor 对已经变化的新对象盲目执行旧 Patch。

---

# 27. Write Plane：执行后验证

`SUCCEEDED` 只表示 Executor 返回成功。

之后必须：

```text
Targeted Re-collect
  ↓
Targeted Re-analysis
  ↓
Verification Evidence
  ↓
Action VERIFIED / 保持 SUCCEEDED 并提示 verification failed
```

例如 Quarantine：

```text
add quarantine label
→ SUCCEEDED
→ Active Probe
→ Hubble DROPPED
→ VERIFIED
```

如果 API 写成功但 Hubble 仍 FORWARDED：

```text
Action 不得进入 VERIFIED
```

必要时建议 Rollback。

---

# 28. Remediation 后的数据刷新

不同动作只刷新受影响 Stage：

```text
Manifest Patch
→ Q2 refresh
→ 可能触发 Q3/Q1 mapping refresh（若 image/labels/SA changed）

RBAC candidate applied by engineer
→ Q3 Identity refresh

NetworkPolicy change
→ Q3 Network refresh

Quarantine
→ Q3 Network + Q4 Response verification refresh
```

随后：

```text
Risk Engine recompute
→ Post-action SecuritySnapshot
```

不要求每个动作无脑重跑全部工具。

---

# 29. Workload Rollout / 多副本特殊情况

一个 Workload 可能：

```text
Deployment/payment-api
├── Pod A → image digest old
├── Pod B → image digest new
└── Pod C → image digest new
```

因此 WorkloadContext 必须维护：

```text
ActiveImageDigestSet
```

Q1：

- 对所有 active digest 建立当前评估；
- 不允许 rollout 中只看 template 的新镜像而忽略仍在运行的旧镜像。

Q4：

- Incident 保留具体 Pod UID / Container ID；
- 同时归属逻辑 WorkloadRef。

Q5：

- Workload Profile 显示某一 replica/pod 触发 Incident；
- 不把一个 Pod Incident 虚构成“所有 replica 都被攻陷”。

---

# 30. Workload 被删除/重建

若：

```text
cluster + namespace + kind + name 相同
但 UID 改变
```

表示 Kubernetes 对象已经重建。

规则：

- 逻辑 `WorkloadRef` 可保持相同；
- 旧 Live Analysis 全部失效；
- 新 AnalysisRun 必须重新收集 Q1-Q3；
- 旧 Evidence / Snapshot 保留为 Historical；
- Runtime Evidence 根据发生时 Pod UID 归入对应历史上下文。

---

# 31. Agent 使用数据的 Freshness 约束

Agent 只能使用：

```text
latest valid RiskDecision
+ 对应 SecuritySnapshot
+ Fresh Evidence
+ Historical Evidence（必须明确过去时态）
```

Agent Tool 返回值必须包含：

```text
freshness
collected_at / captured_at
source_health
```

如果数据 STALE：

Agent 必须表达：

> 当前结论基于较早上下文，需要重新刷新后才能判断当前状态。

禁止：

```text
把 Historical Snapshot 当成当前状态
把 stale RBAC 当成当前权限
把 sensor unavailable 解释成 runtime clean
```

Agent 不决定 Freshness。

---

# 32. Analysis Fingerprint

为了避免重复 Agent 调用，fingerprint 至少包含：

```text
workload logical key
risk_decision_id
active incident IDs
key driver IDs
relevant evidence IDs
current snapshot ID
```

只有以下发生显著变化才自动重新分析：

```text
Unified Risk 变化
Key Driver 变化
HIGH/CRITICAL Incident 新增/状态变化
Context Amplification 新触发
Response 状态发生关键变化
```

重复 Runtime Event 但 Incident/Risk 不变，不重复消耗 LLM token。

---

# 33. Context Sanitizer 时序位置

外部 LLM Provider 属于 Untrusted AI Zone，因此 Context Sanitizer 必须位于：

```text
Evidence Store / Risk Profile
  ↓
Context Selector
  ↓
Sensitive Data Redaction
  ↓
Freshness Annotation
  ↓
Structured Security Context Package
  ↓
LLM Provider
```

禁止把：

```text
Secret value
ServiceAccount token
API key
Password
Private key
```

传给模型。

Freshness 信息不能被 Redaction 丢掉。

---

# 34. Full Analysis 数据流

```text
User selects Workload
  ↓
Cluster Connector
  ↓
Workload Resolver
  ↓
Create AnalysisRun(FULL_ANALYSIS)
  ↓
Context Collector + Analysis Basis
  ↓
┌─────────────────────────────────────┐
│ Q1 Image / Supply Chain             │
│ Q2 Manifest / Admission             │
│ Q3 Identity / Network / CIS Context │
│ Q4 Current Incident State           │
└─────────────────────────────────────┘
  ↓
Freshness Gate
  ↓
Basis Re-check
  ↓
Q5 Risk Engine
  ↓
RiskDecision
  ↓
SecuritySnapshot
  ↓
WorkloadSecurityProfile
  ↓
Agent Context（optional）
```

---

# 35. High-risk Runtime Incident 数据流

```text
Falco / Tetragon
  ↓
Runtime Adapter
  ↓
Evidence
  ↓
Workload Resolver
  ↓
Incident Correlator
  ↓
HIGH/CRITICAL RuntimeIncident
  ↓
INCIDENT_CONTEXT_REFRESH
  ↓
Refresh relevant Q2/Q3 + Q1 current assessment if needed
  ↓
Freshness Gate
  ↓
Risk Engine
  ↓
RiskDecision
  ↓
Snapshot
  ↓
Security Agent analysis
  ↓
Response Plan
```

---

# 36. Pre-deployment 数据流

```text
Image + Manifest
  ↓
Q1 current artifact assessment
  ↓
Q2 KubeGuard / Policy simulation
  ↓
CI Gate / Admission-style ControlDecision
  ↓
Pre-deployment report
```

Pre-deployment 不伪造 Live Q3/Q4：

```text
No cluster runtime context
→ 不生成 Live Unified Workload RiskDecision
```

可以生成：

```text
Pre-deployment stage report
Supply Chain Risk
Deployment Risk
Gate Decision
```

---

# 37. Dataflow 与 Risk Engine 的硬边界

Risk Engine 禁止直接：

```text
读取 raw Falco JSON
读取 raw Tetragon JSON
读取 kubeconfig
执行 kubectl
重新解析 NetworkPolicy
重新扫描 Trivy
```

它只消费：

```text
Canonical Domain Objects
+ Freshness Gate 通过的 Stage Results
```

这样保持 Q1-Q4 与 Q5 单一职责。

---

# 38. Dataflow 与 Graph Repository 的关系

```text
Kubernetes Resources / Analyzer Result
  ↓
Normalized Domain Model
  ↓
Graph Builder
  ↓
GraphRepository
```

Graph 只存当前分析所需的关系投影。

当依赖资源 STALE/INVALIDATED：

```text
相关 Graph projection 也必须重新构建或标记不可用于当前 RiskDecision
```

比赛版 InMemoryGraphRepository 可以每次 Q3 Full/Targeted Analysis 重新构建当前 Workload Security Neighborhood，优先简单可靠。

---

# 39. 比赛版默认 Freshness Policy 汇总

| 数据 | 当前性判断 | 比赛默认 |
|---|---|---|
| Workload Spec | UID/generation/resourceVersion | Analyze 时重新读取；Dashboard 120s current window |
| RBAC | SA/Role/Binding resourceVersion | 相关资源变更立即失效；Analyze/Incident refresh 重算 |
| Network | NP/Service/EndpointSlice/labels resourceVersion | 相关资源变更立即失效；Analyze/Incident refresh 重算 |
| Live Image Identity | digest | digest 变化立即失效 |
| Trivy vulnerability result | digest + scan age/DB version | 24h max age |
| Cosign verification | digest + trust policy | FULL_ANALYSIS 重验 |
| SBOM/provenance | digest | digest 不变可复用 |
| CI Gate result | historical fact | 保留，不替代当前评估 |
| CIS/kube-bench | scan age | 24h max age |
| Runtime Evidence | immutable observation | 不以 TTL 过期 |
| Runtime Incident | IncidentState | 由 Incident 生命周期表示 |
| SecuritySnapshot | historical record | 不标记 STALE；是否“current”由 profile 指针决定 |

所有时间默认值均应配置化。

---

# 40. 错误与降级原则

## Kubernetes API 不可用

```text
Live refresh = FAILED
不得产生新的 authoritative RiskDecision
保留最后有效 Snapshot
```

## Q1 Scanner 不可用

如果没有满足 Freshness Gate 的现有 Q1 current assessment：

```text
FULL_ANALYSIS = PARTIAL
不生成新的完整 Unified RiskDecision
```

## Falco/Tetragon 不可用

```text
Runtime visibility = DEGRADED / UNAVAILABLE
不得把 No Alert 解释成 LOW runtime threat
```

## LLM 不可用

```text
不影响 AnalysisRun / RiskDecision / Response Workflow
仅 AI explanation unavailable
```

---

# 41. 不进入本次比赛核心的内容

本文明确不引入：

```text
Kafka / Pulsar
Flink / Esper CEP
全量 Kubernetes informer cache 平台
跨集群一致性协议
分布式事务
事件湖
完整时序数据库
复杂 CDC
长期流量基线学习
```

比赛版目标：

> **能解释、能验证、能复现的数据流，而不是企业级数据基础设施。**

---

# 42. 编码前数据流验收清单

任何模块开始实现前必须回答：

1. 输入来自哪个 Canonical Object / External Adapter？
2. 输出由谁持有真值？
3. 该结果依赖哪些 Kubernetes resource version / digest？
4. 什么时候进入 STALE？
5. STALE 时谁负责刷新？
6. 数据源不可用时是否会错误产生“安全”结论？
7. Runtime Event 是否能稳定解析到 WorkloadRef？
8. 无法解析的 Runtime Event 是否会被错误丢弃？
9. RiskDecision 是否只在 Freshness Gate 通过后生成？
10. ResponseAction 执行前是否检查 precondition_basis？
11. SUCCEEDED 后是否存在独立 verification？
12. Snapshot 是否只在有意义的边界创建？
13. Agent 是否收到 freshness/source_health 元数据？
14. Secret/Token 是否在进入 LLM 前完成 Redaction？
15. Graph 是否在依赖上下文变化后被重建/失效？

任一答案不清楚，不进入大规模实现。

---

# 43. 本阶段冻结结论

KubeGuard Fusion 的跨模块数据流正式采用：

```text
Stable Identity
+ Versioned Analysis Basis
+ Freshness Gate
+ Event-driven Targeted Refresh
+ Verified Snapshot
```

核心原则：

> **历史 Evidence 可以长期保留，但“当前风险判断”必须建立在当前、可验证、版本兼容的上下文上。**

> **Q4 可以先告诉用户“发生了什么”，Q5 必须在上下文重新有效后才能告诉用户“现在整体风险意味着什么”。**

这使 Continuous Runtime 与 Snapshot-style Posture Analysis 能够在不引入复杂流处理平台的情况下保持语义一致。
