# KubeGuard Fusion — 01 Domain Model & Schema 规范

> 文档版本：v0.1  
> 文档状态：**编码前冻结候选版**  
> 适用基线：`KubeGuard Fusion 项目架构需求规划 v0.1`  
> 目标：统一 Q1-Q5、Platform Foundation、Risk Engine、Security Agent 与 Response Workflow 之间的数据对象、命名、引用和版本规则。  
> 说明：本文只冻结**领域对象和数据契约**；Freshness、事件时序、持久化表结构、消息总线/HTTP 传输方式另文设计。

---

# 0. 设计目标

本规范解决以下问题：

1. 不允许 Q1-Q5 各自定义一套无法互通的 `Result`；
2. 同一个 Workload、Finding、Evidence、Incident、Path、Action 必须可被稳定引用；
3. 多工具发现同一个风险时能够去重，而不是重复计分；
4. `Potential / Observed / Confirmed`、`ACTIVE / PREVENTED / REMEDIATED` 等语义必须由结构化字段表达，而不是藏在自然语言里；
5. Q5 Risk Engine 与 Agent 只能消费平台统一模型，不直接依赖 Trivy/Falco/Tetragon/KubeGuard 原始结构；
6. LLM 可替换，Domain Model 不依赖任何模型厂商。

---

# 1. 总体原则

## 1.1 Canonical Model 与 Adapter Model 分离

外部工具原始结果：

```text
Trivy JSON
KubeGuard JSON
Kyverno Admission
PSA Admission
kube-bench
Hubble Flow
Audit Event
Falco Alert
Tetragon Event
```

必须先进入 Adapter / Normalizer，再转换为平台统一对象：

```text
External Result
    ↓
Adapter / Normalizer
    ↓
Evidence / Finding / ControlDecision / RuntimeIncident / AttackPath
    ↓
Q5 Context Correlator / Risk Engine / Agent
```

禁止 Q5 直接解析各工具原始 JSON。

## 1.2 单一真值来源

- 外部安全工具负责产生原始事实；
- 平台统一对象负责跨模块表达；
- `RiskDecision` 是 Unified Risk 的唯一真值对象；
- `RuntimeIncident` 只拥有 Runtime Threat Severity，不拥有 Unified Risk；
- `AttackPath` 不拥有运行时“已攻陷”真值；
- `ResponseAction` 不允许 LLM 自行伪造执行结果。

## 1.3 JSON 合同优先

Go 内部可使用 `CamelCase` 字段，但对外/持久化 JSON 统一使用 `snake_case`；枚举值统一使用 `UPPER_SNAKE_CASE`。

示例：

```json
{
  "schema_version": "1.0",
  "finding_id": "fnd_01J...",
  "risk_level": "HIGH"
}
```

---

# 2. ID、版本与时间规范

## 2.1 ID 前缀

| 对象 | 前缀 |
|---|---|
| Workload logical key | `wl_`（内部可派生，不要求暴露给用户） |
| Evidence | `evd_` |
| Finding | `fnd_` |
| ControlDecision | `ctl_` |
| AttackPath | `path_` |
| RuntimeIncident | `inc_` |
| RiskDecision | `risk_` |
| ResponseAction | `act_` |
| SecuritySnapshot | `snap_` |
| AnalysisRun | `run_` |

建议实现使用 ULID / UUIDv7 等低碰撞、可排序 ID；具体库不在本文冻结。

## 2.2 稳定规则 ID 与实例 ID 分离

必须区分：

```text
rule_id     = 规则定义本身
finding_id  = 某次具体发现实例
```

例如：

```text
rule_id:    KG.WORKLOAD.PRIVILEGED
finding_id: fnd_01J...
```

外部引擎若有自身规则 ID，保留为 `source_rule_id`；平台增加 `canonical_key` 作为跨工具语义去重键。

## 2.3 Schema Version

所有跨模块核心对象必须包含 `schema_version`。初始统一为：

```text
1.0
```

兼容原则：

- 增加 optional 字段：Minor 变化；
- 删除/改名/语义变化：Major 变化；
- Adapter 必须显式声明自己输出的 schema version；
- 不允许“字段同名但含义偷偷改变”。

## 2.4 Producer Metadata

所有由分析器生成的核心对象建议包含：

```text
producer
producer_version
analysis_run_id
created_at
```

外部观测型对象还应保留：

```text
observed_at / collected_at
```

时间统一 RFC3339，内部建议 UTC。

> `Freshness / stale` 的计算规则放入 `03-cross-module-dataflow-and-freshness.md`，本文只保留必要字段。

---

# 3. 通用基础类型

## 3.1 ObjectRef

所有跨对象引用统一使用 typed reference，禁止只存裸字符串。

```json
{
  "type": "FINDING",
  "id": "fnd_01J..."
}
```

`type` 初始可取：

```text
WORKLOAD
IMAGE
K8S_RESOURCE
FINDING
EVIDENCE
CONTROL_DECISION
ATTACK_PATH
RUNTIME_INCIDENT
RISK_DECISION
RESPONSE_ACTION
SECURITY_SNAPSHOT
```

## 3.2 WorkloadRef

`WorkloadRef` 是平台最重要的逻辑定位对象。

| 字段 | 必填 | 含义 |
|---|---:|---|
| `cluster` | 是 | 平台配置的逻辑集群标识 |
| `namespace` | 是 | Kubernetes Namespace |
| `kind` | 是 | Deployment / StatefulSet / DaemonSet 等 |
| `name` | 是 | Workload 名称 |
| `uid` | 否 | 当前 Live Kubernetes 对象 UID，用于证明当前实例 |
| `api_version` | 否 | Kubernetes API version |
| `labels` | 否 | 只保留分析需要的标签快照 |

逻辑稳定键：

```text
cluster + namespace + kind + name
```

`uid` 不是长期逻辑主键。Workload 被删除重建后 UID 可变化，但逻辑对象仍可被识别为同一业务位置。

## 3.3 K8sResourceRef

用于引用非 Workload Kubernetes 资源：Pod、Service、EndpointSlice、ServiceAccount、Role、ClusterRole、RoleBinding、ClusterRoleBinding、NetworkPolicy、Namespace、Node、Secret（禁止保存 Secret value）。

字段：

```text
cluster
namespace?        # cluster-scoped 资源可为空
api_version
kind
name
uid?
```

## 3.4 ImageRef

镜像必须优先使用 digest 作为稳定身份。

字段：

```text
registry
repository
tag?
digest?
platform?
```

规则：

- Live Cluster 若能取得 `imageID/digest`，优先以 digest 关联 Q1 Supply Chain Evidence；
- tag 只能作为可读标签，不能当稳定供应链身份；
- 若只有 tag，没有 digest，必须保留“身份不稳定”事实供 Q1 判断。

---

# 4. Evidence

## 4.1 定位

> `Evidence` = 可以被回溯、验证或引用的事实依据。

Finding、AttackPath、RuntimeIncident、RiskDecision、ResponseAction 都应最终能追溯到 Evidence。Evidence 本身**不等于风险结论**。

## 4.2 核心字段

| 字段 | 必填 | 说明 |
|---|---:|---|
| `schema_version` | 是 | 数据契约版本 |
| `evidence_id` | 是 | 平台唯一 ID |
| `source` | 是 | TRIVY / KUBEGUARD / KYVERNO / PSA / KUBE_BENCH / K8S_API / RBAC_ANALYZER / HUBBLE / AUDIT / FALCO / TETRAGON / ACTIVE_PROBE 等 |
| `evidence_type` | 是 | 证据类型 |
| `subject_ref` | 是 | 证据指向的对象 |
| `assertion_level` | 是 | DERIVED / OBSERVED / CORROBORATED / CONFIRMED 等 |
| `summary` | 是 | 可展示的结构化摘要 |
| `raw_ref` | 否 | 原始证据在 Evidence Store 中的位置引用 |
| `sensitive` | 是 | 是否含敏感信息 |
| `redacted` | 是 | 是否已脱敏 |
| `observed_at` | 否 | 事实发生时间 |
| `collected_at` | 是 | 平台采集时间 |
| `producer` | 是 | 产生该 Evidence 的 Adapter/Analyzer |
| `producer_version` | 是 | 版本 |
| `analysis_run_id` | 否 | 所属分析运行 |

`evidence_type` 初始包括：

```text
SCAN_RESULT
CONFIG_FRAGMENT
ADMISSION_DECISION
SIGNATURE_VERIFICATION
SBOM_ATTESTATION
CI_GATE_RESULT
API_OBSERVATION
NETWORK_FLOW
ACTIVE_PROBE_RESULT
RUNTIME_EVENT
COMMAND_RESULT
CLUSTER_BASELINE_RESULT
```

## 4.3 敏感信息规则

Evidence Store 可以保存必要原始证据，但 Secret value、ServiceAccount token、API Key、Password、私钥、敏感业务数据不得直接进入 LLM Context Package。

Evidence 提供：

```text
summary
raw_ref
sensitive
redacted
```

LLM 默认只能看到脱敏摘要和 Evidence ID。

---

# 5. Finding

## 5.1 定位

> `Finding` = 某个 Analyzer / Rule 对一个安全条件做出的结构化安全结论。

Finding 不是原始日志，也不是最终 Unified Risk。

## 5.2 核心字段

| 字段 | 必填 | 说明 |
|---|---:|---|
| `schema_version` | 是 | Schema 版本 |
| `finding_id` | 是 | 实例 ID |
| `stage` | 是 | Q1 / Q2 / Q3 / Q4 |
| `scope` | 是 | ARTIFACT / WORKLOAD / NAMESPACE / CLUSTER / RUNTIME |
| `subject_ref` | 是 | 被判定对象 |
| `rule_id` | 是 | 平台稳定规则 ID |
| `source_rule_id` | 否 | 外部工具规则 ID |
| `canonical_key` | 是 | 跨工具语义去重键 |
| `category` | 是 | 风险类别 |
| `title` | 是 | 短标题 |
| `description` | 是 | 结构化描述 |
| `severity` | 是 | LOW / MEDIUM / HIGH / CRITICAL |
| `effect_state` | 是 | ACTIVE / PREVENTED / BLOCKED / REMEDIATED |
| `assertion_level` | 是 | DERIVED / OBSERVED / CORROBORATED / CONFIRMED 等 |
| `confidence` | 是 | LOW / MEDIUM / HIGH |
| `evidence_refs` | 是 | 一个或多个 EvidenceRef |
| `control_decision_refs` | 否 | 与该风险有关的控制结果 |
| `fixable` | 是 | 是否存在确定性修复能力 |
| `remediation_action_refs` | 否 | 候选/已执行 ResponseAction |
| `first_seen_at` | 否 | 首次发现 |
| `last_seen_at` | 否 | 最近一次发现 |
| `producer` | 是 | 产生者 |
| `producer_version` | 是 | 版本 |
| `analysis_run_id` | 否 | 分析运行 |

## 5.3 canonical_key

`canonical_key` 用于防止同一安全本质被不同工具重复计分。

例如同一 `privileged=true`：

```text
KubeGuard Finding
PSA Admission Result
Kyverno Policy Result
```

共同语义键可以是：

```text
Q2.WORKLOAD.PRIVILEGED_CONTAINER
```

注意：

- `canonical_key` 表示“安全本质”；
- `rule_id` 表示“规则定义”；
- `finding_id` 表示“具体发现实例”；
- 多来源命中同一 canonical_key，优先合并 Evidence / 提高 Confidence，而不是产生多份风险分。

---

# 6. ControlDecision

> 这是本规范新增的必要支撑对象，用来避免把“风险本身”和“控制机制是否阻断”混为一谈。

典型来源：CI Gate、Kyverno、PSA、NetworkPolicy evaluation、Cilium enforcement validation、RBAC authorization、Security Policy Gateway。

核心字段：

```text
schema_version
control_decision_id
control_type
subject_ref
action
outcome              # ALLOW / DENY / WARN / AUDIT / ERROR / UNKNOWN
effect_state?        # PREVENTED / BLOCKED 等上下文结果
policy_ref?
reason
evidence_refs[]
observed_at?
producer
producer_version
analysis_run_id?
```

关键规则：

- `Finding` 可以仍然是 ACTIVE，而某次部署尝试被 `ControlDecision(DENY)` PREVENTED；
- `NetworkPolicy` 对某条关系 BLOCKED，不代表源 Workload 的其他 Finding 被“修复”；
- Risk Engine 计算**当前残余风险**时，应结合 Finding + ControlDecision，而不是简单看 Finding 数量。

---

# 7. AttackPath

## 7.1 定位

> `AttackPath` 表达确定性图分析得到的 Exposure Path，或在有额外证据时升级为 Verified Attack Path。

禁止仅因为“网络可达”就宣称目标被攻陷。

## 7.2 核心字段

```text
schema_version
attack_path_id
path_kind              # EXPOSURE_PATH / VERIFIED_ATTACK_PATH
start_ref
target_ref
nodes[]
edges[]
reachability_state     # ALLOWED / BLOCKED / PARTIALLY_BLOCKED / UNKNOWN
assertion_level
confidence
blocking_control_refs[]
evidence_refs[]
residual_risk          # 当前是否仍存在未被控制的有效路径
created_at
producer
producer_version
analysis_run_id
```

### PathNode

```text
node_id
object_ref
role?                  # START / INTERMEDIATE / TARGET
```

### PathEdge

```text
edge_id
from_ref
to_ref
relation_type
relation_state         # ALLOWED / BLOCKED / UNKNOWN
assertion_level
evidence_refs[]
control_decision_refs[]
```

典型 `relation_type`：

```text
USES_SERVICE_ACCOUNT
CAN_API
CAN_REACH
RESOLVES_TO
OBSERVED_FLOW
SUPPORTED_BY
BLOCKED_BY
```

## 7.3 EXPOSURE 与 VERIFIED

```text
EXPOSURE_PATH
= 确定性权限/网络关系推导出的潜在暴露链
```

```text
VERIFIED_ATTACK_PATH
= 至少一个关键状态迁移具有实验验证或运行时证据，且满足状态规范中的升级条件
```

`EXPOSURE_PATH` 不得被 UI/Agent 表述成“攻击已成功”。

---

# 8. RuntimeIncident

## 8.1 定位

> `RuntimeIncident` = Q4 对同一 Workload 相关 Runtime Records 进行去重、关联、分类后形成的高层安全事件。

它不是原始 Falco Alert 的别名。

## 8.2 核心字段

```text
schema_version
incident_id
workload_ref
incident_type
title
runtime_threat_severity
incident_state
confidence
start_at
end_at?
behavior_categories[]
evidence_refs[]
correlation_reasons[]
mitre_tactics[]?
response_action_refs[]
created_at
updated_at
producer
producer_version
analysis_run_id?
```

`behavior_categories` 初始统一：

```text
PROCESS_EXECUTION
SHELL_EXECUTION
CREDENTIAL_ACCESS
SENSITIVE_FILE_ACCESS
TOOL_EXECUTION
NETWORK_CONNECTION
PRIVILEGE_ACTIVITY
```

`correlation_reasons` 必须是可解释结构，例如：

```json
[
  {"type": "SAME_POD_UID", "detail": "..."},
  {"type": "TIME_PROXIMITY", "detail": "63s"},
  {"type": "MULTI_SOURCE_CORROBORATION", "detail": "Falco + Tetragon"}
]
```

---

# 9. RiskDecision

## 9.1 定位

> `RiskDecision` = Q5 Deterministic Unified Risk Engine 的唯一权威输出。

禁止由 Agent 生成或修改。

## 9.2 核心字段

```text
schema_version
risk_decision_id
workload_ref
snapshot_ref?
stage_risks[]
posture_risk
runtime_threat
unified_risk_level
priority_score
confidence
key_driver_refs[]
amplification_results[]
excluded_from_current_risk_refs[]
decision_state
engine_version
policy_version
calibration_version
created_at
analysis_run_id
```

### StageRisk

```text
stage                 # Q1 / Q2 / Q3 / Q4
risk_level
top_driver_refs[]
active_finding_count
blocked_or_prevented_count
confidence
```

### AmplificationResult

```text
rule_id
input_refs[]
from_level
to_level
reason
```

示例：

```text
rule_id: RISK.AMP.RUNTIME_CREDENTIAL_PLUS_SENSITIVE_RBAC
```

## 9.3 excluded_from_current_risk_refs

用于解释：

> “为什么这个严重 Finding 没有继续抬高当前 Live Workload 风险？”

典型原因：

```text
PREVENTED
BLOCKED
REMEDIATED
DUPLICATE_SEMANTIC_RISK
STALE_CONTEXT       # 具体 Freshness 规则另文定义
```

RiskDecision 必须能解释“计入了什么”和“为什么没计入什么”。

---

# 10. ResponseAction

## 10.1 定位

> `ResponseAction` = 平台可追踪、可授权、可审计的整改/响应动作。

LLM 只能提出/请求 Action；Action Risk Class、放行和执行结果由 Trusted Platform 决定。

## 10.2 核心字段

```text
schema_version
action_id
action_type
target_ref
source_refs[]                # Finding / Incident / RiskDecision 等
risk_class                   # R0 / R1 / R2 / R3
action_state
semantic_impact
requested_by                 # USER / AGENT / SYSTEM
authorization_mode           # NONE / DELEGATED / EXPLICIT / ENGINEER_ONLY
authorization_ref?
scope
expires_at?
preview
executor
rollback_plan?
verification_plan?
result?
verification_evidence_refs[]
audit_ref?
created_at
updated_at
```

## 10.3 action_type 初始集合

比赛版建议先控制在：

```text
GENERATE_REPORT
ADD_REVIEW_LABEL
GENERATE_MANIFEST_PATCH
APPLY_MANIFEST_PATCH
GENERATE_RBAC_CANDIDATE
GENERATE_NETWORKPOLICY_CANDIDATE
QUARANTINE_WORKLOAD
ROLLBACK_QUARANTINE
```

注意：

- `GENERATE_*` 多为 R0/R1；
- `APPLY_MANIFEST_PATCH` 具体风险由语义判断，不因“patch”自动视为低风险；
- `QUARANTINE_WORKLOAD` 至少 R2；
- delete workload / critical RBAC revoke 等 R3 动作即使未来建模，也只能 `ENGINEER_ONLY`，Agent hard deny。

---

# 11. SecuritySnapshot

> `SecuritySnapshot` 用于 Before/After、Why-now 和有限历史对比，不是完整时序数据库。

字段：

```text
schema_version
snapshot_id
workload_ref
captured_at
workload_generation?
workload_uid?
stage_result_refs[]
active_incident_refs[]
risk_decision_ref
response_action_refs[]
evidence_summary
analysis_run_id
```

Snapshot 保存“引用和摘要”，不复制所有原始证据。

---

# 12. WorkloadSecurityProfile

> `WorkloadSecurityProfile` 是 Q5 面向 UI / Agent 的**派生 Read Model**，不是新的真值数据库。

字段建议：

```text
workload_ref
current_snapshot_ref
unified_risk_level
priority_score
confidence
decision_state
stage_risks[]
top_risk_driver_refs[]
attack_path_refs[]
active_incident_refs[]
response_action_refs[]
cluster_context_summary
last_updated_at
```

**可空风险字段（TASK-M1-004 补充）**：

当 Q5 尚未生成权威 `RiskDecision` 时，`unified_risk_level`、`priority_score`、
`confidence`、`decision_state` **允许 absent / null**（序列化时既不出现，也不写成空串）。

语义：

```text
absent / null
=
尚未产生权威风险结论
```

它**绝不等价于**：

```text
LOW
NORMAL
SAFE
UNKNOWN enum
空字符串 pseudo-enum
```

即：不存在风险字段值只能被表述为“尚无结论”，不得被渲染、聚合或解释为“安全”。
`RiskLevel` / `Confidence` / `DecisionState` 的 canonical enum 取值集合**不做任何修改**。

它只聚合 Finding、AttackPath、RuntimeIncident、RiskDecision、ResponseAction，不重新计算风险。

---

# 13. 核心对象引用关系

```text
WorkloadRef
   │
   ├───────────────┐
   ▼               ▼
Finding         AttackPath
   │               │
   │               └─────────────┐
   ▼                             ▼
Evidence                    ControlDecision
   │                             │
   └──────────────┬──────────────┘
                  ▼
           RuntimeIncident
                  │
                  ▼
             RiskDecision
                  │
        ┌─────────┴─────────┐
        ▼                   ▼
 ResponseAction       SecuritySnapshot
        │                   │
        └─────────┬─────────┘
                  ▼
       WorkloadSecurityProfile
```

更准确的依赖原则：

```text
Evidence                → 不依赖 RiskDecision
Finding                 → 引用 Evidence / ControlDecision
AttackPath              → 引用 Evidence / ControlDecision
RuntimeIncident         → 引用 Evidence
RiskDecision            → 引用 Finding / AttackPath / Incident / ControlDecision
ResponseAction          → 引用 Finding / Incident / RiskDecision
SecuritySnapshot        → 引用某时刻上述结果
WorkloadSecurityProfile → 只做聚合视图
```

禁止反向污染：

```text
Evidence 不知道 Unified Risk
Finding 不知道 Agent 输出
Analyzer 不读取 Agent 自然语言作为事实
```

---

# 14. Producer / Consumer 矩阵

| 对象 | 主要 Producer | 主要 Consumer |
|---|---|---|
| WorkloadRef | Workload Resolver | 全模块 |
| Evidence | 各 Adapter / Analyzer | Finding / Path / Incident / Agent |
| Finding | Q1/Q2/Q3 Analyzer | Q5 Risk Engine / UI |
| ControlDecision | CI/Admission/Policy/Authorization Adapter | Q1-Q5 / Risk Engine |
| AttackPath | Q3 Attack Path Analyzer | Q5 / Agent |
| RuntimeIncident | Q4 Incident Correlator | Q5 / Agent / Response |
| RiskDecision | Q5 Risk Engine | UI / Agent / Decision Engine |
| ResponseAction | Response Planner / User / Agent proposal | Policy Gateway / Executor / UI |
| SecuritySnapshot | Snapshot Service | Diff / Agent Why-now |
| WorkloadSecurityProfile | Q5 Read Model Builder | Dashboard / Agent |

---

# 15. 去重与语义合并规则

## 15.1 同一事实，多源证据

```text
Falco DETECTED shell
Tetragon OBSERVED /bin/bash
```

应形成：

```text
一个行为 / 一个 Incident 语义
+ 两份 Evidence
+ Confidence 上升
```

不能形成两个独立风险分。

## 15.2 同一风险，多控制结果

```text
KubeGuard: privileged=true
PSA: DENY
Kyverno: DENY
```

应形成：

```text
Finding: Q2.WORKLOAD.PRIVILEGED_CONTAINER
Evidence: KubeGuard
ControlDecision: PSA DENY
ControlDecision: Kyverno DENY
```

Risk Engine 再根据“候选配置是否进入 Live Workload”判断当前残余风险。

## 15.3 Hubble 与 Tetragon 网络证据

```text
Hubble:
Workload A → Service B FORWARDED

Tetragon:
curl process → Service B connect()
```

表示网络平面真实流量 + 进程来源证据，二者互补，不重复计分。

---

# 16. Schema Evolution 规则

1. Adapter 必须有版本；
2. Schema 必须有版本；
3. 外部工具升级不能直接改变平台核心对象语义；
4. 新增工具时优先映射到已有 `Evidence / Finding / ControlDecision`；
5. 只有已有模型无法表达新的安全语义时才扩展核心 Schema；
6. 不为单个工具增加工具专属字段到通用核心对象，工具特有信息放入受控 `attributes` 或 Evidence `raw_ref`；
7. `attributes` 不得承载 Risk Engine 必须依赖的关键字段——关键字段必须显式建模。

---

# 17. 本文明确不冻结的内容

以下内容交给后续专题文档：

- Freshness TTL；
- stale 判定；
- resourceVersion 比较逻辑；
- Runtime ingestion transport；
- HTTP/gRPC/CLI 接口；
- SQLite 表结构；
- Risk Score 具体阈值；
- Amplification 权重/规则最终列表；
- Golden Scenario；
- 具体 Kubernetes 实验集群拓扑；
- Agent Prompt 模板。

---

# 18. 编码前验收清单

开始大规模编码前，任何新模块都必须回答：

1. 输入/输出对应哪个 Canonical Object？
2. 产生的是 Evidence、Finding、ControlDecision，还是 Incident？
3. 是否已有 canonical_key，避免重复计分？
4. 是否能通过 ObjectRef 回溯到原始 Evidence？
5. 是否错误地把 Potential 描述成 Confirmed？
6. 是否错误地把控制结果和风险本体混成一个字段？
7. 是否让 Q4 产生了 Unified Risk？
8. 是否让 Q5 重算了 Q3/Q4 真值？
9. 是否让 Agent 产生或修改安全真值？
10. 是否把敏感原始值直接放进 Agent Context？

任一答案不清楚，应先补 Schema，再写实现。
