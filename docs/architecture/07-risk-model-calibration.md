# KubeGuard Fusion — 07 Risk Model Calibration（V1 比赛版基线）

> **状态：APPROVED / Project Owner 已批准，作为 Q5-001 比赛版 V1 实施基线。**
>
> 冻结版本：`engine_version=0.1.0`、`policy_version=risk-policy-v1`、`calibration_version=heuristic-v1.0.0`。
>
> 定位：竞赛原型的**确定性启发式风险优先级模型**，未经企业样本、误报率或实际业务影响数据校准；数字是设计选择，不是实证统计。
> 上游约束：`01-domain-model-and-schema.md`、`02-security-state-semantics.md`、`03-cross-module-dataflow-and-freshness.md`。如与冻结规范冲突，须先由 Owner 仲裁修订，不得自行改变已有 Domain/枚举。

## 1. 风险决策权威性与覆盖门禁（最高优先级）

1. **不得绕过冻结的 Freshness Gate。** `AnalysisRun` 为 `PARTIAL`、`FAILED`、`INVALIDATED`，不产生**新的权威 RiskDecision**，不生成新的正式 Unified Risk Level/PriorityScore；允许保留/展示上一份有效 RiskDecision（注明其历史快照状态），展示各 Stage 原结果与本次阻塞诊断。`SUCCEEDED` 亦非充分条件，仍必须校验每个 Gate。
2. Q1：Live Digest 集合已解析并完全覆盖；每个当前 digest 的漏洞评估仍有效（默认 max age 24h、DB 变更需重扫）；当前 Cosign/trust evaluation 有效。`NOT_CONFIGURED`、未知严重度、Trivy PARTIAL、未覆盖 digest 均按各自诊断影响当前评估完整性，绝不解释为 SAFE；若不能满足门禁，则不生成权威决定。Cosign 未配置不能等同于“镜像未签名”。
3. Q2：当前 UID、generation 和关联资源的 Basis 核验通过、`FRESH`，扫描覆盖符合当前配置的有效条件。
4. Q3：Identity 和 Network 两部分均 `FRESH` 且覆盖能够支撑所需结论；`AGGREGATED_CLUSTERROLE_UNSUPPORTED`、读取缺口、未知策略、受限分页等不得被抹去。仅缺乏风险不等于不存在权限或暴露。
5. Q4：在本次需求定义的时间窗内，当前 Incident/runtime 状态与来源健康/覆盖可以核实；仅导入一份人工 JSONL、不明采集范围、`authenticity_verified=false`、未归属的事件，不足以证明运行时无风险。未归属事件保留为 Cluster Unresolved Evidence，不能错误归属于 Workload。
6. 所有阶段必须对应同一 AnalysisRun 和同一逻辑 Workload UID；关键信息需复核 Basis、来源引用、时间约束；不能跨 Run 拼接或以过期资源补齐缺口。Cluster CIS 等仅在参与某条放大规则时校验其时效；它不是 Workload 主风险真值。
7. **降级读模型（非 RiskDecision）**：当 Gate 不满足时，可返回 `stage summaries + findings/incidents + blockers + refresh recommendations`，但 `risk_decision_id`、`unified_risk_level`、`priority_score`、`decision_state` 为空/不生成；UI 显示“统一风险暂不可判定”，不得显示计算得出的伪精确分数。已有权威 RiskDecision 如被展示，明确其生成时间与是否适用当前 Basis。

## 2. 当前残余风险与语义去重

- 只将当前、有效、与该 Workload/镜像 digest 正确绑定的 `ACTIVE` Finding、当前 `ALLOWED` 暴露关系以及开放且满足当前性要求的关联 RuntimeIncident 作为主驱动；`PREVENTED/BLOCKED/REMEDIATED` 保存为解释/防护效果证据，不计入当前残余风险分值。没有当前性证明的历史 Event 不作为当前 Incident 风险主驱动。
- 使用 `canonical_key + subject_ref + scope/time/context` 做语义去重；同一个 privileged 风险的 KubeGuard/PSA/Kyverno 信号不重复计；Falco + Tetragon 佐证同一个 shell 行为只计一个行为，Confidence 可上升。每个去重分组保留全部 Evidence refs 和原始 Finding refs。
- Severity（影响优先级）与 Confidence（证据可靠性）完全正交；`POTENTIAL/DERIVED/OBSERVED/CORROBORATED/CONFIRMED` 不能混同风险已实现的影响。`REACHABLE ≠ COMPROMISED`、`Token Access ≠ Secret Exfiltration`。

## 3. 基础分、阈值和 Stage 汇总（V1 实施值）

**输入严重度 → 基础优先分：** `LOW=20`、`MEDIUM=45`、`HIGH=70`、`CRITICAL=90`。经证明完整覆盖、没有当前有效驱动的 Stage，基分为 `0`；`0` 只代表当前扫描未检出有效主驱动，**不代表绝对安全**。未知/不完整覆盖 **不得**使用 `0` 冒充无风险。

**分数区间 → Unified Risk Level：** `0–29 LOW`、`30–59 MEDIUM`、`60–84 HIGH`、`85–100 CRITICAL`。

- Q1：对所有当前 Active Digests 的有效漏洞/可信性风险进行语义去重；取最高适用严重度作为 Q1 Stage 最大基分。不把未配置的 Cosign 直接转成“未签名 HIGH Finding”。
- Q2：当前 Live Deployment 的 ACTIVE Finding 取最高基分。已明确被拦截的候选 Manifest 风险不能错误计入运行状态。
- Q3：当前有效的 RBAC Capability、Network Exposure、确定性 AttackPath 风险按同一语义分组；取最高基分。`ALLOWED` 仅代表路径模型允许，不代表发生攻击。
- Q4：只使用可归属当前 Workload、在允许关联窗口内且状态被视为当前有效的 Incident；按其 **Q4 Runtime Threat Severity** 作为候选输入映射基础分，而非直接复用该严重度作为 Q5 最终结论；不得从原始 Falco Priority 直接推断入侵。无法验证来源/身份/事件时间的事件不参与该 Workload 当前分值。

`PostureBase = max(Q1Base,Q2Base,Q3Base)`；`RuntimeBase = Q4Base`；`UnifiedBase = max(PostureBase,RuntimeBase)`；`PriorityScore = min(100, UnifiedBase + AmplificationBonus)`。

只允许在第 1 节权威 Gate 全部通过时执行并持久化该计算。单个 HIGH Finding 不因低置信度乘系数降级；HIGH confidence 也不应凭空增加风险等级。

## 4. 跨阶段放大规则（V1 冻结最小规则集）

所有放大规则须：相同当前 Workload UID、依赖 Evidence/Findings 有效且 `FRESH`（对历史 Runtime Event 使用事件时间/归属/Incident 状态，不机械应用配置 TTL）、满足明确定义的跨阶段条件；同一 `rule_id` 每次 AnalysisRun 至多生效一次。无所需证据则不生效，并记录原因，不能从字段空值推断成立。

| Rule ID | 必要条件（均需严格证明） | Bonus | 关键边界 |
|---|---|---:|---|
| `RISK.AMP.01` | Q2 当前存在有效的特权/高危容器执行配置（如 privileged），且 Q3 当前存在明确 `ALLOWED` 的外部进入该 Workload 的相关入口路径 | +10 | Network Exposure ≠ exploited；仅凭 Service 存在不代表外网可达 |
| `RISK.AMP.02` | Q3 对 Workload SA 确认具备读取 Secret 的能力，且 Q4 有可归属同一 Workload、同一关联窗口内、独立证据证实的 SA Token Access 行为 Incident | +15 | 只说明能力与行为的关联，不认定 Secret 已被读取/外泄 |
| `RISK.AMP.03` | Q2 当前明确 `automountServiceAccountToken=true`（包括经精确推导的有效默认值），且 Q3 证明该 ServiceAccount 具有敏感权限（Secret 读取/工作负载变更/RBAC 管理等） | +10 | 一般 shell 告警不满足该规则；配置风险非已发生 Token 滥用 |

**放大上限：** 所有 Bonus 总和最多 `20` 分。多来源证实同一事实只提升证据置信度，不重复触发；完全相同的主驱动/关系不得多次放大。若 `AMP.02` 与 `AMP.03` 基于同一 Token Access + SA 权限链且无法区分独立的放大事实，优先保留 `AMP.02`、抑制 `AMP.03`，并记录排除原因。每条 `AmplificationResult` 须有 `rule_id,input_refs,from_level,to_level,reason`；如无等级变化，仍可记录 bonus/计算依据，但不能虚构变化。

## 5. Confidence 与 DecisionState（V1 确定性映射）

`Confidence` 不参与数值加减。核心驱动的置信度必须来自**实际源证据可信度和 assertion 级别**，而非按风险严重度推断。

- `LOW`：只存在 `POTENTIAL`，或者核心 Incident/证据来源不可验证（如 `MANUAL_IMPORT` 且未认证），或者身份不确定。身份无法关联时不能生成本 Workload 的主驱动。
- `MEDIUM`：经有效来源与 Basis 校验的确定性 `DERIVED` 风险，或单源可靠的 `OBSERVED` 行为；并不表示影响已确认。
- `HIGH`：多个独立来源一致 `CORROBORATED`，或有明确验证的 `CONFIRMED` 事实，且关键来源/身份/时间约束全部满足。对混合证据，以用于最终最高分的全部核心驱动中**最低的合理 Confidence**为统一 Confidence，并解释权衡，不通过数值平均。

**仅对通过所有 Gate 的权威 RiskDecision** 赋予 `DecisionState`：

1. `LOW` 且当前没有有效风险主驱动 → `NORMAL`；`LOW` 但有当前有效 LOW 主驱动 → `WATCH`。
2. `MEDIUM` → `WATCH`。
3. `HIGH/CRITICAL` → 默认 `INVESTIGATE`，除非满足下面更特定的条件。
4. 存在与主驱动直接对应、目标/作用范围明确、在当前 Basis 下可执行的确定性修复/响应建议 → `RESPONSE_RECOMMENDED`（只是推荐，不表示已授权或已执行）。如果没有可验证动作目标，保持 `INVESTIGATE`。
5. 仅在存在**当前关联的 HIGH/CRITICAL RuntimeIncident**，且有足够身份与事实佐证、满足明确的隔离建议条件时，允许 `CONTAINMENT_RECOMMENDED`；单条 Falco/Tetragon 来源不可信告警或 `POTENTIAL` 不满足。此状态只是优先考虑 containment，**绝不**自动授权 R2/R3 动作，所有执行继续由 Policy Gateway/人工审批控制。
6. 当覆盖不完整或 Gate 未过时，不得虚构 `DecisionState=INVESTIGATE` 的权威 `RiskDecision`；可在单独非权威诊断中显示“建议人工调查/补采”，不污染 Truth Model。

## 6. Freshness、事件窗口与可信来源

- 延续 `03`：Q1 漏洞评估默认 24h；当前信任策略每次 FULL_ANALYSIS 重新验证；Q2/Q3 用 UID、generation 与所有相关依赖的 `resourceVersion` 确认；Cluster CIS 上下文默认 24h 且仅在用于放大时必要；Dashboard 轻量视图建议 120s，由现有配置控制。上述时限不是脆弱性或安全性度量。
- Q4 关联遵循既有 `[AnalysisAt - 24h, AnalysisAt)`，但 **Raw Runtime Evidence 是不可变历史事实**；不能仅因 24h 过去就删除或篡改事件。历史 Incident 是否当前有效取决于状态、窗口和已验证的 Workload 身份/版本，不允许用一条旧 Event 永久抬高当前风险。
- 对于 `UNRESOLVED` 事件，不进入任何 Workload 的主驱动或 Amplification；跨源同一行为关联严格沿用既有 Incident Correlator 的身份条件。`MANUAL_IMPORT` 的 `authenticity_verified=false` 不得被 Q5 强行升级为可信度 HIGH。

## 7. 持久化、可复现性和审计

- RiskDecision 只存冻结的 `01` Domain 字段：`schema_version,risk_decision_id,workload_ref,snapshot_ref?,stage_risks[],posture_risk,runtime_threat,unified_risk_level,priority_score,confidence,key_driver_refs[],amplification_results[],excluded_from_current_risk_refs[],decision_state,engine_version,policy_version,calibration_version,created_at,analysis_run_id`。
- 保存从每个数值/等级回溯到归属原始 Evidence、Finding、Incident、ControlDecision 及 Basis 的引用链。原始 Evidence 永不因评分结果被重写。
- 按 canonical_key、subject_ref 与稳定排序执行去重、取最大值、放大、封顶；相同有效输入和版本要得到相同分数、等级、放大详情、证据解释。`risk_decision_id`/生成时间可以不同，不计入确定性内容断言。
- 审计日志不得存放 Secret value、Token、kubeconfig、原始未脱敏敏感事件；仅读取已授权的脱敏对象。

## 8. Golden Test / Owner 验收

| 输入场景 | 预期 |
|---|---|
| 完整可验证、全部阶段无有效驱动 | `0 / LOW / NORMAL`；表达“当前未检出有效主驱动”，不声称绝对安全 |
| 完整扫描、Q1 HIGH + Q2 MEDIUM，且没有跨阶段放大 | `70 / HIGH`、Posture=max(70,45)，不是相加 |
| 完整扫描、Q2 HIGH + Q3 允许的外部路径，满足 AMP.01 | `80 / HIGH`、增加 10，不能宣称已被攻陷 |
| 完整扫描、Q3 MEDIUM 敏感权限 + Q2 自动挂载 Token，满足 AMP.03 | `55 / MEDIUM`（45+10），只能说明复合配置暴露 |
| 完整扫描、Q3 HIGH + Q4 被证实的 Token Access，满足 AMP.02 | `85 / CRITICAL`，但 Secret 已泄露仍未被证明 |
| Cosign NOT_CONFIGURED / Trivy UNKNOWN severity / Q1 PARTIAL | 阻塞权威 RiskDecision，展示原阶段结果和阻塞原因 |
| Q3 Aggregated ClusterRole 不支持且无法获得完整权限 | 阻塞覆盖所依赖的权威 RiskDecision；不可把缺失权限判为不存在 |
| Q4 全部来源缺席，或仅人工导入的历史未归属告警 | 禁止新权威 RiskDecision；保留事件和其真实性/归属诊断 |
| AnalysisRun PARTIAL/FAILED/INVALIDATED | 新 RiskDecision **不存在**；既有历史决策可展示但不得冒充新计算 |
| 过期的 RBAC/Network、Workload UID/Basis 冲突 | Gate 拒绝；任何 Amplification 不得引用旧对象 |
| Falco + Tetragon 佐证同一 shell 行为 | 一个行为主驱动，Conf 可以提高，不重复计数 |
| Containment 推荐条件未满足 | 不得用 Falco Priority Critical 直接生成 containment 或启动隔离 |

## 9. Owner 审批记录与版本变更控制

- **批准日期**：2026-10-15。
- **审批主体**：Project Owner。
- **审批范围**：第 3 节基础分、风险等级阈值；第 4 节三条放大规则、分值、上限和去重；第 5 节 Confidence / DecisionState 映射；第 1 节权威 Freshness Gate 与非权威降级视图；第 6–8 节的依赖约束和验收测试。
- **批准结论**：作为竞赛原型 Q5-001 实施基线，解除“缺少风险校准文档”造成的策略阻塞。未经企业样本校准的限制继续保留，不得对外声称模型已通过生产验证。
- **变更机制**：后续需要调参时，新建明确的校准版本、变更记录、测试基线；不得静默更改当前 `heuristic-v1.0.0` 的评分语义，也不得追溯改写历史 RiskDecision。
- **冲突处理**：代码实现若发现本文件与 `01/02/03` 冻结规范或现有 Domain 枚举存在冲突，必须停止相关变更并提请 Owner 裁决；不能由 Coding Agent 私自放宽 Gate 或扩张 Agent 权限。
