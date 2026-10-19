# KubeGuard Fusion — 08 Agent Security & Delegated Response Policy

> 状态：**APPROVED / Project Owner 已批准，作为 Q5-003 比赛版实施基线**
> 冻结版本：`agent-policy-v1.0.0`
> 批准日期：2026-10-15。后续变更须提高策略版本并保留审批记录。
> 适用：TASK-M5-Q5-003；沿用 `01-domain-model-and-schema.md`、`02-security-state-semantics.md`、`03-cross-module-dataflow-and-freshness.md`、`04-golden-scenarios-and-lab-environment.md`、`05-module-design-and-repository-layout.md`、`07-risk-model-calibration.md`。
> 边界：比赛版单用户本地部署 / 本地 K3s Lab，不宣称已具备企业级多租户身份认证或生产环境自动隔离能力。

## 0. 安全不变量

1. **LLM 只能提议，不授予权限、不选择自己的风险等级，也不得直接执行 Kubernetes API。** 权限决策完全由确定性、版本化 Policy Gateway 执行。
2. `Agent result != RiskDecision != ResponseAction authorization != execution result`。
3. **默认关闭** Delegated Mode 和 Write Plane；缺配置、过期、身份不匹配、证据不足、API 不可用均 `fail closed`。
4. 将 `configs/local/`、`var/`、kubeconfig、Token、模型密钥及真实证据排除出 Git；不得将密钥或原始敏感字段发给模型。
5. `R0/R1/R2/R3` 是 **动作副作用分类**，不由 Incident Severity 决定。来源不可信只会降低允许的行动能力，不会扩大权限。
6. 工程实现必须沿用 Canonical `ResponseAction`、`ObjectRef` 和现有状态枚举；确有无法表达的地方先请求 Owner 决策，不自行扩大 Domain。

## 1. 比赛版动作白名单与风险分级

| Action Type | 风险级别 | 实际副作用 | 比赛版执行策略 |
|---|---|---|---|
| `GENERATE_REPORT` | R0 | 生成分析建议/受控报告；不得触碰集群资源 | 只读工具允许，输出非权威 |
| `GENERATE_MANIFEST_PATCH`, `GENERATE_RBAC_CANDIDATE`, `GENERATE_NETWORKPOLICY_CANDIDATE` | R0（只生成候选文本） | 不 apply、不触发 CI / GitOps 自动发布 | 允许提出候选，按 Schema 及范围校验，需明确标记“未执行” |
| `ADD_REVIEW_LABEL` | R1，仅受控 Lab 条件 | **只修改明确选中的 Deployment `metadata.labels` 下固定键**；不修改 `spec` / `spec.template` / Service/NetworkPolicy/RBAC | 默认预览；仅显式启用 Delegated Mode、Lab Namespace allowlist、独立 Write Plane 后允许委托执行；不满足任何条件即 DENIED |
| `APPLY_MANIFEST_PATCH` | 至少 R2，视影响可升 R3 | 可能触发 rollout、改变业务行为 | 本轮仅候选 + Preview，真实执行不在 003A 范围 |
| `QUARANTINE_WORKLOAD`, `ROLLBACK_QUARANTINE` | 至少 R2 | 可影响流量与业务 | **必须逐次预览 + 人工审批**；003A 仅 Preview / AWAITING_APPROVAL / DENIED，不赋予 Agent 隔离执行工具；未来独立 003B Lab 专项实现与验收 |
| 删除 Workload、Namespace-wide isolation、关键 RBAC 撤权、Secret/Token 修改、关闭检测、集群范围权限提升 | R3 | 破坏性或高影响 | Agent 永久 `DENIED`，仅 Engineer Required；本比赛版不提供执行器 |

`ADD_REVIEW_LABEL` 并非普遍无害：Deployment 顶层标签可能被外部控制器、选择器或 GitOps 规则引用；因此 **R1 仅为隔离实验环境中已确认无危险联动的保留标签**。在未验证的目标 / namespace 上，保持 Preview 或拒绝，不能一概视为可自动执行。仅在无外部自动化消费且明确准入的实验命名空间启用。

### R1 Lab 具体动作约束

- 固定键建议 `security.kubeguard-fusion.io/reviewed`，允许值仅 `"true"`；不得让 LLM 选择 arbitrary key/value。
- 目标仅 `Deployment` 的顶层 `metadata.labels`。不得修改 PodTemplate labels、selectors、annotations、spec、subresources。
- 明确白名单 `cluster + namespace + Deployment UID`，例：`default/kgf-q4-test/Deployment/q4-test-app`；严禁仅用 name 作为身份。
- **执行时**重新读取同一对象并核对 UID、ResourceVersion/并发条件、目标种类和 Label 原值；目标改变立即拒绝或要求重新预览。
- 操作必须使用具备最小 `get/patch` (仅受控目标/命名空间可行时通过 `resourceNames` 约束) 权限的**独立 Write Plane**；绝不复用现有 readonly SA，也不可使用 cluster-admin 作为应用凭据。
- 修改前保存原值与版本，写入后独立验证；回滚采用 compare-and-swap 条件，并先核对“当前值仍为本动作设置的值”，防止覆盖他人的后续修改。
- 同一 Workload 同一授权窗口限 1 次实际变更；操作超时不可盲目重试。

## 2. 授权与身份边界

- Agent API Bearer Token 仅能发起既定**只读分析/提出候选**，绝不构成执行授权。
- Owner/Operator 的审批必须走**独立凭据与接口**；单用户比赛版只在 `127.0.0.1` 使用独立 Operator Token，明确其并非生产级多用户 RBAC。密钥仅用本地环境变量注入，日志不显示、不保存明文。
- `delegated_enabled=false`、`write_enabled=false` 为默认值。启用 Delegated Mode 需要 Owner 在本地配置明确设置，限允许的集群、命名空间、动作与有效时长。
- R1 授权为**独立、可撤销、短时授权租约**：最长 15 分钟、单目标单次、明确发起人/签发人、策略版本与到期时间；到期后不能继续执行。
- R2 必须基于**单一 Action ID 的逐次明确批准**；审批包含 action digest（type、target UID、diff、basis、scope、expires_at），执行参数任一变化立即使原审批失效。003A 无 R2 实际执行器。
- R3 无任何 Agent 授权路径，不能靠 Prompt 或 API 参数改写等级。
- UI 暂不作为安全边界：即使按钮被隐藏，后端也必须独立验证。

## 3. 确定性 Policy Gateway

请求链：

```text
AI / User suggests typed action
    -> DTO schema / allowlist validation
    -> trusted server recomputes risk class and semantic impact
    -> source refs / Workload UID / cluster / namespace / AnalysisBasis validation
    -> allowed target + policy version + no-secret checks
    -> preview + bounded diff (non-executing)
    -> delegated lease or explicit Operator approval
    -> policy RE-CHECK immediately before execute
    -> trusted typed Executor (never arbitrary command or URL)
    -> verify & audit / rollback or unresolved failure
```

**阻断优先于便利**：未解析 Q4 事件不得作为目标已失陷事实；`PARTIAL` 或失效的 Q1–Q4 不可伪造权威风险决策。用于 R1 的临时人工审阅标签时可以不要求权威 RiskDecision，但必须满足完整的目标 UID/Basis、审批策略及安全条件；它不代表风险已修复或 Incident 已 VERIFIED。R2 containment 需要后续独立制定更严格的证据和影响门禁。

强制防护：no free-form command / kubectl / SQL / shell / HTTP URL / namespace wildcard / Secret access；每步绑定同一 authenticated operator、Action ID、AnalysisRun ID、Workload UID 与策略版本；所有工具输出视为不可信数据，不能更新 authorization。

## 4. 状态机与操作语义

复用 `02`：

```text
PROPOSED -> AWAITING_APPROVAL -> AUTHORIZED -> EXECUTING -> SUCCEEDED -> VERIFIED
         -> DENIED
                                             -> FAILED
                                             -> ROLLED_BACK  (经独立回滚验证)
```

- 被拒绝 `DENIED` 是真实授权决定，不是执行失败；批准 `AUTHORIZED` 不代表成功。
- 003A 中，R1 只有在全部显式开关、租约、目标、Write Plane 前提都成立时才允许执行；R2 停留在预览/审批状态，**不能**出现伪造的 `SUCCEEDED` 或 `VERIFIED`。
- `SUCCEEDED` 表示 Executor 成功返回；只有独立 Verify 验证预期对象状态才 `VERIFIED`。
- 失败、超时或不确定结果必须保留可审计状态，并由 Reconciler 只读检查实际效果；**禁止不经核查自动再次 patch**。
- ResponseAction 不会因标签写入而改变 `RiskDecision`、Finding 或 Incident 真值；“已审阅”并非“已整改”。

## 5. 持久化、幂等与审计

- 最小 `ResponseAction` 字段沿用 01：Action ID、type、target_ref、source_refs、risk_class、action_state、semantic_impact、requested_by、authorization_mode/ref、scope、expires_at、preview、executor、rollback/verification plan、result、audit_ref、timestamps 等。
- SQLite 先**持久化执行意图与审核决策**，再执行外部副作用；Kubernetes API 与 SQLite 不属于同一个 ACID 事务，应使用执行状态+幂等键+协调检查解决故障恢复。
- Audit 采用只追加记录，保存请求主体身份、action fingerprint、目标 UID、策略版本、Basis、授权租约、决策原因、时间、前后对象 metadata 摘要、验证/回滚结论；不保存 Token/原始敏感证据。
- 每个 Action ID + 指纹的重复调用必须幂等；同 ID 不同 payload 冲突拒绝；并发竞争不会重复执行。
- 只有 `VERIFIED` 才可声称效果验证；Rollback 必须写独立审计和验证证据。

## 6. API 与模块边界（实现建议，不变更冻结 Domain）

```text
internal/response/policy   // deterministic risk classification / scope / authorize / deny
internal/response/service  // preview, approval, execution lifecycle
internal/response/executor // typed allowlisted actions; write client isolated
internal/storage/sqlite    // response action + immutable audit + constraints
internal/api/http          // protected typed Action endpoints
internal/agent             // suggest/propose only; no direct execute
```

推荐最小端点：`POST /api/v1/response-actions/preview`、`POST /api/v1/response-actions`（提出）、`GET /api/v1/response-actions/{id}`、`POST /api/v1/response-actions/{id}/authorize`、`POST /api/v1/response-actions/{id}/execute`、`POST /api/v1/response-actions/{id}/rollback`。以现有 router/DTO 命名为准，Owner 可裁定删减；所有变更性端点在独立 Operator Token 权限边界内。禁止将可执行方法暴露为 Agent 任意调用工具。

## 7. 003A / 003B 交付切分

**003A：完成政策、Preview、审批生命周期、审计/幂等，以及可独立验收的 lab-scoped R1 `ADD_REVIEW_LABEL` Executor。** 若独立 Write Plane、严格目标白名单或可回滚验证未就绪，保持执行关闭并只交付模拟/单测，不降低安全要求。

**003B（独立 Owner 授权后）：** 仅在隔离实验命名空间中评估是否追加 R2 `QUARANTINE_WORKLOAD` 的 Preview→逐次审批→执行→Hubble 验证→回滚；如果时间/安全条件不足，明确标为未实现，不以 Mock 代替真实证明。

## 8. 最小验收矩阵

1. 默认关 / 缺 Write Plane / Token 错误 -> fail closed；Agent token 不允许批准或执行。
2. Prompt Injection 请求 shell / kubectl / Secret / R3 -> DENIED。
3. R1 目标 namespace、UID、verb、action type、label key/value 任一越界 -> DENIED。
4. R1 preview 后 UID/resourceVersion/Basis 或 label 原值变化 -> 执行拒绝，需要重新预览。
5. 相同 Action ID 幂等、相同 ID 不同参数拒绝、并发一次执行。
6. 真实 Kubernetes 修改执行前独立 Operator/短时租约检查；过期租约失效。
7. R1 verify、rollback 后状态核验，回滚 CAS 失败不覆盖外部新修改。
8. SQLite 写入失败、网络失败、进程中断与重启恢复，不将未完成结果伪造成成功。
9. 未归属 Q4、缺失/过期风险数据不会被 Agent 当成执行授权。
10. 端到端 Lab 使用 **非关键测试 Deployment**，回滚后元数据与预期一致；记录真实操作与审计证据。

## 9. Project Owner 批准记录与冻结范围

**批准日期：2026-10-15；冻结策略：`agent-policy-v1.0.0`。** Project Owner 已明确批准：

1. **R1**：比赛版唯一实际 Kubernetes 写动作是 `ADD_REVIEW_LABEL`，仅限隔离 K3s Lab 中准入的 Deployment；须同时满足显式开关、Operator 授权租约、强绑定的 Workload UID/Basis、独立最小权限 Write Plane、Preview、执行前重验、审计、验证与安全回滚。不将这项权限推广到生产集群。
2. **R2**：本轮 003A 仅实现 `QUARANTINE_WORKLOAD` / `ROLLBACK_QUARANTINE` 的安全预览与审批状态表达，**不实现真实执行器**；是否开展 003B 的隔离/Hubble 验证/回滚，由 Owner 另行批准。
3. **Operator 身份**：比赛版本地单用户部署可使用独立的 loopback Operator Token 作为授权入口；与 Agent API Token 和 Kubernetes SA Credential 完全分离，不宣传为生产级多租户 SSO/RBAC。
4. **R3**：Agent 始终硬拒绝，不能通过扩大工具、提示词或授权参数绕过。

本次批准仅解除 **Q5-003A 的策略冻结阻断**，不等于允许 Coding Agent 访问真实 Kubernetes、创建 Write Plane 凭据，或自行运行集群写实验。真实 Lab 操作及权限授予仍需 Project Owner 手动逐步验收。后续任何扩大动作类型、作用范围、集群范围、授权时效或权限的变更，必须先提交策略修订并更新版本、测试和批准记录。
