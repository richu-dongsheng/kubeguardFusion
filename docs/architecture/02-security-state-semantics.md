# KubeGuard Fusion — 02 Security State Semantics 规范

> 文档版本：v0.1  
> 文档状态：**编码前冻结候选版**  
> 适用基线：`KubeGuard Fusion 项目架构需求规划 v0.1` 与 `01-domain-model-and-schema.md`  
> 目标：统一“风险是否仍有效、证据强度、控制是否阻断、路径是否可达、Incident/Response 到哪一步”等状态语义，避免同一个词在不同模块中表达不同含义。

---

# 0. 最关键的修正：状态必须分维度

架构规划中出现过：

```text
ACTIVE / BLOCKED / PREVENTED / REMEDIATED / OBSERVED
Potential / Derived / Observed / Corroborated / Confirmed
```

这些词**不能放在同一个 enum 中**。

原因：

```text
ACTIVE / BLOCKED / PREVENTED / REMEDIATED
```

描述的是风险条件/关系在当前上下文中的**有效状态**。

而：

```text
POTENTIAL / DERIVED / OBSERVED / CORROBORATED / CONFIRMED
```

描述的是我们对某个事实的**认知和证据层级**。

因此本规范把状态拆成互相正交的多个维度。

---

# 1. Risk Effect State

统一枚举：

```text
ACTIVE
PREVENTED
BLOCKED
REMEDIATED
```

## 1.1 ACTIVE

定义：

> 风险条件当前仍存在，并且没有被证明已由控制机制中和或由修复消除。

示例：

```text
Live Deployment privileged=true
且已运行
→ ACTIVE
```

```text
ServiceAccount 仍拥有 secrets:get
→ ACTIVE
```

`ACTIVE` Finding 可以进入当前 Stage Risk / Unified Risk 计算。

## 1.2 PREVENTED

定义：

> 风险条件存在于候选制品/配置/动作中，但在其进入当前 Live State 之前被门禁或控制拒绝。

典型：

```text
unsigned image
→ Kyverno Image Verification DENY
→ deployment attempt PREVENTED
```

```text
privileged manifest
→ PSA enforce DENY
→ PREVENTED
```

重要：

> `PREVENTED` 描述的是“风险进入目标状态的尝试被阻止”，不一定意味着底层 Artifact/Manifest 已被修复。

例如 unsigned image 仍然 unsigned，只是没有成功部署。

因此应优先通过：

```text
Finding(ACTIVE on artifact)
+
ControlDecision(DENY)
+
contextual effect = PREVENTED
```

表达，而不是粗暴把原 Finding 改成 REMEDIATED。

## 1.3 BLOCKED

定义：

> 某个理论关系、路径或动作存在，但当前控制机制明确阻断其实际成立/执行。

典型：

```text
frontend 理论上指向 database
但 NetworkPolicy DENY
→ CAN_REACH relation = BLOCKED
```

```text
ServiceAccount 请求 get secrets
RBAC denies
→ API action = BLOCKED
```

`BLOCKED` 常用于：

- AttackPath Edge；
- Network Reachability；
- Authorization；
- ControlDecision 的效果。

不建议把一个静态配置 Finding 随意标记为 BLOCKED。

## 1.4 REMEDIATED

定义：

> 风险根因已经被修改/移除，并经过重新扫描、重新计算或验证证明该条件不再存在。

示例：

```text
privileged=true
→ patch privileged=false
→ rescan no finding
→ REMEDIATED
```

```text
secrets:get 被移除
→ Effective Permission recalculation
→ permission absent
→ REMEDIATED
```

必须有验证依据。

仅仅“生成修复建议”不能进入 REMEDIATED。

---

# 2. Assertion Level

统一枚举：

```text
POTENTIAL
DERIVED
OBSERVED
CORROBORATED
CONFIRMED
```

它回答：

> “我们凭什么相信这件事？”

## 2.1 POTENTIAL

定义：

> 根据配置、能力或环境条件，某风险/关系可能成立，但当前还没有完成充分确定性推导或实际观测。

`POTENTIAL` 不得在 Agent/UI 中描述为“已经发生”。

## 2.2 DERIVED

定义：

> 由确定性规则/解析/图计算从当前配置状态推导得到。

示例：

```text
RBAC Analyzer 计算：
payment-sa can get secrets
```

```text
NetworkPolicy Analyzer 计算：
frontend CAN_REACH backend
```

```text
Attack Path Analyzer 计算 Exposure Path
```

DERIVED 可以非常可靠，但仍然不是“运行时已发生”。

## 2.3 OBSERVED

定义：

> 由运行时或外部观测源直接观察到事件/行为。

示例：

```text
Hubble observed FORWARDED flow
Falco emitted alert
Tetragon observed execve
Audit observed successful API request
```

OBSERVED 表示“发生过该观测”，不自动等于“造成了安全影响”。

## 2.4 CORROBORATED

定义：

> 同一核心事实由两个或以上独立/互补证据源交叉佐证。

示例：

```text
Falco detected shell
+
Tetragon observed /bin/bash exec
→ CORROBORATED shell behavior
```

```text
Analyzer says path allowed
+
Hubble active probe shows FORWARDED
→ CORROBORATED reachability
```

CORROBORATED 提升 Confidence，不重复计分。

## 2.5 CONFIRMED

定义：

> 目标安全事实或影响已通过明确验证得到确认，且证据足以支持“确实发生/确实成功”的结论。

示例：

```text
Audit:
ServiceAccount get secret request
response success
且目标资源明确
→ Confirmed API access
```

```text
controlled lab:
frontend 通过指定路径访问受保护目标
并取得预期验证结果
→ Verified/Confirmed transition
```

严格限制：

> `CONFIRMED` 不等于“我觉得概率很高”。

LLM 不能自行把 DERIVED/OBSERVED 升级为 CONFIRMED。

---

# 3. Confidence Level

统一：

```text
LOW
MEDIUM
HIGH
```

Confidence 与 Risk Level 正交。

示例：

```text
Risk = HIGH
Confidence = MEDIUM
```

表示：

> 潜在影响严重，但当前证据还不足以达到高确信。

禁止：

```text
HIGH risk × 0.5 confidence = MEDIUM risk
```

严重威胁不能因为证据置信度较低而被机械降级。

---

# 4. Risk Level

统一：

```text
LOW
MEDIUM
HIGH
CRITICAL
```

用于：

```text
Finding severity
Stage Risk
Runtime Threat Severity
Unified Risk Level
```

但语义范围不同：

- Finding severity：单个风险条件严重度；
- Runtime Threat Severity：Q4 Incident 严重度；
- Unified Risk Level：Q5 当前 Workload 总体优先级结论。

禁止把 Q4 Runtime Threat Severity 当成 Q5 Unified Risk。

具体分值阈值与校准放入 `07-risk-model-calibration.md`。

---

# 5. Control Outcome

统一：

```text
ALLOW
DENY
WARN
AUDIT
ERROR
UNKNOWN
```

适用于：CI Gate、Kyverno、PSA、RBAC Authorization、Policy Gateway 及其他明确控制决策。

解释：

- `ALLOW`：控制允许；
- `DENY`：控制明确拒绝；
- `WARN`：允许但产生告警；
- `AUDIT`：记录但不阻断；
- `ERROR`：控制自身异常，不能当 DENY/ALLOW；
- `UNKNOWN`：无法取得确定结果。

Control Outcome 不等于 Risk Effect State：

```text
DENY
→ 可能导致 PREVENTED 或 BLOCKED
```

具体取决于上下文。

---

# 6. Reachability State

统一：

```text
ALLOWED
BLOCKED
PARTIALLY_BLOCKED
UNKNOWN
```

用于 Network edge、API capability edge、Exposure Path、Graph relation。

### ALLOWED

确定性模型认为当前控制允许该关系。

### BLOCKED

控制明确阻断。

### PARTIALLY_BLOCKED

多跳路径中部分分支/端口/协议/目标被阻断，不能简单概括为全通或全断。

### UNKNOWN

数据不足、策略语义暂不支持或分析失败。

注意：

```text
ALLOWED ≠ OBSERVED
```

因此可同时存在：

```text
reachability_state = ALLOWED
assertion_level = DERIVED
```

或：

```text
reachability_state = ALLOWED
assertion_level = CORROBORATED
```

---

# 7. Attack Path Kind

统一：

```text
EXPOSURE_PATH
VERIFIED_ATTACK_PATH
```

## EXPOSURE_PATH

由 Q3 的确定性 RBAC / Network / Service 图推导。

它表示：

> 攻击者在“起点 Workload 已失陷”的假设下，理论上存在的能力/暴露链。

不能写成：

```text
“攻击者已经横向移动到 database”
```

## VERIFIED_ATTACK_PATH

只有当关键状态迁移获得 controlled lab validation、runtime evidence、API evidence、network evidence 等支持，并满足升级条件时才允许。

即使升级为 Verified Attack Path，也只确认被证据覆盖的迁移，不自动扩张未观测的后续影响。

---

# 8. Incident State

统一状态机：

```text
OPEN
↓
INVESTIGATING
↓
RESPONSE_PROPOSED
↓
AUTHORIZED
↓
CONTAINED
↓
VERIFIED
↓
RESOLVED
```

允许部分跳转，但语义必须保持。

## OPEN
Incident 已建立，尚未完成调查/响应。

## INVESTIGATING
正在查看证据、上下文与影响。

## RESPONSE_PROPOSED
已有 Response Plan，但尚未授权执行。

## AUTHORIZED
需要执行的动作已获得合法授权。

## CONTAINED
Containment 已执行成功，但还没有完成独立验证。

## VERIFIED
已通过主动探测、Hubble、Kubernetes 状态或其他证据验证响应有效。

## RESOLVED
Incident 已完成处理、记录和必要收尾。

规则：

- `AUTHORIZED` 不等于执行成功；
- `CONTAINED` 不等于验证成功；
- `RESOLVED` 不等于所有根因已经永久修复；
- 如果只是恢复服务但根因未修，应记录后续 Finding/Action。

---

# 9. ResponseAction State

统一：

```text
PROPOSED
AWAITING_APPROVAL
AUTHORIZED
EXECUTING
SUCCEEDED
VERIFIED
FAILED
DENIED
ROLLED_BACK
```

## 关键区别

### PROPOSED
动作被系统/用户/Agent 提出。

### AWAITING_APPROVAL
动作合法但需要人工批准。

### AUTHORIZED
已批准，但未开始执行。

### EXECUTING
确定性 Executor 正在执行。

### SUCCEEDED
Executor 返回成功，但尚未完成独立安全验证。

### VERIFIED
已验证动作产生了预期安全效果。

### FAILED
执行失败。

### DENIED
被 Policy Gateway / 风险边界拒绝。

### ROLLED_BACK
动作已撤销，并应附带 rollback verification evidence。

---

# 10. Action Risk Class

统一：

```text
R0
R1
R2
R3
```

严格依据**语义副作用**，不能依据 API 名称。

### R0
只读，无状态修改。

### R1
低风险、可逆、受限写操作；Delegated Mode 可自动执行。

### R2
可能影响业务行为，必须逐次 Preview + Explicit Approval。

### R3
高风险；Agent 永久 hard deny，Engineer Required。

示例：

```text
add reviewed=true
→ R1
```

```text
add quarantine=true
→ R2
```

```text
delete workload / isolate namespace / critical RBAC revoke
→ R3
```

注意：

```text
Incident Severity ≠ Action Risk Class
```

CRITICAL Incident 不意味着 Agent 可以执行更危险的动作。

---

# 11. Decision State

Q5 面向用户的统一决策状态：

```text
NORMAL
WATCH
INVESTIGATE
RESPONSE_RECOMMENDED
CONTAINMENT_RECOMMENDED
```

## NORMAL
当前没有需要优先处理的有效风险。

## WATCH
存在低/中风险条件，建议持续观察或计划整改。

## INVESTIGATE
存在高风险、证据不完整或跨阶段关联，需要人工调查。

## RESPONSE_RECOMMENDED
已有足够依据建议执行明确整改/响应动作。

## CONTAINMENT_RECOMMENDED
存在高优先级运行时威胁，建议优先 containment；真正执行仍受 Action Risk Class 与授权流程约束。

Decision State 由确定性规则生成，Agent 只能解释。

---

# 12. Finding / Control / Risk 的组合语义

## 12.1 未签名镜像被拒绝

```text
Finding:
  canonical_key = Q1.IMAGE.UNSIGNED
  severity = HIGH
  effect_state = ACTIVE
  assertion_level = DERIVED

ControlDecision:
  outcome = DENY
  contextual_effect = PREVENTED
```

结论：

```text
Artifact 本身仍有风险
但该次部署进入 Live Cluster 被 PREVENTED
```

不能说：

```text
“unsigned image 已 REMEDIATED”
```

## 12.2 privileged manifest 被 PSA 阻止

```text
Finding:
  privileged=true
  ACTIVE on candidate manifest

PSA:
  DENY
  → PREVENTED
```

如果用户随后修复 YAML 并重新扫描通过：

```text
原 Finding
→ REMEDIATED
```

这是两个不同阶段。

## 12.3 网络路径被 NetworkPolicy 阻断

```text
Path Edge:
  relation_type = CAN_REACH
  reachability_state = BLOCKED
  assertion_level = DERIVED

Hubble Active Probe:
  DROPPED
```

融合后：

```text
reachability_state = BLOCKED
assertion_level = CORROBORATED
confidence = HIGH
```

这不是“风险修复”本身，而是“当前路径被控制机制阻断”。

## 12.4 Falco + Tetragon shell

```text
Falco:
  shell alert OBSERVED

Tetragon:
  /bin/bash exec OBSERVED
```

Incident behavior：

```text
SHELL_EXECUTION
assertion_level = CORROBORATED
confidence = HIGH
```

Risk Engine 只计一次该行为语义。

## 12.5 高权限 SA + Token Access

```text
Q3:
  secrets:get
  DERIVED

Q4:
  token access
  CORROBORATED
```

Q5 可通过 Max + Amplification 提高 Unified Risk 优先级，但：

```text
token access + secrets:get
≠ confirmed secret exfiltration
```

除非 Audit/实验验证进一步提供 CONFIRMED 证据。

---

# 13. 当前残余风险（Residual Risk）规则

Q5 计算当前风险时，优先考虑：

```text
ACTIVE
+
当前仍有效的 ALLOWED / residual exposure
+
OPEN/active RuntimeIncident
```

以下通常不直接作为当前残余风险主驱动：

```text
PREVENTED
BLOCKED
REMEDIATED
```

但它们仍然必须保留在 Security Snapshot、Control Effectiveness、Before/After、Demo、Agent 解释、Audit Trail 中。

这样既不会“被挡住的风险继续抬高当前风险”，也不会丢掉防御效果证据。

---

# 14. 多源证据与重复计分规则

## 14.1 原则

```text
同一风险语义
+ 多个来源
= Confidence ↑
≠ Risk Count ↑
```

必须依赖：

```text
canonical_key
subject_ref
time/context
```

做语义去重。

## 14.2 不得重复计分的典型情况

### Q2

```text
KubeGuard privileged
PSA denied privileged
Kyverno denied privileged
```

不是三个 privileged 风险。

### Q4

```text
Falco shell
Tetragon /bin/bash
```

不是两个 shell 风险。

### Q3

```text
Analyzer says allowed
Hubble observed flow
```

不是两个 reachability 风险。

---

# 15. 禁止的语义捷径

后端、前端、报告、Agent 全部禁止：

1. `REACHABLE → 已攻陷`
2. `OBSERVED network flow → 数据已泄露`
3. `Token Access → Secret 已被读取`
4. `DENY → 风险已修复`
5. `Action AUTHORIZED → 动作执行成功`
6. `Action SUCCEEDED → 安全效果已验证`
7. `Incident CRITICAL → 允许 Agent 执行 R3`
8. `模型认为 HIGH → 直接修改 RiskDecision`

---

# 16. 状态升级权限

| 状态 | 有权产生/升级的组件 |
|---|---|
| Finding effect state | 对应 Analyzer + Remediation Verifier |
| Assertion Level | Deterministic Correlator / Evidence Validator |
| Reachability State | Q3 Analyzer / Validation Adapter |
| Incident State | Q4 Incident Service / Response Workflow |
| ResponseAction State | Policy Gateway / Executor / Verifier |
| Risk Level | Q5 Risk Engine |
| Decision State | Q5 Decision Engine |
| Action Risk Class | Action Registry / Policy Engine |
| Agent | **无权直接修改上述真值状态** |

---

# 17. 架构占位词到正式语义的映射

规划文档中的旧/宽泛表达：

```text
ACTIVE / BLOCKED / PREVENTED / REMEDIATED / OBSERVED
```

正式拆分为：

```text
RiskEffectState:
  ACTIVE / PREVENTED / BLOCKED / REMEDIATED

AssertionLevel:
  POTENTIAL / DERIVED / OBSERVED / CORROBORATED / CONFIRMED
```

规划文档中的：

```text
ALLOWED / BLOCKED / POTENTIAL / OBSERVED
```

正式拆分为：

```text
ReachabilityState:
  ALLOWED / BLOCKED / PARTIALLY_BLOCKED / UNKNOWN

AssertionLevel:
  POTENTIAL / DERIVED / OBSERVED / CORROBORATED / CONFIRMED
```

这样避免一个字段同时承担“能不能走”和“有没有看到”的两种语义。

---

# 18. 编码与评审检查清单

任何状态字段加入代码前，必须回答：

1. 它描述的是生命周期、证据强度、控制结果、可达性、Incident 还是 Action？
2. 是否误把 `OBSERVED` 塞进 Finding 生命周期状态？
3. 是否把 `DENY` 当成 `REMEDIATED`？
4. 是否把 `ALLOWED` 当成 `OBSERVED`？
5. 是否把 `OBSERVED` 当成 `CONFIRMED IMPACT`？
6. 是否把 `AUTHORIZED` 当成 `SUCCEEDED`？
7. 是否把 `SUCCEEDED` 当成 `VERIFIED`？
8. 是否把多个证据源重复加风险分？
9. 是否由 LLM 自己升级状态？
10. 当前残余风险是否排除了真正 `PREVENTED/BLOCKED/REMEDIATED` 的结果？

任一答案含糊，应先修订状态模型，不进入实现。
