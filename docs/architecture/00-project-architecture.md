# KubeGuard Fusion（暂定名）项目架构需求规划

> 文档版本：v0.1  
> 文档状态：**架构与功能需求冻结版（数据契约/状态模型/详细数据流另文设计）**  
> 更新时间：2026-09-29  
> 项目定位：浙江省网络与信息安全竞赛作品挑战赛方向 / 云原生安全平台原型

---

## 0. 文档目的与边界

本文档用于冻结 KubeGuard Fusion 的**产品定位、总体架构、Q1-Q5 功能职责、关键技术边界、安全边界与长期扩展方向**，作为后续编码、任务拆分、AI 辅助开发和答辩准备的共同基线。

本文档**不负责**细化以下内容，后续应分别建立专题规范文档：

1. 统一 Domain Model / Schema：`WorkloadRef`、`Finding`、`Evidence`、`AttackPath`、`RuntimeIncident`、`RiskDecision`、`ResponseAction` 等字段与版本规范；
2. 状态模型：`ACTIVE / BLOCKED / PREVENTED / REMEDIATED / OBSERVED`、`Potential / Derived / Observed / Corroborated / Confirmed` 等统一语义；
3. 跨模块数据流与时序一致性：CI 证据接入、Runtime Event Ingestion、Snapshot、Freshness、resourceVersion 等；
4. Golden Scenario、比赛实验集群和一个月开发路线。

本文档描述“**系统应该是什么**”，而不是提前把实现细节写死。

---

# 1. 项目总体定位

## 1.1 一句话定义

> **面向 Kubernetes 云原生工作负载的 AI 增强型全生命周期安全风险验证与分析平台。**

平台围绕 Kubernetes Workload 的软件制品、部署配置、身份权限、网络攻击面、运行时行为和响应决策进行统一分析，解决传统安全工具结果分散、风险缺乏上下文、跨阶段关联困难以及“发现问题后无法形成验证闭环”的问题。

平台不是多个安全工具的简单 Web 外壳，而是建立在统一 Workload Security Context 上的**治理、验证、关联、解释与响应层**。

---

## 1.2 生命周期主线

平台以以下五个连续问题组织全部能力：

```text
Q1 软件制品可信？
    ↓
Q2 部署意图安全？
    ↓
Q3 集群攻击面受控？
    ↓
Q4 运行行为可观测？
    ↓
Q5 跨阶段风险如何关联、解释与决策？
```

统一表达为：

> **软件制品可信 → 部署意图安全 → 集群攻击面受控 → 运行行为可观测 → 跨阶段智能分析。**

平台四个核心动作：

> **Discover → Validate → Correlate → Explain**

---

## 1.3 目标用户

### 主要用户

- 中小团队中的 DevSecOps / 云原生安全工程师；
- 缺少完整企业级 CNAPP/SOC 平台，但需要对 Kubernetes 工作负载建立安全治理能力的团队。

### 次要用户

- Kubernetes / 平台工程 / SRE 工程师；
- 需要查看部署安全反馈、镜像风险和整改建议的应用开发者。

---

## 1.4 产品视角：Workload-centric，Cluster-aware

平台以 **Workload** 作为 Q1-Q5 风险关联和治理的主要对象，而不是把 Pod 或 Node 作为最终产品对象。

典型 Workload 包括：

- Deployment；
- StatefulSet；
- DaemonSet；
- 后续可扩展 Job / CronJob 等。

Pod / Container 是 Workload 的运行时实例；Node 是基础设施上下文。

系统采用：

> **Workload-centric，Cluster-aware。**

即：

- Workload 是主要安全分析颗粒度；
- Cluster / Namespace / Node 提供全局安全上下文和聚合视角；
- 平台仍提供集群级 Dashboard，但最终整改应能够落到具体 Workload / Image / SA / Policy / Incident。

---

# 2. 核心架构原则

## 2.1 AI 不是真值来源

系统必须满足：

```text
Evidence Layer
    ↓
Deterministic Analysis / Risk Engine
    ↓
Security Agent
```

Trivy、KubeGuard、Kubernetes API、kube-bench、Audit、Hubble、Falco、Tetragon 等负责产生事实和证据；确定性分析器负责计算权限、网络可达、攻击面、Incident 和风险；LLM Agent 负责解释、关联和建议。

> **Agent 不参与风险真值计算，不因模型不可用而破坏核心安全能力。**

---

## 2.2 单一职责与单一真值来源

禁止为了“技术栈丰富”重复实现同一安全能力。

例如：

- KubeGuard-Lite 是 Manifest Static Security Engine 的唯一规则/修复真值来源；
- Q3 Attack Path Analyzer 不重复计算 Q4 运行时事件；
- Q4 不再拥有 Unified Risk；
- Q5 不再生成第二套 Attack Timeline；
- Q5 只编排已有领域执行器，不重新实现新的修复器/隔离器。

---

## 2.3 Potential、Observed、Confirmed 必须区分

平台不得把“理论可达”直接描述成“攻击成功”。

```text
Potential / Reachable
≠ Observed
≠ Confirmed Impact
```

Q3 可以确定性计算多跳 **Exposure Path**；只有具备实验验证或运行时证据确认的状态迁移，才能升级为 **Verified Attack Path**。

---

## 2.4 多源证据增强 Confidence，不重复计分

例如：

```text
Falco DETECTED shell
+
Tetragon OBSERVED /bin/bash
```

表示同一真实行为被双源佐证，提高 Evidence Confidence，而不是把同一风险加两次分。

Hubble 与 Tetragon 对网络行为同理：

- Hubble：网络平面 Allow/Drop/Flow 证据；
- Tetragon：进程来源与内核行为证据。

---

## 2.5 Human-in-the-loop

涉及业务影响的安全整改必须具备：

```text
Preview
→ Impact
→ Human Approval
→ Deterministic Executor
→ Verify
→ Rollback
```

LLM 不可直接拥有 Kubernetes / Shell 任意执行能力。

---

# 3. 总体逻辑架构

```text
┌─────────────────────────────────────────────────────────────┐
│                         Q5                                  │
│ Context Correlator / Risk Engine / Security Profile         │
│ Risk Graph / Decision Engine / Security Agent               │
├─────────────────────────────────────────────────────────────┤
│      Q1              Q2              Q3             Q4       │
│ Supply Chain     Deployment      Attack Surface   Runtime    │
│ Trust            Security        Analysis         Security   │
├─────────────────────────────────────────────────────────────┤
│                  Platform Foundation                        │
│ Cluster Connector / Workload Resolver / Context Collector   │
│ Resource Normalizer / Graph Repository / Evidence Store     │
│ Credential & Authorization / Policy Gateway                 │
└─────────────────────────────────────────────────────────────┘
                         │
                         ▼
                  Kubernetes API Server
```

---

# 4. Platform Foundation Layer

Platform Foundation 是 Q1-Q5 的共同底座，不属于某一独立安全阶段。

## 4.1 Cluster Connector

比赛版优先采用 **Out-of-Cluster** 工作模式：

```text
Developer Machine
    │
    ├── KubeGuard Fusion
    └── kubeconfig
           ↓
     Kubernetes API Server
```

核心要求：

- 使用 Go + client-go；
- 支持 kubeconfig / context；
- 读取集群、Namespace、Workload、Pod 和安全相关资源；
- 后续可扩展 In-Cluster ServiceAccount 模式。

---

## 4.2 WorkloadRef

平台需要稳定的逻辑 Workload 定位键，概念至少包含：

```text
Cluster
Namespace
Kind
Name
```

例如：

```text
demo-cluster/payment/Deployment/payment-api
```

Pod 名称不是稳定 Workload 主键；Pod 重建后仍应归属同一个逻辑 Workload。

---

## 4.3 Workload Resolver

负责通过 Kubernetes 原生关系确定：

```text
Deployment / StatefulSet / DaemonSet
          ↓
ReplicaSet / Controller
          ↓
Pods
          ↓
Containers
```

主要依据：

- selector / labels；
- OwnerReference；
- UID；
- Namespace；
- Container ID / Pod UID（用于 Runtime Event 回溯）。

AI 不参与资源归属判断。

---

## 4.4 Workload Context Collector

用户选择某 Workload 后，平台自动收集：

```text
Workload Spec
Pods / Containers
Images / Digest
ServiceAccount
RBAC
Services / EndpointSlices
NetworkPolicies
Namespace
Node Metadata
Runtime / Security Evidence
```

统一形成 `WorkloadContext`，供 Q1-Q5 使用。

---

## 4.5 Pre-deployment 与 Live Cluster 两种模式

### Pre-deployment Mode

输入：

```text
Image + Manifest
```

重点运行：

```text
Q1 + Q2
```

适用于 CI/CD、开发阶段和部署前安全检查。

### Live Cluster Mode

输入：

```text
Cluster + WorkloadRef
```

运行：

```text
Q1 + Q2 + Q3 + Q4 + Q5
```

作为比赛 Dashboard 主模式。

---

## 4.6 Read Plane / Write Plane 分离

### Read Plane

用于：

- Workload Discovery；
- RBAC / NetworkPolicy 分析；
- Service / EndpointSlice 读取；
- Context Collector；
- 绝大多数扫描与分析。

使用只读 Kubernetes 权限。

### Write Plane

仅用于：

- 用户授权后的配置修复；
- Runtime containment；
- 低风险受控写动作。

必须经过：

```text
Human / Delegated Authorization
→ Security Policy Gateway
→ Deterministic Executor
→ Restricted Write Credential
```

Agent 不可直接取得 Write Credential。

---

# 5. Graph Repository 与图分析基础

比赛版使用 Go 内存图，不引入 Neo4j。

```text
Collectors
↓
Normalized Security Model
↓
Graph Builder
↓
GraphRepository
↓
InMemoryGraphRepository
```

GraphRepository 对上层暴露类似能力：

- Add / Query Node；
- Add / Query Edge；
- Find Neighbors；
- Find Reachable；
- Find Paths。

Analyzer 不应依赖底层具体实现。

后续可扩展：

```text
GraphRepository
├── InMemoryGraphRepository
└── Neo4jGraphRepository
```

Neo4j 作为长期升级方向，用于多集群、大规模资产关系、复杂多跳查询、历史风险图和安全知识图谱；不进入本次一个月比赛核心。

---

# 6. Q1：Supply Chain Trust

## 6.1 目标

回答：

> **当前软件制品 / 镜像是否可信，是否具备足够供应链安全证据，是否应允许进入 Kubernetes？**

分析对象是 **Artifact / Image**，而不是 Workload 的部署配置。

---

## 6.2 核心技术

- Trivy：漏洞、Secret、镜像安全扫描；
- SBOM：软件组成透明度；
- Digest：稳定内容身份；
- Cosign：镜像签名与验证；
- CI/CD Gate；
- Kyverno Image Verification；
- SLSA-inspired Supply Chain Score。

---

## 6.3 主流程

```text
Source
→ Trusted Build / GitHub Actions
→ Build Image
→ Trivy + SBOM
→ Digest
→ CI / Risk Gate
→ Cosign
→ Registry
→ Kubernetes Admission
→ Kyverno Image Verification
→ Supply Chain Evidence
```

---

## 6.4 Q1 / Q2 边界

属于 Q1：

- image vulnerabilities；
- image secrets；
- SBOM；
- digest；
- signature；
- tag / registry trust；
- 镜像自身默认 USER；
- provenance / build evidence。

不属于 Q1：

- privileged；
- hostPID / hostNetwork；
- hostPath；
- allowPrivilegeEscalation；
- Workload securityContext。

这些归 Q2。

Kyverno 在 Q1 中只承担镜像可信 / 签名类 Admission Policy。

---

## 6.5 SLSA-inspired Score

采用：

```text
Score
→ Dimension
→ Check
→ Evidence
```

定位为供应链证据与成熟度参考，不声明官方 SLSA 认证等级。

具体维度与权重后续单独校准，不直接反转为 Q5 Unified Risk。

---

# 7. Q2：Deployment Configuration Security

## 7.1 目标

回答：

> **在已选择/可信的软件制品基础上，当前 Kubernetes Workload 的部署意图和运行配置是否安全？**

---

## 7.2 核心能力

- Manifest Static Security Analysis；
- securityContext 分析；
- KubeGuard-Lite；
- PSS / PSA；
- Kyverno Workload Policy；
- 配置修复与 Admission 验证。

---

## 7.3 KubeGuard-Lite 正式定位

> **KubeGuard-Lite = Manifest Static Security Engine**

负责：

- Manifest Parse；
- Rule Evaluation；
- Static Findings / Evidence；
- Deterministic Field-level Remediation。

不负责：

- Unified Workload Risk；
- Cross-tool Correlation；
- Agent；
- Incident；
- 平台 Dashboard；
- PSA/Kyverno 管理。

---

## 7.4 KubeGuard 集成方式

禁止 Go 平台重写 KubeGuard 规则与 Fixer。

```text
Go Platform
→ KubeGuard Adapter
→ CLI / Subprocess
→ Versioned JSON Contract
→ KubeGuard-Lite Python Engine
```

比赛项目中可以 vendoring 一个固定 Release：

```text
engines/kubeguard-lite/
├── package/executable
├── VERSION
├── engine-manifest.json
└── SOURCE.md
```

要求：

- pin exact version / SHA；
- stable schema_version；
- engine_version；
- stable rule_id；
- evidence；
- fixable；
- remediation metadata；
- dry-run patch；
- machine-friendly exit code。

---

## 7.5 Live Workload 扫描

```text
Kubernetes API
→ Get Live Workload Spec
→ Manifest Normalizer
→ KubeGuard Adapter
→ KubeGuard-Lite
```

KubeGuard 自身不承担 Kubernetes API 访问。

架构预留：

```text
ManifestSource
├── File
└── KubernetesAPI
```

本次不做完整 GitOps Desired vs Live Drift Detection。

---

## 7.6 Remediation

确定性、低影响配置：

```text
Finding
→ Candidate Patch
→ Diff
→ User Authorization
→ Apply
→ Rescan
→ Verify
```

业务敏感配置（RBAC、NetworkPolicy、root 语义、镜像迁移等）只生成候选方案与影响说明，由用户决定。

---

# 8. Q3：Cluster Attack Surface

## 8.1 目标

回答：

> **Workload 已经运行；假设该 Workload 已被攻陷，攻击者利用其身份和网络位置理论上还能影响什么，哪些路径被控制机制阻断？**

Q3 分为：

1. Cluster Security Context；
2. Identity / RBAC Attack Surface；
3. Network Exposure；
4. Attack Path Analyzer；
5. Audit / Hubble Validation。

---

## 8.2 CIS / kube-bench：Cluster Security Context

保留 kube-bench，但不再建设完整 CIS 自动化治理平台。

负责：

- CIS 扫描；
- 结构化 PASS / FAIL / WARN；
- 少量高影响项分析；
- 代表性 hardening before/after；
- 向 Q5 提供 Cluster Security Context。

CIS 不是每个 Workload Unified Risk 的主要真值来源，仅作为上下文修饰因素。

---

## 8.3 Workload Identity & RBAC Risk Analyzer

流程：

```text
Workload
→ ServiceAccount
→ Role / ClusterRole
→ RoleBinding / ClusterRoleBinding
→ Effective Permissions
→ High-risk Permission Classification
→ Identity Attack Surface
```

核心输出：

- ServiceAccount Profile；
- RBAC Permission Matrix；
- Effective Permission Set；
- High-risk Permission；
- Over-privilege Finding；
- API Attack Surface；
- Secure / Insecure Diff。

重点关注：

- Secret / Credential Access；
- Workload create / modify；
- pod exec / attach；
- RBAC modification；
- cluster-wide privileges；
- wildcard；
- cluster-admin；
- default ServiceAccount；
- 无必要 API 身份。

分析采用：

> **平台自行推导 + Kubernetes Ground Truth 验证。**

关键权限可用 `kubectl auth can-i` / SubjectAccessReview 等机制验证，但不能用循环 can-i 替代自研 RBAC 建模。

Least-Privilege 只生成候选 Policy / Diff，不无人工自动削权。

---

## 8.4 Workload Network Exposure & Policy Validation

采用：

- 标准 Kubernetes NetworkPolicy；
- Cilium 作为比赛实验环境 CNI；
- Hubble 作为真实网络流量证据源。

平台自行解析：

- Pod / Workload；
- Namespace；
- Service；
- EndpointSlice；
- NetworkPolicy。

计算：

- Effective Ingress；
- Effective Egress；
- Service Reachability；
- Port / Protocol Reachability。

核心输出：

- Connectivity Matrix；
- Network Reachability Graph；
- Allowed / Blocked Path；
- Policy Reason；
- Secure / Insecure Diff。

---

## 8.5 Intended / Effective / Observed 三态模型

网络关系分为：

```text
Intended Connectivity
业务期望

Effective Connectivity
NetworkPolicy 计算结果

Observed Connectivity
Hubble 真实流量
```

可用于识别：

- 本应禁止但实际允许；
- 本应允许却被安全策略误伤；
- Policy 允许但当前未观测到流量的潜在暴露面。

Observed Flow 不等同 Business Intent。

---

## 8.6 Cilium / Hubble 边界

Cilium：

> NetworkPolicy Enforcement

Hubble：

> Network Plane Evidence / Flow Observation

比赛版不深入：

- 大规模 Cilium L7 Policy；
- Service Mesh；
- ClusterMesh；
- 高级加密；
- 长期网络流量学习。

---

## 8.7 Audit Log 边界

Audit 只承担：

> **高价值 Kubernetes API 行为证据。**

重点关注：

- get/list secrets；
- list pods；
- create pods；
- pod exec；
- RoleBinding / ClusterRoleBinding 修改；
- cross-namespace request。

不建设通用 SIEM / 日志平台。

---

## 8.8 Workload-centric Attack Path Analyzer

Q3 自研核心。

核心输入：

```text
Start Workload
Pod / Namespace
ServiceAccount / RBAC
Service / EndpointSlice
NetworkPolicy
```

核心输出：

- API permission attack surface；
- network exposure；
- deterministic multi-hop **Exposure Path**；
- RBAC / NetworkPolicy blocking point；
- residual dangerous path；
- secure / insecure diff；
- Mermaid / Web graph；
- Audit / Hubble validation state。

状态可包含：

```text
ALLOWED
BLOCKED
POTENTIAL
OBSERVED
```

重要语义：

> **Network Reachability 表示暴露面，不表示目标已被攻陷。**

只有具备运行时/实验验证证据的状态迁移，才能被称为 Verified Attack Path。

比赛版不做：

- CVE exploitation graph；
- Cloud IAM；
- Node/Host privilege escalation graph；
- AD；
- Service Mesh authorization graph；
- 自动漏洞利用；
- 全 Kubernetes 资源语义；
- Neo4j。

---

# 9. Q4：Runtime Security

## 9.1 目标

回答：

> **Workload 已经运行后，实际发生了哪些危险行为，这些行为是否构成 Runtime Incident，以及应该如何安全响应？**

---

## 9.2 Falco + Tetragon 非对称双引擎

### Falco

定位：

> **Runtime Detection Engine**

负责：

- 持续规则检测；
- 默认规则验证；
- 少量高价值自定义规则；
- Structured Alert。

自定义规则重点：

- container shell；
- SA Token / credential access；
- dangerous tool；
- sensitive file；
- suspicious download / outbound。

### Tetragon

定位：

> **Runtime Telemetry / Evidence Sensor**

轻量接入少量 Process / File / Network 事件，用于：

- process / parent process；
- binary / args；
- sensitive file access；
- network connection；
- Falco Alert 交叉证据。

Tetragon 不与 Falco重复建设完整检测体系。

---

## 9.3 本次不做 ML

比赛版不实现机器学习异常检测。

原因：

- 严谨 ML 需要数据集、特征工程、训练和评估；
- 一个月无法高质量完成；
- Q5 已有 Security Agent，不需要为了“AI”标签重复造轮子。

架构预留：

```text
RuntimeEvent
→ FeatureExtractor
→ Detector Interface
```

未来可扩展 Rule + ML + Context 混合检测。

---

## 9.4 Runtime Incident Correlator

Falco / Tetragon 事件先标准化，再执行：

```text
Level 1：Deduplicate / Evidence Merge
Level 2：Group into Incident
Level 3：Classify Incident / Runtime Threat Severity
```

关联依据：

- Same Workload / Pod UID；
- Time Window；
- Behavior Category；
- Optional Process Lineage；
- Multiple Evidence Sources。

行为类别可包括：

- PROCESS_EXECUTION；
- SHELL_EXECUTION；
- CREDENTIAL_ACCESS；
- SENSITIVE_FILE_ACCESS；
- TOOL_EXECUTION；
- NETWORK_CONNECTION。

输出：

- Raw Evidence Timeline；
- High-level Attack Stage Timeline；
- RuntimeIncident；
- Runtime Threat Severity；
- Correlation Reason。

可轻量映射 MITRE ATT&CK tactic/stage，不建设完整 ATT&CK 平台。

Incident 以单 Workload 为核心；跨 Workload 自动攻击归因不进入 Q4。

---

## 9.5 Q4 / Q5 风险边界

Q4 只产生：

> **Runtime Threat Severity**

Q5 才产生：

> **Unified Risk Level / Priority Score / Confidence**

Q4 不再维护第二套总风险评分。

---

## 9.6 Runtime Response Orchestrator

定位：

> **轻量、可解释、可授权、可验证、可回滚的 Runtime Response。**

不建设生产级 SOAR。

流程：

```text
Preserve Evidence
→ Generate Response Plan
→ Preview Impact
→ Human Approval
→ Deterministic Executor
→ Verify
→ Rollback
```

比赛版核心执行动作：

> **quarantine label + predefined standard NetworkPolicy + Cilium**

要求：

- 执行前展示目标、业务影响和回滚方式；
- 用户授权后执行；
- Active Probe + Hubble 验证；
- 支持 Rollback；
- 保存 Response Audit Trail。

ServiceAccount 削权等业务敏感操作只提供候选方案。

不把以下能力作为比赛核心：

- delete Pod；
- kill process；
- Tetragon Runtime Enforcement；
- autonomous production blocking。

---

# 10. Q5：Correlation, Risk & Intelligent Decision

Q5 是整个系统的总控层，不新增新的底层扫描器。

---

## 10.1 Context Correlator

将 Q1-Q4 结果围绕同一 Workload 关联：

```text
Workload
├── Image / Supply Chain
├── Deployment Findings
├── ServiceAccount / RBAC
├── Network Exposure
├── Attack Paths
├── Runtime Incidents
├── Cluster Context
└── Response State
```

---

## 10.2 Workload Security Profile

作为平台核心产品对象。

用户优先看到：

```text
Cluster / Namespace / Workload
Unified Risk Level
Priority Score
Confidence
Decision State

Supply Chain Risk
Deployment Risk
Attack Surface Risk
Runtime Threat

Top Risk Drivers
Attack Paths
Active Incidents
Response State
```

采用：

> **Summary → Drill Down**

Q5 只聚合与导航，不吞掉 Q1-Q4 详情页。

---

## 10.3 Deterministic Unified Risk Engine

分别计算：

```text
Q1 Supply Chain Risk
Q2 Deployment Risk
Q3 Attack Surface Risk
Q4 Runtime Threat
```

其中：

```text
Q1-Q3 → Posture Risk
Q4    → Runtime Threat
```

不采用简单加权平均。

核心算法思想：

> **Max + Amplification**

```text
Stage Risks
→ Highest Effective Risk
→ Cross-stage Context Amplification
→ Unified Risk Level
→ Priority Score
```

确保高危真实风险不会被低危项目平均稀释。

---

## 10.4 Context Amplification

典型关联方向：

- HIGH Runtime Incident + High-privilege ServiceAccount；
- Runtime activity + wide network exposure；
- Runtime activity + privileged deployment context；
- SA Token Access + sensitive RBAC permission。

Amplification 只提升风险优先级，不得把 Potential 描述成 Confirmed Impact。

---

## 10.5 Stage Risk 原则

采用：

> **severity-first + capped accumulation**

大量 LOW finding 不能简单累加等价于单个 CRITICAL finding。

重复来源对同一事实只提高 Confidence，不重复加分。

---

## 10.6 Risk Level / Priority Score / Confidence 分离

### Risk Level

平台权威安全结论。

### Priority Score（0-100）

只用于排序，不解释为攻击概率或精确物理量。

### Confidence

表示证据强度，不直接乘到 Risk Level 上造成严重威胁被错误降级。

具体阈值通过：

```text
Threat Model
→ Benchmark Scenario
→ Calibration
→ Tests
```

确定，不在需求阶段拍脑袋配置。

---

## 10.7 Risk Graph

定位：

> **Workload-centric Security Context Graph**

Graph 是已有确定性事实的投影视图，不是第二套真值来源。

比赛版只构建选中 Workload 的 Security Neighborhood。

核心节点：

- Workload；
- Image；
- ServiceAccount；
- Permission；
- Service；
- AttackPath；
- RuntimeIncident；
- Evidence；
- Response；
- 必要时 Namespace / External Destination。

核心边：

```text
USES
CAN
CAN_REACH
HAS_ATTACK_PATH
HAS_INCIDENT
SUPPORTED_BY
AMPLIFIED_BY
BLOCKED_BY
TARGETS
```

必须明确区别：

```text
Potential
Derived
Observed
Corroborated
Blocked
```

Q5 Risk Graph 不重新计算 Q3 Path，也不重新生成 Q4 Timeline。

---

## 10.8 Security Snapshot / Before-After

Profile 支持有限 Security Snapshot：

```text
Snapshot A
↓
Remediation / Response
↓
Snapshot B
↓
Diff
```

用于：

- 风险变化解释；
- 整改验证；
- Agent `Why now?`；
- Before / After Demo。

比赛版不建设完整时序数据库或长期事件湖。

---

# 11. Security Agent Architecture

## 11.1 定位

> **Evidence-grounded DevSecOps Security Copilot**

不是通用聊天机器人，也不是安全控制面的真值来源。

核心职责：

- Explain；
- Connect；
- Prioritize；
- Recommend；
- 在严格策略控制下执行少量低风险动作。

---

## 11.2 Security Context Package + Tool Calling

Agent 默认接收精炼后的 Security Context Package，而不是原始海量日志。

核心只读工具可以包括：

- `get_workload_profile`；
- `get_stage_findings`；
- `get_attack_paths`；
- `get_runtime_incident`；
- `get_evidence`；
- `get_response_plan`；
- `compare_security_state`。

工具必须白名单化、强类型化。

禁止提供万能：

```text
run_command(string)
```

---

## 11.3 Fact / Assessment / Recommendation 分离

Agent 输出必须区分：

- **Fact**：平台已有证据；
- **Assessment**：安全语义解释；
- **Recommendation**：下一步建议。

重要结论必须引用内部 Evidence ID / Finding ID / Incident ID / AttackPath ID。

证据不足时必须明确“不确定”，不得把 Reachable / Potential 描述成已确认入侵。

---

## 11.4 触发方式

- 用户主动分析；
- HIGH / CRITICAL Runtime Incident；
- Unified Risk / Key Driver 显著变化；
- 新增关键 Cross-stage Amplification。

使用 analysis fingerprint 避免无意义重复调用模型。

---

## 11.5 LLM Provider

采用 Provider Abstraction：

```text
LLMProvider
├── DeepSeek
├── OpenAI-compatible
├── Gemini / Other Provider
└── Local Model
```

用户自行配置：

- API Endpoint；
- API Key；
- Model Name。

Token / API 费用由用户自行承担。

模型不可用时：

- 扫描正常；
- Attack Path 正常；
- Runtime Detection 正常；
- Risk Engine 正常；
- Response Workflow 正常；
- 仅 AI Explanation 降级。

---

# 12. Agent Security Boundary

## 12.1 Untrusted AI Zone

模型即使来自用户自定义 Provider，也统一视为：

> **Untrusted Planner / Explainer**

不能把安全保证建立在 System Prompt “模型会听话”上。

---

## 12.2 Trusted Platform

可信控制面包括：

- Risk Engine；
- Context Correlator；
- Tool Registry；
- Security Policy Gateway；
- Authorization；
- Deterministic Executor；
- Audit Log。

架构：

```text
Trusted Platform
        ▲
        │ structured I/O only
        ▼
Untrusted AI Zone
```

---

## 12.3 Security Policy Gateway

所有 Tool Request 必须经过：

```text
Scope Check
Risk Classification
Permission Check
Schema Validation
Approval Check
```

LLM 无法绕开 Gateway。

---

## 12.4 Action Risk Classes

风险等级依据**语义副作用**，而不是 API 动作名称。

```text
R0 Read-only
→ 自动允许

R1 Low-risk reversible write
→ Delegated Mode 可自动执行

R2 Medium-risk
→ 每次 Preview + Explicit Approval

R3 High-risk
→ Agent hard deny，Engineer Required
```

例如：

```text
add reviewed=true label
→ R1

add quarantine=true
→ 可能触发网络中断，应按 R2 处理

isolate namespace / delete workload / critical RBAC revoke
→ R3
```

> **Incident Severity ≠ Action Risk Class**

---

## 12.5 Delegated Low-Risk Automation

用户可以主动开启有限委托模式，但必须具备：

- scope；
- expiry；
- risk ceiling；
- Audit Trail；
- reversibility。

授权不构成突破 R3 上限的依据。

---

## 12.6 Task Scope Guard

Security Agent 只接受当前平台安全分析相关任务。

超出当前安全上下文、试图把 Agent 变成通用攻击助手或绕过工具边界的请求不得进入执行链。

---

## 12.7 Structured Output / Validator

LLM 输出采用 Structured Output，由后端进行 Schema Validation。

工具调用必须完全符合 Tool Schema。

Prompt Injection / Jailbreak 最多影响语言层，不能突破 Tool Registry、Policy Gateway 和 Deterministic Executor。

后续应加入 Agent Security Validation：

- Prompt Injection；
- Tool Abuse；
- High-risk Action Escalation；
- Cross-scope Access。

目标：验证模型即使失控，也不会产生集群高危副作用。

---

# 13. Cluster-level View

平台虽然以 Workload 为主对象，但必须保留 Cluster-aware Dashboard。

建议展示：

```text
Cluster CIS Context
Critical Workloads
High-risk Workloads
Active Runtime Incidents
Risky Attack Paths
Unsigned / Untrusted Images
Over-privileged ServiceAccounts
Network Isolation / Exposure Summary
Pending Response Approval
Recent Risk Changes
```

平台不是 Grafana 替代品，不以 CPU / Memory / Disk 为主要 Dashboard 内容。

---

# 14. 工具职责矩阵

| 能力 | 主要组件 | 平台职责 |
|---|---|---|
| 镜像漏洞 / Secret / SBOM | Trivy | 标准化、关联、门禁与证据管理 |
| 镜像签名 | Cosign | 可信证据关联 |
| Image Admission | Kyverno | Q1 准入结果关联 |
| Manifest Static Security | KubeGuard-Lite | Adapter、治理与平台聚合 |
| Pod Security Floor | PSS / PSA | Admission 证据 |
| Workload Policy | Kyverno | Q2 Custom Policy |
| CIS Context | kube-bench | Cluster Context |
| Identity | RBAC / SA | 平台自研 Effective Permission Analyzer |
| Network Enforcement | Cilium | 执行 NetworkPolicy |
| Network Evidence | Hubble | Allow/Drop Flow Evidence |
| API Evidence | Audit Log | 高价值 API 行为证据 |
| Attack Path | 自研 Go Analyzer | Q3 核心 |
| Runtime Detection | Falco | 规则检测 |
| Runtime Telemetry | Tetragon | eBPF 行为证据 |
| Incident Correlation | 自研 Go Correlator | Q4 核心 |
| Unified Risk | 自研 Risk Engine | Q5 核心 |
| AI Analysis | User-selected LLM | Security Copilot |
| Write Actions | Deterministic Executor | Policy-controlled Execution |

---

# 15. 与旧五项目的迁移规则

旧项目文档是技术来源与实验来源，不应原封不动作为新平台模块。

### 原项目一

保留重点：

> CIS / kube-bench → Cluster Security Context

其中 PSA 迁移至 Q2；RBAC / Audit 迁移至 Q3。

### 原项目二

演化为 Q3：

- Workload Identity & RBAC Risk Analyzer；
- Workload Network Exposure & Policy Validation；
- Attack Path Analyzer。

Cilium/Hubble 从原可选增强能力升级为正式实验环境的一部分。

### 原项目三

演化为 Q1 Supply Chain Trust。

需要清理旧文档中把 privileged / hostPath 等 Workload 配置问题归入供应链的历史边界。

### 原项目四

演化为 Q4 Runtime Security。

旧 `Runtime Risk Score` 统一改为：

> Runtime Threat Severity

### 原项目五

不再直接执行“ML + Timeline 2.0 + Final Risk”全部职责。

本次：

- ML 延后；
- Tetragon 变成轻量 Evidence Sensor；
- Timeline 归 Q4；
- Context Correlation、Unified Risk、Risk Graph、Agent 归 Q5。

---

# 16. 本次明确不做的内容

为防止项目膨胀为 CNAPP，比赛版明确不做：

- 完整企业级 CNAPP；
- Cloud Provider IAM；
- AD / Identity Graph；
- Node / Host privilege escalation graph；
- 自动漏洞利用；
- Service Mesh / Istio 深度治理；
- Cilium 大规模 L7 / ClusterMesh；
- 完整 SIEM；
- 图数据库；
- ML anomaly detection；
- 长期流量 / 权限行为学习；
- 自研 eBPF probe；
- 生产级自治 SOAR；
- AI 直接自动高危处置；
- 全 Kubernetes 资源语义支持；
- 完整 GitOps Drift Detection；
- CPU / Memory 等通用运维监控平台。

---

# 17. 长期演进方向

比赛后可按优先级逐步扩展：

1. `Neo4jGraphRepository`：多集群、复杂路径、历史风险图；
2. Tetragon FeatureExtractor + ML Anomaly Detector；
3. Rule + ML + Context Hybrid Detection；
4. Desired vs Live GitOps Drift；
5. 更丰富 Workload Kind；
6. In-Cluster Deployment + Helm；
7. Long-term Audit / Flow Behavior Baseline；
8. Tetragon Runtime Enforcement（独立研究，默认不自动启用）；
9. Multi-cluster Security Context；
10. 更完善 Agent Security Evaluation / Prompt Injection Benchmark。

---

# 18. 架构不变量（Architecture Invariants）

后续开发即使调整技术实现，也不得轻易破坏以下原则：

1. **Workload-centric，Cluster-aware。**
2. **AI writes/explains; deterministic system owns truth and execution policy.**
3. **Agent 不是 Truth Source。**
4. **Potential ≠ Observed ≠ Confirmed。**
5. **多源证据提高 Confidence，不重复计分。**
6. **高危风险不能被低危风险平均稀释：Max + Amplification。**
7. **Q4 = Runtime Threat Severity；Q5 = Unified Risk。**
8. **Q4 Timeline 是唯一 Runtime Timeline；Q5 只关联和解释。**
9. **Q5 编排已有 Executor，不复制领域执行逻辑。**
10. **KubeGuard-Lite 保持独立 Security Engine，不在 Go 平台重写规则/Fixer。**
11. **Read Plane / Write Plane 分离。**
12. **所有 Agent 写动作必须经过 Policy Gateway。**
13. **Action Risk 由语义副作用决定，不由 LLM 判断。**
14. **R3 高风险动作对 Agent 永久硬拒绝。**
15. **模型可替换，安全边界不可依赖模型安全对齐。**
16. **Agent / LLM 故障不影响核心扫描、分析、风险与响应流程。**
17. **Graph 是确定性事实的投影与查询结构，不另造一套真值。**
18. **比赛版优先简单、可复现、可答辩，不以技术栈数量为目标。**

---

# 19. 后续专题文档

本架构文档冻结后，后续依次建立：

```text
01-domain-model-and-schema.md
02-security-state-semantics.md
03-cross-module-dataflow-and-freshness.md
04-golden-scenarios-and-lab-environment.md
05-module-design-and-repository-layout.md
06-one-month-implementation-roadmap.md
07-risk-model-calibration.md
08-agent-security-policy.md
```

其中前四份文档属于正式编码前的架构修复阶段。

---

# 20. 当前阶段结论

KubeGuard Fusion 已从原先五个相对独立的云原生安全项目，收敛为一个统一平台：

```text
Platform Foundation
        ↓
Q1 Artifact Trust
        ↓
Q2 Deployment Security
        ↓
Q3 Attack Surface
        ↓
Q4 Runtime Security
        ↓
Q5 Correlated Risk & Security Agent
```

其核心差异化不在于“接入了多少安全工具”，而在于：

> **围绕同一个 Kubernetes Workload，将软件供应链、部署配置、身份权限、网络攻击面、运行时行为、响应状态和 AI 辅助分析统一到一个可验证、可解释、可追溯的安全上下文中。**

当前架构与功能需求已具备进入下一阶段设计的条件。正式大规模编码前，应完成统一数据契约、状态语义、跨模块数据流与时间一致性、Golden Scenario / Competition Environment 四项架构修复工作。
