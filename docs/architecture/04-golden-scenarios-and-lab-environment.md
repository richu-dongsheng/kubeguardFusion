# KubeGuard Fusion — 04 Golden Scenarios & Competition Lab Environment

> 文档版本：v0.1  
> 文档状态：**比赛环境与演示主路径冻结候选版**  
> 适用基线：`KubeGuard Fusion 项目架构需求规划 v0.1`、`01-domain-model-and-schema.md`、`02-security-state-semantics.md`、`03-cross-module-dataflow-and-freshness.md`  
> 目标：冻结比赛版实验集群、组件组合、演示应用、两条 Golden Scenario、5 分钟初赛 Demo 主路径、基础验证指标与功能裁剪边界。  
> 说明：本文确定“比赛版到底演示什么、在哪跑、怎样证明它真的有效”。Repo 目录、SQLite 表结构、详细开发任务拆分继续放在后续文档。

---

# 0. 比赛约束与设计目标

依据官方作品挑战赛说明，网络初赛需要提交作品报告、PPT、5 分钟以内演示视频、源代码/可执行程序和部署运行说明；初赛评分同时关注创新性、技术性、完成程度、应用潜力和材料规范性。

因此比赛版的首要目标不是“接入最多工具”，而是：

> **形成一条可运行、可复现、可验证、可解释的完整主故事线。**

比赛版所有能力都必须服务以下闭环：

```text
Discover
→ Validate
→ Correlate
→ Explain
→ Respond
→ Verify
```

---

# 1. 比赛版总体演示定位

最终 Demo 不从工具菜单开始，而从一个 Kubernetes Workload 开始。

主角固定为：

```text
payment/payment-api
```

用户操作：

```text
选择 Cluster
→ 选择 payment/payment-api
→ Analyze
```

平台围绕同一个 Workload 展示：

```text
Q1 Supply Chain
Q2 Deployment Security
Q3 Identity / Network Attack Surface
Q4 Runtime Incident
Q5 Unified Risk / Agent / Response
```

演示核心不是：

```text
“我安装了 Trivy、Falco、Tetragon、Cilium……”
```

而是：

> **同一个 Workload 为什么从“看起来安全”逐步暴露出真实风险，以及平台如何把分散证据关联为一个可验证的安全决策。**

---

# 2. 比赛实验环境总体拓扑

比赛版采用：

> **Out-of-Cluster Control Plane + 独立 Linux Kubernetes Lab**

推荐主拓扑：

```text
Windows Host
│
├── VS Code / Development
├── KubeGuard Fusion
│   ├── Go Backend
│   ├── Web Frontend
│   ├── KubeGuard Adapter
│   ├── Risk Engine
│   └── Security Agent
│
└──────── kubeconfig / API ────────┐
                                   │
                                   ▼
                         Ubuntu Linux VM
                         Kubernetes Lab
                                   │
                   ┌───────────────┴────────────────┐
                   │                                │
              Kubernetes                        Security Stack
                   │                                │
          demo microservices             Cilium / Hubble
          RBAC / NetworkPolicy            Kyverno
          Synthetic Secrets               Falco
                                          Tetragon
                                          kube-bench
```

核心原因：

1. 保持总架构既定的 Out-of-Cluster 模式；
2. Windows 主机继续作为主要开发环境；
3. eBPF / runtime sensor 放在真正 Linux 内核中；
4. 不把平台自身部署进 Kubernetes，避免本次比赛增加 Helm、Ingress、HA、PV 等非核心工作；
5. 比赛环境重建时，应用与安全传感器集中在一个 Linux Lab 中，更容易复现。

---

# 3. Kubernetes Lab 选型

## 3.1 主方案

比赛版首选：

> **Ubuntu LTS VM + 单集群 K3s + Cilium**

理由：

- 比 kubeadm 更快搭建和重建；
- 比在 Windows Docker 中嵌套 Kind 更适合 Falco / Tetragon 等 Linux runtime/eBPF 传感器；
- 单节点即可完成本项目绝大多数 Workload、RBAC、NetworkPolicy、Runtime 场景；
- 不把“多节点”误当成比赛创新点；
- 减少一个月内基础设施调试成本。

K3s 仅作为实验集群发行版，不改变平台对 Kubernetes API 的标准化抽象。

---

## 3.2 为什么比赛版不强求多节点

当前平台主要研究：

```text
Workload
→ Artifact
→ Deployment Configuration
→ ServiceAccount / RBAC
→ Service / NetworkPolicy
→ Runtime Behavior
```

这些核心安全问题不依赖三节点集群才能展示。

因此比赛版：

```text
Single Linux Node
```

即可作为主环境。

Node 只作为 Cluster Context，不建立 Node Risk Engine。

后续若有时间，可增加第二节点，但不得因此推迟 P0 功能。

---

## 3.3 环境资源建议

面向 32GB Windows 主机，建议 Linux VM 初始资源：

```text
vCPU: 6
RAM: 12~16 GB
Disk: 80 GB+
```

如果主机同时运行较多开发工具，可先：

```text
4 vCPU / 10~12 GB
```

进行 Infrastructure Spike，再根据 Falco/Tetragon/Cilium 资源占用调整。

此值是比赛实验建议，不属于平台协议。

---

# 4. 比赛版组件职责冻结

| 组件 | 比赛职责 | 是否 P0 |
|---|---|---:|
| Kubernetes / K3s | Live Workload 运行环境 | 是 |
| Cilium | NetworkPolicy 执行 | 是 |
| Hubble | 网络 FORWARDED / DROPPED 证据 | 是 |
| Kyverno | Q1 Image Policy + Q2 Workload Policy | 是 |
| KubeGuard-Lite | Q2 Manifest Static Security Engine | 是 |
| Trivy | Q1 镜像漏洞 / Secret / SBOM 相关证据 | 是 |
| Cosign | Q1 镜像签名与验证 | 是 |
| kube-bench | Q3 Cluster Security Context | 是，但只做轻量 |
| Falco | Q4 主 Runtime Detection | 是 |
| Tetragon | Q4 Runtime Telemetry / Evidence | 是，轻量接入 |
| Kubernetes Audit | Q3 高价值 API 行为证据 | 是，最小规则集 |
| Go Attack Path Analyzer | Q3 自研核心 | 是 |
| Go Runtime Incident Correlator | Q4 自研核心 | 是 |
| Go Risk Engine | Q5 自研核心 | 是 |
| Security Agent | Q5 解释 / 推荐 / 受控工具 | 是 |
| Neo4j | 不进入比赛版 | 否 |
| ML Anomaly Detection | 不进入比赛版 | 否 |

---

# 5. Infrastructure Spike：正式开发前的环境闸门

在大量写业务代码前，必须先用 1~2 天完成一次 Infrastructure Spike。

目标不是开发功能，而是验证环境组合能否共同工作。

必须通过以下检查：

```text
S1  K3s API 可被 Windows / 平台通过 kubeconfig 访问
S2  client-go 可以 list Deployment / Pod / SA / NetworkPolicy
S3  Cilium 正常，NetworkPolicy 可实际阻断流量
S4  Hubble 能看到至少一次 FORWARDED 与 DROPPED
S5  Falco 能对容器 shell 行为输出结构化 Alert
S6  Tetragon 能输出至少一次 process exec 结构化事件
S7  Kyverno 能产生一次明确的 ALLOW/DENY Admission 结果
S8  Trivy 能扫描 demo image
S9  Cosign 能完成 demo image sign / verify
S10 kube-bench 能产生可解析基线结果
S11 Kubernetes Audit 能记录一次受控 API 行为
```

只有核心项通过后，才进入全速业务开发。

如果某组件出现兼容性问题，优先顺序：

```text
先修环境
→ 再决定轻量替代接入方式
→ 最后才考虑调整组件
```

不得在第三周才第一次验证 Falco/Tetragon/Cilium 能否共存。

---

# 6. Demo Application：固定三层实验业务

比赛版只维护一个小而稳定的实验业务，不再建设大型业务系统。

建议：

```text
frontend
   ↓
payment-api
   ↓
demo-db
```

Namespace 可以简化为：

```text
demo
```

或为强调隔离采用：

```text
frontend
payment
database
```

比赛优先减少无意义复杂度，推荐先单 Namespace + 明确 Labels；如果 Q3 跨 Namespace 能稳定实现，再升级为多 Namespace。

核心 Workload：

```text
Deployment/frontend
Deployment/payment-api
Deployment/demo-db
```

其中比赛主角固定：

```text
Deployment/payment-api
```

---

# 7. Synthetic Security Assets

为了让实验合法、可重复、不会泄露真实信息，比赛环境使用专门的合成安全对象。

例如：

```text
Secret/demo-business-secret
value = COMPETITION_DEMO_ONLY
```

ServiceAccount：

```text
payment-sa
```

故意准备：

```text
secure RBAC
insecure RBAC
```

网络策略准备：

```text
normal policy
quarantine policy
```

镜像准备：

```text
trusted/signed demo image
intentionally unsigned demo variant
```

Manifest 准备：

```text
safe manifest
intentionally insecure manifest
```

所有“攻击行为”只发生在自有实验集群和合成数据上。

---

# 8. Golden Scenario A：Prevented Before Runtime

## 8.1 目标

证明：

> **平台不仅会在容器出事以后报警，还能在制品/部署进入运行态前阻止明显风险。**

Scenario A 主要覆盖：

```text
Q1 + Q2
```

---

## 8.2 场景输入

准备一个“候选但不安全”的部署版本：

```text
Image:
- unsigned demo image
- 可保留少量可解释漏洞/风险

Manifest:
- privileged=true 或 allowPrivilegeEscalation=true
```

注意：

> Q1 和 Q2 的风险必须分别属于各自边界，不能为了 Demo 再次混淆。

---

## 8.3 运行路径

```text
Candidate Image + Manifest
   ↓
Q1 Trivy / Digest / Cosign
   ↓
Q2 KubeGuard
   ↓
Finding:
  unsigned image
  privileged workload
   ↓
CI/Admission-style Gate
   ↓
Kyverno Image Verification
PSA / Kyverno Workload Policy
   ↓
DENY
   ↓
PREVENTED
```

展示重点：

```text
Finding ACTIVE on candidate
≠ risk remediated

ControlDecision DENY
→ deployment PREVENTED
```

这直接验证 01/02 状态模型。

---

## 8.4 修复与复测

随后只展示一个简短修复闭环：

```text
sign trusted image
+
修复 dangerous manifest
   ↓
KubeGuard rescan
   ↓
Admission retry
   ↓
ALLOW
```

不用在 Scenario A 内深入 Runtime。

---

## 8.5 Scenario A 成功判据

至少有：

```text
A1 Q1 Finding + Evidence
A2 Q2 Finding + Evidence
A3 Admission DENY ControlDecision
A4 PREVENTED 状态正确
A5 Fix/Sign 后重新验证通过
A6 Before / After 可在报告或 Snapshot 中比较
```

---

# 9. Golden Scenario B：Post-admission Compromise

这是比赛主英雄场景。

## 9.1 核心故事

> 即使 Q1/Q2 已通过，应用运行后仍可能因业务层漏洞、凭据滥用或入侵行为产生风险；因此需要 Q3-Q5。

初始状态：

```text
Image signed / trusted
Q1 PASS

Manifest security context acceptable
Q2 PASS
```

但故意保留一个**不属于 Q2 的真实攻击面**：

```text
payment-sa has sensitive permission
+
payment-api can reach demo-db
```

即：

```text
Q3 Attack Surface = HIGH
```

---

# 10. Scenario B 的 Q3 基线

平台分析：

```text
payment-api
   ↓ uses
payment-sa
   ↓ can
get demo-secret
```

以及：

```text
payment-api
   ↓ CAN_REACH
demo-db
```

输出：

```text
RBAC Permission Matrix
Connectivity Matrix
Exposure Path
Risky residual path
```

状态：

```text
DERIVED
ALLOWED
```

此时必须强调：

> “这是潜在攻击面，还没有证明攻击已经发生。”

---

# 11. Scenario B 的受控运行时行为

在自有实验 Pod 中触发少量、稳定、可重复的行为：

```text
1. execute shell
2. access ServiceAccount token path
3. use synthetic credential/API request
4. optional controlled connection toward demo-db
```

比赛版不追求真实漏洞利用链。

可以通过：

```text
lab trigger script
```

明确触发这些受控行为。

目标不是展示攻击技巧，而是生成稳定安全证据。

---

# 12. Q4 预期证据链

Falco：

```text
DETECTED shell / credential-related behavior
```

Tetragon：

```text
OBSERVED process exec / file access / network connect
```

Audit：

```text
OBSERVED API request
```

Hubble：

```text
OBSERVED network flow
```

平台：

```text
Runtime Adapter
   ↓
Evidence
   ↓
Incident Correlator
   ↓
RuntimeIncident
```

预期 Incident：

```text
SHELL_EXECUTION
+
CREDENTIAL_ACCESS
+
optional NETWORK_CONNECTION
```

如果 Falco + Tetragon 对同一行为均命中：

```text
AssertionLevel = CORROBORATED
```

而不是重复风险计分。

---

# 13. 可选的 Confirmed Demo Evidence

为了演示：

```text
Potential ≠ Observed ≠ Confirmed
```

可以准备一个**合成 Secret**。

实验路径：

```text
Q3:
payment-sa can get demo-secret
→ DERIVED capability

Q4:
token access
→ OBSERVED/CORROBORATED

Audit:
GET demo-business-secret
response success
→ CONFIRMED API access
```

仅使用：

```text
competition demo secret
```

不要使用真实凭据或真实业务数据。

该子场景价值很高，但如果时间紧，可以作为 P1；核心 Demo 不依赖真实 Secret 内容展示。

---

# 14. Q5 Max + Amplification 主演示

Scenario B 的关键不是单个告警，而是：

```text
Runtime Incident = HIGH
+
ServiceAccount sensitive permission = HIGH context
+
Network exposure = ALLOWED
```

触发：

```text
RISK.AMP.RUNTIME_CREDENTIAL_PLUS_SENSITIVE_RBAC
```

形成：

```text
Base = highest effective risk
   ↓
Context Amplification
   ↓
Unified Risk = CRITICAL
```

Dashboard 需要能回答：

```text
为什么是 CRITICAL？
```

而不是只显示数字。

---

# 15. Security Agent 在 Golden Scenario 中的职责

Agent 只需高质量完成三件事：

```text
1. Explain why CRITICAL
2. List key evidence IDs
3. Recommend next action
```

期望回答逻辑：

```text
Fact:
- Runtime shell observed
- Token access observed
- payment-sa can read synthetic secret

Assessment:
- Runtime activity and sensitive identity privilege form a high-risk credential-abuse condition

Recommendation:
- preserve evidence
- quarantine payment-api
- review payment-sa permission
```

Agent 不自己修改 RiskDecision。

---

# 16. Golden Scenario 的响应闭环

用户在 CRITICAL Incident 页面：

```text
[Preview Quarantine]
```

平台展示：

```text
Target:
payment/payment-api

Action:
quarantine label + predefined NetworkPolicy

Impact:
Ingress/Egress may be blocked

Risk Class:
R2

Rollback:
remove quarantine label
```

用户明确批准：

```text
Approval
  ↓
Policy Gateway
  ↓
Deterministic Executor
  ↓
quarantine label
  ↓
Cilium NetworkPolicy
```

验证：

```text
Before:
Hubble FORWARDED

After:
Hubble DROPPED
```

状态：

```text
Action SUCCEEDED
→ verification
→ Action VERIFIED

Incident CONTAINED
→ VERIFIED
```

---

# 17. Scenario B 最终闭环

完整主路径：

```text
Trusted Artifact
   ↓
Safe Deployment Config
   ↓
Residual Q3 Attack Surface
   ↓
Controlled Runtime Behavior
   ↓
Falco + Tetragon + Audit/Hubble Evidence
   ↓
Runtime Incident
   ↓
Context Refresh
   ↓
Max + Amplification
   ↓
CRITICAL Unified Risk
   ↓
Security Agent Explanation
   ↓
Human-approved Quarantine
   ↓
Cilium Enforcement
   ↓
Hubble Verification
   ↓
Before / After Snapshot
```

这条链是比赛作品的核心故事。

---

# 18. 两条 Golden Scenario 的关系

Scenario A：

```text
Risk discovered before runtime
→ PREVENTED
```

回答：

> “平台能不能把风险尽量前移阻断？”

Scenario B：

```text
Artifact/configuration passes
→ runtime compromise still possible
→ detect/correlate/respond
```

回答：

> “即使前面的控制通过，为什么仍需要全生命周期安全？”

两条场景共同证明：

> **没有任何单一安全层可以替代其他层。**

也解决此前的 Demo 悖论：

```text
如果 Q1/Q2 门禁真的有效，
为什么还有危险 Workload 能进入 Q4？
```

因为 Scenario B 并不是“绕过前置安全”，而是在一个前置合规的 Workload 上模拟运行时入侵。

---

# 19. 5 分钟初赛视频主路径

官方演示视频不超过 5 分钟，因此比赛版必须围绕一条极短主线。

推荐时间：

## 0:00 - 0:25

问题与产品：

```text
传统 Kubernetes 安全工具碎片化
KubeGuard Fusion 以 Workload 统一 Q1-Q5
```

只展示一张架构图 + Dashboard。

---

## 0:25 - 1:05

Scenario A 快速展示：

```text
unsigned image / dangerous manifest
→ Q1/Q2 finding
→ Admission DENY
→ PREVENTED
```

不展开工具安装细节。

---

## 1:05 - 1:35

切到 Scenario B 基线：

```text
payment-api
Q1 PASS
Q2 PASS
Q3 HIGH
```

展示：

```text
payment-sa sensitive permission
+
demo-db reachable
```

---

## 1:35 - 2:35

触发运行时实验：

```text
shell
token access
controlled API/network action
```

马上展示：

```text
Falco Alert
Tetragon Evidence
Runtime Incident Timeline
```

---

## 2:35 - 3:25

Q5：

```text
Max + Amplification
HIGH runtime
+ sensitive SA
→ CRITICAL
```

展示 Risk Drivers 与 Evidence IDs。

---

## 3:25 - 4:00

Agent：

```text
Why CRITICAL?
What should I do?
```

重点展示 grounded explanation，不长聊。

---

## 4:00 - 4:40

响应：

```text
Preview Quarantine
→ Human Approval
→ Cilium
→ Hubble FORWARDED → DROPPED
```

---

## 4:40 - 5:00

结束：

```text
Before / After
CRITICAL → lower residual risk
Incident VERIFIED
```

最后只总结三个创新：

```text
Workload-centric lifecycle correlation
Max + Amplification risk engine
Policy-constrained Security Agent
```

---

# 20. 现场决赛扩展路径

初赛视频追求短。

如果进入现场决赛，可以展开：

```text
Q1 evidence details
KubeGuard JSON contract
RBAC effective permission derivation
NetworkPolicy computation
Attack Path graph
Falco/Tetragon correlation reason
RiskDecision amplification details
Policy Gateway denial test
Prompt Injection / Tool Abuse test
Rollback quarantine
Source code walkthrough
```

因此初赛不能为了 5 分钟把代码结构做成无法解释的 Demo hack。

---

# 21. P0：10 月 25 日前必须跑通

P0 是“缺一个都会破坏主故事线”的能力。

## Foundation

```text
Cluster Connector
Workload Discovery
Workload Resolver
WorkloadContext
Basic Evidence Store
```

## Q1

```text
Live image digest
Trivy
Cosign verify
minimal Supply Chain Finding
```

CI Evidence import 可先用固定结构化 artifact，不必先建设复杂 CI 平台。

## Q2

```text
KubeGuard Adapter
stable JSON
KubeGuard finding
one deterministic patch example
Kyverno/PSA admission evidence
```

## Q3

```text
ServiceAccount resolution
effective RBAC permission
NetworkPolicy reachability
one Attack/Exposure Path
Hubble validation
```

## Q4

```text
Falco ingest
Tetragon one high-value evidence path
Incident Correlator
Timeline
Runtime Threat Severity
```

## Q5

```text
Workload Profile
Max + Amplification
RiskDecision
one Risk Graph / relationship visualization
Security Agent explain
```

## Response

```text
Preview
Approval
Quarantine
Hubble verification
Rollback
```

---

# 22. P1：有余力必须争取

```text
SBOM detail page
CI Evidence automatic import
kube-bench richer context
Audit API evidence enrichment
Confirmed synthetic-secret subscenario
Agent Before/After “Why now?”
Agent R1 delegated write demo
Prompt Injection / Tool Abuse security test
more polished Risk Graph
```

---

# 23. P2：比赛前明确不追求

```text
Neo4j
ML anomaly detection
multi-cluster
Helm / production in-cluster deployment
complex Cilium L7
Service Mesh
full GitOps drift
long-term baseline learning
full SOAR
large SIEM
complete ATT&CK platform
```

如果 P0 未完成，禁止投入 P2。

---

# 24. P0 降级规则

比赛时间非常紧，因此提前定义降级规则，避免“全部半成品”。

## Tetragon

目标仍然是接入，但比赛版只要求：

```text
1~2 类高价值 process/file/network evidence
```

不扩成第二套 Falco。

## kube-bench

只需：

```text
scan
structured result
selected high-impact context
```

不建设完整治理。

## Audit

只收：

```text
synthetic Secret API
pod exec / selected high-value API
```

不建设日志平台。

## Security Agent

只保证：

```text
analyze workload
explain risk
recommend response
```

不先做复杂多轮自由对话。

## Risk Graph

先保证：

```text
selected Workload neighborhood
```

不追求全局动态图。

---

# 25. Demo 稳定性原则

比赛演示优先：

> **Deterministic Trigger > Realistic but unstable exploit**

因此：

- 使用 lab trigger script；
- 使用 synthetic secret；
- 使用固定 demo image；
- 使用固定 Workload / Namespace；
- 使用受控 RBAC；
- 使用明确、可恢复 NetworkPolicy；
- 不依赖公网目标；
- 不依赖随机 CVE exploit；
- 不依赖不稳定第三方 API 才能完成主 Demo。

LLM 是唯一允许降级的外部智能服务：

```text
LLM failure
→ deterministic platform still completes Demo
```

如果网络不稳定，比赛材料中应准备离线结构化 Agent Output 样例用于解释，但不能冒充实时调用结果。

---

# 26. Demo Reset

必须准备一个：

```text
scripts/lab-reset
```

目标：

```text
restore trusted image state
restore insecure/secure RBAC variant
restore normal NetworkPolicy
remove quarantine label
restore synthetic secret
clear/mark previous demo incidents
```

要求：

> 5 分钟内能够恢复到可再次演示状态。

更理想目标：

```text
1~2 分钟
```

---

# 27. Demo Fixture 目录约定

后续 Repo Layout 应至少预留：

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

本文只冻结概念，最终目录由 `05-module-design-and-repository-layout.md` 统一。

---

# 28. Golden Scenario 测试证据矩阵

每个比赛能力必须有可截图/可报告证据。

| 阶段 | 证据 |
|---|---|
| Q1 | Trivy result、digest、Cosign verification、Kyverno image decision |
| Q2 | KubeGuard JSON、Finding、Patch Diff、PSA/Kyverno decision |
| Q3 Identity | RBAC matrix、effective permission、validation |
| Q3 Network | Connectivity Matrix、NetworkPolicy reason、Hubble flow |
| Q3 Path | Exposure Path + Block point |
| Q4 | Falco Alert、Tetragon Event、Incident Timeline |
| Q5 | RiskDecision、Amplification reason、Evidence refs |
| Agent | Structured grounded explanation |
| Response | Preview、Approval、Action state、Hubble verification、Rollback |

这张矩阵将直接服务作品报告、PPT 与 5 分钟视频。

---

# 29. 最小量化指标

比赛版不强行制造虚假“大规模性能”。

至少记录：

```text
Analysis latency
Runtime event → Incident latency
Incident → Risk refresh latency
Quarantine → Hubble verified latency
False duplicate merge count / semantic dedup example
```

并报告实验规模：

```text
Workload count
Pod count
Policy count
Finding count
Runtime event count
```

重点是：

> 真实、可复现、有实验条件说明。

---

# 30. 失败场景也要准备

为了证明系统不是“只会成功 Demo”，至少测试：

```text
F1 Kubernetes API unavailable
F2 LLM unavailable
F3 stale RBAC context
F4 Policy Gateway denies R3 action
F5 Response precondition changed
F6 Falco/Tetragon source degraded
```

比赛视频不一定全部展示，但报告/测试材料可体现工程完整性。

---

# 31. 初赛作品材料对应关系

## 报告

重点完整写：

```text
Problem
Architecture
Q1-Q5
Domain/State/Dataflow
Golden Scenarios
Experiment
Evidence
Innovation
Limitations
```

## PPT

重点：

```text
问题
核心架构
3 个创新点
Golden Scenario
量化结果
应用价值
```

## 5 分钟视频

只走第 19 节主路径。

## 源码与部署说明

必须让专家能：

```text
理解组件职责
找到自研核心代码
重建 Lab
触发 Demo
查看结果
```

---

# 32. 比赛版应用价值表达

项目不包装成“实验作业”。

正式场景：

> **面向缺少完整 CNAPP/SOC 平台与专职云原生安全团队的中小型 Kubernetes 团队，提供轻量、可部署的 Workload 生命周期安全风险关联、验证和解释能力。**

主要价值：

```text
工具结果统一到 Workload
减少碎片化
风险优先级可解释
预防与运行时关联
检测与响应闭环
AI 被限制在可控安全边界
```

---

# 33. 三个核心创新点冻结

比赛材料优先围绕以下三项，不再额外堆“创新点”。

## Innovation 1

> **Workload-centric Full-lifecycle Security Correlation**

Q1-Q4 不是工具页面，而是同一 Workload 的连续安全上下文。

## Innovation 2

> **Max + Amplification Deterministic Risk Engine**

高危风险不会被低危项平均稀释，并通过跨阶段上下文明确解释风险放大原因。

## Innovation 3

> **Policy-Constrained Security Agent**

LLM 处于 Untrusted AI Zone；通过 Tool Registry、Security Policy Gateway、R0-R3 Action Risk 和 Human Approval 控制写操作。

---

# 34. 第四项冻结结论

比赛版主环境：

```text
Windows Development Host
+
Ubuntu Linux VM
+
K3s
+
Cilium / Hubble
+
Kyverno
+
Falco
+
Tetragon
+
Audit
+
kube-bench
```

平台继续：

```text
Out-of-Cluster
Go + client-go
Workload-centric
```

比赛只维护两条 Golden Scenario：

```text
A. Prevented Before Runtime
B. Post-admission Compromise
```

5 分钟视频主要讲：

```text
A 快速证明前移防御
+
B 完整展示 Detection → Correlation → Risk → Agent → Quarantine → Verify
```

至此，正式大规模编码前的四项架构修复工作完成：

```text
01 数据是什么
02 状态是什么意思
03 数据怎样流、什么时候仍代表现在
04 在什么实验环境里，用什么故事证明系统真的成立
```
