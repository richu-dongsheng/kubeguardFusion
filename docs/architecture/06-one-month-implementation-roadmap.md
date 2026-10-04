# KubeGuard Fusion — 06 One-Month Implementation Roadmap

> 文档版本：v0.1  
> 文档状态：**比赛提交倒排实施版**  
> 当前日期基线：2026-10-04  
> 网络初赛材料提交硬截止：**2026-10-25 24:00**  
> 实际剩余开发窗口：**22 个自然日（含 10 月 4 日与 10 月 25 日）**  
> 适用基线：总体架构规划 + `01`~`05` 全部冻结文档  
> 目标：把 P0 能力按依赖顺序压缩到截止日前形成可运行、可演示、可测试、可提交的比赛版本，同时给报告、PPT、视频和部署说明留下独立缓冲期。  
> 核心原则：**Feature Complete 早于 Submission Complete；10 月 22 日后禁止主动扩功能。**

---

# 0. 官方硬约束转化为项目管理约束

网络初赛不是“代码写完就行”。最终需要同时交付：

```text
作品报告
作品展示 PPT
≤5 分钟演示视频
源代码
可执行程序
部署运行说明
原创性声明
其他可选证明材料
```

因此项目必须设置两个不同的完成定义：

```text
Feature Complete
= Golden Scenario 可以完整跑通

Submission Complete
= 功能 + 测试 + 报告 + PPT + 视频 + 源码包 + 部署说明全部完成
```

比赛版硬冻结：

```text
10/22 Feature Freeze
10/24 Submission Candidate Freeze
10/25 只做最终验证 / 上传 / 处理意外
```

10 月 25 日不得安排新功能开发。

---

# 1. 总体战略：按 Vertical Slice 交付，不按“模块学完再集成”

禁止开发方式：

```text
先写完 Foundation
再写完 Q1
再写完 Q2
……
最后一天才第一次集成
```

采用：

> **Skeleton → Vertical Slice → Stage Expansion → Golden Path → Hardening**

每完成一个阶段，都必须能从 API/UI 看到真实结果。

主关键路径：

```text
Infrastructure Spike
  ↓
Foundation + Domain + Storage
  ↓
Workload selected → Profile skeleton
  ↓
Scenario A: Q1/Q2 preventive loop
  ↓
Q3 Attack Surface
  ↓
Q4 Runtime Incident
  ↓
Q5 Risk Decision
  ↓
Response + Verification
  ↓
Agent Explanation
  ↓
Golden Scenario A/B E2E
  ↓
Submission Package
```

---

# 2. 版本里程碑

| Milestone | 最晚日期 | 必须达到的结果 |
|---|---:|---|
| M0 Environment Ready | 10/06 | K3s + Cilium/Hubble + Kyverno + Falco/Tetragon 等核心环境验证 |
| M1 Platform Skeleton | 10/08 | 可连接集群、列 Workload、Analyze Job、SQLite/Evidence Store、Profile 骨架 |
| M2 Preventive Loop | 10/11 | Scenario A Q1/Q2 Finding → DENY/PREVENTED → 修复/复测 |
| M3 Attack Surface | 10/14 | RBAC + Network + Exposure Path + Hubble Evidence |
| M4 Runtime Incident | 10/17 | Falco/Tetragon → Evidence → Incident → Timeline |
| M5 Unified Decision | 10/20 | Freshness + Max/Amplification + Profile + Quarantine Verify |
| M6 Golden Path RC | 10/22 | Scenario A/B 端到端稳定跑通，功能冻结 |
| M7 Submission RC | 10/24 | 报告/PPT/视频/源码包/部署说明全部完成 |
| M8 Submitted | 10/25 | 最终校验并上传，不开发新功能 |

任何 Milestone 延误超过 1 天，立即执行本文的裁剪规则。

---

# 3. Phase 0 — Infrastructure Spike

## 10/04：Repo Bootstrap + Spike 准备

当天目标不是写大量业务代码，而是把“可开始工程实现”的地基一次搭好。

任务：

```text
1. 创建 05 冻结的 Repo 骨架
2. 初始化 Go module
3. 初始化 web/ React+TS+Vite
4. 创建 configs/*.example.yaml
5. 创建 var/ 并 gitignore
6. 放入 docs/architecture/ 01~06 文档
7. 创建 lab / policies / scripts 基础目录
8. 确认 Ubuntu VM 资源
9. 列出 Spike 所需组件版本矩阵
10. 写 scripts/verify/environment-smoke.* 初版
```

当天 DoD：

```text
go test ./... 能执行
frontend 能启动空页面
server 能启动 /health
repo 目录与 05 一致
```

禁止：当天开始写 Risk Engine。

---

## 10/05：Spike A — Kubernetes / Network / Admission

优先验证最容易决定整个 Lab 是否成立的组件：

```text
K3s
Cilium
Hubble
Kyverno
Kubernetes API connectivity
client-go
```

必须验证：

```text
Windows → kubeconfig → K3s API
client-go list Deployment/Pod/SA/NetworkPolicy
Cilium ready
Hubble FORWARDED
Hubble DROPPED
Kyverno 明确 ALLOW/DENY
```

当天产物：

```text
docs/experiments/infrastructure-spike-network.md
截图/命令/版本/失败记录
```

---

## 10/06：Spike B — Runtime / Supply Chain / Baseline

验证：

```text
Falco structured alert
Tetragon process exec event
Audit selected API record
Trivy demo image scan
Cosign sign/verify
kube-bench parseable result
```

当天必须做一次 Go/No-Go 审计。

### M0 Gate

最低通过线：

```text
Kubernetes API        PASS
Cilium/Hubble         PASS
Kyverno               PASS
Trivy/Cosign          PASS
Falco                 PASS
Tetragon              PASS or accepted lightweight degradation
```

Audit/kube-bench 可以降低为 P1 richness，但接口不能推翻。

如果 M0 不通过：

> **不允许靠“以后应该能跑”继续堆上层功能。**

---

# 4. Phase 1 — Platform Skeleton

## 10/07：Domain + Persistence + Cluster Foundation

实现：

```text
internal/domain
Freshness/State enums
SQLiteStore skeleton
EvidenceFS
Config loader
ID generator
ClusterReader
SourceHealth basic model
```

优先把 01/02 的 struct 真正落地。

测试重点：

```text
JSON snake_case
Enum validation
ObjectRef
Repository round-trip
Sensitive field not logged
```

DoD：

```text
能够保存/查询 AnalysisRun、Evidence、Finding 的最小记录
```

---

## 10/08：Workload Discovery → Analyze Job → Profile Skeleton

实现：

```text
WorkloadDiscovery
WorkloadResolver
OwnerResolver
ContextCollector minimal
AnalysisService skeleton
in-process job worker
GET workloads
POST analyses
GET analysis status
Profile skeleton endpoint
```

前端最小页面：

```text
Cluster Health
Workload List
Analyze button
Analysis status
Empty Stage Cards
```

### M1 Gate

必须能完成：

```text
打开 Web
→ 看到真实 Cluster
→ 选择 Deployment/payment-api
→ Analyze
→ 得到 analysis_run_id
→ Profile 页面显示真实 Workload identity / Pods / image digest
```

如果做不到，后续 Q1-Q5 暂停。

---

# 5. Phase 2 — Scenario A：Preventive Loop

## 10/09：Q2 优先 — KubeGuard Integration

先接最成熟、最可控的已有资产。

任务：

```text
Vendor/pin KubeGuard-Lite release
确认 stable JSON contract
KubeGuard Adapter
Live Workload → Manifest Normalizer
Finding mapping
raw_ref evidence
```

必须测试：

```text
privileged / allowPrivilegeEscalation 等至少 2 条规则
schema_version / engine_version / rule_id
canonical_key
```

当天结束时：

```text
payment-api → Q2 Finding 可以在 Profile 显示
```

---

## 10/10：Q1 — Image Identity / Trivy / Cosign

实现：

```text
ActiveImageDigestSet
Trivy Adapter
Cosign Adapter
Q1 Analyzer
Supply Chain Findings
SourceHealth
```

优先只完成：

```text
Digest
Vulnerability summary
Signature verification
```

SBOM detail page 暂不做。

当天结束：

```text
同一个 Workload Profile 同时出现 Q1 + Q2 真实数据
```

---

## 10/11：Admission Evidence + Scenario A E2E

实现：

```text
Kyverno Image Verification evidence
PSA/Kyverno Workload ControlDecision
PREVENTED semantics
one KubeGuard deterministic remediation path
retry / verify
```

跑通 Scenario A：

```text
unsigned image + insecure manifest
→ Findings
→ DENY
→ PREVENTED
→ sign/fix
→ rescan/retry
→ ALLOW
```

### M2 Gate

必须保存：

```text
Before evidence
ControlDecision
Patch/sign evidence
After evidence
截图/JSON fixture
```

从这一日开始，比赛报告不再是空文档：

```text
Architecture / Scenario A / Experiment Result
```

当天写入初稿。

---

# 6. Phase 3 — Q3 Attack Surface

## 10/12：Identity & RBAC Analyzer

实现：

```text
Workload → SA resolution
Role / ClusterRole
Binding resolution
Effective Permission
high-risk permission classification
RBAC Permission Matrix
validation hook
```

Golden path 必须至少识别：

```text
payment-sa can get synthetic secret
```

测试：

```text
namespace Role
ClusterRole + RoleBinding
ClusterRoleBinding
wildcard
no permission
```

---

## 10/13：Network Analyzer

实现：

```text
Pod/Workload labels
Service selector
EndpointSlice
NetworkPolicy
Effective Connectivity
Connectivity Matrix
```

P0 只保证：

```text
payment-api → demo-db
ALLOWED/BLOCKED
```

Hubble Validation Adapter 接入：

```text
FORWARDED / DROPPED
```

不要在当天扩展 Cilium L7/FQDN。

---

## 10/14：Attack Path + InMemory Graph

实现：

```text
GraphRepository
GraphBuilder
Identity edges
Network edges
BFS/DFS path
Exposure Path
Block point
residual_risk
```

前端：

```text
RBAC summary
Connectivity summary
Attack Path simple visualization
```

### M3 Gate

Scenario B 基线必须成立：

```text
Q1 PASS
Q2 PASS
Q3 HIGH

payment-api
→ USES payment-sa
→ CAN get demo-secret

payment-api
→ CAN_REACH demo-db
```

且 UI/Agent 文案不得说“已入侵”。

---

# 7. Phase 4 — Q4 Runtime Incident

## 10/15：Runtime Adapters

实现：

```text
RuntimeEventSource
CommandStream Adapter
FixtureReplaySource
Falco Adapter
Tetragon Adapter
NormalizedRuntimeEvent DTO
Runtime Evidence mapping
Pod UID → WorkloadRef
PodOwnerCache
```

P0 要求：

```text
Falco shell alert
Tetragon process exec
```

能够归属：

```text
payment/payment-api
```

如果 Live stream 不稳定，Fixture Replay 用于开发测试，但当天仍须保留一次 Live Evidence 成功记录。

---

## 10/16：Incident Correlator

实现：

```text
source-level dedup
cross-source corroboration
same Workload/time window grouping
behavior categories
correlation reasons
Runtime Threat Severity
Timeline
```

Golden pattern：

```text
SHELL_EXECUTION
+
CREDENTIAL_ACCESS
```

至少完成：

```text
Falco + Tetragon shell → one Incident behavior + CORROBORATED
```

---

## 10/17：Runtime Enrichment + Context Refresh

实现：

```text
Audit selected evidence（若 Spike 稳定）
Hubble runtime evidence
SourceHealth degradation
IncidentRefreshCoordinator
TARGETED_REFRESH
```

不要在这里做完整 Audit SIEM。

### M4 Gate

受控触发后必须：

```text
Runtime Event
→ Evidence
→ Workload mapping
→ Incident
→ Timeline
→ HIGH/CRITICAL trigger
→ Context Refresh requested
```

报告开始写 Q3/Q4 实验章节。

---

# 8. Phase 5 — Q5 + Response + Agent

## 10/18：Freshness Gate + Risk Engine

实现：

```text
AnalysisBasis
FreshnessEvaluator
BasisChecker
FreshnessGate
Stage Risk
severity-first + capped accumulation
Max base risk
```

先完成“没有 Amplification 也能正确算”的 Risk Engine。

测试必须覆盖：

```text
PREVENTED 不计当前 residual risk
BLOCKED 不重复抬风险
STALE context 不能产新 authoritative RiskDecision
CRITICAL runtime 不被 LOW findings 平均稀释
```

---

## 10/19：Amplification + Profile + Snapshot + Risk Graph

实现：

至少冻结并编码 2~4 条 Golden Rules：

```text
Runtime credential activity + sensitive RBAC
Runtime activity + wide network exposure
Runtime activity + dangerous deployment context
```

不要一次写几十条。

同时完成：

```text
RiskDecision
WorkloadSecurityProfile
SecuritySnapshot
Before/After diff
Risk Graph simple projection
```

前端形成真正的主页面。

---

## 10/20：Response Workflow

实现：

```text
ActionRegistry
R0-R3 classification
Preview
Approval
precondition_basis
Policy Gateway
QuarantineExecutor
Hubble Verifier
Rollback
Audit Trail
```

Golden response：

```text
Preview Quarantine
→ R2
→ User Approval
→ add quarantine label
→ Cilium enforcement
→ Hubble DROPPED
→ VERIFIED
```

### M5 Gate

必须完成：

```text
Runtime Incident
→ refreshed Q3 context
→ Max + Amplification
→ CRITICAL RiskDecision
→ Quarantine
→ VERIFIED
→ Post-action Snapshot
```

如果这条链没有跑通，不进入任何 P1 功能。

---

## 10/21：Security Agent Minimal Complete

实现最小可信 Agent：

```text
Provider abstraction
Context Selector
Sanitizer
Freshness annotation
Structured output
Validator
Task Scope Guard
read-only tools
```

Golden question：

```text
Why is payment-api CRITICAL?
What should I do next?
```

输出必须：

```text
Fact
Assessment
Recommendation
Evidence IDs
```

P0 Agent 不要求：

```text
复杂多轮记忆
R1 delegated write
自动工具规划几十步
```

Agent provider 挂掉时整个 Demo 仍然成立。

---

# 9. Phase 6 — E2E / Feature Freeze

## 10/22：Golden Scenario A/B 全链回归

当天禁止新增主要功能。

至少完整连续跑：

```text
Scenario A × 3
Scenario B × 3
lab-reset × 3
```

记录：

```text
Analysis latency
Event → Incident latency
Incident → Risk refresh latency
Quarantine → Verified latency
```

执行失败场景：

```text
LLM unavailable
Policy Gateway R3 deny
stale context
precondition changed
sensor degraded
```

### M6 Feature Freeze

当晚建立：

```text
v0.9.0-rc1
```

从这一刻起：

> **只修 Bug、稳定性、文档和演示。禁止主动增加新 Feature。**

---

# 10. Phase 7 — Submission Hardening

## 10/23：测试、源码核查准备、部署包

任务：

```text
go test ./...
frontend production build
integration tests
Scenario A/B e2e
clean environment reinstall test
README
部署运行说明
SOURCE / third-party attribution
LICENSE review
config examples
```

需要确保专家能快速定位自研代码：

```text
q3/identity
q3/network
q3/attackpath
q4/incident
q5/risk
response/policy
agent/*
```

生成可提交源码包前检查：

```text
无 API key
无 kubeconfig
无 token
无 private key
无真实 Secret
无巨大 runtime var/
```

---

## 10/24：材料冻结 + 视频录制

这一天主要不是代码日。

完成：

```text
作品报告 Final Candidate
PPT Final Candidate
5 分钟视频 Final
源码包 Final Candidate
可执行程序 / frontend dist
部署说明 Final
原创性声明准备
其他证明材料
```

视频至少录制两版：

```text
Take A
Take B
```

选择稳定的一版，不赌“一镜到底唯一文件”。

建立：

```text
v1.0.0-submission-rc
```

### M7 Gate

当天结束前必须模拟一次：

> “我是评委，我只拿到提交压缩包，能不能理解、启动、验证、看懂？”

---

# 11. 10/25 — Submission Day

原则：

> **不开发新功能。**

只允许：

```text
最后 smoke test
文件大小检查
命名检查
视频播放检查
PDF/PPT 打开检查
源码压缩包解压检查
部署说明复查
敏感信息扫描
上传
上传后再次确认
```

必须尽量提前于 24:00 完成，不把上传留到最后几十分钟。

最终 tag：

```text
v1.0.0-submission
```

---

# 12. 材料工作不能等到最后三天

开发期间并行维护一条 `Competition Evidence Lane`。

| 日期 | 同步材料任务 |
|---|---|
| 10/06 | 记录 Infrastructure Spike 环境、版本、截图 |
| 10/08 | 截图 Workload discovery / Profile skeleton |
| 10/11 | 完成 Scenario A 实验证据与报告初稿 |
| 10/14 | 完成 Q3 图、矩阵、路径截图 |
| 10/17 | 完成 Q4 Timeline / Evidence 截图 |
| 10/20 | 完成 Q5 Risk / Response 截图 |
| 10/21 | 完成 Agent grounded explanation 截图 |
| 10/22 | 更新全部量化测试数据 |
| 10/23 | 报告/PPT 进入 final editing |
| 10/24 | 视频与全部材料冻结 |

所有截图都建议记录：

```text
截图编号
对应功能
对应 Evidence/Incident/Risk ID
实验日期
是否进入报告/PPT/视频
```

避免 10/24 再回头找截图。

---

# 13. 每日开发节奏

每天遵循同一闭环：

```text
A. 先写当天 Acceptance Criteria
B. 只给 AI 当前模块合同和已有接口
C. AI 生成实现 / 测试
D. 人工审计关键安全语义
E. go test / integration test
F. Live smoke test
G. 保存 Evidence / 截图
H. commit + daily note
```

建议每天收尾保留 30~45 分钟做：

```text
今天什么已经真正跑通？
什么只是代码存在？
什么 Demo Evidence 已保存？
明天第一阻塞是什么？
```

禁止用“代码行数”判断进度。

---

# 14. AI / Vibe Coding 使用纪律

本项目时间紧，可以高比例 AI 辅助实现，但必须采用“小任务合同”。

一次 Prompt 最好限定：

```text
目标 package
现有 interface
输入输出
不可修改的架构边界
Acceptance Criteria
需要的测试
```

禁止：

```text
“帮我把整个 Q3 写完”
“帮我重构整个项目让它更合理”
```

尤其以下代码每次 AI 修改后必须人工解释通过：

```text
RBAC effective permission
NetworkPolicy evaluation
Attack Path
Incident correlation
Freshness Gate
Max + Amplification
Policy Gateway
Agent tool boundary
```

如果自己无法解释，不进入 main branch。

---

# 15. Git / Milestone 策略

比赛冲刺不采用复杂 Git Flow。

推荐：

```text
main
+ short-lived feature branches（可选）
+ milestone tags
```

建议 tags：

```text
v0.1.0-foundation
v0.2.0-prevention
v0.3.0-attack-surface
v0.4.0-runtime
v0.5.0-risk-response
v0.9.0-rc1
v1.0.0-submission
```

`main` 原则上保持：

> **随时能启动，尽量随时能演示当前已完成的链。**

---

# 16. P0 / P1 / P2 执行纪律

## P0

P0 是唯一具有排期保证的功能集合。

P0 未全部跑通时：

```text
禁止进入 P2
P1 只允许做解决当前主链缺口的内容
```

## P1

只能满足以下条件后开始：

```text
M5 已通过
Golden Scenario 主链稳定
剩余时间 ≥ 2 天且材料进度正常
```

优先级建议：

```text
1. Confirmed synthetic-secret evidence
2. Prompt Injection / Tool Abuse validation
3. Agent Why-now
4. richer kube-bench / Audit
5. SBOM detail
6. prettier Risk Graph
7. Agent R1 delegated write demo
```

## P2

比赛提交前不做。

---

# 17. Hard Cut Rules — 延误时怎么砍

## 如果 M0 晚于 10/06

砍：

```text
rich kube-bench
Audit enrichment
Tetragon 多类 telemetry
```

保：

```text
Falco 主检测
Tetragon 至少 1 类证据
Cilium/Hubble
```

---

## 如果 M2 晚于 10/11

砍：

```text
SBOM detail UI
automatic CI evidence import
复杂 Q1 score dimensions
```

保：

```text
Digest + Trivy + Cosign + KubeGuard + Admission
```

---

## 如果 M3 晚于 10/14

砍：

```text
复杂 Intended/Effective/Observed 三层 UI
跨 Namespace fancy topology
多种 AttackPath 类型
```

保：

```text
SA/RBAC
NetworkPolicy
one Exposure Path
Hubble validation
```

---

## 如果 M4 晚于 10/17

砍：

```text
复杂 MITRE mapping
大量 Runtime behavior rules
rich Audit integration
```

保：

```text
Falco
Tetragon 1~2 类证据
Incident
Timeline
```

---

## 如果 M5 晚于 10/20

立即砍全部 P1，并简化：

```text
Risk Graph → static/simple graph
Agent → read-only explain/recommend
Dashboard → 只保主 Profile
```

绝不能砍：

```text
RiskDecision
Quarantine Preview/Approval
Hubble Verify
Rollback
```

因为这是 Golden Scenario B 的闭环。

---

## 如果 10/22 仍未完整 E2E

不再补功能。

只修：

```text
Scenario A/B 主链
启动脚本
reset
数据一致性
关键 UI
```

所有非主链功能隐藏或标记 Experimental。

---

# 18. 模块 Definition of Done

一个模块不能因为“代码写完”就算完成。

统一 DoD：

```text
1. 代码编译
2. Unit test / parser fixture test
3. Canonical object 输出正确
4. 错误/SourceHealth 有处理
5. 不违反 01/02/03 状态语义
6. API/UI 至少能观察结果
7. Golden Scenario 或独立 smoke test 可触发
8. Evidence/截图保存
9. README/实验记录更新
10. commit/tag 可回滚
```

P0 模块若缺第 6~8 项，只能称：

```text
implemented
```

不能称：

```text
competition-ready
```

---

# 19. 风险排行榜

当前最危险的不是算法难度，而是工程集成。

## RISK-1：Runtime stack compatibility

```text
Cilium + Hubble + Falco + Tetragon + K3s
```

缓解：M0 Spike 最先做。

## RISK-2：Q3 范围失控

NetworkPolicy/RBAC/K8s semantics 很容易无限扩张。

缓解：只覆盖 Golden Scenario 需要 + 明确 unsupported semantics。

## RISK-3：前端过度美化

缓解：10/20 前 UI 只服务可解释与演示。

## RISK-4：Agent 抢核心工期

缓解：10/21 才接最终 Agent；之前用 mock provider / structured fixtures 开发接口。

## RISK-5：报告/视频最后一天才做

缓解：Competition Evidence Lane 每阶段同步积累。

## RISK-6：AI 生成代码跨模块重构

缓解：只按 package contract 喂上下文；未经架构审计不接受大范围自动重构。

---

# 20. 不做性能虚荣项目

比赛前不安排：

```text
10k Workloads benchmark
百万 Event throughput
分布式扩容
HA
multi-cluster load test
```

真实量化只记录：

```text
实验规模
Analysis latency
Event → Incident
Incident → Risk refresh
Quarantine → Verify
Semantic dedup example
```

完成程度和结果可信度优先。

---

# 21. 每晚 Stop Rule

如果当天核心功能到预定停止时间仍没跑通：

```text
先记录阻塞
保留失败 Evidence
回退到最后可运行 commit
```

不建议连续熬夜后继续修改基础架构。

第二天先做：

```text
最小复现
→ 定位边界
→ 修复
```

比赛工程需要可恢复节奏，不要让一次环境故障污染三天代码。

---

# 22. 10 月 22 日后的允许修改清单

允许：

```text
Bug fix
错误提示
Demo 稳定性
测试
日志脱敏
README / deployment docs
报告 / PPT / 视频
CSS 小修
```

禁止：

```text
新安全引擎
新数据库
新协议
新 Agent 框架
新 Workload Kind
大规模目录重构
Graph DB
ML
```

---

# 23. Submission Package 目标结构

最终提交包建议：

```text
submission/
├── source/
│   └── kubeguard-fusion/
├── executable/
│   ├── server/
│   └── web-dist/
├── deployment/
│   ├── README.md
│   ├── environment.md
│   └── quick-start.md
├── report/
│   └── 作品报告.pdf
├── ppt/
│   └── 作品展示.pptx
├── video/
│   └── 演示视频.mp4
├── declaration/
│   └── 原创性声明.pdf
└── evidence/
    └── optional supporting materials
```

实际上传命名遵循组委会模板要求。

---

# 24. Final Submission Checklist

代码：

```text
[ ] clean clone 可以 build
[ ] no secrets
[ ] no private kubeconfig
[ ] no private signing keys
[ ] no runtime var garbage
[ ] tests pass
[ ] v1.0.0-submission tag
```

运行：

```text
[ ] Scenario A stable
[ ] Scenario B stable
[ ] lab-reset stable
[ ] LLM unavailable degradation works
[ ] Read/Write permission separation documented
```

材料：

```text
[ ] report ≤ required size
[ ] PPT ≤ required size
[ ] video ≤5min and ≤ required size
[ ] source archive ≤ required size
[ ] declaration signed
[ ] third-party source/license disclosed
```

演示：

```text
[ ] all key screenshots have IDs
[ ] video evidence matches current code
[ ] no overclaim Potential as Confirmed
[ ] no replay presented as live detection
[ ] no real credentials shown
```

---

# 25. 06 阶段最终结论

从 2026-10-04 到 2026-10-25，比赛版不再按照“一个月慢慢开发”的节奏管理，而按照：

```text
10/06 Environment Ready
10/08 Platform Skeleton
10/11 Scenario A
10/14 Q3 Attack Surface
10/17 Q4 Incident
10/20 Unified Risk + Response
10/21 Agent Minimal
10/22 Feature Freeze
10/24 Submission RC
10/25 Submit
```

唯一最高优先级：

> **在 10 月 22 日前让 Golden Scenario A/B 在真实实验环境中稳定、连续、可重复跑通。**

之后所有时间优先服务：

```text
稳定性
测试
证据
报告
PPT
视频
部署说明
```

而不是继续增加技术栈。
