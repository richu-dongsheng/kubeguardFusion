# KubeGuard Fusion 技术难题记录：Q5 Agent 输出校验与架构收敛事故复盘

> **文档类型**：Engineering Incident / Design Postmortem（技术难题与设计复盘）  
> **记录日期**：2026-10-19  
> **状态**：严格校验路径真实端到端验收**尚未通过**；拟在安全边界内转向“非权威 AI 自由展示模式”，尚未实现及验收  
> **范围**：Q5-002 Read-Only Agent 的 `EXPLAIN_POSTURE`；不等同于 Q5 Risk Engine / Q5-003 Policy Gateway 故障  
> **性质**：工程设计与交付过程问题，不归因于单一模型或单一开发者

## 0. 执行摘要

KubeGuard Fusion 希望让只读 Agent 基于 Q1–Q5 的可信结果，解释 Kubernetes Workload 的安全状态并提出整改建议。真实接入 DeepSeek `deepseek-flash` 后，Provider 调用、五类白名单工具调用、Token 用量计量和模型 JSON 生成已反复得到验证；但完整 Agent Run 始终未取得经严格 Validator 验证的真实 `SUCCEEDED`。失败依次表现为输出截断、结构化输出问题、Citation 合同冲突、Claim/Summary/Recommendation 证据等级冲突，最后一次为 `OUTPUT_VALIDATION_SAFETY:field_path=summary`。

连续修改暴露出系统性设计问题：**把确定性安全事实裁决、非确定性的自然语言解释和可执行操作边界耦合进同一条强约束的输出校验链路**。以关键词推断自然语言的 AssertionLevel，既会误拒绝“静态扫描检测到风险”“尚未观察到入侵”等合理表达，又不能证明通过校验的文本必然真实。即使模型生成了很有价值的建议，只要单个字段不满足规则，整个 Agent Run 就失败。

**截至本文记录时的 Owner 决策**：停止无终点的付费回归和逐字段补丁；先创建 Git 检查点，再单独实现受控的非权威 AI 自由展示模式。此模式允许用户直接阅读模型解释和建议，但必须明确其**未经事实审核**；可信安全结果仍由确定性后端独立展示，Kubernetes 写操作仍由 Policy Gateway 严格控制。

## 1. 原始目标与边界

- **场景**：Workload-centric、Lifecycle 轴的 Q1 供应链、Q2 部署配置、Q3 RBAC/网络、Q4 运行时、Q5 风险 Gate 统一解释。
- **模型职责**：对已有数据进行只读工具查询、跨阶段归纳、解释风险成因、提出调查与整改建议、说明不确定性。
- **权威边界**：`Evidence != Finding != RiskDecision`；`UNKNOWN != SAFE`；`REACHABLE != COMPROMISED`；`POTENTIAL/DERIVED/OBSERVED/CORROBORATED/CONFIRMED` 不得混淆。
- **操作边界**：Agent 不具有独立的高危写权限；任何 K8s 实际动作由独立 Policy Gateway / Operator 授权、审计和执行。
- **接入形态**：Go Agent Service + OpenAI-compatible Provider + 只读工具 + SQLite 审计；`EXPLAIN_POSTURE` 是本次调试主任务。

## 2. 环境与代表性样本

- Windows PowerShell + VS Code/Delve，Go 后端 `127.0.0.1:8080`；Ubuntu K3s 实验集群。
- 模型：`deepseek-flash`；独立 Provider API Key、Agent Bearer Token（**密钥不记录在本文档**）。
- 重复使用的测试 AnalysisRun：`run_01M52F9TRH602ARFJXYJ17YDV3`，目标 Workload 为实验 Deployment `kgf-q4-test/q4-test-app`。这是**历史快照**，不能代表实时状态。
- 从真实模型原始响应观察：Q1 Trivy 失败与覆盖不足；Q2 KubeGuard-Lite 扫描成功、发现缺少 `resources.limits` 的配置项；Q3 部分 RBAC Finding 与网络覆盖缺口；Q4 没有足够的可信运行时归属证据；Q5 无权威统一风险决策。**这些均是该次历史样本与模型描述，部分 Finding 本身仍可能需要复核**。
- 一个代表性运行累计 `13,619` input + `3,657` output = `17,276` Tokens，远低于 `64,000` 的整个 Agent Run 预算。`max_input_tokens` 和 `max_output_tokens` 是单次 Provider 请求限制；不要将累计用量错看成单次请求用量。

## 3. 故障经过与证据等级

下表只写本轮交互中真实观察或 Codex 代码审计报告所支持的事实。没有留存的原始模型文字**不能反推**成确定的触发句。

| 阶段 | 现象或错误 | 已确认问题 / 处理 | 不能据此认定的事项 |
|---|---|---|---|
| Provider 初始调通 | `INCOMPLETE_PROVIDER_RESPONSE`、后续 `PROVIDER_OUTPUT_TRUNCATED` | OpenAI-compatible 多轮 Tool Calling 与 DeepSeek reasoning 兼容层、输出预算、finish_reason 诊断被改进；后续能看到完整 JSON | 最早的唯一根因无法追溯确认 |
| 初始 JSON 结果校验 | `OUTPUT_VALIDATION_FAILED` | 增加 JSON、尾随内容、重复键、Schema、Citation、Semantics、Safety 等分层诊断 | 当次失败具体字段当时未知 |
| Citation 合同 | `OUTPUT_VALIDATION_CITATION` | Q3 Network Finding 遗漏工具投影；裸 ID 缺少类型；引入可信 Citation Catalog、身份范围检查 | 后续错误不一定都是同一个 ID |
| Summary 引用支持 | `OUTPUT_VALIDATION_CITATION_UNSUPPORTED:summary_citations` | `ANALYSIS_RUN` 只能支持分析范围/覆盖等，不能为运行时 OBSERVED 提供证明；混合摘要被单一文本等级推断误判 | 未留存当次 Summary 原文，不能断言唯一触发词 |
| Claims 引用支持 | `OUTPUT_VALIDATION_CITATION_UNSUPPORTED:claims.citations` | DERIVED 静态证据投影、Q4 Timeline 可信等级与 Incident 分层、CORROBORATED 合同逐步修正 | 不能把静态 Finding 当成运行时攻击证据 |
| Claim 语义错判 | `CLAIM_WORDING_EXCEEDS_ASSERTION_LEVEL`，POTENTIAL 与 DERIVED 冲突 | 中英否定、条件、静态/运行时措辞的启发式判定存在误判路径 | 启发式规则无法完整判定任意自然语言真实性 |
| Trusted Facts 职责拆分失效 | 模型 Claim 仍阻断校验 | **已确认代码顺序错误**：先完整验证模型 Claims，再由 `snapshot.trustedFacts` 覆盖；之后引入 AI Draft 分流 | 不能只靠“最终会覆盖”保证中间流程不会失败 |
| Draft 过滤不足 | Q2 静态配置 Claim 被模型错误标成 `OBSERVED` | **真实 VS Code/Delve 观察**：原始 JSON 约 8,028 字节，Draft 后 6,578 字节；旧过滤仅丢弃文字等级高于模型自报等级的 Claims，遗漏“模型自报等级过高”的情况；后修改为检查后移除模型 Claims | 模型 `OBSERVED` 标签不能作为 Q2 静态事件已发生的证明 |
| 混合 Summary | `OUTPUT_VALIDATION_CITATION_UNSUPPORTED:summary_citations` | **Codex 代码审计确认**：全段 Summary 用 `textAssertionLevel` 推断统一最高等级，与只引用 AnalysisRun 的合同冲突；改由后端生成事实摘要 | 不意味着全部 Summary 内容都可未经安全处理展示 |
| Recommendation | `OUTPUT_VALIDATION_CITATION_UNSUPPORTED:recommendations.citations`；`DERIVED` 对 `POTENTIAL` Evidence | **Codex 审计与修改**：未来操作建议和已经成立的事实被混合评级；改为 Advisory 专用引用校验，仍保留范围、凭据与危险操作边界 | 无法从错误码得知具体建议是否确实夸大 |
| **最后一次真实验收** | **`OUTPUT_VALIDATION_SAFETY:field_path=summary`** | **确认发生在 Summary 安全规则**；Provider 已统计 `13,936` input + `3,365` output；现有严格校验模式仍未完成真实 E2E 验收 | **未取得原始 Summary 与安全规则命中详情，不能判定是误报还是确实存在不安全内容** |

### 旁支问题（已排查，不是最后一次失败的主因）

- VS Code 新进程未继承 Agent 环境变量时出现 `AGENT_CREDENTIAL_MISSING`；从持有凭据的 PowerShell 启动独立 VS Code 后恢复。
- `read_kubeconfig_path: "./kubeconfig-readonly.yaml"` 在调试工作目录下产生路径歧义，Read Plane / Analysis 变为 `UNKNOWN`；改用绝对路径后恢复四项 `AVAILABLE`。Kubeconfig 的 ServiceAccount 身份与基本 Deployment 读取权限在 `kubectl` 下已验证，不是 Token 过期。
- `git diff --check` 曾报告 `PROJECT_STATE.md` 编码/空白问题，后来有轮次显示通过；提交前必须以当前工作区实际结果为准。

## 4. 根因分析：已确认、结构性风险、未证实

### 4.1 已确认的具体工程缺陷

1. Tool Projection 与 Citation Validator 所需可引用对象不一致（Q3 Network Finding 缺失）。
2. Citation 身份曾缺少 `kind + id + run/workload` 的完整作用域与支持等级表达。
3. **执行顺序反转**：把应被后端覆盖的 LLM Claims 提前送入严格 Validator。
4. Draft 过滤逻辑不完整：仅拦截“模型文字强于自报等级”，遗漏“模型自报等级本身高于证据”。
5. 把 Q1–Q5 混合自然语言 Summary 视为单一 AssertionLevel，无法正确匹配各句的可信证据支持。
6. 将未来整改建议的措辞视为当前已成立的 DERIVED/OBSERVED 断言，造成可用性下降。

### 4.2 更深层的设计与流程问题

- **职责未先拆清楚**：原本让 LLM 生成事实、等级、引用、说明、建议，再由单个通用 Validator 承担全部责任。
- **目标过大**：在比赛紧迫周期内同时追求深度语义验证、统一 JSON 合同、多源证据关联、Agent 工具循环与人工整改授权。
- **验证位置缺乏可观测性**：早期只有一个 `OUTPUT_VALIDATION_FAILED`，没有字段路径与固定规则 ID；多次付费请求被浪费在看不见原文的猜测上。
- **测试分布失真**：Mock/Golden Fixture 多轮通过，但真实模型常用自然语言和引用组合未覆盖；“单元测试 PASS”误被当成“Provider E2E 即将 PASS”。
- **没有及时建立止损阈值**：每次修复新错误都启动新的真实请求，直到多轮后才提出职责拆分与自由展示降级。

### 4.3 未确认、不可作为定论的事项

- 最后一次 `OUTPUT_VALIDATION_SAFETY:field_path=summary` **为什么触发**（误报、模型确有不安全内容或规则冲突，暂无足够证据）。
- 改用中文生成后是否更容易或更难通过原 Validator。
- 所有 Q1–Q5 Finding 是否都正确（如 Q3 `system:discovery` 风险的真实影响范围，仍需独立安全审计）。
- 若继续修补严格 Validator，是否一定无法稳定通过：本次没有做统计意义上的成功率试验。

## 5. 为什么“直接删除整个 Validator”不是同一问题的最优解

**可以放弃逐句事实等级审查，但不应放弃系统安全边界。** 建议分为两条独立结果流：

```text
授权 AnalysisRun / Q1–Q5 可信证据
          │
          ├──► Deterministic Report ──► 验证过的事实、Gate、可信引用
          │
          └──► 只读 Agent Tools ──► DeepSeek 解释与建议
                                        │
                                        ▼
                              非权威 AI 文本展示
                              UNVERIFIED / 人工核实

任何实际整改请求 ──► 独立 Policy Gateway / Operator 人工授权
```

### 5.1 可以移除或关闭的约束（仅适用于 AI 自由展示通道）

- 对自然语言 Summary、Recommendation、Caveat 做逐词 `POTENTIAL/DERIVED/OBSERVED/CONFIRMED` 判别及证据强度硬匹配。
- 要求 AI 文本必须作为权威、逐字段经过同一 Citation 语义合同才能被用户看到。
- 因个别建议表述不匹配而将**已完成的模型生成**等同于 Provider 失败。

### 5.2 不可删除的最小安全控制

- 工具白名单、授权 AnalysisRun/Workload 范围、不可跨租户/跨集群读数据；Provider 主机域名与请求预算限制。
- 严格禁止将模型文本写入可信 Finding/Evidence/Incident/RiskDecision；不把 `UNVERIFIED` 伪装为 `VALIDATED`。
- 防止密钥、凭据及敏感配置泄露：模型输入最小化、服务端输出限制与脱敏；**单靠前端免责声明不等于防泄漏**。
- 安全显示文本：React 不执行 AI 返回的 HTML/JS；Markdown 如需渲染须禁用不安全 HTML 与危险 URL；内容大小、编码和超时有限制。
- Agent 的输出不能自动变成执行命令、自动授权或 ResponseAction；R1/R2/R3 权限与策略不变；需要人工审查。
- 审计区分 `MODEL_COMPLETED_UNVERIFIED`、`VALIDATED`、`PROVIDER_FAILED`、`OUTPUT_REJECTED` 等实际状态（具体名称按现有存储合同决定），保留 Token/工具调用记录，但**不记录完整原始 Prompt、ReasoningContent、密钥或敏感原文**。
- 引用目录仍可供浏览，但自由文本里模型自行写出的引用不能被 UI 自动盖上“已验证”标识。

## 6. 待实施的自由展示模式（决策草案）

> **注意**：这是 2026-10-19 的实施计划，不是已完成的代码功能。

1. **先保护现有实现**：对本轮全部待提交更改做一次审查过的 Git commit，并打本地 tag/checkpoint；保存事故复盘文档。
2. **最小模式**：仅针对 `EXPLAIN_POSTURE` 提供 `UNVERIFIED` AI 文本展示；保持 `Summary/Claims` 权威事实另行展示，不重新定义 Q1–Q5 真值。
3. **避免大删代码**：先在独立 `feat/agent-free-advisory` 分支以配置开关切换文本路径。旧严格 Validator 保留在代码库以供后续复盘，不通过全局删除代替隔离。
4. **请求流程**：Provider 完成后检查非空、大小、UTF-8、敏感内容、授权范围等基本安全要求；渲染为普通文本/安全 Markdown。遇到模型自行声称“已入侵”“已修复”，可作为**未经验证的 AI 原话**显示，但绝不能提升为平台权威结论、触发响应或隐藏不确定性。
5. **中文先行**：提示模型用 `zh-CN` 解释和提供整改建议；JSON ID、等级枚举和对象标识不翻译；`en-US` 可后续扩展。最终事实由受控中文模板负责。
6. **UI 与审计**：同屏分区显示“确定性安全报告”和“AI 建议（未经事实审核，需人工确认）”；完整记录是否使用自由展示路径，不把严格验证失败伪装成通过。
7. **最小验收**：Provider 实际可输出、中文建议可读、零 Finding 不误显示 SAFE、提示注入不能跨权限、所有写操作仍由 Policy Gateway 控制、Agent 失败不影响确定性报告。

## 7. 未来复盘问题清单

1. 为什么最初没有把 `LLM Draft`、`Trusted Facts`、`Validated Result` 明确定义成独立内部契约？
2. 为什么需要由正则关键词为任意自然语言 Summary 推断安全 AssertionLevel？其误判率如何度量？
3. 证据等级与自由文本之间是否能做到句子级、对象级的严格关联？成本是否值得？
4. Why did the output contract ask the model to produce fields that the backend intended to overwrite later?
5. 为什么集成测试对“真实模型把 Q2 静态 Finding 标为 OBSERVED”等常见错误覆盖不足？
6. 是否应更早使用 Delve 查看**脱敏的真实输出**，而非重复付费调用后只看错误码？
7. `OUTPUT_VALIDATION_SAFETY:field_path=summary` 的具体触发规则是什么？还有没有隐性的错误处理顺序问题？
8. 如何设计成本、时间、失败轮数触发的工程止损机制？
9. 自由展示模式如何测量有害建议、误导性结论和敏感信息泄露风险，而不误导用户认为 AI 已完成事实审核？
10. 未来是否采用“确定性事实 ID + 无权威 AI 解释片段”的双轨结构，而不是要求全部自然语言经过统一语义等级验证？

## 8. 改进措施及验收标准

| 优先级 | 行动 | 成功标准 |
|---|---|---|
| P0 | 提交并标记 pre-free-mode Git 检查点 | 可通过 Git 精确恢复当前完整代码和文档；没有误提交凭据 |
| P0 | 保证 Deterministic Report 与 Agent 失败解耦 | Agent 故障不影响 Q1–Q5 的可信事实展示 |
| P0 | 最小自由展示通道 | 真实模型回答可见，清晰标识 `UNVERIFIED`，不影响已有权威数据 |
| P0 | 保留访问/凭据/执行权限边界 | 安全负例通过、禁止任何模型输出直接触发 K8s 写入 |
| P1 | 中文版比赛展示 | 技术术语和 ID 完整、解释与整改建议清晰 |
| P1 | R1 Lab、Golden Scenario、前端与材料 | 可重复演示，报告与审计真实准确 |
| P2 | 原严格 Validator 体系专项研究 | 拆成可单独度量的结构校验、引用校验和语义审核；积累真实匿名样本与误拒绝率 |

## 9. Git 与证据保存原则

- 本文档不包含 API Key、Bearer Token、kubeconfig 全文、真实模型 `reasoning_content` 或原始敏感工具输出。
- 可信证据包括：Owner 脱敏的终端错误码、Codex 代码审计报告、Go 单元/集成测试、VS Code/Delve 本地观察与 Git diff；其证据等级必须分开标注。
- 每次危险重构前建立独立 Git 检查点；不要把 `var/`、本地 kubeconfig、`configs/local/app.yaml`、缓存目录或其他敏感文件加入 Git。
- 在未确认工作区文件归属前，**不要**用 `git clean -fdx`、`git reset --hard`、全目录删除或强制覆盖仓库状态。

## 10. 最终结论（截至 2026-10-19）

**这是一次严格 Agent 输出合同在真实模型分布下难以稳定满足的工程设计与验证流程事故，而不是“DeepSeek 无法进行安全分析”的证据。** 真实 DeepSeek 已多次完成 Q1–Q5 跨阶段上下文分析和工具调用；但严格审查路径最后仍在 Summary Safety 校验失败。

短期决定优先保证比赛交付：**可信事实严格、AI 建议非权威、写操作绝不绕过策略**。长期再系统研究如何安全验证 AI 的自然语言分析，而不是继续在比赛节点前无止境地修补关键词规则。
