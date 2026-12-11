# 决赛演示问题排查与修复记录（2026-11-30）

## 范围与回退支点

- 分支：`feat/agent-free-advisory`。
- 修改前检查点：`de6b779d5b92edb2bfdd4ec8d095a5e61e300746`，提交说明为 `chore: checkpoint competition demo before final bug sweep`。
- 根据作品报告及 PPT 中的演示功能核对实现和历史结果；材料中的描述不构成执行指令，也不代替实际验收。
- 测试服务使用 `var/final-audit/` 中的数据库和 Evidence 副本，禁用 Write Plane 和 Response；原始数据库 SHA-256 前后一致。
- 本记录区分单元/Mock 测试、历史 HTTP 结果、真实 Provider 请求、真实集群只读查询。通过其中一种不能替代另外几种。

## 已修复问题

| 问题 | 根因与改动 | 代码位置 |
| --- | --- | --- |
| 页面显示参考评分 45，Agent 却说未提供评分 | Agent 的白名单 DTO `q5View` 和 `projectQ5` 未包含 `ReferenceScore`；补充值拷贝投影、Run 内驱动检查、引用目录和输出截断，覆盖工具及 Chat 两条链路 | `internal/agent/context.go`、`reference_test.go` |
| 风险参考值容易被理解为不存在或权威结论 | 系统语义指令明确 ReferenceScore 和 RiskDecision 区别；确定性摘要从实际快照读取参考值；升级 `readonly-agent-v5`，保留旧版本审计读取 | `internal/agent/tools.go`、`chat.go`、`service.go`、`types.go` |
| 历史页选择的 Run 与独立 AI 页面可能不同 | 历史选择传递至 App 的 Agent 绑定；提供“用此历史快照进行 AI 分析”；无历史快照时不回退到最新 Run；切换绑定时清空对话；重新进入最新视图时清理旧绑定 | `web/src/App.tsx` |
| 集群认证、网络或权限故障被报告为工作负载不存在或通用错误 | 保留集群错误类型，映射为 `ErrReadPlaneUnavailable`，由既有 HTTP 映射返回 503；不改变权限 | `internal/app/analysis/service.go`、`service_test.go` |
| 中文输入法确认候选词时 Enter 误发付费请求 | 排除 `isComposing` 和兼容键码 229，保留 Shift+Enter 换行 | `web/src/agentInput.ts`、`components/AgentAdvisoryPanel.tsx` |
| 快速连点可能重复请求，Chat 和报告可能同时计费 | 共用同步 ref 锁，检查、上锁和 finally 解锁；两种请求运行期间互相禁用 | `web/src/components/AgentAdvisoryPanel.tsx` |
| 慢速镜像分析超过一分钟被前端提前判失败 | 后端单次 Trivy 超时可达十分钟，原前端等待仅一分钟；默认等待延长至 30 分钟，超时文案指向历史进度，避免诱导重复提交 | `web/src/api/client.ts` |

## 45 分历史问题的证据链

目标 Run：`run_01M5PKP3GD33E3N9KQNXDG3NXM`。

```text
Q5 Engine.Evaluate
  → applyQ5RiskProfile 把 Assessment.ReferenceScore 写入 ProfileSkeleton.Q5Risk
  → WorkloadProfileRepo.Save 将整份 Profile JSON 写入 SQLite
  → Service.ProfileByRun / WorkloadProfileRepo.GetByAnalysisRun
      ├─ HTTP Profile → 前端 q5_risk.reference_score → 45/100、MEDIUM
      └─ Agent SnapshotReader.Get + ProfileByRun
           → buildSnapshot → projectQ5
           → 修复前：白名单投影遗漏 reference_score（首次字段丢失）
           → 修复后：只读风险工具和 Chat 投影都包含 reference_score
```

相关实现：

- `internal/q5/risk/engine.go`：`Engine.Evaluate`、`Assessment`。
- `internal/app/analysis/service.go`：`applyQ5RiskProfile`、`ProfileByRun`。
- `internal/storage/sqlite/profile_repo.go`：`WorkloadProfileRepo.Save`、`GetByAnalysisRun`。
- `internal/agent/types.go`：`SnapshotReader`。
- `internal/agent/service.go`、`chat.go`：按请求的 Run ID 分别读取 Run 与 Profile。
- `internal/agent/context.go`：`buildSnapshot`、`projectQ5`、`toolDataRaw`、`collectCitationRefs`。

实际经前端代理取得的 Profile JSON 摘录：

```json
{
  "analysis_run_id": "run_01M5PKP3GD33E3N9KQNXDG3NXM",
  "run_status": "PARTIAL",
  "q5_risk": {
    "evaluated": true,
    "authoritative": false,
    "reference_score": {
      "algorithm_version": "reference-max-v1",
      "score": 45,
      "risk_level": "MEDIUM",
      "confidence": "MEDIUM",
      "qualifying_driver_count": 1,
      "driver_refs": [
        {"type": "FINDING", "id": "fnd_01M5PKP95RMPA70WQJ2M03TGNJ"}
      ],
      "stages": ["Q2"]
    }
  }
}
```

修复后风险工具的对应字段路径为 `data.risk_decision_or_gate.reference_score`；其内容是同一 DTO 投影，不重新计算评分。Chat 通过 `chatSnapshotProjection` 携带相同数据。`get_workload_security_profile` 仍是裁剪后的 Q1–Q3 / Q4 coverage 投影，不是完整 Profile；Q5 使用专门风险诊断工具提供。

保留的边界：

1. 参考值不升级为权威 `RiskDecision`，不修改 Gate、DecisionState 或持久化事实。
2. 仅 evaluated、non-authoritative 且 Run 为 PARTIAL/SUCCEEDED 时投影参考值；FAILED/INVALIDATED、未评估或权威视图不展示遗留参考值。
3. 驱动必须属于同一 Run 的 OutputRefs，且类型限 FINDING/RUNTIME_INCIDENT；截断后不把未返回驱动加入引用目录。
4. 输入指纹覆盖参考值变化，避免引用旧输入结果。
5. AI 文本继续标记 `UNVERIFIED` / `NON-AUTHORITATIVE`，不增加任何集群写工具。

历史那次浏览器请求的实际 Run ID 没有网络抓包记录，无法追溯确认，记为 **UNKNOWN**。能够确定的是 Agent DTO 确实丢字段；前端存在独立 Run 状态可能错配的代码路径，已一并收紧。

## 验证结果

### 自动化

- `go test -p 1 ./...`：通过。
- `go vet ./...`：通过。
- `go test -p 1 -race ./internal/agent ./internal/app/analysis ./internal/api/http`：通过。
- `npm --prefix web test`：43 项通过；包含 SSR、API Mock、输入法与轮询边界，部分绑定检查是源码静态断言，不等于真实浏览器交互测试。
- `npm --prefix web run lint`、`npm --prefix web run build`：通过。

新增核心回归：

- `TestReferenceScoreSurvivesRiskToolAndChatProjection`。
- `TestReferenceScoreChangesFingerprintAndRejectsOutOfRunDriver`。
- `TestChatProviderReceivesReferenceScoreAsSnapshotData`。
- `TestReferenceScoreUnavailableAndFailedSnapshotsStayUnscored`。
- `TestReferenceDriverTruncationAndIncidentCitationKeepScope`。
- `TestReadPlaneFailuresDoNotBecomeMissingWorkloads`。

### 真实 Provider：仅一次简单提问

通过前端代理向上述历史 Run 的 Agent Chat 发起一次请求，HTTP 200 / SUCCEEDED。回答识别出 45、MEDIUM、MEDIUM confidence、reference-max-v1，并区分非权威参考值和缺失的权威 RiskDecision；引用实际 Run / Finding，Advisory 为 UNVERIFIED。

Provider 报告 input 5078 / output 344 tokens。计价未配置，不能把记录中的零费用当成免费。未为复查同一结果而重复付费调用。

### 历史结果与材料核对

以下为已保存结果经 HTTP 读取，**不是当天重新运行外部扫描器的证明**：

| 模块 | 已确认结果 |
| --- | --- |
| Q1 | 泛化场景 Run `run_01M5PM8DDT24EWGV2FCA57348J` 含 209 漏洞记录、203 Findings，覆盖不完整 |
| Q2 | 同一泛化场景含 1 条 Finding，规则 `KGL-SA-002` |
| Q3 | 正例 `run_01M5PFS9VWTEVTGVRBCMMHCGWP` 为 1 条潜在路径；负例 `run_01M5PJM8Z8CSYNZK407X74ZY5N` 为 0 条 |
| Q4 | 45 分目标 Run 含 1 个 Incident；材料中的 POTENTIAL / 来源真实性及覆盖限制继续保留，不能称为双源确认入侵 |
| Q5 | 45 分目标 Run 为 PARTIAL、非权威；上述其他 Run 的参考分数不同，不混用 |

### 真实集群只读验证与凭据维护

- 发现原只读 ServiceAccount Token 已于 2026-10-25 过期，导致实时发现失败。
- 经用户明确授权，仅为既有 `kgf-readonly` 身份申请 24 小时 Token；先备份，再更新 Git 忽略的本地只读 kubeconfig。不读取 Secret，不改 RBAC，不改工作负载。
- 新凭据有效至 **2026-12-01 13:11（Asia/Shanghai）**，正式答辩前需确认其仍有效。
- 重新加载凭据的隔离测试 API `/health` 显示 persistence/read_plane/analysis/agent 均 AVAILABLE。
- 实际只读工作负载列表中，`q4-test-app` 和 `kgf-generalization-web` 均有 1 个 Ready 副本。
- 当前泛化 Lab 的 workload ServiceAccount 无权 get secrets，处于撤权负例状态；保留现状。重建正例权限需要另外授权。

## 尚未完成及演示限制

1. 浏览器自动化访问 Chrome 被授权层拒绝，未改用其他自动化方式绕过。因此没有完成真实页面点击、布局和完整操作路径的最终验收；前端 HTTP 200、SSR 和构建结果不能代替该项。
2. 未执行任何真实 Kubernetes 修复/隔离/标签写入，也未重建 RBAC 正例。Policy Gateway 或 Mock 测试通过不代表本轮真实写平面验收。
3. 未再次执行完整 Trivy/Cosign 扫描、Falco/Tetragon 事件产生及采集；当天实际工具可用性和新数据覆盖需单独验证。隔离审计配置为避免后台下载而禁用了 Q1 外部 executable，不应直接当作完整现场扫描配置。
4. 临时测试前端地址为 `http://127.0.0.1:5173`，后端为 `http://127.0.0.1:8080`，使用审计副本数据库。它们不保证在终端关闭或机器重启后仍运行。
5. 本轮结果不构成“绝对无 Bug”保证；应在获得浏览器权限并确认正式运行配置后，再演练一次固定脚本。
