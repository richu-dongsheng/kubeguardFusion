# Q4-002 关联与人工验收

本轮是受控离线 JSONL 导入及历史事件关联，不是实时监控。真实传感器验收由 Project Owner 执行；本地 Fixture PASS 不证明传感器真实性。

## 后端契约

- `incident.Service.AnalyzeAndPersist` 读取已持久化事件，分析 `[AnalysisAt - 24h, AnalysisAt)`。查询每类最多 1000 条，达到上限返回覆盖诊断，不声称完整。
- 仅 RESOLVED、精确 Event Time、相同 Cluster/Namespace/Deployment UID、非空 Pod UID、具有匹配 Workload Evidence 的记录可以参与关联。
- Falco 告警按 Pod UID + Rule 聚合，整个聚合跨度不超过 5 分钟。Tetragon exec/exit 仅在 5 分钟窗口内，并且共同的容器或进程身份存在、可比较的字段没有冲突时关联；不会因为时间接近绑定不同容器。每条辅助事件只选择最近的候选。
- Falco Priority 保留于 Timeline。P0 的 Runtime Threat Severity 策略：Emergency/Alert/Critical → HIGH；Error → MEDIUM；Warning/Notice/Informational/Debug → LOW；未知 Priority → MEDIUM 并保留诊断。它是保守的运行时告警分级，绝不是 Q5 Unified Risk 或已入侵断言。
- 当前 FIXTURE/MANUAL_IMPORT 的来源真实性未验证，Incident 为 POTENTIAL、LOW Confidence、OPEN。Tetragon 普通进程事件不单独产生 Incident；Falco-only 标记缺少辅助证据。
- Incident DTO 保存 Pod UID、Timeline、来源窗口及声明、采样时间、未确认项；canonical RuntimeIncident 保持不变。未生成重复的 Q4 Finding 或 RiskDecision。
- 当前事件时刻 Workload Generation/ResourceVersion 未被历史采集证明，关系为 UNKNOWN。当前 AnalysisBasis 只绑定本轮请求，不冒充过去版本。
- SQLite v9 单事务保存分析、Incident、Run 和 Event/Evidence 关系。每个 Run 一个结果；相同输入重复写入复用，输入改变明确冲突。事件不能同时关联两个 Incident。重叠窗口若产生新的聚合边界与旧事件分配冲突，将安全拒绝，不静默复制 Incident；未来可补充跨窗口稳定聚合更新。
- 原始 Evidence 复用 Q4-001 的脱敏 EvidenceFS artifact，本轮不另写原始日志。只有 Commit 成功才返回成功。Q4 执行异常不会删除 Q1–Q3 数据。
- Q4 Stage SUCCEEDED 仅表示关联执行完成，覆盖不足仍独立保留。FULL_ANALYSIS 仍是 PARTIAL，Q5 未执行；无事件不等于安全。

## Owner 最短真实验收

在 Ubuntu 或任意已配置集群访问的终端，只读导出（不要启用新探针或修改传感器）：

```bash
kubectl get pods -A
# 根据上一条输出选择真实 Namespace、Pod 和 Container；不要猜测安装名称。
SENSOR_NAMESPACE='<实际 Namespace>'
SENSOR_POD='<实际 Pod>'
SENSOR_CONTAINER='<实际 Container>'
kubectl logs -n "$SENSOR_NAMESPACE" "$SENSOR_POD" -c "$SENSOR_CONTAINER" --since=1h > sensor-export.log
```

先人工检查导出格式。Falco 每行需要 JSON 告警；Tetragon 每行需要 `process_exec` 或 `process_exit` JSON。混合启动日志应在 Owner 的导出目录筛成 JSONL，不能直接把纯文本改名当作合法事件。日志可能含敏感命令，请不要提交导出文件。Falco 缺少 Pod UID 时应预期 UNRESOLVED，而非强行关联。

Windows 项目根目录 PowerShell：

1. 使用本地 `configs/local/app.yaml` 中 `q4.runtime_import_dir`，路径相对于该配置所在目录；将导出的 JSONL 放入此受控目录。导入 CLI 与服务必须使用同一 SQLite/EvidenceFS 配置。这里不要求改 kubeconfig。
2. 导入两个传感器文件（时间需使用真实采集起止时间与时区，不要使用下面变量名代替实际时间）：

```powershell
$clusterName = '<Fusion 配置中的逻辑 Cluster 名>'
$windowStart = '<真实 RFC3339 采集起点>'
$windowEnd = '<真实 RFC3339 采集终点>'
go run ./cmd/runtime-events import -config configs/local/app.yaml -source falco -file falco.jsonl -provenance MANUAL_IMPORT -collector falco-json-export -cluster $clusterName -window-start $windowStart -window-end $windowEnd
go run ./cmd/runtime-events import -config configs/local/app.yaml -source tetragon -file tetragon.jsonl -provenance MANUAL_IMPORT -collector tetragon-json-export -cluster $clusterName -window-start $windowStart -window-end $windowEnd
go run ./cmd/runtime-events list -config configs/local/app.yaml -unresolved -limit 100
```

3. 启动既有服务，触发分析，再查询 Q4（也可从现有 UI Analyze 取得 Run ID，无需新增 UI）：

```powershell
$env:KUBEGUARD_CONFIG = 'configs/local/app.yaml'
go run ./cmd/server
```

另一个 PowerShell 窗口：

```powershell
$baseUrl = '<服务启动显示的本地地址，如 http://localhost:8080>'
$workloads = Invoke-RestMethod "$baseUrl/api/v1/workloads"
$workloads | ConvertTo-Json -Depth 10
$body = @{ cluster = $clusterName; namespace = '<目标 Namespace>'; kind = 'Deployment'; name = '<目标 Deployment>' } | ConvertTo-Json
$run = Invoke-RestMethod -Method Post -Uri "$baseUrl/api/v1/analyses" -ContentType 'application/json' -Body $body
$runId = $run.analysis_run_id
Invoke-RestMethod "$baseUrl/api/v1/analyses/$runId" | ConvertTo-Json -Depth 20
# Run 完成后查询；此端点只读，不会再扫描或导入。
Invoke-RestMethod "$baseUrl/api/v1/analyses/$runId/incidents" | ConvertTo-Json -Depth 30
```

确认 Evidence ID、Pod UID、Timeline Event Time、来源 Priority、POTENTIAL、真实性 false 与覆盖不足均可见。空事件或无辅助传感器时应看到覆盖诊断。重复导入不能增加事件；同一 Run 重复读取不能增加 Incident。停止并重启服务后，同一 Run 查询应保持关系。完整采集或真实行为验证尚未实现，不应期望 COMPROMISED/CONFIRMED。

## Q5 最小消费方式

通过 `incident.Repository.GetAnalysis(ctx, runID)` 或既有 Profile 的 `q4_scan` 读取 canonical RuntimeIncident 及其 Timeline/Evidence/来源覆盖。Q5 必须分别评估当前配置 Basis、历史事件归属、来源可信度与未验证环节，不能按 Incident 数量直接推导 RiskDecision。本轮不实现 Q5、响应或实时流。
