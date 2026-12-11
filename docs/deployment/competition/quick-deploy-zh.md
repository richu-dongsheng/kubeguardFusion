# KubeGuard-Fusion 竞赛版快速部署

本文只描述仓库当前实现。Windows x64 竞赛包附带预编译 Fusion 服务和 React 生产界面，可在没有 Go、Node.js 的电脑上启动基础界面；它不包含 Kubernetes 集群、扫描器或运行时传感器。源码运行和完整分析仍需按模块准备依赖。仓库当前未发现根目录 `LICENSE`，交付材料不要宣称项目已按某个开源许可证发布。

## 环境矩阵

| 级别 | 必需环境 | 能力与限制 |
|---|---|---|
| Windows 竞赛演示包 | Windows 10/11 x64；可写本机解压目录 | 根目录启动器运行预编译服务，由 Go HTTP 服务托管随包提供的 `web/dist`。无需 Go、Node.js 或 Vite；未配置 kubeconfig 时只能查看真实运行状态，不能列出 Workload 或运行实时分析。 |
| 源码开发运行 | Go `1.26.5`；Node.js `^20.19.0` 或 `>=22.12.0`；npm；可写本机数据目录 | Go API、SQLite 和 `/health`；开发界面使用 Vite 同源代理。生产构建存在时，Go 服务也可直接托管 `web/dist`。 |
| 实时 Q1-Q3 | Kubernetes API、只读 kubeconfig、Fusion 所需的资源读取权限 | Workload、镜像、RBAC、Service、EndpointSlice、NetworkPolicy 和静态 Potential Attack Path。Q3 的 Hubble gRPC Source 尚未注入生产 Bootstrap。 |
| Q1 镜像扫描 | Trivy；新鲜且兼容的 DB；运行镜像仓库可达 | 后端会在 Q1 启用时后台预检/维护 DB，并在扫描前再次校验。默认批准新鲜度窗口为 24 小时。Cosign 信任策略单独配置。 |
| Q2 配置扫描 | Python、仓库内 `engines/kubeguard-lite` 及其 Python 依赖 | 仅分析实际读取的 Deployment 配置；不执行 Kubernetes 写操作。 |
| Q4 Runtime | Falco/Tetragon 导出的 JSONL 文件及显式 `runtime-events` 导入 | 当前没有后台采集器或持续订阅。导入来源真实性不会仅凭文件内容自动证明。 |
| Agent | HTTPS Provider、模型配置、预算；服务端认证或受限本机演示模式 | 可选只读 Advisory，不参与 Q1-Q5 确定性分析。Provider Key 可由页面请求内存传入；不会由 Doctor 试调用 Provider。 |

Hubble、Cilium CNP/CCNP 和 Agent 都不是核心服务启动条件。即使 `hubble.enabled: true`，当前生产 Bootstrap 仍没有 Relay gRPC Adapter，不能据此期待真实 Flow 被采集。Falco/Tetragon 也不会因安装在集群而自动进入 Fusion。

## 配置与密钥

服务配置加载顺序为：进程环境变量 `KUBEGUARD_CONFIG`、`configs/local/app.yaml`、内置默认配置。配置文件解析采用严格字段校验。配置文件中的相对路径相对于该配置文件所在目录解析；配置文件路径本身在命令工作目录下解析。启动脚本固定先切到仓库根目录。

首次配置时仅在文件不存在时复制模板，避免覆盖已有本地配置：

```powershell
New-Item -ItemType Directory -Force configs/local | Out-Null
if (-not (Test-Path configs/local/app.yaml)) { Copy-Item configs/app.example.yaml configs/local/app.yaml }
```

Ubuntu/Linux：

```sh
mkdir -p configs/local
test -e configs/local/app.yaml || cp configs/app.example.yaml configs/local/app.yaml
```

模板直接从 `configs/app.example.yaml` 加载时，其中 `../var`、`../engines` 路径相对 `configs/` 解析。复制到 `configs/local/app.yaml` 后，必须按下表调整路径；否则 SQLite、Evidence、Q2 引擎和缓存会指向错误位置。默认配置没有启用 Q1/Q2；示例模板填有 Trivy 和 Python/KubeGuard-Lite 字段，复制后这两个模块会被配置启用。

| `configs/local/app.yaml` 字段 | 应设值 |
|---|---|
| `storage.sqlite_path` | `../../var/kubeguard-fusion.db` |
| `storage.evidence_dir` | `../../var/evidence` |
| `q1.trivy_cache_dir` | `../../var/trivy-cache` |
| `q2.engine_dir` | `../../engines/kubeguard-lite` |
| `q2.snapshot_dir` | `../../var/q2-scan` |
| `q4.runtime_import_dir` | `../../var/runtime-imports` |
| `cluster.read_kubeconfig_path`（如使用） | `./kubeconfig-readonly.yaml` |

把 `cluster.read_kubeconfig_path` 指向专门签发的只读 kubeconfig，并设置正确 `cluster.context`。不要复制管理员 kubeconfig 到仓库。若只需启动不含扫描器的本机 API，可不创建本地配置文件、使用内置默认配置；若使用复制后的示例配置，则需安装并验证 Trivy 和 Python/KubeGuard-Lite。Cosign 信任策略是独立配置项；没有匹配目标镜像仓库的可信策略时，签名覆盖仍不完整。无论哪种方式，同一操作系统账号都需要对数据库父目录、Evidence 目录、Q2 临时目录及 Trivy cache 有所需的读写权限。SQLite 使用本地文件和 WAL sidecar；不要放在不支持 SQLite 文件锁的网络盘。

不要把 Provider Key、Agent Bearer Token、代理认证信息或 Kubernetes 凭据写入提交文件。Agent 正常模式的服务端 API Token 从 `agent.api_bearer_token_env` 指定的进程环境变量读取；请求级 Provider Key 由 UI 当前页面内存提交。`local_demo_mode` 只能绑定字面 loopback 地址，并继续受同源检查约束。Windows 密钥建议由受控终端/密钥管理工具注入当前进程；避免在 PowerShell 命令历史中输入明文。

`start-local.ps1` 先保留已设置的进程级 `HTTP_PROXY`、`HTTPS_PROXY`、`NO_PROXY`；变量在当前进程未定义时才读取 Windows 用户级值。它只显示代理启用状态和来源，不显示 URL 或凭据，也不会设置固定代理地址。Trivy/Cosign Adapter 将允许的代理环境传给子进程。VS Code 进程可能早于用户级变量设置，重启 VS Code 或使用脚本的环境继承逻辑。

## 只读预检

Windows：

```powershell
.\scripts\doctor.ps1
.\scripts\doctor.ps1 -ConfigPath configs/local/app.yaml
.\scripts\doctor.ps1 -ConfigPath configs/local/app.yaml -CheckCluster -Namespace <namespace> -Deployment <deployment>
```

Ubuntu/Linux：

```sh
go run ./cmd/doctor
go run ./cmd/doctor -config ./configs/local/app.yaml
go run ./cmd/doctor -config ./configs/local/app.yaml -check-cluster -namespace <namespace> -deployment <deployment>
```

`doctor` 输出 PASS/WARN/FAIL 和受影响模块。默认不连接 Kubernetes、不写 SQLite、不下载 Trivy DB、不扫描镜像。`-check-cluster` 会按配置 kubeconfig 对 API 发起有界只读请求，检查 API 连通性、目标 Workload 及 Fusion 使用的资源读取权限；它不检查 Nodes，因此 `Nodes` 被 Forbidden 不会被用作集群离线结论。权限失败表示读取证据不完整，不等于资源为空。

Trivy 数据库状态按配置的实际 Trivy 可执行文件和 Cache Directory 调用只读 `trivy --version` 检查，并用相同 24 小时窗口判定；不会触发 DB 更新。如果明确需要预热或更新，可在演示前单独运行下列维护命令。该命令可能访问 OCI Registry 并改写 Trivy Cache，不属于只读预检：

```powershell
go run ./cmd/trivy-db-preflight -config ./configs/local/app.yaml
```

服务启动后的当前 DB 维护状态也可读 `/health` 的 `trivy_db_maintenance`。如果 Trivy DB 过期且更新失败，Q1 保持不完整，不得把零漏洞显示为安全。

## 启动与检查

Windows PowerShell 启动两个前台终端，关闭各终端时按 `Ctrl+C`：

```powershell
.\scripts\start-local.ps1 -Service Backend -ConfigPath configs/local/app.yaml
```

另一个终端：

```powershell
.\scripts\start-local.ps1 -Service Frontend -ConfigPath configs/local/app.yaml
```

若仅运行 API，可省略 `-ConfigPath`；本地配置不存在时使用内置默认值。该模式不配置 Kubernetes Read Plane，分析 API 不可用。前端默认连接 `127.0.0.1:8080`；如修改后端地址，启动 Vite 前设置 `KUBEGUARD_API_TARGET` 为相应 API origin。Vite 默认监听 `127.0.0.1:5173`，使用 `/api` 和 `/health` 同源代理；本地开发无需 CORS。前后端同时运行时不要把开发 Vite 服务暴露到不可信网络。

Ubuntu/Linux 在仓库根目录分别启动。后端使用纯 Go SQLite 驱动；没有 C 编译器时可显式设置 `CGO_ENABLED=0`：

```sh
CGO_ENABLED=0 KUBEGUARD_CONFIG=./configs/local/app.yaml go run ./cmd/server
```

```sh
cd web
KUBEGUARD_API_TARGET=http://127.0.0.1:8080 npm run dev -- --host 127.0.0.1 --strictPort
```

系统服务或 CI 环境须用本机 Service Manager/反向代理分别管理进程、TLS 和日志；本仓库不提供 Windows Service、systemd unit、容器编排或生产静态站点配置。

健康检查：

```powershell
Invoke-RestMethod http://127.0.0.1:8080/health | ConvertTo-Json -Depth 8
```

Linux：

```sh
curl --fail --silent http://127.0.0.1:8080/health
```

`/health` 是当前运行态快照：SQLite persistence、Kubernetes Read Plane、分析服务、Agent 和 Trivy DB。它不会用当前状态覆盖已保存的 AnalysisRun/Profile 快照。启动失败或 health 显示 `UNAVAILABLE` 时，先运行 `doctor` 查看对应模块；不要用访问 `Nodes` 的结果替代实际资源权限检查。

## Kubernetes Read Plane

Fusion 使用 out-of-cluster kubeconfig 和 `client-go`，按配置的路径及 Context 访问 Kubernetes API；不调用 `kubectl` 完成正式读取。API 访问有超时和客户端 QPS/Burst 限制。当前代码没有任何 Kubernetes 写方法。

实时 Analysis 及 Q3 使用的只读资源包括：

- API Discovery / server version；Namespace 的 `get`、`list`。
- Deployment 的目标命名空间 `get`、`list`；Pod `list`（当前部分采集跨 Namespace）；ReplicaSet `list`。
- Q3：ServiceAccount、Role、RoleBinding 在目标 Namespace 的 `list`；ClusterRole、ClusterRoleBinding 的集群级 `list`。
- Q3：Service、EndpointSlice、NetworkPolicy 在目标 Namespace 的 `list`。
- 可选 Cilium：CiliumNetworkPolicy 在目标 Namespace 的 `list`、CiliumClusterwideNetworkPolicy 的集群级 `list`，以及相应 API Discovery。

不需要读取 Secret 内容、列举 Nodes 或任何 `create/update/patch/delete` 权限。列举 ClusterRole/ClusterRoleBinding 及跨 Namespace Pod 是当前分析实现的读取范围；如组织策略不能批准这些读取权限，应接受相应分析覆盖不完整，不能通过授予 `cluster-admin` 解决。实际权限可用 `doctor -check-cluster` 对具体资源只读验证。

## 选择 Workload 与首次分析

启动服务后，先从 Fusion 的 Workload 列表选择当前目标。API 合同为 `GET /api/v1/workloads`、`POST /api/v1/analyses`、`GET /api/v1/analyses/{id}` 和带 `analysis_run_id` 的 Workload Profile 查询。创建分析请求只传 API 支持的身份字段，不能猜测或手工填写 UID：

```powershell
$Base = 'http://127.0.0.1:8080'
$Workloads = Invoke-RestMethod "$Base/api/v1/workloads"
$Workloads.items | Select-Object ref
$Body = @{ cluster = '<列表中的 Cluster>'; namespace = '<Namespace>'; kind = 'Deployment'; name = '<Deployment>' } | ConvertTo-Json
$Created = Invoke-RestMethod -Method Post -Uri "$Base/api/v1/analyses" -ContentType 'application/json' -Body $Body
$RunID = $Created.analysis_run_id
do { Start-Sleep -Seconds 2; $Run = Invoke-RestMethod "$Base/api/v1/analyses/$RunID" } while ($Run.status -in @('PENDING','RUNNING'))
$Run | ConvertTo-Json -Depth 24
```

查看本次 Run 对应的 Profile 和证据时，使用 UI 或 API 返回的 WorkloadRef/Run ID。不可把较早的 AnalysisRun 当作新扫描结果；不可因 `PARTIAL`、`UNKNOWN`、无 Finding 或零条 Attack Path 推断安全。

## 降级与常见问题

| 情况 | 当前行为 | 建议处理 |
|---|---|---|
| kubeconfig 缺失、Context 错误、Token 过期、API 不可达 | HTTP 服务可降级启动；Live Analysis 不可用或资源读取报告不完整 | 用 `doctor -CheckCluster -Namespace ... -Deployment ...` 分类配置、认证、连通性和权限。刷新由集群管理员签发的只读凭据。 |
| 仅 `Nodes` 返回 Forbidden | 不代表 API Server 离线；Fusion 不用 Nodes 权限探测 Read Plane | 检查上述 Fusion 实际读取的 Namespaces、Pods、Deployments 等资源。 |
| Trivy 未安装/DB 缺失或过期 | Q1 不完整；后端对已配置 DB 后台有界维护，Q1 扫描前再校验 | 确认缓存目录一致、代理与 GHCR/配置 Registry 可达；更新失败时不要解释为 0 漏洞。 |
| DB 新鲜但镜像 Registry 不可达 | 对应镜像扫描失败，Q1 覆盖不完整 | 验证该运行镜像 digest 对应 Registry 的只读拉取权限与网络。 |
| Cosign 未配置策略 | 不等价于签名验证失败；Q1 签名覆盖不完整，权威 Gate 可能阻塞 | 仅按组织信任根配置精确公钥/身份、Issuer 和镜像仓库范围。 |
| Python / KubeGuard-Lite 缺失 | Q2 未运行或覆盖不足，其他阶段独立 | 配置 Python、engine 与依赖目录后重跑新 AnalysisRun。 |
| Falco/Tetragon 没有导出文件 | Q4 没有持续采集；安装传感器本身不会导入 Evidence | 从授权 Lab 导出并校验 JSONL，再用 `cmd/runtime-events import` 显式导入。 |
| Q4 只有人工导入 | 记录为 `MANUAL_IMPORT`；不会伪装自动采集或验证来源签名 | 保留源文件、SHA-256、实际采集窗口、导入时间和导入诊断。 |
| Hubble Relay 有流量但 Fusion 无生产 gRPC Source | Profile 不会得到真实 Hubble Flow；Q3 静态规则仍可执行 | 将动态 Flow 采集列为尚未交付能力；不以 CLI 输出替代 Fusion Evidence。 |
| Agent Token 缺失 / Provider Key 无效 / Provider 不可达 | Agent 不可用或请求失败，不影响 Q1-Q5 | 查看 `/health.agent_diagnostic`；检查服务端认证配置和 HTTPS Provider 连通性。Provider Key 有效性需真实请求验证。 |
| Agent 未运行或失败 | AI Advisory 缺失，不会更改 Finding、Evidence 或 RiskDecision | 继续查看确定性 Analysis/Profile；不得把模型建议当权威安全结论。 |

SourceHealth 是健康探针快照，不是各工具扫描结果。当前只有 Kubernetes Read Plane 有周期运行探针；Trivy、Cosign、KubeGuard、Falco、Tetragon、Hubble、LLM Provider 未统一接入实时健康探针，未获得探测结论时保持 `UNKNOWN`。工具执行结果在对应 Q1-Q4 阶段另行展示，扫描成功不会自动把 SourceHealth 改为 `HEALTHY`。

## Q4 Runtime 手动导入

Q4 当前接受 Falco/Tetragon JSONL 显式导入；没有 DaemonSet 管理、事件订阅或后台轮询。导入命令、事件身份字段、分析窗口和只读复归属步骤见 [Q4-002 验收手册](../testing/q4-002-acceptance.md)。服务和导入命令必须传同一 `-config`，以确保 SQLite 与 Evidence Store 相同。工具默认配置路径并不统一，避免依赖各命令的隐式默认值。

仅对获得授权的专用 Lab Workload 采集无害事件。缺 Pod UID、缺少历史对象身份或读取权限不足时，事件保持 UNRESOLVED。不要从运行日志猜测 UID，也不要把人工文件导入标为真实自动采集。

## Q5 结果解释

如 Profile 存在 `q5_risk.reference_score`，它是基于有效已分析证据的 `reference-max-v1` 非权威参考评分，只表达已有分析事实，不代表完整 Workload 安全结论。权威 `RiskDecision` 只有在冻结的覆盖、Freshness、证据可信性等 Gate 全部满足时才生成。PARTIAL、UNKNOWN 或阶段失败不会被静默转成 SUCCEEDED；缺少有效评分驱动时也不生成虚假的零风险分。

## 交付文件排除

竞赛源码包按白名单选取 Go/TypeScript 源码、测试、`go.mod`/`go.sum`、`web/package.json`/`package-lock.json`、`configs/*.example.yaml`、经过审查的只读 RBAC 示例和本说明。不要直接压缩整个工作区。

至少排除：`.git/`（除非另行完成历史凭据审计）、`configs/local/`、所有 kubeconfig、`.env*`、密钥/证书文件、`var/`、`*.db`/`*.sqlite*` 及 WAL/SHM、真实 Evidence/JSONL/Trivy 报告、Trivy cache、Python venv、Go cache、日志、`web/node_modules/`、`web/dist/`、临时构建产物、`configs/rbac/q5-write-plane.yaml` 和本地调试配置。工作区检查发现这些本地目录当前为 ignored；未检查或未授权的历史不得被默认视为无敏感信息。
