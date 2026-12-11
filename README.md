# KubeGuard-Fusion

**Language / 语言:** [简体中文](#简体中文) | [English](#english)

## 简体中文

KubeGuard-Fusion 是面向 Kubernetes 工作负载的安全分析与证据追溯工作台。它将镜像供应链、工作负载配置、RBAC 与网络关系、运行时事件关联到带有明确身份和覆盖状态的 AnalysisRun，并通过统一 Profile、风险 Gate 和 Evidence 展示可核查结果。

项目由 Go 后端、React/TypeScript 工作台、SQLite 元数据存储和 EvidenceFS 组成。KubeGuard-Lite 作为固定版本的配置扫描引擎集成。

### 核心能力

- **镜像供应链分析**：关联 Trivy 漏洞结果、镜像 Digest 和 Cosign 签名验证。
- **工作负载配置分析**：扫描 Kubernetes 清单，并将 Finding 关联到资源字段与 Evidence。
- **权限和网络分析**：分析有效 RBAC 权限、Service、EndpointSlice 和 NetworkPolicy，构建带有推导等级的潜在攻击路径。
- **运行时事件分析**：归一化 Falco 与 Tetragon 事件，并根据工作负载、容器、进程和时间条件构建 Incident 时间线。
- **统一风险评估**：区分参考评分、Gate Blockers 和权威 RiskDecision。证据或覆盖条件不足时，不生成权威决策。
- **只读 AI 辅助分析**：回答绑定到一个 AnalysisRun，并标记为 `UNVERIFIED` 与 `NON-AUTHORITATIVE`。AI 不修改事实数据。
- **受控响应**：Response Gateway 使用独立策略、操作者授权、预览和审计管理响应动作。
- **集群连接管理**：从工作台导入 kubeconfig、选择 Context、验证身份和资源读取权限，并通过受控重启应用连接。
- **历史数据浏览**：在隔离的归档数据源中查看已有 Workload、AnalysisRun 和 Evidence。

### Windows 快速开始

Windows x64 运行包包含服务端、Doctor 和 React 生产文件。基本工作台及归档数据浏览无需预装 Go、Node.js、npm 或 Python。

1. 将运行包解压到当前用户可写的本地目录。
2. 运行 `环境诊断.cmd` 检查运行环境。
3. 双击 `启动演示.cmd`，然后在浏览器打开 `http://127.0.0.1:18087/`。
4. 在「工作负载」中选择数据源和 Workload，再打开 AnalysisRun 历史查看对应 Profile 与 Evidence。
5. 使用 `停止演示.cmd` 关闭当前运行目录启动的服务。

需要连接 Kubernetes 时，进入「设置 → Kubernetes 集群连接」，导入 kubeconfig、选择 Context、验证连接并应用配置。连接需要从本机可达的 HTTPS API Server 和匹配的 CA。系统会报告认证与资源读取权限状态。

安装、数据源切换、连接设置和故障排查见[使用指南](docs/USER_GUIDE.md)。

### 从源码构建

构建环境需要 Go、Node.js 和 npm。具体版本以当前构建脚本及锁定文件为准。固定版本的 KubeGuard-Lite 源码位于 `engines/kubeguard-lite`。

```powershell
go mod verify
go test ./...
go vet ./...
Push-Location web
npm.cmd ci --no-audit --no-fund
npm.cmd test
npm.cmd run lint
npm.cmd run build
Pop-Location
```

Windows amd64 构建示例：

```powershell
.\scripts\build-windows.ps1 -Output .\dist\windows-amd64 -Revision <commit> -Version <version>
```

### 安全边界

- Kubernetes 连接凭据由部署者单独管理，不应提交到 Git、截图、日志或发布包。
- 集群连接使用只读访问平面。AI Agent 不能执行 Kubernetes 写操作。
- AI 输出是辅助建议，不能替代权威 RiskDecision 或充当已验证事实。
- 历史归档和 Replay 结果描述其各自记录的数据，不代表当前集群状态。
- Response 操作受独立策略、授权和审计控制。

## English

KubeGuard-Fusion is a security analysis and evidence-tracing workbench for Kubernetes workloads. It associates image supply-chain, workload configuration, RBAC and network relationships, and runtime events with identity-bound AnalysisRuns and explicit coverage states. A unified Profile, risk Gate, and Evidence make results reviewable.

The project consists of a Go backend, a React/TypeScript workbench, SQLite metadata storage, and EvidenceFS. KubeGuard-Lite is integrated as a version-pinned configuration analysis engine.

### Core capabilities

- **Image supply chain:** Associates Trivy findings and Cosign signature verification with the observed image digest.
- **Workload configuration:** Scans Kubernetes manifests and links Findings to resource fields and Evidence.
- **Permissions and network paths:** Analyzes effective RBAC permissions, Services, EndpointSlices, and NetworkPolicies to derive potential attack paths with explicit assertion levels.
- **Runtime events:** Normalizes Falco and Tetragon events and correlates them into Incident timelines using workload, container, process, and time constraints.
- **Unified risk assessment:** Keeps reference scores, Gate Blockers, and authoritative RiskDecisions distinct. Insufficient evidence or coverage prevents an authoritative decision.
- **Read-only AI assistance:** Binds responses to one AnalysisRun and labels them `UNVERIFIED` and `NON-AUTHORITATIVE`. The AI cannot modify fact records.
- **Controlled response:** The Response Gateway uses separate policy, operator authorization, preview, and audit controls.
- **Cluster connection management:** Imports kubeconfig, selects a Context, validates identity and resource read permissions, and applies the connection through a supervised restart.
- **Historical data browsing:** Reviews existing workloads, AnalysisRuns, and Evidence in an isolated archive data source.

### Windows quick start

The Windows x64 runtime package includes the service, Doctor, and production React assets. The basic workbench and archive browsing do not require Go, Node.js, npm, or Python to be installed.

1. Extract the package to a local directory writable by the current user.
2. Run `环境诊断.cmd` to check the runtime environment.
3. Double-click `启动演示.cmd`, then open `http://127.0.0.1:18087/` in a browser.
4. Select a data source and workload under **Workloads**, then open AnalysisRun history to review its Profile and Evidence.
5. Run `停止演示.cmd` to stop the service started from that runtime directory.

To connect to Kubernetes, open **Settings → Kubernetes Cluster Connection**, import a kubeconfig, select a Context, validate the connection, and apply it. The API server must be reachable over HTTPS from the local machine, with a matching CA. The workbench reports authentication and resource-read permission status.

See the [user guide](docs/USER_GUIDE.md) for installation, data-source selection, cluster setup, and troubleshooting.

### Build from source

Building requires Go, Node.js, and npm. Use versions supported by the current build scripts and lockfiles. The pinned KubeGuard-Lite source is available in `engines/kubeguard-lite`.

```powershell
go mod verify
go test ./...
go vet ./...
Push-Location web
npm.cmd ci --no-audit --no-fund
npm.cmd test
npm.cmd run lint
npm.cmd run build
Pop-Location
```

Example Windows amd64 build:

```powershell
.\scripts\build-windows.ps1 -Output .\dist\windows-amd64 -Revision <commit> -Version <version>
```

### Security boundaries

- Kubernetes credentials are managed separately by the deployment operator. Do not commit them or include them in screenshots, logs, or release packages.
- Cluster access uses a read-only plane. The AI Agent cannot perform Kubernetes write operations.
- AI output is advisory. It cannot replace an authoritative RiskDecision or represent an unverified inference as fact.
- Historical archive and Replay results describe their recorded data and do not represent current cluster state.
- Response actions are controlled through separate policy, authorization, and audit mechanisms.
