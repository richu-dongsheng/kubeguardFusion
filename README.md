# KubeGuard-Fusion

**Language / 语言:** [简体中文](#简体中文) | [English](#english)

## 简体中文

KubeGuard-Fusion 是面向 Kubernetes 工作负载的安全分析与证据追溯工作台。它将镜像供应链、部署配置、RBAC 与网络关系、运行时事件放入带有明确身份和覆盖状态的 AnalysisRun，并通过统一 Profile 与风险 Gate 展示可核查结论。

项目使用 Go 后端、React/TypeScript 工作台、SQLite 元数据存储和 EvidenceFS。当前版本为 M7.1.3，源码基线为 Fusion `144a2fcd2681dca7f03d351f961a63cb37502d5a`，KubeGuard-Lite 固定在 `d1d20ff083320a9361055816a69626edae2f5099`。

### 能力

- **Q1 镜像供应链**：将 Trivy 漏洞结果和 Cosign 签名验证绑定到实际镜像 Digest。
- **Q2 部署配置**：通过固定版本的 KubeGuard-Lite 扫描工作负载配置，并将 Finding 关联到资源字段和 Evidence。
- **Q3 权限与网络路径**：分析 RBAC 有效权限、Service/EndpointSlice 和 NetworkPolicy，输出带有推导等级的潜在攻击路径。
- **Q4 运行时事件**：归一化 Falco 与 Tetragon 事件，并根据工作负载、容器、进程和时间条件构建 Incident 时间线。
- **Q5 风险评估**：区分参考评分、Gate Blockers 和权威 RiskDecision。未满足覆盖或证据条件时，不生成权威结论。
- **只读 AI Agent**：将回答绑定到一个 AnalysisRun。AI 输出标记为 `UNVERIFIED` 与 `NON-AUTHORITATIVE`，不改变事实记录。
- **Response Gateway**：通过独立策略、操作者授权、预览和审计控制响应动作。Replay 禁止写操作。
- **集群连接管理**：在原始工作台中导入 kubeconfig、选择 Context、检查身份与读取权限，并在应用配置时执行受控重启。
- **历史归档工作台**：可在原工作台中查看随包审查的历史工作负载、Run 和 Evidence，也可切换到实时集群。归档数据与实时集群存储隔离。

### 快速启动

Windows x64 运行 ZIP 随附 Go 服务、Doctor、React 生产文件、已审查的历史数据库和 Evidence。基本使用不需要安装 Go、Node.js、npm 或 Python。

1. 解压到当前用户有写权限的目录。
2. 运行 `环境诊断.cmd`。
3. 双击 `启动演示.cmd`。工作台打开 `http://127.0.0.1:18087/`，首次启动会显示随包历史归档。
4. 在「工作负载」选择归档工作负载并打开「分析历史」查看既有 Run。使用「实时集群」切换后，导入只读 kubeconfig 即可连接目标集群。
5. 使用 `停止演示.cmd` 关闭实例。

工作台可在历史归档和实时集群之间切换。历史归档保持只读并使用独立数据库。可选的 `启动离线回放.cmd` 在 `18086` 打开专用 Replay 案例索引。

### 从源码构建

要求 Go 1.26.5、Node.js 24.16.0 和 npm 11.13.0。源码包包含固定版本 KubeGuard-Lite 的实际文件，而不是只有 Git 子模块指针。源码 ZIP 中的 `SOURCE-VERSIONS.txt` 记录 Fusion 和引擎版本。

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

通过含完整 Git 历史的仓库构建 Windows amd64 发布包：

```powershell
.scripts\build-windows.ps1 -Output .\dist\windows-amd64 -Revision 144a2fcd2681dca7f03d351f961a63cb37502d5a -Version M7.1.3
```

将源码包解压后，也可以使用包内的 `scripts/build-extracted-windows.ps1` 重建可执行文件。Race 检查要求启用 CGO 和 Windows x64 C 编译器：

```powershell
$env:CGO_ENABLED = '1'
go test -race ./internal/q4/runtime ./internal/q4/incident
```

### Kubernetes 连接与凭据

集群连接在「设置 → Kubernetes 集群连接」完成。连接预检验证 HTTPS/TLS、Context、认证身份和资源读取权限。凭据保存在 Windows 当前用户保护的本地存储中，不写入 React 持久化存储、普通业务 SQLite 或 Git。

只读凭据由使用者单独保管，不包含在仓库或发布 ZIP 中。集群连接和凭据说明见 [集群连接指南](docs/deployment/cluster-connection.md)。

### 证据与已知边界

发布包的历史 Run、Evidence、Agent 回复和 Response 审计具有各自的采集时间和身份。历史归档和离线复现不是当前集群实时扫描结果。授权、身份、证据或采集覆盖不足时，风险结论保持非权威或未知。

历史 q4-007 双源日志的离线复现已验证容器 ID 解析、exec/exit 分别去重和 Incident 时间线。随包回放还保留原始分析及另一条独立离线复现 Run。Falco 实时 Terminal shell 目标告警仍未观察到，原因记录为 UNKNOWN。目标环境到 Kubernetes API 的网络可达性及证书信任需单独验证。

实现与实验事实以源码和带版本的证据为准。发布 ZIP 的 SHA-256 随发布包提供。

### 关键源码目录

```text
cmd/server/          Go HTTP 服务与受控生命周期
cmd/doctor/          配置、运行环境和集群读取预检
internal/agent/      AnalysisRun 绑定的只读 AI 工具与校验
internal/q1/         镜像和供应链分析
internal/q2/         部署配置分析
internal/q3/         RBAC、网络与路径分析
internal/q4/         运行时事件归一化和 Incident 关联
internal/q5/         风险评分、证据校验与 Gate
internal/response/   响应策略、授权、执行和审计
internal/connection/ Windows 凭据与集群连接注册
web/src/             React/TypeScript 原始工作台
engines/kubeguard-lite/ 固定版本 YAML 扫描引擎源码
scripts/             构建、启动、打包与回归验证
```

## English

KubeGuard-Fusion is a security analysis and evidence-tracing workbench for Kubernetes workloads. It brings image supply-chain, deployment configuration, RBAC and network relationships, and runtime events into identity-bound AnalysisRuns with explicit coverage states. A unified Profile and risk Gate make the resulting claims reviewable.

The project uses a Go backend, a React/TypeScript workbench, SQLite metadata storage, and EvidenceFS. The current release is M7.1.3. Its source baseline is Fusion `144a2fcd2681dca7f03d351f961a63cb37502d5a`, with KubeGuard-Lite pinned to `d1d20ff083320a9361055816a69626edae2f5099`.

### Capabilities

- **Q1 Image supply chain:** Binds Trivy findings and Cosign verification to the observed image digest.
- **Q2 Workload configuration:** Scans workload configuration with the pinned KubeGuard-Lite engine and links Findings to resource fields and Evidence.
- **Q3 Permissions and network paths:** Analyzes effective RBAC permissions, Service/EndpointSlice relationships, and NetworkPolicy to derive potential attack paths with explicit assertion levels.
- **Q4 Runtime events:** Normalizes Falco and Tetragon events and correlates them using workload, container, process, and time constraints.
- **Q5 Risk assessment:** Keeps reference scores, Gate Blockers, and authoritative RiskDecisions distinct. The engine does not issue an authoritative decision when evidence or coverage requirements are unmet.
- **Read-only AI Agent:** Binds assistance to one AnalysisRun. Model text is labeled `UNVERIFIED` and `NON-AUTHORITATIVE` and cannot alter facts.
- **Response Gateway:** Applies independent policy, operator authorization, preview, and audit controls. Replay rejects write operations.
- **Cluster connection management:** Imports kubeconfig, selects a Context, verifies identity and read permissions, and uses a supervised restart to apply a configuration.
- **Historical archive in the original workbench:** Reviews packaged historical workloads, Runs, and Evidence alongside an explicit switch to a live cluster. Archive data uses storage isolated from the live cluster.

### Quick start

The Windows x64 runtime ZIP includes the Go service, Doctor, production React assets, and a reviewed historical database with its Evidence. Basic use does not require Go, Node.js, npm, or Python.

1. Extract the ZIP to a directory writable by the current user.
2. Run `环境诊断.cmd` (Environment Doctor).
3. Double-click `启动演示.cmd`. The workbench opens at `http://127.0.0.1:18087/` and shows the packaged archive when no live connection is available.
4. Select an archived workload and open **Analysis History** to review existing Runs. Switch to **Live Cluster** to import a read-only kubeconfig for the target cluster.
5. Use `停止演示.cmd` to stop the instance.

The workbench can switch between historical records and a live cluster. The archive stays read-only and uses isolated storage. The optional `启动离线回放.cmd` opens the dedicated Replay case index on port `18086`.

### Build from source

The validated toolchain is Go 1.26.5, Node.js 24.16.0, and npm 11.13.0. The source ZIP contains the pinned KubeGuard-Lite files rather than only a Git submodule pointer. Its `SOURCE-VERSIONS.txt` records both revisions.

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

Build a Windows amd64 release from a full Git checkout:

```powershell
.\scripts\build-windows.ps1 -Output .\dist\windows-amd64 -Revision 144a2fcd2681dca7f03d351f961a63cb37502d5a -Version M7.1.3
```

After extracting the source ZIP, use its `scripts/build-extracted-windows.ps1` to rebuild the executables. Race checks require CGO and a Windows x64 C compiler:

```powershell
$env:CGO_ENABLED = '1'
go test -race ./internal/q4/runtime ./internal/q4/incident
```

### Kubernetes access and credentials

Configure a cluster in **Settings → Kubernetes Cluster Connection**. Candidate validation checks HTTPS/TLS, Context selection, authenticated identity, and resource read permissions. Credentials are stored using protection scoped to the current Windows user. They are excluded from persistent React browser storage, ordinary business SQLite records, and Git.

Read-only credentials are supplied and managed separately by the operator. They are not included in this repository or its release ZIP. See the [cluster connection guide](docs/deployment/cluster-connection.md).

### Evidence and limitations

Packaged historical Runs, Evidence, Agent responses, and Response audits retain their own collection times and identities. Historical archive and offline replay are not scans of the current cluster. Insufficient authorization, identity, evidence, or source coverage leaves a conclusion non-authoritative or unknown.

An offline replay of the historical q4-007 Falco/Tetragon logs verified container ID normalization, separate exec/exit deduplication, and the Incident timeline. The packaged archive also retains the original analysis and a separate replay Run. The live Falco Terminal shell target alert has not been observed, and its cause remains UNKNOWN. Network access and certificate trust must be verified in the target environment.

Verify implementation and experiment claims against the source and versioned evidence. Release hashes accompany the Windows runtime ZIP.

### Source layout

```text
cmd/server/            Go HTTP service and supervised lifecycle
cmd/doctor/            Configuration, environment, and cluster-read preflight
internal/agent/        AnalysisRun-bound read-only AI tools and validation
internal/q1/           Image and supply-chain analysis
internal/q2/           Workload configuration analysis
internal/q3/           RBAC, network, and attack-path analysis
internal/q4/           Runtime event normalization and Incident correlation
internal/q5/           Risk scoring, evidence validation, and Gate
internal/response/     Response policy, authorization, execution, and audit
internal/connection/   Windows credential storage and connection registry
web/src/               Original React/TypeScript workbench
engines/kubeguard-lite/ Pinned YAML scanner source
scripts/               Build, launch, package, and regression workflows
```
