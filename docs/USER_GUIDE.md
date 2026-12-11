# KubeGuard-Fusion 使用指南

KubeGuard-Fusion 是 Kubernetes 工作负载安全分析工作台。本文说明如何安装、查看历史记录、连接集群、运行分析和排查常见问题。

## Windows 运行包

Windows x64 运行包包含 Fusion 服务、Doctor、React 工作台和独立审核的历史数据。基本工作台和归档浏览不要求预装 Go、Node.js、npm 或 Python。

1. 解压到当前 Windows 用户有写权限的本地目录。
2. 运行 环境诊断.cmd，检查配置模板、程序文件、端口和本地运行目录。
3. 双击 启动演示.cmd。工作台默认打开 http://127.0.0.1:18087/。
4. 使用 工作负载 选择归档工作负载并打开 分析历史 查看既有 Run。使用 实时集群 切换后，导入只读 kubeconfig 即可连接目标集群。
5. 使用 停止演示.cmd 关闭该目录启动的受管服务。启动器按进程身份检查停止目标。

程序目录必须保持可写，以便服务创建状态文件和日志。不要从 ZIP 预览、只读目录或共享盘直接运行。

## 工作台数据来源

在工作台顶部选择 历史归档 或 实时集群。

- 历史归档读取随包的已审核 SQLite 和 EvidenceFS 副本。该视图只读，不调用 Kubernetes、扫描器、AI Provider 或响应写接口。归档包含原始实验和独立离线复现，页面保留各自 Run ID、时间与 Evidence。
- 实时集群使用活动连接对应的独立数据库和证据目录。网络、权限或凭据不可用时，页面会报告当前状态。实时工作负载与历史归档不会合并。
- 首页可以打开实验案例索引。要查看完整的 Run 历史，请进入 工作负载，选择 Workload，再打开 分析历史。选择一条 AnalysisRun 查看该时刻的 Profile。
已保存的 Run 只代表其记录时间和采集范围。它们不表示当前集群状态。旧运行包与回放归档继续保留各自的版本身份。

## 连接 Kubernetes

实时连接在 设置 → Kubernetes 集群连接 进行。导入 kubeconfig 后选择 Context，再执行验证。核对 Kubernetes 版本、身份认证、权限覆盖与连接状态，最后应用配置。Supervisor 会受控重启服务、重新探测新连接；失败时恢复上一连接。

受支持的连接需要从运行这台 Windows 电脑的网络可达的 HTTPS API Server，以及与服务证书匹配并受信任的 CA。只读账号须有工作负载发现所需的资源读取权限。认证或授权 API 查询被拒绝时，页面会明确报告。服务器版本可读不等于所有资源权限完整。

首期接受 HTTPS、内嵌 CA、静态 Token，或内嵌客户端证书与私钥。tokenFile、exec 插件、代理、身份模拟、HTTP 与跳过 TLS 校验不会被接受。凭据按 Windows 当前用户范围保护，不会写入 Git、React localStorage/sessionStorage 或普通业务表。Replay 不提供集群连接管理写接口。

凭据由部署方单独保管。不得将真实 kubeconfig、Token 或私钥放入仓库、发布 ZIP、Issue、日志或截图。初次连接与权限设置请由集群管理员按组织流程提供和核验。

## 运行分析

选择一个实时 Workload 后，页面读取当前 Profile。点击 运行安全分析 会创建一个绑定该工作负载身份的新 AnalysisRun，并轮询直至终态。Q1–Q4 分阶段报告执行状态和证据覆盖；部分阶段失败时，系统保留已完成结果并如实展示 UNKNOWN 或 PARTIAL。

Q5 的参考评分与权威 RiskDecision 是两种不同结果。Gate 未满足时，只有参考分或 Gate Blockers，不能把它解释为权威安全结论。AI Agent 读取明确绑定的 Run；AI 文本显示 UNVERIFIED / NON-AUTHORITATIVE。响应操作经过独立策略、操作者授权与审计。AI 建议本身不会修改 Findings、风险决策或集群资源。

## 从源码构建

Windows amd64 构建工具链已验证为 Go 1.26.5、Node.js 24.16.0 和 npm 11.13.0。仓库固定 KubeGuard-Lite 子模块版本；独立源码包应同时包含相同 revision 的子模块源码和 SOURCE-VERSIONS.txt。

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

带 Git 历史的工作区可从已提交 revision 构建 Windows amd64 运行包：

```powershell
.\scripts\build-windows.ps1 -Output .\dist\windows-amd64 -Revision <commit> -Version M7.1.3
```

源码 ZIP 解压后，可以使用 scripts/build-extracted-windows.ps1 重建可执行文件。Race 检查需启用 CGO 并安装 Windows x64 C 编译器。

## 故障排查

| 现象 | 检查方式 |
| --- | --- |
| 历史工作负载没出现在实时视图 | 切换到 历史归档。归档与活动集群的数据源独立。 |
| 实时工作负载列表为空 | 查看连接设置的认证和权限状态，核对所选 Context、API 可达性以及必需 GET/LIST 权限。 |
| HTTP 401 或凭据过期 | 检查系统时间与凭据有效期。由凭据持有人更新只读凭据。 |
| HTTP 403 或权限不完整 | 查看具体权限覆盖与被拒绝的自查项目，由集群管理员核对现有授权。 |
| TLS 验证失败 | 核对 CA、证书有效期、地址和证书 SAN。不要关闭 TLS 验证。 |
| 端口 18087 被占用 | 核对已有受管 Fusion 实例。启动器不会终止未通过身份验证的其他应用。 |
| 归档证据无法读取 | 确认 ZIP 解压完整，核对包内 SHA-256 清单，再从完整运行 ZIP 重新解压。 |

源码配置模板和模块级配置位于 configs。涉及 Kubernetes 权限修改或资源写入的维护，应由资源所有者审查并独立授权。
