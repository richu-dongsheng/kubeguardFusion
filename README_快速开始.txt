KubeGuard-Fusion 竞赛演示快速开始

1. 系统要求
Windows 10/11 x64。基础演示包已包含 Fusion 服务和前端生产文件，不需要安装 Go、Node.js 或 npm。真实集群分析及扫描需要另行准备相应依赖。

2. 解压
将 ZIP 解压到本机有读写权限的目录，例如用户目录下的 KubeGuard-Fusion。不要直接从 ZIP 预览、只读目录或网络共享位置运行。

3. 双击启动
双击“启动演示.cmd”。首次启动会从 configs/app.demo.yaml 创建 configs/local/app.yaml，不会覆盖已有本地配置。启动器只接受 127.0.0.1，并在健康接口和实际前端均就绪后打开浏览器。启动窗口保持打开；按 Ctrl+C 可正常关闭服务。若 CMD 随后询问“Terminate batch job (Y/N)?”，输入 Y 结束启动器。

4. 浏览器地址
默认地址：http://127.0.0.1:8080

5. 不连接 Kubernetes
可以查看真实 Web 界面和服务健康状态。未配置集群时不能发现 Workload、执行实时分析或展示伪造的 AnalysisRun/Finding；页面会按实际后端状态提示功能不可用。

6. 连接真实 Kubernetes
关闭服务后，编辑 configs/local/app.yaml，将 cluster.read_kubeconfig_path 设置为专门签发的只读 kubeconfig 相对路径（例如 ./kubeconfig-readonly.yaml），并按需填写 cluster.context。将该 kubeconfig 放在 configs/local/，不要使用管理员凭据。保存后重新启动。Trivy、Cosign 信任策略、Python/KubeGuard-Lite 和 Q4 导入数据分别按 docs/competition/quick-deploy-zh.md 配置；未安装或未配置时对应阶段会显示覆盖限制。

7. 常见启动错误
端口被占用：启动器会报告端口号，不会结束占用端口的进程；确认进程归属后再处理，或在本地配置中调整端口。
缺少 EXE、前端文件或模板：重新解压完整 ZIP。
配置错误或无目录写权限：检查 configs/local/app.yaml 及解压目录权限；启动器不会覆盖已有配置。
健康检查超时：查看启动窗口中的服务错误。未通过真实 /health 与前端检查时，不会打开浏览器并宣称启动成功。
没有 Workload：确认只读 kubeconfig、Context、API 连通性和 Fusion 所需的资源读取权限；缺少 Nodes 权限本身不代表集群离线。

完整依赖矩阵、只读 RBAC、配置安全和模块限制见 docs/competition/quick-deploy-zh.md。
