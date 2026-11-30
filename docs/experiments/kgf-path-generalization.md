# Q3 Potential Path 泛化 Lab

此清单用于在 Owner 授权的隔离 K3s Lab 中验证：资源名称、Namespace、标签和 ServiceAccount 均不同于 `kgf-path-demo` 时，同一类静态配置关系仍可生成 Potential Path。本轮只准备清单和命令，没有连接集群、部署或清理资源。

清单创建一个专用 Namespace、ServiceAccount、namespaced Role/RoleBinding、非特权 Deployment、NodePort Service 和 NetworkPolicy。EndpointSlice 由 Kubernetes Service 控制器自动生成，不能手工创建。Role 仅授予该 ServiceAccount 在该 Namespace 中 `get secrets`，不创建 Secret，也不执行 Secret 读取。

## 路径前提

当前 `NetworkAnalyzer.Analyze` 只为 Deployment 构建该静态路径。它要求：

- 当前 Workload UID、Generation、ResourceVersion 与 AnalysisBasis 一致；ServiceAccount 和 RBAC 必须能被验证并关联到该 Workload。
- NodePort Service 的 selector 匹配 Workload Pod，或者 EndpointSlice 以目标 Pod UID 指向当前 Deployment 的 Ready Pod；Service/EndpointSlice/容器端口名、协议和端口必须一致。
- Ingress NetworkPolicy 选择目标 Pod，并允许测试 TCP/8080。此清单未设置 `from`，表示策略允许所有来源访问该端口；这只是静态策略语义，不证明 NodePort 实际可从集群外访问。
- NetworkPolicy、Cilium Policy、Service、EndpointSlice、RBAC 等 Q3 读取覆盖完整。若 Fusion 的只读身份缺少 Cilium Policy 读取权限或出现其他读取诊断，网络覆盖可能不完整，路径应保持缺失/未知；不得为演示绕过覆盖门槛。
- Workload ServiceAccount 的已验证 Effective Permissions 中存在 `Q3.RBAC.SECRET_READ`。

满足时预期生成 5 个节点、4 条边：External Source → NodePort Service → Deployment → ServiceAccount → `Q3.RBAC.SECRET_READ`。路径为 `assertion_level=POTENTIAL`、`reachability=UNKNOWN`；这不证明外部路由可达、流量已发生、Workload 已失陷或 Secret 被读取。Hubble 流量不是静态路径的前置条件。

NodePort `30081` 仅是候选值：本轮不能访问真实集群，无法确认集群中是否已占用，也不能确认 API Server 的 NodePort 范围。部署前必须由 Owner 检查；若冲突或不在配置范围内，先在清单中换成已确认空闲且在范围内的端口，再重新进行离线校验。NodePort 只允许出现在隔离 VM/Lab 网络中，并由 VM 网络和防火墙限制访问，不得暴露至公网或生产网络。

## 部署前检查

以下命令在 Owner 的 Ubuntu K3s Lab 终端执行。先选择 Owner 已授权的隔离 Lab kubeconfig/context；仓库中的 `configs/local/kubeconfig-readonly.yaml` 是 Fusion 读取用身份，不应拿来执行 apply/delete。不要在生产 context 中运行后续写命令。

```sh
kubectl config get-contexts
kubectl config current-context
```

核对当前 context 确为隔离 Lab 后，在当前终端固定使用它（将占位符替换为上一步确认的精确名称）：

```sh
export KGF_LAB_CONTEXT='<exact-isolated-lab-context>'
kubectl --context "$KGF_LAB_CONTEXT" cluster-info
```

继续前确认 `cluster-info` 指向预期 Lab。Namespace 若已存在，不要覆盖现有对象；先由 Owner 查明来源并决定是否可复用。只有明确返回 `NotFound` 才视为可创建；`Forbidden`、连接失败等均需停止排查。

```sh
kubectl --context "$KGF_LAB_CONTEXT" get namespace kgf-path-generalization
kubectl --context "$KGF_LAB_CONTEXT" get services --all-namespaces \
  -o custom-columns='NAMESPACE:.metadata.namespace,NAME:.metadata.name,TYPE:.spec.type,NODEPORTS:.spec.ports[*].nodePort'
```

确认没有任何 Service 使用 `30081`，且该端口在集群配置的 NodePort 范围内。也要确认 Lab VM/防火墙只允许预期实验网段访问该 NodePort。无法确认时不要部署。

确认 Fusion 正在使用 `configs/local/app.yaml` 指定的只读 Kubernetes 配置，并且只读身份可读取目标 Namespace 的 Deployment、ReplicaSet、Pod、Service、EndpointSlice、NetworkPolicy、Role、RoleBinding、ServiceAccount 及 Cilium Policy 状态。这里不能通过扩大 RBAC 绕过读取失败。

## 正例 B：部署与检查

完成上述检查并经 Owner 审核后，从仓库根目录部署：

```sh
kubectl --context "$KGF_LAB_CONTEXT" apply -f docs/experiments/kgf-path-generalization.yaml
kubectl --context "$KGF_LAB_CONTEXT" -n kgf-path-generalization rollout status deployment/kgf-generalization-web --timeout=120s
kubectl --context "$KGF_LAB_CONTEXT" -n kgf-path-generalization get deployment,pods,service,networkpolicy,role,rolebinding,serviceaccount -o wide
```

确认 Pod Ready、Service 类型为 NodePort、实际 NodePort 是已核验值。EndpointSlice 必须由控制器创建；检查其 Ready 条件、目标 Pod UID 与端口：

```sh
kubectl --context "$KGF_LAB_CONTEXT" -n kgf-path-generalization get pods \
  -l 'app.kubernetes.io/name=generalization-web,app.kubernetes.io/instance=q3-generalization' \
  -o custom-columns='NAME:.metadata.name,UID:.metadata.uid,READY:.status.containerStatuses[*].ready'
kubectl --context "$KGF_LAB_CONTEXT" -n kgf-path-generalization get endpointslice \
  -l kubernetes.io/service-name=kgf-generalization-ingress -o yaml
```

EndpointSlice 中至少应有一个 `conditions.ready: true` 的 endpoint，`targetRef.kind: Pod`，`targetRef.uid` 必须等于上面 Deployment Pod 的 UID；EndpointSlice 的 TCP 端口应为 8080，名称应为 `web`。UID 不匹配、没有 Ready endpoint 或端口不一致时先停止，不要用手工 EndpointSlice 伪造关联。

验证 RBAC。管理员必须能执行 impersonation；若这项检查因 impersonation 被拒绝，不能将错误当作 `no`：

```sh
kubectl --context "$KGF_LAB_CONTEXT" auth can-i get secrets \
  --as=system:serviceaccount:kgf-path-generalization:kgf-generalization-runtime \
  -n kgf-path-generalization
kubectl --context "$KGF_LAB_CONTEXT" auth can-i list secrets \
  --as=system:serviceaccount:kgf-path-generalization:kgf-generalization-runtime \
  -n kgf-path-generalization
kubectl --context "$KGF_LAB_CONTEXT" auth can-i watch secrets \
  --as=system:serviceaccount:kgf-path-generalization:kgf-generalization-runtime \
  -n kgf-path-generalization
kubectl --context "$KGF_LAB_CONTEXT" auth can-i get secrets \
  --as=system:serviceaccount:kgf-path-generalization:kgf-generalization-runtime \
  -n default
```

预期依次为 `yes`、`no`、`no`、`no`。这些授权检查不会读取 Secret；不要执行 `kubectl get secret`。

### 发起 Fusion AnalysisRun

在 Fusion UI 中选择该集群下 `kgf-path-generalization / Deployment / kgf-generalization-web` 并发起新的分析。集群标识使用 Workload 列表实际显示的值，不要自行猜测。当前本地配置的 HTTP 服务为 `127.0.0.1:8080`；也可以在 Fusion 所在 Windows 主机用 API 发起：

```powershell
$FusionBase = 'http://127.0.0.1:8080'
$Cluster = '<Fusion workload list 中显示的 cluster 值>'
$Body = @{
  cluster = $Cluster
  namespace = 'kgf-path-generalization'
  kind = 'Deployment'
  name = 'kgf-generalization-web'
} | ConvertTo-Json
$Created = Invoke-RestMethod -Method Post -Uri "$FusionBase/api/v1/analyses" `
  -ContentType 'application/json' -Body $Body
$RunID = $Created.analysis_run_id
$RunID
```

`POST /api/v1/analyses` 返回 `analysis_run_id`。轮询终态并检查本次 Run 附带的 Profile：

```powershell
do {
  Start-Sleep -Seconds 2
  $Run = Invoke-RestMethod -Method Get -Uri "$FusionBase/api/v1/analyses/$RunID"
} while ($Run.status -in @('PENDING', 'RUNNING'))
$Run.status
$Run.workload_ref
$Run.profile.q3_scan | ConvertTo-Json -Depth 30
```

若 Profile 没有附带在 Run 响应中，可按源码 API 契约读取该 Run 的 Profile：

```powershell
$ProfileUri = "$FusionBase/api/v1/workloads/$Cluster/kgf-path-generalization/Deployment/kgf-generalization-web/profile?analysis_run_id=$RunID"
$Profile = Invoke-RestMethod -Method Get -Uri $ProfileUri
$Profile.q3_scan.network.potential_paths | ConvertTo-Json -Depth 30
$Path = $Profile.q3_scan.network.potential_paths | Where-Object { $_.sensitive_rule -eq 'Q3.RBAC.SECRET_READ' }
$Profile.q3_scan.evidence_id
$Profile.q3_scan.network.evidence_id
$Path | ConvertTo-Json -Depth 30
```

正例检查：

- `q3_scan.workload_uid` 与当前 Deployment UID 一致；Run 的 `workload_ref` 应是 `kgf-path-generalization/Deployment/kgf-generalization-web`。将 Fusion Profile 中的 UID 与 Lab 终端 `kubectl ... get deployment kgf-generalization-web -o jsonpath='{.metadata.uid}'` 输出人工比对。
- Q3 RBAC Finding/Effective Permissions 显示 `get secrets`，且 ServiceAccount 为 `kgf-generalization-runtime`。
- `q3_scan.network.complete_coverage` 为 `true`，Q3 读取状态和 diagnostics 中没有相关阻断项；Service 的 endpoint_count 大于 0，TCP/8080 ingress 为 `ALLOWED` 或 `PARTIALLY_BLOCKED`。
- `q3_scan.network.potential_paths` 中有一条对应 `Q3.RBAC.SECRET_READ` 的路径，5 个节点、4 条边。关系依次为 `POTENTIAL_EXTERNAL_ENTRY`、`SELECTS_AND_RESOLVES_TO`、`USES_SERVICE_ACCOUNT`、`HAS_POTENTIAL_PERMISSION`。
- 路径 `assertion_level=POTENTIAL`、`reachability=UNKNOWN`。检查 Deployment 节点的 Namespace、名称和 logical key，并与本次 Run 的 WorkloadRef 对照。
- `evidence_ids` 应同时引用 Q3 Network Evidence 与 RBAC Evidence；前三条网络关系引用 Network Evidence，`HAS_POTENTIAL_PERMISSION` 引用 RBAC Evidence。保存原始 AnalysisRun ID、Profile JSON、Evidence ID 和采集时间。

如果条件不满足或路径为零，保存 coverage、`read_status`、diagnostics、Service endpoint_count、NetworkPolicy ingress 状态及 RBAC Finding。零路径不代表 Workload 安全，也不应通过修改 Q3 规则或集群权限强制生成路径。

## 负例 C：仅撤销 Lab 敏感权限

先保留正例 B 的 Run 和证据。仅删除本 Lab 的 RoleBinding（Deployment、Service、NetworkPolicy 等不变），使 ServiceAccount 不再获得 `get secrets`：

```sh
kubectl --context "$KGF_LAB_CONTEXT" -n kgf-path-generalization \
  delete rolebinding kgf-generalization-secret-get
kubectl --context "$KGF_LAB_CONTEXT" auth can-i get secrets \
  --as=system:serviceaccount:kgf-path-generalization:kgf-generalization-runtime \
  -n kgf-path-generalization
```

第二条命令应返回 `no`。随后在 Fusion 中对同一个 Workload 再发起新的 AnalysisRun，并记录新的 Run ID。Q3 仍应报告 Service 暴露事实，但不应生成依赖 `Q3.RBAC.SECRET_READ` 的 Potential Path；不要把无路径描述为安全结论。新的 Run 必须单独保存，不覆盖正例快照。

## 截图与取证

- **B 组资源状态：** Namespace、Deployment Available/Ready、Pod Ready、NodePort Service、EndpointSlice Ready 条件；同时截图或另存 `targetRef.uid` 与 Pod UID 相等、EndpointSlice TCP/8080 的输出。
- **B 组 RBAC：** Role 的唯一规则 `get secrets`、RoleBinding 指向专用 ServiceAccount，以及 `can-i` 的 `get=yes / list=no / watch=no`。不要展示 Secret 内容。
- **B 组 Fusion 路径：** 选择本次 Run，展示 Workload UID/Ref、Q3 完整覆盖、节点链/边列表、`Q3.RBAC.SECRET_READ`、`POTENTIAL / UNKNOWN` 和相应 Finding/Effective Permission。当前 ProfilePanel 是节点链与边列表，不是图形画布，也不展示 Evidence IDs；另截取上述 Profile API 的原始 JSON，证明路径 `evidence_ids`、边级 Evidence IDs 以及 Q3 RBAC/Network Evidence ID。
- **C 组负例：** RoleBinding 已撤销、`get secrets=no`、新 AnalysisRun 的 Q3 保留 Service 暴露事实但没有该敏感 RBAC Path。画面保留 coverage/diagnostics，避免让“零路径”看起来像安全证明。

报告、PPT、视频应使用同一组 B/C AnalysisRun ID、Workload UID、Evidence IDs 和带时间戳的只读命令输出。截图前移除 API 地址、kubeconfig 路径、凭据及无关工作负载信息；建议另存脱敏后的 Profile JSON 与该 YAML 的 SHA-256。

## 清理

确认两组 AnalysisRun 均已结束、Evidence/Profile 已留存且 Owner 确认需要清理后，只删除本清单对应的独立 Namespace：

```sh
kubectl --context "$KGF_LAB_CONTEXT" delete namespace kgf-path-generalization --wait=true
kubectl --context "$KGF_LAB_CONTEXT" get namespace kgf-path-generalization
```

第二条预期为 `NotFound`。若 Namespace 长时间处于 `Terminating`，先检查剩余对象和 finalizer；不要强制清除 finalizer。Namespace 删除不回写或删除 Fusion 已持久化的 AnalysisRun/Evidence。

## 本轮边界

清单不创建 Secret、不读取 Secret、不运行攻击或漏洞利用。路径是基于 Kubernetes 配置的静态 Potential Path，不代表真实外部连通或攻击成功。NodePort 的冲突、集群端口范围、VM 网络隔离、Fusion RBAC 完整性和实际 Q3 路径均须由 Owner 在授权 Lab 复验；本轮没有真实部署或 E2E 结果。
