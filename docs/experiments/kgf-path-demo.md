# KubeGuard Fusion 静态 Potential Path 隔离演示

此实验清单仅供 Owner 审核后部署到专用 Lab K3s。它不运行攻击，不读取 Secret 内容，也不代表公网可达或真实攻击已发生。本轮仅创建和离线校验清单，未 apply。

## 路径条件

当前 `NetworkAnalyzer.Analyze` 仅为 Deployment 构建此类静态候选路径。候选必须同时满足：

- Workload、Pod、ReplicaSet、ServiceAccount 和 OwnerReference 身份及资源版本可读取且与 `AnalysisBasis` 一致。
- NodePort 或 LoadBalancer Service 的 selector/EndpointSlice 能关联到目标 Deployment 的 Ready Pod；目标端口与 EndpointSlice、容器端口可验证。
- NetworkPolicy 和 Cilium Policy 读取状态完整。受支持的 NetworkPolicy 对目标 TCP/8080 允许外部入口；不支持的 Cilium 策略会使覆盖不完整。
- Q3 RBAC 结果包含可验证地绑定到该 Deployment ServiceAccount 的 `Q3.RBAC.SECRET_READ` 或 `Q3.RBAC.SERVICEACCOUNT_TOKEN` 风险。

这些条件只产生 `POTENTIAL` 路径。NetworkPolicy 允许配置、NodePort 配置及 RBAC 权限都不是实际外部路由、流量、失陷或 Secret 读取的证明。Hubble 不可用不会阻止静态候选路径，但也不会提供动态观测证据。

## 清单资源

`kgf-path-demo.yaml` 包含专用 Namespace、ServiceAccount、仅本 Namespace 的 Role/RoleBinding、一个非特权 Nginx Deployment、精确 selector 的 NodePort Service 和仅允许 TCP/8080 入站的 NetworkPolicy。EndpointSlice 由 Kubernetes Service 控制器生成；不要手动创建。

Role 只授予该 Namespace 中 `secrets` 的 `get` 权限，用于形成分析器识别的敏感 RBAC 条件。清单不创建 Secret、不读取 Secret，也没有 ClusterRole。部署前确认 `kgf-path-demo` 中不存在业务 Secret 或其他业务对象。

## 部署前检查

先确认当前 context 指向专用、隔离的 VM/Lab 集群，并确认该 VM 不经公网或生产网络暴露。NodePort Service 本身不能限定监听网卡；NodePort 30080 通常会在节点可达接口上开放。必须先由 Owner 确认 VM 网络隔离及主机/VM 防火墙只允许实验网段访问 30080。无法确认时不要部署。

```sh
kubectl config current-context
kubectl cluster-info
kubectl get namespace kgf-path-demo
kubectl get services --all-namespaces --field-selector spec.type=NodePort -o wide
kubectl get networkpolicy -A
kubectl get ciliumnetworkpolicies.cilium.io,ciliumclusterwidenetworkpolicies.cilium.io -A
```

最后一条命令在未安装 Cilium CRD 的集群会报 `the server doesn't have a resource type`，这本身不代表静态 NetworkPolicy 缺失。若目标集群有影响该 Namespace 的 Cilium Network Policy，当前 Analyzer 会将相关网络覆盖标为不完整；不要为了演示而删除或修改集群策略。

检查确认 NodePort 30080 未被使用，目标 Namespace 可专用于实验，且 Fusion 的只读身份能在该 Namespace 读取 Deployment、ReplicaSet、Pod、Service、EndpointSlice、NetworkPolicy、Role、RoleBinding 和 ServiceAccount。不要在生产集群执行。

## 部署后只读验证

Owner 人工审核清单与网络边界后，才在隔离 Lab context 执行：

```sh
kubectl apply -f docs/experiments/kgf-path-demo.yaml
kubectl -n kgf-path-demo rollout status deployment/kgf-path-demo --timeout=120s
kubectl -n kgf-path-demo get deployment,pod,service,networkpolicy,role,rolebinding,serviceaccount -o wide
kubectl -n kgf-path-demo get endpointslice -l kubernetes.io/service-name=kgf-path-demo -o wide
kubectl auth can-i get secrets --as=system:serviceaccount:kgf-path-demo:kgf-path-demo-reader -n kgf-path-demo
kubectl auth can-i get secrets --as=system:serviceaccount:kgf-path-demo:kgf-path-demo-reader -n default
kubectl auth can-i list pods --as=system:serviceaccount:kgf-path-demo:kgf-path-demo-reader -n kgf-path-demo
```

预期：单个 Ready Pod、有与 Service selector 对应的 EndpointSlice、`get secrets` 仅在 `kgf-path-demo` 为 `yes`，在 `default` 为 `no`，`list pods` 为 `no`。这些 `auth can-i` 查询只检查授权，不读取任何 Secret。不要执行 `kubectl get secret`。

可从隔离 Lab 网段对 `http://<LAB_NODE_IP>:30080/` 发起一次普通 HTTP GET，验证 Service 路径响应；不要从公网或生产网测试。这个 GET 仅验证实验服务可响应，不是攻击行为，也不能证明所有外部来源可达。

## Fusion AnalysisRun 验证

在 Fusion UI 中选择 `kgf-path-demo/Deployment/kgf-path-demo`，执行一次新的 AnalysisRun，等待终态后打开 Q3。核对 Q3 的 Network Coverage、read status、Service/EndpointSlice、RBAC Finding、诊断和 `Potential Path` 数量。若覆盖不完整或出现诊断，应保留真实结果，不调整 Analyzer 规则。

路径 Profile 预期至少包含：

- `q3_scan.network.potential_paths` 中一条非空 `path_id`。
- `assertion_level: POTENTIAL`、`reachability: UNKNOWN`、`sensitive_rule: Q3.RBAC.SECRET_READ`。
- 节点关系为外部来源 → NodePort Service → Deployment → ServiceAccount → RBAC capability。
- Service/Workload/ServiceAccount 节点包含 `kgf-path-demo` 名称空间及各自身份引用；边保留 selector/EndpointSlice 与 NetworkPolicy 的说明。
- `unverified` 明确保留外部路由/防火墙可达性、实际 Hubble 流量、Workload 是否失陷及 Secret 是否被读取等未验证事项。

路径缺失时记录 AnalysisRun ID、Q3 `diagnostics`、网络 `read_status`、Service `endpoint_count`、NetworkPolicy `ingress_policy_state`、RBAC Finding 与 Coverage。不要仅依据截图或 Service 存在断言路径成功。

## 证据与清理

保存清单 SHA-256、实验时间、集群 context 名称（不含 kubeconfig）、Fusion AnalysisRun ID、Q3 Profile 中脱敏后的路径字段和只读授权检查结果。截图建议包含选中的 Workload、Q3 Coverage、Potential Path 节点/边及其 `POTENTIAL / UNKNOWN` 标记。保存前去除 API 地址、凭据和无关工作负载数据。

记录完成并确认没有进行中的分析后，可清理专用 Namespace：

```sh
kubectl delete namespace kgf-path-demo --wait=true
kubectl get namespace kgf-path-demo
```

第二条命令预期返回 NotFound。若 Namespace 卡在 Terminating，先检查剩余对象和 finalizer；不要强制清除 finalizer。清理 Kubernetes Namespace 不会删除 Fusion 已持久化的历史 AnalysisRun/Evidence；按项目保留策略管理这些历史快照，不执行数据库删除。

## 限制

- 本静态分析不证明外部网络路由、真实访问、攻击成功、Pod 失陷或 Secret 被读取。
- 清单中的 ingress 规则不限定源 IP，因为当前静态 Analyzer 对 `ipBlock` 来源无法验证外部路由并会将可达性记为 UNKNOWN，从而不生成该候选路径。NodePort 必须由隔离 VM/Lab 网络及防火墙限制；这不是 YAML 可单独保证的条件。
- 当前 Cilium Policy 读取/语义不完整会阻止完整网络覆盖。不得移除真实策略来制造路径。
- 清单使用公开 Nginx 镜像标签，应用前由 Owner 按 Lab 的镜像准入和供应链策略审核；不应将此样本复制到业务或生产环境。
