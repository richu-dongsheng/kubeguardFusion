# M1 Real K3s Gate — Experiment Record

> 目的：记录 KubeGuard Fusion **M1 Platform Skeleton** 在真实 K3s 集群上的端到端验收结果，
> 作为 M1 冻结（PASS / FROZEN）的证据。
>
> 本文件**不包含任何凭据内容**。kubeconfig 文件本身已被 gitignore，截图由 Project Owner 本地保存。
> 本文件不记录截图路径（未由 Coding Agent 生成本地截图资产）。

---

## 1. 环境拓扑

```text
Windows Host（开发机，VS Code / Go Server / React Dev Server）
   │
   │ VMware NAT
   ▼
Ubuntu 22.04（VM）
   │
   ▼
K3s 1.35.9+k3s1（单节点实验集群）
```

平台部署形态（04 §2 冻结）：

```text
Out-of-Cluster Control Plane
Windows → kubeconfig → client-go → K3s API Server
```

Go 依赖与集群版本对齐：

```text
k8s.io/api           v0.35.9
k8s.io/apimachinery  v0.35.9
k8s.io/client-go     v0.35.9
```

---

## 2. 认证与授权

### 2.1 身份

```text
ServiceAccount: kubeguard-fusion-system/kgf-readonly
```

使用**只读** kubeconfig。KubeGuard Fusion 在本阶段只使用 Read Plane。

### 2.2 RBAC 验证结果

| 操作 | 结果 |
|---|---|
| `list Deployments`（apps/v1） | ALLOWED |
| `list ReplicaSets`（apps/v1） | ALLOWED |
| `list Pods`（v1） | ALLOWED |
| `list Namespaces`（v1） | ALLOWED |
| `get Secrets` | **DENIED** |

`get Secrets` 被拒绝是本 Gate 的**正向证据**：它证明运行凭据没有被授予读取 Secret 的能力，
也证明平台的归属解析与上下文采集不需要 Secret 访问权限。

### 2.3 严禁记录的内容

本文件**不记录**以下任何内容，且任何日志/证据中也不得出现：

```text
Bearer Token
client certificate / private key
kubeconfig 文件内容
Secret value
```

---

## 3. Gate 检查清单

| # | 检查项 | 结果 |
|---:|---|---|
| 1 | TCP 6443 reachable（Windows → Ubuntu VM K3s API Server） | **PASS** |
| 2 | kubectl 使用 readonly kubeconfig 可正常访问集群 | **PASS** |
| 3 | KubeGuard Fusion `/health` → `read_plane = AVAILABLE` | **PASS** |
| 4 | KubeGuard Fusion `/health` → `analysis = AVAILABLE` | **PASS** |
| 5 | 真实 Deployment discovery（`GET /api/v1/workloads` 返回真实 K3s Deployment） | **PASS** |
| 6 | 真实 Workload Analysis（CoreDNS 等真实 Workload 亦可执行） | **PASS** |
| 7 | 生命周期语义 `PENDING → RUNNING → SUCCEEDED` | **PASS** |
| 8 | 真实 Pod / Container / Image Digest 采集正确 | **PASS** |
| 9 | AnalysisBasis 正确（workload uid / generation / resourceVersion / image digests） | **PASS** |
| 10 | `freshness = FRESH` | **PASS** |
| 11 | Q1-Q5 阶段状态均为 `NOT_ANALYZED` | **PASS** |
| 12 | Unified Risk 显示“尚无结论”，并明确“不代表安全” | **PASS** |
| 13 | React UI 端到端闭环（选择 → 分析 → 轮询 → 展示 Profile） | **PASS** |

---

## 4. 端到端观测结果

### 4.1 真实闭环

```text
部署 Deployment（真实 K3s）
   ↓ OwnerReference 解析
Deployment → ReplicaSet → Pod
   ↓
AnalysisRun（POST /api/v1/analyses）
   ↓
WorkloadContext（真实 Pod / Node / Container / 镜像身份）
   ↓
AnalysisBasis
   ↓
WorkloadSecurityProfile Skeleton
   ↓
React UI 展示
```

### 4.2 Profile 内容确认

| 字段 | 观测结果 |
|---|---|
| Workload identity | 来自真实 K3s Deployment（cluster / namespace / kind / name / uid / generation） |
| Pods | 包含真实 Pod、Node、Container |
| requested image | 正确（Pod 模板声明的镜像引用） |
| resolved image digest | 正确（来自 `status.containerStatuses[].imageID`，非 tag 推断） |
| AnalysisBasis | 记录了本次分析所依据的版本与运行中 digest 集合 |
| Freshness | `FRESH`（basis 与 live 状态一致） |
| Q1 ~ Q5 | 全部 `NOT_ANALYZED` |
| Unified Risk | **无结论**（字段 absent / null），并明确提示“这不代表安全” |

---

## 5. 本次 Gate 暴露并已修正的问题

真实 Gate 的价值在于暴露了单元测试无法覆盖的问题。两项已在 TASK-M1-004 修正：

### 5.1 配置相对路径语义（已修正）

**现象**：`configs/local/app.yaml` 中写

```yaml
read_kubeconfig_path: "./kubeconfig-readonly.yaml"
```

会失败；必须写成 `./configs/local/kubeconfig-readonly.yaml` 且从项目根目录启动才成功。

**根因**：`read_kubeconfig_path` 被相对于 **process current working directory** 解析，
并且校验发生在路径解析之前。

**修正**：配置文件内部的相对路径一律相对于**配置文件所在目录**解析
（`filepath.Abs` → `filepath.Dir` → `filepath.Join` → `filepath.Clean`），
且路径解析发生在校验之前。`storage.*` 与 `cluster.*_kubeconfig_path` 采用同一规则。

**验证**：`internal/config` 中的相对路径、跨工作目录、绝对路径保持、幂等、缺文件脱敏错误测试。

### 5.2 Image reference normalization 不一致（已修正）

**现象**：同一个 CoreDNS 镜像在两条路径上产生不同的 `ImageRef`：

```text
Workload template 路径：registry = ""            repository = rancher/mirrored-coredns-coredns
Pod requested 路径：    registry = "docker.io"   repository = rancher/mirrored-coredns-coredns
```

**根因**：`internal/adapters/kubernetes` 与 `internal/foundation/context`
各自维护了一份独立的解析逻辑。

**修正**：解析逻辑收敛为唯一实现 `domain.ParseImageRef` / `domain.ParseResolvedImageID`，
两条路径只保留薄封装。规范化规则：

```text
nginx:1.27                              → docker.io/library/nginx:1.27
rancher/mirrored-coredns-coredns:1.1.1  → docker.io/rancher/mirrored-coredns-coredns:1.1.1
docker.io/library/nginx:1.27            → docker.io/library/nginx:1.27
docker.io/repo:...                      → docker.io/repo:...（显式 registry，不补 library/）
quay.io/cilium/foo:v1                   → quay.io/cilium/foo:v1
```

**验证**：跨路径一致性测试证明同一 image string 在 template 路径与
Pod/requested-image 路径得到**完全一致**的 `ImageRef`。

---

## 6. 截图与原始证据

真实 Gate 的截图与终端输出由 Project Owner 在本地保存，未纳入仓库
（避免误提交含凭据的 kubeconfig 或集群截图）。

本文件不声明任何截图路径。

---

## 7. 结论

```text
M1 Platform Skeleton — Real K3s Gate: PASS
```

四项 M1 DoD（`06` §3 的 10/08 Platform Skeleton）均已满足：

```text
1. Server 能连接真实 Kubernetes 集群          PASS（readonly ServiceAccount）
2. Web 能展示真实 Deployment Workload         PASS
3. Analyze → analysis_run_id → Profile 骨架   PASS（PENDING → RUNNING → SUCCEEDED）
4. Profile 显示真实 Pods / 容器 / image digest PASS
```

统一风险在这一阶段**没有结论**是正确的，而不是缺陷：Q1-Q5 尚未实现，
因此平台只能报告“尚无可信结论，这不代表安全”。
