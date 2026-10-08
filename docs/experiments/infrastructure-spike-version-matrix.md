# Infrastructure Spike Version Matrix

> 说明：Helm 部署的组件必须区分 **Chart Version** 与 **App Version**。
> 二者不一致是正常现象，混写会导致后续重建 Lab 时装错版本。

## Host / Toolchain

| Component | Version | Status | Notes |
|---|---|---|---|
| Windows | - | - | Development host |
| Ubuntu | 22.04.5 LTS | PASS | Kubernetes lab |
| Linux Kernel | 6.8.0-124-generic | PASS | eBPF/runtime sensor environment |
| Go | 1.26.5 | PASS | Backend |
| Node.js | 24.16.0 | PASS | Frontend |
| npm | 11.13.0 | PASS | Frontend |

## Kubernetes Lab

| Component | Chart Version | App Version | Status | Notes |
|---|---|---|---|---|
| K3s | - | 1.35.9+k3s1 | PASS | Main Kubernetes lab |
| Kubernetes | - | provided by K3s 1.35.9 | PASS | API server version follows K3s |
| Cilium | 1.20.2 | 1.20.2 | PASS | NetworkPolicy enforcement |
| Hubble | 1.19.4 | 1.19.4 | PASS | Network evidence (FORWARDED / DROPPED) |
| Kyverno | 3.9.1 | v1.19.1 | PASS | Admission (chart and app versions differ by design) |
| Falco | 9.2.0 | 0.45.0 | PASS | Runtime detection |
| Tetragon | 1.7.1 | 1.7.1 | PASS | Runtime evidence |
| Trivy | - | 0.75.0 | PASS | Supply-chain scan (standalone CLI) |
| Cosign | - | 3.1.3 | PASS | Signature verification (standalone CLI) |
| kube-bench | - | 0.16.0 | PASS | CIS context (standalone CLI) |

> `-` 表示该组件不是通过 Helm Chart 部署的，因此没有 Chart Version。

## Result

Overall status: **PASS**

M0 Environment Ready 的最低通过线（04 §5 / 06 §3）已满足：

```text
Kubernetes API        PASS
Cilium / Hubble       PASS
Kyverno               PASS
Trivy / Cosign        PASS
Falco                 PASS
Tetragon              PASS
```

Audit / kube-bench 仍按 06 §3 的规定作为 P1 richness 处理：kube-bench 已可用，
Audit 的最小规则集接入安排在 Q3 阶段，本矩阵不因此判定 M0 不通过。
