# Q3 Cilium Policy Read-Only RBAC

The repository does not contain a tracked deployment manifest or installer for
the existing `kubeguard-fusion-system/kgf-readonly` ServiceAccount and its
general read permissions. `configs/rbac/q5-write-plane.yaml` is a separate,
namespace-scoped write-plane example and must not be used for this purpose.

`configs/rbac/q3-cilium-readonly.yaml` is an additive ClusterRole and
ClusterRoleBinding. It grants only `get`, `list`, and `watch` on the two Cilium
policy resources and binds only the existing
`kubeguard-fusion-system/kgf-readonly` ServiceAccount. It does not create a
ServiceAccount or alter existing permissions.

From the repository root on the Ubuntu K3s VM, apply it with the VM's existing
administrative kubectl context:

```sh
kubectl apply -f configs/rbac/q3-cilium-readonly.yaml
```

Verify the intended identity can read both resource kinds:

```sh
kubectl auth can-i get ciliumnetworkpolicies.cilium.io --as=system:serviceaccount:kubeguard-fusion-system:kgf-readonly
kubectl auth can-i list ciliumnetworkpolicies.cilium.io --as=system:serviceaccount:kubeguard-fusion-system:kgf-readonly
kubectl auth can-i watch ciliumnetworkpolicies.cilium.io --as=system:serviceaccount:kubeguard-fusion-system:kgf-readonly
kubectl auth can-i get ciliumclusterwidenetworkpolicies.cilium.io --as=system:serviceaccount:kubeguard-fusion-system:kgf-readonly
kubectl auth can-i list ciliumclusterwidenetworkpolicies.cilium.io --as=system:serviceaccount:kubeguard-fusion-system:kgf-readonly
kubectl auth can-i watch ciliumclusterwidenetworkpolicies.cilium.io --as=system:serviceaccount:kubeguard-fusion-system:kgf-readonly
```

Each command should print `yes`. Confirm no write permission was added:

```sh
kubectl auth can-i create ciliumnetworkpolicies.cilium.io --as=system:serviceaccount:kubeguard-fusion-system:kgf-readonly
kubectl auth can-i update ciliumclusterwidenetworkpolicies.cilium.io --as=system:serviceaccount:kubeguard-fusion-system:kgf-readonly
kubectl auth can-i delete ciliumnetworkpolicies.cilium.io --as=system:serviceaccount:kubeguard-fusion-system:kgf-readonly
```

Each negative check should print `no`. Then run a new Q3 analysis for a
workload in the existing authorized scope and confirm its source-health entry
for Cilium policies is no longer `CILIUM_POLICY_READ_FORBIDDEN`. An empty
resource list is valid when no Cilium policies exist; it must not be presented
as complete Cilium enforcement coverage unless the analyzer's other coverage
conditions are satisfied.
