# Q2 Deployment Manifest Normalizer

`manifest.go` converts one live `apps/v1 Deployment` plus its existing
`domain.WorkloadRef` into a deterministic, scan-only YAML projection. The
normalizer does not fetch Kubernetes objects, mutate its input, perform risk
decisions, persist evidence, or call Kubernetes write APIs.

## KubeGuard-Lite v0.2.0 projection

The YAML contains the fixed `apps/v1` / `Deployment` GVK, Deployment name and
namespace, and `spec.template.spec`. The Pod spec allowlist follows fields read
by the pinned KubeGuard-Lite Workload rules:

- `hostNetwork`, `hostPID`, `hostIPC`, and `automountServiceAccountToken`;
- Pod `securityContext.runAsUser`, `runAsNonRoot`, and `seccompProfile`;
- volume names and positions, with `hostPath.path` and `hostPath.type` only;
- regular and init container name, image, scanner-relevant security context,
  and `resources.limits`;
- `spec.os.name`.

Container security context retains `privileged`, `allowPrivilegeEscalation`,
`readOnlyRootFilesystem`, `runAsUser`, `runAsNonRoot`, `seccompProfile`, and
`capabilities.add/drop`. Pod-level inheritance is left at the Pod level. The
normalizer does not copy `runAsGroup`, `serviceAccountName`, or
`resources.requests`: KubeGuard-Lite v0.2.0 does not read these fields for its
current Workload findings.

The type-based projection deliberately excludes env/envFrom, Secret and
ConfigMap references/data, annotations, labels, selector, command/args,
imagePullSecrets, managed fields, and unrelated metadata. Non-hostPath volumes
retain their index and name as scan-only placeholders so a later hostPath keeps
the original KubeGuard finding index; their source/type/data is omitted. This
YAML is an analyzer input and must never be submitted as a replacement live
Deployment.

## Presence and defaulting limits

Pointer-backed booleans, security context pointers, nullable integers (including
`runAsUser: 0`), seccomp values, hostPath type, capabilities lists, and resource
limits are copied without filling defaults. Container-level values remain at
the container and Pod-level defaults remain at the Pod, so KubeGuard-Lite can
apply its own v0.2.0 inheritance logic and report the source path.

Kubernetes API types represent `PodSpec.hostNetwork`, `hostPID`, and `hostIPC`
as Go `bool`, not `*bool`. Once client-go has decoded a Deployment, absent and
explicit `false` are indistinguishable. The normalizer therefore emits these
fields only when true; it never manufactures explicit false. KubeGuard-Lite
v0.2.0 only reports the true case, so its current rule result is preserved. If a
future scanner rule must distinguish absence from explicit false, the read
boundary must preserve raw field presence or use an unstructured source object.

The source is the live object returned by Kubernetes, which may already reflect
API-server defaulting or admission mutation. The normalizer cannot reconstruct
the original submitted manifest. It accepts empty TypeMeta on typed client-go
objects (common on reads), rejects conflicting explicit GVK values, and emits
the fixed GVK. It requires a complete matching `WorkloadRef` and a non-empty
container list; unsupported or incomplete inputs return errors rather than a
clean scan manifest.
