# KubeGuard Fusion — Coding Agent Guide

> Purpose: give a coding agent enough project context to start useful work quickly **without changing the architecture by accident**.  
> Project mode: competition sprint / Vibe Coding + human review.  
> Current baseline date: 2026-10-04.  
> Submission deadline: 2026-10-25 24:00.  
> Core rule: **AI can implement; the project owner owns architecture, semantics, security boundaries, acceptance criteria, and final decisions.**

---

## 1. What this project is

**KubeGuard Fusion** is a:

> **Workload-centric, Cluster-aware Kubernetes security platform for full-lifecycle risk validation, correlation, explanation, and controlled response.**

Primary target users:

- DevSecOps / cloud-native security engineers;
- small and medium Kubernetes teams without a full CNAPP/SOC stack;
- platform/SRE/Kubernetes engineers who need actionable workload security context.

The platform is organized around a **Kubernetes Workload**, not around individual security tools.

A typical logical workload is:

```text
cluster / namespace / kind / name
example:
demo-cluster / payment / Deployment / payment-api
```

Pods and containers are runtime instances of a Workload. Nodes are infrastructure context, not the primary product object.

---

## 2. Product story

The lifecycle model is:

```text
Q1 Artifact Trust
→ Q2 Deployment Security
→ Q3 Attack Surface
→ Q4 Runtime Security
→ Q5 Unified Risk & Decision
```

Human-readable form:

```text
Software artifact trusted
→ deployment intent safe
→ cluster attack surface controlled
→ runtime behavior observable
→ cross-stage intelligent analysis
```

Core product actions:

```text
Discover → Validate → Correlate → Explain → Respond → Verify
```

The system must answer:

> **Why is this Kubernetes Workload dangerous now, what evidence supports that conclusion, and what is the safest next action?**

---

## 3. Architecture source of truth

Before changing architecture-sensitive code, read the relevant files in:

```text
docs/architecture/
├── 00-project-architecture.md
├── 01-domain-model-and-schema.md
├── 02-security-state-semantics.md
├── 03-cross-module-dataflow-and-freshness.md
├── 04-golden-scenarios-and-lab-environment.md
├── 05-module-design-and-repository-layout.md
└── 06-one-month-implementation-roadmap.md
```

This `agent.md` is a working summary. It **does not override** those architecture documents.

If code and architecture docs conflict:

1. do not silently “fix” the architecture;
2. identify the conflict;
3. preserve the frozen contract;
4. report the inconsistency to the project owner.

Do not invent the contents of future documents such as final risk calibration or expanded Agent policy if they have not yet been frozen.

---

## 4. Current engineering shape

Competition version:

```text
Go Modular Monolith
+
Canonical Domain Model
+
Application Orchestration
+
Q1-Q5 Domain Modules
+
External Adapters
+
SQLite Metadata Store
+
Filesystem Evidence Store
+
React + TypeScript + Vite Frontend
```

This is **not** a microservice project for the competition version.

Dependency direction:

```text
Transport / HTTP
        ↓
Application Orchestration
        ↓
Domain Modules / Foundation / Response / Agent
        ↓
Canonical Domain Model

Adapters / Storage implement interfaces owned by the consuming modules.
```

Hard dependency rules:

```text
HTTP Handler  X→ Trivy/Falco/Kubernetes directly
Risk Engine   X→ Kubernetes client / raw tool JSON / LLM
Agent         X→ raw shell / raw kubectl / Kubernetes Writer
Domain        X→ HTTP / SQLite / adapters
```

---

## 5. Expected repository layout

Use this shape unless the project owner explicitly changes it:

```text
kubeguard-fusion/
├── cmd/server/
├── internal/
│   ├── domain/
│   ├── app/
│   ├── foundation/
│   │   ├── cluster/
│   │   ├── workload/
│   │   ├── context/
│   │   ├── freshness/
│   │   ├── sourcehealth/
│   │   ├── graph/
│   │   └── evidence/
│   ├── q1/
│   ├── q2/
│   ├── q3/
│   │   ├── identity/
│   │   ├── network/
│   │   ├── attackpath/
│   │   └── clustercontext/
│   ├── q4/
│   │   ├── runtime/
│   │   ├── incident/
│   │   └── responseplan/
│   ├── q5/
│   │   ├── risk/
│   │   ├── profile/
│   │   ├── riskgraph/
│   │   └── decision/
│   ├── response/
│   ├── agent/
│   ├── adapters/
│   ├── storage/
│   ├── api/http/
│   ├── config/
│   └── platform/
├── web/
├── engines/kubeguard-lite/
├── policies/
├── lab/
├── configs/
├── scripts/
├── tests/
├── docs/
├── migrations/
└── var/                 # runtime data, gitignored
```

Do not create generic dumping grounds such as:

```text
utils/
service/security_service.go
helpers/everything.go
```

Put code in the module that owns its semantics.

---

## 6. Canonical domain model

Core cross-module objects are:

```text
WorkloadRef
K8sResourceRef
ImageRef
ObjectRef
Evidence
Finding
ControlDecision
AttackPath
RuntimeIncident
RiskDecision
ResponseAction
SecuritySnapshot
WorkloadSecurityProfile
AnalysisRun
AnalysisBasis
```

Rules:

- Q1-Q5 must not invent incompatible long-lived `Result` models;
- external tool output must be normalized through adapters;
- Q5 consumes canonical objects, not raw Trivy/Falco/Tetragon/KubeGuard JSON;
- `RiskDecision` is the authoritative Unified Risk output;
- `WorkloadSecurityProfile` is a read model, not another truth store;
- `WorkloadContext` is an analysis-time aggregation object, not a second persistent truth database.

Stable identity:

```text
Workload logical identity = cluster + namespace + kind + name
```

Do not use Pod name as a long-term workload primary key.

---

## 7. State semantics — never blur these concepts

### Risk effect state

```text
ACTIVE
PREVENTED
BLOCKED
REMEDIATED
```

### Evidence / assertion level

```text
POTENTIAL
DERIVED
OBSERVED
CORROBORATED
CONFIRMED
```

### Freshness

```text
FRESH
STALE
UNKNOWN
```

### Control outcome

```text
ALLOW
DENY
WARN
AUDIT
ERROR
UNKNOWN
```

### Reachability

```text
ALLOWED
BLOCKED
PARTIALLY_BLOCKED
UNKNOWN
```

Never collapse these dimensions into one enum.

Critical semantic rules:

```text
DENY        ≠ REMEDIATED
ALLOWED     ≠ OBSERVED
REACHABLE   ≠ COMPROMISED
OBSERVED    ≠ CONFIRMED IMPACT
AUTHORIZED  ≠ SUCCEEDED
SUCCEEDED   ≠ VERIFIED
```

Examples:

- a privileged candidate manifest denied by PSA is **PREVENTED**, not automatically REMEDIATED;
- a network path derived as ALLOWED is an exposure, not proof of lateral compromise;
- Falco + Tetragon observing the same shell behavior increases confidence; it does not count as two separate risks.

---

## 8. Architecture invariants — do not violate

These are non-negotiable unless the project owner explicitly approves a design change:

1. **Workload-centric, Cluster-aware.**
2. **Deterministic systems own truth; the LLM does not.**
3. **Potential ≠ Observed ≠ Confirmed.**
4. **Multiple sources increase confidence; do not double-count the same risk essence.**
5. **Unified Risk uses Max + Amplification, not a naive weighted average.**
6. **Q4 owns Runtime Threat Severity; Q5 owns Unified Risk.**
7. **Q4 owns the runtime timeline; Q5 correlates and explains it.**
8. **Q5 reuses domain executors; it does not implement duplicate fixers/executors.**
9. **KubeGuard-Lite remains the Manifest Static Security Engine; do not rewrite its rule/fixer logic in Go.**
10. **Read Plane and Write Plane stay separated.**
11. **All Agent write requests pass through the Security Policy Gateway.**
12. **Action risk is determined by semantic side effects, never by the LLM.**
13. **R3 actions are permanently denied to the Agent.**
14. **Model/provider failure must not break scanning, analysis, risk decisions, or deterministic response workflows.**
15. **Graph is a projection/query structure over deterministic facts, not another truth source.**
16. **Competition version prioritizes simple, reproducible, explainable engineering over technology count.**

---

## 9. Q1-Q5 ownership

### Q1 — Supply Chain Trust

Owns:

```text
live image digest
Trivy evidence
SBOM / vulnerability / secret evidence
Cosign verification
CI evidence association
Kyverno image admission result
Supply Chain Findings
```

Do not put Workload securityContext problems here.

### Q2 — Deployment Security

Owns:

```text
Manifest security
securityContext
KubeGuard-Lite integration
PSA
Kyverno workload policy
candidate patch governance
rescan / verify
```

KubeGuard-Lite owns field-level deterministic fix logic.

### Q3 — Attack Surface

Owns:

```text
ServiceAccount / RBAC effective permission
NetworkPolicy effective connectivity
Service / EndpointSlice relationships
Exposure Path
CIS cluster context
Hubble network validation
Audit selected API evidence
```

Q3 computes theoretical/deterministic exposure. It does not claim runtime compromise without evidence.

### Q4 — Runtime Security

Owns:

```text
Falco detection
Tetragon behavioral evidence
runtime event normalization
semantic dedup
incident correlation
runtime timeline
Runtime Threat Severity
incident-specific response planning
```

Falco is primary detection. Tetragon is lightweight evidence/telemetry, not a duplicate Falco engine.

### Q5 — Unified Risk & Decision

Owns:

```text
Freshness-qualified context correlation
Stage Risk
Max + Amplification
RiskDecision
Priority Score
Confidence
WorkloadSecurityProfile
Risk Graph projection
Decision state
Agent context
```

Q5 does not regenerate Q3 paths or Q4 timelines.

---

## 10. External tool responsibilities

Use external tools as evidence/detection/enforcement sources, not as reasons to duplicate logic:

```text
Trivy       → image vuln/secret/SBOM evidence
Cosign      → image signature verification
Kyverno     → Q1/Q2 admission policy
KubeGuard   → manifest static security engine
PSS / PSA   → pod security floor / admission evidence
kube-bench  → cluster CIS context
Cilium      → NetworkPolicy enforcement
Hubble      → network allow/drop/flow evidence
Audit       → selected Kubernetes API behavior evidence
Falco       → primary runtime detection
Tetragon    → eBPF runtime behavior evidence
```

Self-developed core code should remain visibly inspectable in:

```text
q3/identity
q3/network
q3/attackpath
q4/incident
q5/risk
response/policy
agent/sanitizer
agent/tools
agent/validator
```

---

## 11. Graph rules

Competition version uses:

```text
GraphRepository interface
→ InMemoryGraphRepository
```

Do **not** add Neo4j during the competition sprint.

Graph Builder consumes normalized deterministic facts.

The interface should remain small and driven by current needs, for example:

```text
ResetScope
AddNode
AddEdge
Neighbors
FindReachable
FindPaths
```

Do not over-abstract merely to anticipate a future graph database.

---

## 12. Freshness and analysis rules

A new authoritative `RiskDecision` must only be generated from acceptable current context.

Important rules:

- Kubernetes `resourceVersion` is an opaque change token, not a timestamp;
- Workload UID/generation/resourceVersion changes can invalidate Q2/Q3 analysis;
- image digest changes invalidate Q1 identity mapping;
- runtime evidence is historical fact and does not “expire” merely because time passes;
- HIGH/CRITICAL runtime incidents trigger targeted context refresh before Q5 recomputes Unified Risk;
- `PARTIAL`, `FAILED`, or `INVALIDATED` analysis runs must not generate a new authoritative Unified RiskDecision;
- stale RBAC/network context must not be used for fresh amplification conclusions.

Response actions must defend against TOCTOU:

```text
Preview
→ Approval
→ re-fetch current object
→ compare precondition basis
→ execute only if still valid
```

---

## 13. Agent security boundary

The product's Security Agent is an **untrusted AI-zone component**.

Agent may:

```text
Read
Reason
Explain
Recommend
Request whitelisted tools
Request policy-controlled actions
```

Agent must never receive:

```text
arbitrary shell
arbitrary kubectl
raw write credential
unrestricted SQL
unrestricted command execution
```

All tool requests go through:

```text
Scope Check
→ Risk Classification
→ Permission Check
→ Schema Validation
→ Approval Check
→ Deterministic Executor
```

Action classes:

```text
R0 Read-only
→ automatically allowed

R1 Low-risk reversible write
→ may execute only under explicitly enabled delegated mode

R2 Medium/business-impact action
→ Preview + explicit approval every time

R3 High-risk action
→ Agent hard deny; engineer required
```

Examples:

```text
add reviewed=true      → potentially R1
add quarantine=true    → R2 because it can interrupt traffic
delete workload        → R3
critical RBAC revoke   → R3
isolate namespace      → R3
```

**Incident severity does not change Action Risk Class.**

---

## 14. Sensitive data rules

Never log, persist into normal Agent context, or return in user-facing debug output:

```text
Secret values
ServiceAccount tokens
API keys
passwords
private keys
private kubeconfig content
```

Before data reaches an external LLM:

```text
Context Selector
→ Sensitive Data Redaction
→ Freshness Annotation
→ Structured Context Package
→ LLM Provider
```

The LLM usually needs to know that a credential was accessed, not the credential value.

---

## 15. Subprocess rule

Trusted adapters may use an internal subprocess helper for configured binaries such as:

```text
KubeGuard
Trivy
Cosign
sensor/log stream commands
```

But:

> **Internal subprocess capability must never become an Agent `run_command(string)` tool.**

Do not expose raw command execution over HTTP.

Prefer configured/registered commands and typed parameters.

---

## 16. Runtime ingestion

Competition version does not introduce Kafka/Flink/Esper.

Pipeline:

```text
RuntimeEventSource
→ Adapter
→ Normalized Runtime Evidence
→ Workload Resolution
→ Dedup / Correlation
→ RuntimeIncident
```

Expected live sources:

```text
Falco JSON/JSONL
Tetragon JSON/JSONL
Hubble flow
Audit event/log
```

The Windows-hosted platform may consume Linux-lab streams through configured command/CLI transport.

Fixture replay is allowed for tests/offline development, but **must never be presented as live detection**.

---

## 17. Persistence

Competition version:

```text
SQLite
→ canonical metadata, states, decisions, audit records

Filesystem Evidence Store
→ raw JSON/JSONL, SBOM, reports, exports, tool artifacts
```

Use `raw_ref` to connect canonical evidence metadata to raw files.

Do not create a second all-purpose JSON truth store.

Runtime-generated content belongs under `var/` and should be gitignored.

---

## 18. Frontend product rules

UI is Workload-centric.

Primary pages:

```text
Dashboard
Workload List
Workload Security Profile
Incident Detail / Timeline
Settings
```

Do not build a tool-centric menu such as:

```text
/trivy
/falco
/tetragon
```

The Workload Profile should present:

```text
Unified Risk
Priority Score
Confidence
Stage Risks
Top Risk Drivers
Findings
RBAC / Network Summary
Attack Paths
Runtime Incidents
Risk Graph
Response State
Before / After
Agent Explanation
Source Health
```

Use HTTP polling first. SSE is optional P1 optimization.

---

## 19. Competition Golden Scenarios

### Scenario A — Prevented Before Runtime

```text
unsafe/unsigned candidate
→ Q1/Q2 Findings
→ Admission DENY
→ PREVENTED
→ fix/sign
→ rescan/retry
→ ALLOW
```

Purpose: prove shift-left prevention.

### Scenario B — Post-admission Compromise

```text
Q1 PASS
Q2 PASS
→ Q3 residual attack surface
→ controlled runtime behavior
→ Falco/Tetragon/Audit/Hubble evidence
→ RuntimeIncident
→ targeted context refresh
→ Max + Amplification
→ CRITICAL Unified Risk
→ Agent explanation
→ Human-approved quarantine
→ Cilium enforcement
→ Hubble verification
→ Before/After Snapshot
```

Purpose: prove full-lifecycle correlation and controlled response.

Primary demo workload:

```text
payment/payment-api
```

Demo actions use synthetic assets only.

---

## 20. Current sprint priority

Submission deadline:

```text
2026-10-25 24:00
```

Current roadmap milestones:

```text
10/06  M0 Environment Ready
10/08  M1 Platform Skeleton
10/11  M2 Preventive Loop
10/14  M3 Attack Surface
10/17  M4 Runtime Incident
10/20  M5 Unified Decision + Response
10/21     Minimal Security Agent
10/22  M6 Feature Freeze
10/24  M7 Submission Candidate
10/25  M8 Submit
```

Current immediate target:

> **M0 Infrastructure Spike.**

Do not start speculative P1/P2 work while P0 is incomplete.

---

## 21. P0 / P1 / P2 discipline

### P0

Required for the main competition story.

If P0 is incomplete, do not spend time on P2.

### P1

Only after the core Golden Scenario is stable and schedule permits.

Examples:

```text
confirmed synthetic-secret evidence
prompt-injection/tool-abuse validation
Agent Why-now
richer Audit/kube-bench
SBOM detail
prettier Risk Graph
R1 delegated write demo
```

### P2 — not before submission

Do not implement during the competition sprint:

```text
Neo4j
ML anomaly detection
multi-cluster
production Helm / in-cluster deployment
Service Mesh
complex Cilium L7
full GitOps drift
full SIEM
full SOAR
large-scale event infrastructure
```

---

## 22. How the coding agent should work

The project owner wants **Vibe Coding + human architectural review**.

Within a clearly scoped task, the coding agent should be proactive:

1. inspect the relevant code and architecture document;
2. implement the requested change;
3. add/update tests;
4. run build/tests/format/lint if available;
5. fix compile/test failures caused by the change;
6. report exactly what changed, what was tested, and any remaining risk.

Do **not** repeatedly ask for confirmation on routine implementation choices that are already constrained by existing interfaces and docs.

Prefer:

```text
runnable
clear
small diff
maintainable
verifiable
```

over clever abstractions.

Do not expand scope “while you are here”.

---

## 23. Small-task contract

Every coding task should be interpreted as a small contract with:

```text
target package / files
existing interfaces
input/output contract
architecture boundaries that cannot change
acceptance criteria
tests required
```

If the prompt is broad, first reduce it to the smallest coherent implementation slice **without changing the product scope**.

Good task shape:

```text
Implement WorkloadResolver owner-chain resolution in internal/foundation/workload.
Use existing WorkloadRef.
Do not change Domain schema.
Add unit tests for Deployment→ReplicaSet→Pod and deleted Pod cache fallback.
```

Bad autonomous interpretation:

```text
“Q3 is complex, so I redesigned the whole backend and added Neo4j.”
```

---

## 24. When you MUST stop and ask the project owner

Do not autonomously cross these boundaries.

Stop and explain the proposed change if the task appears to require:

```text
changing Canonical Domain Model semantics
renaming/removing frozen states
changing Q1-Q5 ownership
changing Max + Amplification semantics
changing Freshness Gate rules
changing Agent R0-R3 security boundary
changing Human Approval requirements
changing Read/Write Plane separation
adding a new major infrastructure dependency
adding a new database
adding Neo4j / ML / Kafka / service mesh
rewriting KubeGuard rule/fixer logic in Go
moving core logic across frozen module boundaries
changing Golden Scenario semantics
large repo-wide refactor
changing P0/P1/P2 scope
```

When this happens, respond with:

```text
1. Why the current contract blocks the implementation
2. The smallest architectural change needed
3. Files/interfaces affected
4. Risk of the change
5. A no-architecture-change alternative, if one exists
```

Then wait for human approval.

---

## 25. What you MAY do autonomously

Within the frozen architecture, proceed without repeated permission for:

```text
adapter parsers
repository CRUD
DTO mapping
HTTP handlers
frontend components
unit tests
integration fixtures
error handling
logging
small local refactors
compile fixes
mock implementations
fixture replay
YAML fixtures
README updates directly tied to implemented behavior
```

Also fix obvious local bugs you introduce while completing the task.

Do not silently turn a local fix into an architecture rewrite.

---

## 26. Testing expectations

Minimum expectation per change:

```text
go fmt / equivalent formatting
unit tests for deterministic logic
golden/fixture tests for adapters
integration test where a boundary is crossed
```

High-value test targets:

```text
RBAC effective permission
NetworkPolicy evaluation
Attack Path
semantic dedup
Incident correlation
Freshness Gate
Max + Amplification
Policy Gateway
TOCTOU precondition check
Agent sanitizer / structured validation
```

Competition-ready means more than “code exists”. A P0 feature should be:

```text
implemented
+ tested
+ observable through API/UI
+ triggerable in the lab
+ backed by evidence/screenshot/result
```

---

## 27. Build/test command policy

Do not invent package-manager commands if the repo already defines them.

First inspect:

```text
go.mod
Makefile / Taskfile if present
package.json
lockfiles
scripts/
README
```

Typical Go validation, when applicable:

```bash
go test ./...
```

Use the package manager indicated by the existing frontend lockfile.

If no command exists, add the smallest documented command needed for reproducible development; do not introduce a large build system just for convenience.

---

## 28. Code quality rules

Prefer:

- explicit domain names;
- small interfaces owned by consumers;
- deterministic pure functions for security semantics;
- dependency injection at bootstrap boundaries;
- context-aware I/O in Go;
- bounded timeouts for external tools;
- structured errors;
- structured logging;
- versioned external contracts;
- table-driven tests for rules/state transitions.

Avoid:

- huge interfaces;
- premature generic frameworks;
- reflection-heavy abstractions without need;
- global mutable clients;
- hidden side effects;
- magic severity math;
- tool-specific fields leaking into canonical objects without normalization;
- security decisions embedded in UI code.

---

## 29. Security semantics review checklist

Before finishing any security-sensitive change, verify:

```text
[ ] Is the result Potential, Derived, Observed, Corroborated, or Confirmed?
[ ] Did I accidentally call Reachable “Compromised”?
[ ] Did I count the same risk twice because two tools saw it?
[ ] Did a DENY incorrectly become REMEDIATED?
[ ] Did stale context enter a new RiskDecision?
[ ] Did the LLM become a truth source?
[ ] Did the LLM gain arbitrary execution capability?
[ ] Did an R2 action skip explicit approval?
[ ] Did an R3 action become Agent-accessible?
[ ] Did SUCCEEDED incorrectly become VERIFIED?
[ ] Could a secret/token leak to logs, DB debug fields, or LLM context?
```

---

## 30. Final response format after a coding task

Keep the final report concise and useful.

Use this structure:

```text
Implemented
- what changed

Validation
- tests/build/smoke checks run
- result

Files changed
- key files only

Remaining issue
- only real blockers/risks, if any
```

Do not dump a long development diary.

If you could not run a required test, say so explicitly.

---

## 31. Current competition success criterion

Do not optimize for code volume.

The project succeeds when, before feature freeze, the real lab can repeatedly demonstrate:

```text
Scenario A:
unsafe candidate
→ detect
→ deny/prevent
→ fix
→ verify

Scenario B:
trusted artifact + safe deployment
→ residual Q3 attack surface
→ controlled runtime behavior
→ correlated Incident
→ refreshed context
→ explainable CRITICAL risk
→ human-approved quarantine
→ Hubble verified containment
→ rollback / before-after evidence
```

The model should always prefer progress toward this demonstrable chain over side features.

---

## 32. One-sentence operating instruction

> **Implement aggressively inside the frozen contracts; test everything you touch; never silently redesign architecture or weaken security semantics; surface the smallest necessary architectural decision to the human when a frozen boundary blocks progress.**
