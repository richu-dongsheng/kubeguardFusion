package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/kubeguard"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/app/analysis"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/idgen"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/q2"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage/sqlite"
)

func TestQ2ProfileReaderProjectsCommittedFindingAndEvidenceSafely(t *testing.T) {
	ctx := context.Background()
	store, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "profile.db")})
	if err != nil {
		t.Fatalf("open SQLite: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	now := time.Date(2026, 10, 12, 10, 0, 0, 0, time.UTC)
	ref := domain.WorkloadRef{Cluster: "demo", Namespace: "payment", Kind: "Deployment", Name: "api", UID: "uid-live", APIVersion: "apps/v1"}
	basis := domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 7, WorkloadResourceVersion: "rv-opaque", CollectedAt: now}
	run := domain.AnalysisRun{
		SchemaVersion: domain.SchemaVersion, AnalysisRunID: "run_01J8ZN00000000000000000001",
		RunType: domain.RunTypeFullAnalysis, WorkloadRef: ref, StartedAt: now.Add(-time.Minute),
		Status: domain.RunStatusPartial, RequestedBy: "TEST", InputBasis: &basis,
		StageStatuses: []domain.StageRunStatus{{Stage: domain.StageQ2, Status: domain.StageStatusSucceeded}},
		OutputRefs:    []domain.ObjectRef{},
	}
	if err := store.Repositories().AnalysisRuns.Save(ctx, run); err != nil {
		t.Fatalf("save AnalysisRun: %v", err)
	}

	path := "spec.template.spec.containers[0].securityContext.privileged"
	containerName, containerType, kind, namespace, name := "app", "container", "Deployment", ref.Namespace, ref.Name
	containerIndex := int64(0)
	result := kubeguard.Result{
		SchemaVersion: kubeguard.ContractSchemaVersion, ScannerVersion: kubeguard.ScannerVersion,
		Status:         kubeguard.StatusCompleted,
		ResourceCounts: kubeguard.ResourceCounts{Total: 1, Scanned: 1},
		FindingCounts:  kubeguard.FindingCounts{High: 1, Total: 1},
		Findings: []kubeguard.Finding{{
			RuleID: "KGL-SEC-001", Severity: "HIGH", Category: "Workload", Message: "Privileged container",
			Reason: "privileged is enabled", Suggestion: "disable privileged mode",
			Resource: kubeguard.ResourceIdentity{Kind: &kind, Namespace: &namespace, Name: &name}, Path: &path,
			Container: &kubeguard.ContainerLocator{Name: &containerName, Type: &containerType, Index: &containerIndex},
		}}, SkippedResources: []kubeguard.SkippedResource{}, Diagnostics: []kubeguard.Diagnostic{},
	}
	mapper, err := q2.NewResultMapper(idgen.New(clock.Fixed{T: now}), clock.Fixed{T: now})
	if err != nil {
		t.Fatalf("create mapper: %v", err)
	}
	outcome := q2.LiveScanOutcome{Result: &result, Source: &q2.SourceMetadata{
		Ref: ref, UID: ref.UID, Generation: basis.WorkloadGeneration, ResourceVersion: basis.WorkloadResourceVersion,
	}}
	mapped, err := mapper.Map(run, outcome)
	if err != nil {
		t.Fatalf("map scan result: %v", err)
	}
	mapped.Evidence.RawRef = "evidence://private/path-must-not-be-returned"
	if err := store.SaveQ2Result(ctx, mapped.Evidence, mapped.Findings); err != nil {
		t.Fatalf("persist Q2 transaction: %v", err)
	}

	reader := q2ProfileReaderAdapter{evidence: store.Repositories().Evidence, findings: store.Repositories().Findings}
	profile := analysis.ProfileSkeleton{AnalysisRunID: run.AnalysisRunID, Profile: domain.WorkloadSecurityProfile{WorkloadRef: ref}, AnalysisBasis: &basis}
	projection, err := reader.ReadQ2Profile(ctx, profile)
	if err != nil {
		t.Fatalf("read Q2 Profile: %v", err)
	}
	if projection == nil || projection.ScannerStatus != "COMPLETED" || !projection.CompleteCoverage ||
		projection.ScannerVersion != kubeguard.ScannerVersion || projection.SchemaVersion != kubeguard.ContractSchemaVersion ||
		projection.EvidenceID != mapped.Evidence.EvidenceID || projection.FindingCount != 1 || len(projection.Findings) != 1 {
		t.Fatalf("incomplete Q2 projection: %#v", projection)
	}
	finding := projection.Findings[0]
	if finding.RuleID != "KGL-SEC-001" || finding.Severity != domain.RiskLevelHigh ||
		finding.Path != path || finding.Container == nil || finding.Container.Name != "app" ||
		finding.Container.Index == nil || *finding.Container.Index != 0 || finding.EvidenceID != projection.EvidenceID {
		t.Fatalf("finding location or Evidence relationship was lost: %#v", finding)
	}
	if projection.AnalysisRunID != run.AnalysisRunID || projection.WorkloadUID != ref.UID ||
		projection.WorkloadGeneration != basis.WorkloadGeneration || projection.WorkloadResourceVersion != basis.WorkloadResourceVersion {
		t.Fatalf("Q2 result lost AnalysisRun/Basis identity: %#v", projection)
	}
	wrongBasisProfile := profile
	wrongBasis := basis
	wrongBasis.WorkloadUID = "uid-recreated"
	wrongBasisProfile.AnalysisBasis = &wrongBasis
	if _, err := reader.ReadQ2Profile(ctx, wrongBasisProfile); err == nil {
		t.Fatal("reader returned evidence for a different AnalysisBasis UID")
	}

	encodedBytes, err := json.Marshal(profileWithQ2(profile, projection))
	if err != nil {
		t.Fatal(err)
	}
	encoded := string(encodedBytes)
	for _, forbidden := range []string{"private/path", "RawRef", "kubeconfig", "token"} {
		if strings.Contains(strings.ToLower(encoded), strings.ToLower(forbidden)) {
			t.Errorf("Q2 Profile response contains forbidden content %q: %s", forbidden, encoded)
		}
	}
}

func TestQ2ProfileReaderPreservesUnknownSeverityDiagnosticAndPartialCoverage(t *testing.T) {
	ctx := context.Background()
	store, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "partial.db")})
	if err != nil {
		t.Fatalf("open SQLite: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	now := time.Date(2026, 10, 12, 11, 0, 0, 0, time.UTC)
	ref := domain.WorkloadRef{Cluster: "demo", Namespace: "payment", Kind: "Deployment", Name: "api", UID: "uid-live", APIVersion: "apps/v1"}
	basis := domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 7, WorkloadResourceVersion: "rv-opaque", CollectedAt: now}
	run := domain.AnalysisRun{SchemaVersion: domain.SchemaVersion, AnalysisRunID: "run_01J8ZN00000000000000000002", RunType: domain.RunTypeFullAnalysis,
		WorkloadRef: ref, StartedAt: now, Status: domain.RunStatusPartial, RequestedBy: "TEST", InputBasis: &basis, OutputRefs: []domain.ObjectRef{}}
	if err := store.Repositories().AnalysisRuns.Save(ctx, run); err != nil {
		t.Fatalf("save AnalysisRun: %v", err)
	}
	kind, namespace, name := "Deployment", ref.Namespace, ref.Name
	unknown := kubeguard.Finding{RuleID: "KGL-SEC-999", Severity: "UNKNOWN", Category: "Workload", Message: "Unknown source severity",
		Resource: kubeguard.ResourceIdentity{Kind: &kind, Namespace: &namespace, Name: &name}}
	result := kubeguard.Result{SchemaVersion: kubeguard.ContractSchemaVersion, ScannerVersion: kubeguard.ScannerVersion,
		Status: kubeguard.StatusPartial, ResourceCounts: kubeguard.ResourceCounts{Total: 2, Scanned: 1, Skipped: 1},
		FindingCounts: kubeguard.FindingCounts{Unknown: 1, Total: 1}, Findings: []kubeguard.Finding{unknown},
		SkippedResources: []kubeguard.SkippedResource{{Resource: kubeguard.ResourceIdentity{Kind: stringPointer("Pod"), Namespace: stringPointer("payment"), Name: stringPointer("unsupported")}, Reason: "UNSUPPORTED_KIND"}},
		Diagnostics:      []kubeguard.Diagnostic{{Code: "PARTIAL_COVERAGE", Message: "some resources were skipped"}}}
	mapper, err := q2.NewResultMapper(idgen.New(clock.Fixed{T: now}), clock.Fixed{T: now})
	if err != nil {
		t.Fatalf("create mapper: %v", err)
	}
	outcome := q2.LiveScanOutcome{Result: &result, Source: &q2.SourceMetadata{Ref: ref, UID: ref.UID, Generation: basis.WorkloadGeneration, ResourceVersion: basis.WorkloadResourceVersion}}
	mapped, err := mapper.Map(run, outcome)
	if !errors.Is(err, q2.ErrUnknownSeverity) {
		t.Fatalf("Map() error = %v, want UNKNOWN_SEVERITY", err)
	}
	mapped.Evidence.RawRef = "evidence://logical-reference"
	if err := store.SaveQ2Result(ctx, mapped.Evidence, mapped.Findings); err != nil {
		t.Fatalf("persist diagnostic Evidence: %v", err)
	}
	reader := q2ProfileReaderAdapter{evidence: store.Repositories().Evidence, findings: store.Repositories().Findings}
	profile := analysis.ProfileSkeleton{AnalysisRunID: run.AnalysisRunID, Profile: domain.WorkloadSecurityProfile{WorkloadRef: ref}, AnalysisBasis: &basis}
	projection, err := reader.ReadQ2Profile(ctx, profile)
	if err != nil {
		t.Fatalf("read Q2 Profile: %v", err)
	}
	if projection == nil || projection.ScannerStatus != "PARTIAL" || projection.CompleteCoverage ||
		projection.FindingCount != 1 || projection.UnknownSeverityCount != 1 || len(projection.Findings) != 0 || len(projection.Diagnostics) != 2 ||
		!hasDiagnostic(projection.Diagnostics, "UNKNOWN_SEVERITY") || !hasDiagnostic(projection.Diagnostics, "PARTIAL_COVERAGE") || len(projection.SkippedResources) != 1 ||
		projection.SkippedResources[0].Reason != "UNSUPPORTED_KIND" {
		t.Fatalf("UNKNOWN severity was hidden or fabricated as a canonical Finding: %#v", projection)
	}
}

func TestQ2ProfileReaderDistinguishesZeroFindingPartialAndStructuredFailure(t *testing.T) {
	tests := []struct {
		name             string
		result           kubeguard.Result
		wantStatus       string
		wantComplete     bool
		wantFindingCount int64
		wantDiagnostic   string
	}{
		{
			name: "completed with zero findings",
			result: kubeguard.Result{
				SchemaVersion: kubeguard.ContractSchemaVersion, ScannerVersion: kubeguard.ScannerVersion,
				Status:         kubeguard.StatusCompleted,
				ResourceCounts: kubeguard.ResourceCounts{Total: 1, Scanned: 1},
				Findings:       []kubeguard.Finding{}, SkippedResources: []kubeguard.SkippedResource{}, Diagnostics: []kubeguard.Diagnostic{},
			},
			wantStatus: "COMPLETED", wantComplete: true,
		},
		{
			name: "partial with zero findings",
			result: kubeguard.Result{
				SchemaVersion: kubeguard.ContractSchemaVersion, ScannerVersion: kubeguard.ScannerVersion,
				Status:         kubeguard.StatusPartial,
				ResourceCounts: kubeguard.ResourceCounts{Total: 2, Scanned: 1, Skipped: 1},
				Findings:       []kubeguard.Finding{},
				SkippedResources: []kubeguard.SkippedResource{{
					Resource: kubeguard.ResourceIdentity{Kind: stringPointer("Pod"), Namespace: stringPointer("payment"), Name: stringPointer("unsupported")},
					Reason:   "UNSUPPORTED_KIND",
				}},
				Diagnostics: []kubeguard.Diagnostic{{Code: "PARTIAL_COVERAGE", Message: "one resource was skipped"}},
			},
			wantStatus: "PARTIAL", wantDiagnostic: "PARTIAL_COVERAGE",
		},
		{
			name: "structured scanner failure",
			result: kubeguard.Result{
				SchemaVersion: kubeguard.ContractSchemaVersion, ScannerVersion: kubeguard.ScannerVersion,
				Status: kubeguard.StatusFailed, Findings: []kubeguard.Finding{}, SkippedResources: []kubeguard.SkippedResource{},
				Diagnostics: []kubeguard.Diagnostic{{Code: "INPUT_INVALID", Message: "source diagnostic is intentionally not projected"}},
			},
			wantStatus: "FAILED", wantDiagnostic: "INPUT_INVALID",
		},
	}

	for index, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			store, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "profile.db")})
			if err != nil {
				t.Fatalf("open SQLite: %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })

			now := time.Date(2026, 10, 12, 12, index, 0, 0, time.UTC)
			ref := domain.WorkloadRef{Cluster: "demo", Namespace: "payment", Kind: "Deployment", Name: "api", UID: "uid-live", APIVersion: "apps/v1"}
			basis := domain.AnalysisBasis{WorkloadUID: ref.UID, WorkloadGeneration: 7, WorkloadResourceVersion: "rv-opaque", CollectedAt: now}
			run := domain.AnalysisRun{
				SchemaVersion: domain.SchemaVersion, AnalysisRunID: "run_01J8ZN00000000000000000010", RunType: domain.RunTypeFullAnalysis,
				WorkloadRef: ref, StartedAt: now, Status: domain.RunStatusPartial, RequestedBy: "TEST", InputBasis: &basis,
				OutputRefs: []domain.ObjectRef{},
			}
			if err := store.Repositories().AnalysisRuns.Save(ctx, run); err != nil {
				t.Fatalf("save AnalysisRun: %v", err)
			}

			mapper, err := q2.NewResultMapper(idgen.New(clock.Fixed{T: now}), clock.Fixed{T: now})
			if err != nil {
				t.Fatalf("create mapper: %v", err)
			}
			outcome := q2.LiveScanOutcome{Result: &test.result, Source: &q2.SourceMetadata{
				Ref: ref, UID: ref.UID, Generation: basis.WorkloadGeneration, ResourceVersion: basis.WorkloadResourceVersion,
			}}
			mapped, err := mapper.Map(run, outcome)
			if err != nil {
				t.Fatalf("map %s result: %v", test.wantStatus, err)
			}
			if mapped.ScannerStatus != kubeguard.Status(test.wantStatus) || mapped.CompleteCoverage != test.wantComplete || len(mapped.Findings) != 0 {
				t.Fatalf("mapper status/coverage/findings = %s/%t/%d", mapped.ScannerStatus, mapped.CompleteCoverage, len(mapped.Findings))
			}
			mapped.Evidence.RawRef = "evidence://logical-reference"
			if err := store.SaveQ2Result(ctx, mapped.Evidence, mapped.Findings); err != nil {
				t.Fatalf("persist Q2 result: %v", err)
			}

			reader := q2ProfileReaderAdapter{evidence: store.Repositories().Evidence, findings: store.Repositories().Findings}
			profile := analysis.ProfileSkeleton{AnalysisRunID: run.AnalysisRunID, Profile: domain.WorkloadSecurityProfile{WorkloadRef: ref}, AnalysisBasis: &basis}
			projection, err := reader.ReadQ2Profile(ctx, profile)
			if err != nil {
				t.Fatalf("read Q2 Profile: %v", err)
			}
			if projection == nil || projection.ScannerStatus != test.wantStatus || projection.CompleteCoverage != test.wantComplete ||
				projection.FindingCount != test.wantFindingCount || len(projection.Findings) != 0 {
				t.Fatalf("projection did not preserve scanner semantics: %#v", projection)
			}
			if test.wantDiagnostic != "" && !hasDiagnostic(projection.Diagnostics, test.wantDiagnostic) {
				t.Fatalf("diagnostic %s was not projected: %#v", test.wantDiagnostic, projection.Diagnostics)
			}
		})
	}
}

func profileWithQ2(profile analysis.ProfileSkeleton, projection *analysis.Q2ScanProfile) analysis.ProfileSkeleton {
	profile.Q2Scan = projection
	return profile
}

func stringPointer(value string) *string { return &value }

func hasDiagnostic(diagnostics []analysis.Q2ProfileDiagnostic, code string) bool {
	for _, diagnostic := range diagnostics {
		if diagnostic.Code == code {
			return true
		}
	}
	return false
}
