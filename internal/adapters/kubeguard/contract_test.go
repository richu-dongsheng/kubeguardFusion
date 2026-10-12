package kubeguard

import (
	"errors"
	"strings"
	"testing"
)

// These conformance payloads are hand-authored from json-contract-v1.md for
// parser unit tests. They are not represented as scanner output; the gated
// integration test below invokes the pinned Python scanner for real results.
const completedContract = `{"schema_version":"1.0","scanner_version":"0.2.0","status":"COMPLETED","resource_counts":{"total":1,"scanned":1,"skipped":0},"finding_counts":{"HIGH":0,"MEDIUM":0,"LOW":0,"UNKNOWN":0,"total":0},"findings":[],"skipped_resources":[],"diagnostics":[]}`

const failedContract = `{"schema_version":"1.0","scanner_version":"0.2.0","status":"FAILED","resource_counts":{"total":0,"scanned":0,"skipped":0},"finding_counts":{"HIGH":0,"MEDIUM":0,"LOW":0,"UNKNOWN":0,"total":0},"findings":[],"skipped_resources":[],"diagnostics":[{"code":"INPUT_INVALID","message":"扫描输入不是有效的 Kubernetes YAML。"}]}`

const partialContract = `{"schema_version":"1.0","scanner_version":"0.2.0","status":"PARTIAL","resource_counts":{"total":3,"scanned":1,"skipped":2},"finding_counts":{"HIGH":0,"MEDIUM":0,"LOW":0,"UNKNOWN":0,"total":0},"findings":[],"skipped_resources":[{"resource":{"kind":"DaemonSet","namespace":"default","name":"worker"},"reason":"UNSUPPORTED_KIND"},{"resource":{"kind":"ConfigMap","namespace":"default","name":"settings"},"reason":"OUT_OF_SCOPE"}],"diagnostics":[{"code":"PARTIAL_COVERAGE","message":"部分适用资源未被当前规则集分析；请查看 skipped_resources。"}]}`

func TestParseContractCompletedZeroFindingsAndOptionalExtension(t *testing.T) {
	result, err := parseContract([]byte(strings.Replace(completedContract, `"diagnostics":[]`, `"diagnostics":[],"future_optional_field":{"v":1}`, 1)))
	if err != nil {
		t.Fatalf("parseContract() error = %v", err)
	}
	if result.Status != StatusCompleted || len(result.Findings) != 0 || result.FindingCounts.Total != 0 {
		t.Fatalf("unexpected completed result: %#v", result)
	}
}

func TestParseContractPartialZeroFindingsIsNotCompleted(t *testing.T) {
	result, err := parseContract([]byte(partialContract))
	if err != nil {
		t.Fatalf("parseContract() error = %v", err)
	}
	if result.Status != StatusPartial || len(result.Findings) != 0 {
		t.Fatalf("unexpected partial result: %#v", result)
	}
}

func TestParseContractFailedCarriesStructuredDiagnostics(t *testing.T) {
	result, err := parseContract([]byte(failedContract))
	if err != nil {
		t.Fatalf("parseContract() error = %v", err)
	}
	if result.Status != StatusFailed || len(result.Diagnostics) != 1 || result.Diagnostics[0].Code != "INPUT_INVALID" {
		t.Fatalf("unexpected failed result: %#v", result)
	}
}

func TestParseContractFindingShapeAndSeverityCounts(t *testing.T) {
	contract := `{"schema_version":"1.0","scanner_version":"0.2.0","status":"COMPLETED","resource_counts":{"total":1,"scanned":1,"skipped":0},"finding_counts":{"HIGH":1,"MEDIUM":0,"LOW":0,"UNKNOWN":0,"total":1},"findings":[{"rule_id":"KGL-SEC-001","severity":"HIGH","category":"Workload","message":"risk message","reason":"risk reason","suggestion":"risk suggestion","resource":{"kind":"Pod","namespace":"default","name":"demo"},"path":"spec.containers[0].securityContext.privileged","container":{"name":"app","type":"container","index":0},"auto_fixable":false}],"skipped_resources":[],"diagnostics":[]}`
	result, err := parseContract([]byte(contract))
	if err != nil {
		t.Fatalf("parseContract() error = %v", err)
	}
	if result.FindingCounts.High != 1 || len(result.Findings) != 1 || result.Findings[0].Container == nil {
		t.Fatalf("unexpected finding result: %#v", result)
	}
}

func TestParseContractAcceptsCriticalSeverityExtension(t *testing.T) {
	contract := `{"schema_version":"1.0","scanner_version":"0.2.0","status":"COMPLETED","resource_counts":{"total":1,"scanned":1,"skipped":0},"finding_counts":{"CRITICAL":1,"HIGH":0,"MEDIUM":0,"LOW":0,"UNKNOWN":0,"total":1},"findings":[{"rule_id":"KGL-SEC-001","severity":"CRITICAL","category":"Workload","message":"risk message","reason":"risk reason","suggestion":"risk suggestion","resource":{"kind":"Deployment","namespace":"default","name":"demo"},"path":"spec.template.spec.containers[0].securityContext.privileged","container":{"name":"app","type":"container","index":0},"auto_fixable":false}],"skipped_resources":[],"diagnostics":[]}`
	result, err := parseContract([]byte(contract))
	if err != nil {
		t.Fatalf("parseContract() error = %v", err)
	}
	if result.FindingCounts.Critical != 1 || result.Findings[0].Severity != "CRITICAL" {
		t.Fatalf("CRITICAL severity was not preserved: %#v", result)
	}
}

func TestParseContractAcceptsUnknownSeverity(t *testing.T) {
	contract := `{"schema_version":"1.0","scanner_version":"0.2.0","status":"COMPLETED","resource_counts":{"total":1,"scanned":1,"skipped":0},"finding_counts":{"HIGH":0,"MEDIUM":0,"LOW":0,"UNKNOWN":1,"total":1},"findings":[{"rule_id":"KGL-SEC-999","severity":"UNKNOWN","category":"Workload","message":"risk message","reason":"risk reason","suggestion":"risk suggestion","resource":{"kind":"Deployment","namespace":"default","name":"demo"},"path":"spec.template.spec.securityContext.runAsUser","container":null,"auto_fixable":null}],"skipped_resources":[],"diagnostics":[]}`
	result, err := parseContract([]byte(contract))
	if err != nil {
		t.Fatalf("parseContract() rejected legal UNKNOWN severity: %v", err)
	}
	if result.FindingCounts.Unknown != 1 || result.Findings[0].Severity != "UNKNOWN" {
		t.Fatalf("UNKNOWN severity/count were not preserved: %#v", result)
	}
}

func TestParseContractRejectsSchemaStatusCountsAndRequiredFields(t *testing.T) {
	tests := []struct {
		name    string
		payload string
	}{
		{"schema-version", strings.Replace(completedContract, `"1.0"`, `"2.0"`, 1)},
		{"scanner-version", strings.Replace(completedContract, `"0.2.0"`, `"0.3.0"`, 1)},
		{"status", strings.Replace(completedContract, `"COMPLETED"`, `"UNKNOWN"`, 1)},
		{"resource-count-invariant", strings.Replace(completedContract, `"skipped":0`, `"skipped":1`, 1)},
		{"finding-total", strings.Replace(completedContract, `"total":0},"findings"`, `"total":1},"findings"`, 1)},
		{"severity-count", strings.Replace(completedContract, `"HIGH":0`, `"HIGH":1`, 1)},
		{"missing-required-field", strings.Replace(completedContract, `,"diagnostics":[]`, ``, 1)},
		{"null-required-array", strings.Replace(completedContract, `"findings":[]`, `"findings":null`, 1)},
		{"partial-without-coverage-diagnostic", strings.Replace(partialContract, `,"diagnostics":[{"code":"PARTIAL_COVERAGE","message":"部分适用资源未被当前规则集分析；请查看 skipped_resources。"}]`, `,"diagnostics":[]`, 1)},
		{"failed-with-scanned-resource", strings.Replace(failedContract, `"scanned":0`, `"scanned":1`, 1)},
		{"completed-with-diagnostic", strings.Replace(completedContract, `,"diagnostics":[]`, `,"diagnostics":[{"code":"INPUT_INVALID","message":"generic"}]`, 1)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseContract([]byte(test.payload)); !errors.Is(err, ErrInvalidContract) {
				t.Fatalf("parseContract() error = %v, want ErrInvalidContract", err)
			}
		})
	}
}

func TestParseContractRejectsInvalidEnumsAndDuplicateKeys(t *testing.T) {
	withFinding := `{"schema_version":"1.0","scanner_version":"0.2.0","status":"COMPLETED","resource_counts":{"total":1,"scanned":1,"skipped":0},"finding_counts":{"HIGH":1,"MEDIUM":0,"LOW":0,"UNKNOWN":0,"total":1},"findings":[{"rule_id":"KGL-SEC-001","severity":"SEVERE","category":"Workload","message":"x","reason":"x","suggestion":"x","resource":{"kind":null,"namespace":null,"name":null},"path":null,"container":null,"auto_fixable":null}],"skipped_resources":[],"diagnostics":[]}`
	if _, err := parseContract([]byte(withFinding)); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("invalid severity error = %v, want ErrInvalidContract", err)
	}
	if _, err := parseContract([]byte(strings.Replace(completedContract, `"status":"COMPLETED"`, `"status":"COMPLETED","status":"FAILED"`, 1))); !errors.Is(err, ErrInvalidJSON) {
		t.Fatalf("duplicate-key error = %v, want ErrInvalidJSON", err)
	}
}

func TestParseContractRejectsMalformedAndTrailingJSON(t *testing.T) {
	for _, payload := range []string{"", "{", `{"status":`, completedContract + `{}`} {
		if _, err := parseContract([]byte(payload)); !errors.Is(err, ErrInvalidJSON) {
			t.Errorf("parseContract(%q) error = %v, want ErrInvalidJSON", payload, err)
		}
	}
}
