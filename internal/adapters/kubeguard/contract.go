// Package kubeguard implements the bounded process and JSON boundary for the
// pinned KubeGuard-Lite scanner. It does not create Fusion domain objects.
package kubeguard

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"unicode/utf8"
)

const (
	ContractSchemaVersion = "1.0"
	ScannerVersion        = "0.2.0"
)

// Status is the scanner's coverage status. PARTIAL must never be interpreted
// as a clean scan, even when Findings is empty.
type Status string

const (
	StatusCompleted Status = "COMPLETED"
	StatusPartial   Status = "PARTIAL"
	StatusFailed    Status = "FAILED"
)

// Result is a validated KubeGuard-Lite JSON Contract 1.0 result.
type Result struct {
	SchemaVersion    string            `json:"schema_version"`
	ScannerVersion   string            `json:"scanner_version"`
	Status           Status            `json:"status"`
	ResourceCounts   ResourceCounts    `json:"resource_counts"`
	FindingCounts    FindingCounts     `json:"finding_counts"`
	Findings         []Finding         `json:"findings"`
	SkippedResources []SkippedResource `json:"skipped_resources"`
	Diagnostics      []Diagnostic      `json:"diagnostics"`
}

// ResourceCounts describes parsed resource documents and coverage.
type ResourceCounts struct {
	Total   int64 `json:"total"`
	Scanned int64 `json:"scanned"`
	Skipped int64 `json:"skipped"`
}

// FindingCounts contains the scanner's severity counts and total.
type FindingCounts struct {
	Critical int64 `json:"CRITICAL"`
	High     int64 `json:"HIGH"`
	Medium   int64 `json:"MEDIUM"`
	Low      int64 `json:"LOW"`
	Unknown  int64 `json:"UNKNOWN"`
	Total    int64 `json:"total"`
}

// Finding contains only fields present in Contract 1.0. Scanner severity and
// auto-fix metadata do not authorize a Fusion risk decision or write action.
type Finding struct {
	RuleID      string            `json:"rule_id"`
	Severity    string            `json:"severity"`
	Category    string            `json:"category"`
	Message     string            `json:"message"`
	Reason      string            `json:"reason"`
	Suggestion  string            `json:"suggestion"`
	Resource    ResourceIdentity  `json:"resource"`
	Path        *string           `json:"path"`
	Container   *ContainerLocator `json:"container"`
	AutoFixable *bool             `json:"auto_fixable"`
}

// ResourceIdentity preserves null values supplied by the scanner.
type ResourceIdentity struct {
	Kind      *string `json:"kind"`
	Namespace *string `json:"namespace"`
	Name      *string `json:"name"`
}

// ContainerLocator carries the scanner's optional container location.
type ContainerLocator struct {
	Name  *string `json:"name"`
	Type  *string `json:"type"`
	Index *int64  `json:"index"`
}

// SkippedResource describes a resource the scanner did not fully analyze.
type SkippedResource struct {
	Resource ResourceIdentity `json:"resource"`
	Reason   string           `json:"reason"`
}

// Diagnostic is the scanner's stable, non-path diagnostic code and message.
type Diagnostic struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

var (
	validSeverities = map[string]struct{}{
		"CRITICAL": {}, "HIGH": {}, "MEDIUM": {}, "LOW": {}, "UNKNOWN": {},
	}
	validSkippedReasons = map[string]struct{}{
		"UNSUPPORTED_KIND":                {},
		"WINDOWS_LINUX_RULES_UNSUPPORTED": {},
		"OUT_OF_SCOPE":                    {},
		"SCAN_FAILED":                     {},
	}
	validDiagnosticCodes = map[string]struct{}{
		"INPUT_NOT_FOUND":      {},
		"INPUT_READ_FAILED":    {},
		"INPUT_INVALID":        {},
		"EMPTY_INPUT":          {},
		"NO_ANALYZABLE_TARGET": {},
		"SCAN_FAILED":          {},
		"PARTIAL_COVERAGE":     {},
	}
)

func parseContract(data []byte) (Result, error) {
	if len(data) == 0 || !utf8.Valid(data) {
		return Result{}, ErrInvalidJSON
	}

	isObject, err := validateJSONDocument(data)
	if err != nil {
		return Result{}, ErrInvalidJSON
	}
	if !isObject {
		return Result{}, ErrInvalidContract
	}

	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil || object == nil {
		return Result{}, ErrInvalidJSON
	}

	var result Result
	if result.SchemaVersion, err = requiredValue[string](object, "schema_version"); err != nil || result.SchemaVersion != ContractSchemaVersion {
		return Result{}, ErrInvalidContract
	}
	if result.ScannerVersion, err = requiredValue[string](object, "scanner_version"); err != nil || result.ScannerVersion != ScannerVersion {
		return Result{}, ErrInvalidContract
	}
	status, err := requiredValue[string](object, "status")
	if err != nil {
		return Result{}, ErrInvalidContract
	}
	result.Status = Status(status)
	if result.Status != StatusCompleted && result.Status != StatusPartial && result.Status != StatusFailed {
		return Result{}, ErrInvalidContract
	}

	resourceObject, err := requiredObject(object, "resource_counts")
	if err != nil {
		return Result{}, ErrInvalidContract
	}
	if result.ResourceCounts.Total, err = requiredValue[int64](resourceObject, "total"); err != nil {
		return Result{}, ErrInvalidContract
	}
	if result.ResourceCounts.Scanned, err = requiredValue[int64](resourceObject, "scanned"); err != nil {
		return Result{}, ErrInvalidContract
	}
	if result.ResourceCounts.Skipped, err = requiredValue[int64](resourceObject, "skipped"); err != nil {
		return Result{}, ErrInvalidContract
	}
	if result.ResourceCounts.Total < 0 || result.ResourceCounts.Scanned < 0 || result.ResourceCounts.Skipped < 0 ||
		result.ResourceCounts.Scanned > result.ResourceCounts.Total ||
		result.ResourceCounts.Skipped != result.ResourceCounts.Total-result.ResourceCounts.Scanned {
		return Result{}, ErrInvalidContract
	}

	findingCountObject, err := requiredObject(object, "finding_counts")
	if err != nil {
		return Result{}, ErrInvalidContract
	}
	if result.FindingCounts.High, err = requiredValue[int64](findingCountObject, "HIGH"); err != nil {
		return Result{}, ErrInvalidContract
	}
	if result.FindingCounts.Medium, err = requiredValue[int64](findingCountObject, "MEDIUM"); err != nil {
		return Result{}, ErrInvalidContract
	}
	if result.FindingCounts.Low, err = requiredValue[int64](findingCountObject, "LOW"); err != nil {
		return Result{}, ErrInvalidContract
	}
	// CRITICAL is an owner-approved additive severity extension. The pinned
	// scanner currently omits this counter, which therefore defaults to zero.
	if _, ok := findingCountObject["CRITICAL"]; ok {
		if result.FindingCounts.Critical, err = requiredValue[int64](findingCountObject, "CRITICAL"); err != nil {
			return Result{}, ErrInvalidContract
		}
	}
	if result.FindingCounts.Unknown, err = requiredValue[int64](findingCountObject, "UNKNOWN"); err != nil {
		return Result{}, ErrInvalidContract
	}
	if result.FindingCounts.Total, err = requiredValue[int64](findingCountObject, "total"); err != nil {
		return Result{}, ErrInvalidContract
	}
	if result.FindingCounts.Critical < 0 || result.FindingCounts.High < 0 || result.FindingCounts.Medium < 0 || result.FindingCounts.Low < 0 ||
		result.FindingCounts.Unknown < 0 || result.FindingCounts.Total < 0 {
		return Result{}, ErrInvalidContract
	}

	findingItems, err := requiredArray(object, "findings")
	if err != nil || len(findingItems) > 10000 {
		return Result{}, ErrInvalidContract
	}
	result.Findings = make([]Finding, 0, len(findingItems))
	for _, item := range findingItems {
		finding, parseErr := parseFinding(item)
		if parseErr != nil {
			return Result{}, ErrInvalidContract
		}
		result.Findings = append(result.Findings, finding)
	}
	if result.FindingCounts.Total != int64(len(result.Findings)) {
		return Result{}, ErrInvalidContract
	}
	var severityCounts = map[string]int64{"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
	for _, finding := range result.Findings {
		severityCounts[finding.Severity]++
	}
	if severityCounts["CRITICAL"] != result.FindingCounts.Critical || severityCounts["HIGH"] != result.FindingCounts.High || severityCounts["MEDIUM"] != result.FindingCounts.Medium ||
		severityCounts["LOW"] != result.FindingCounts.Low || severityCounts["UNKNOWN"] != result.FindingCounts.Unknown {
		return Result{}, ErrInvalidContract
	}

	skippedItems, err := requiredArray(object, "skipped_resources")
	if err != nil || len(skippedItems) > 10000 || int64(len(skippedItems)) != result.ResourceCounts.Skipped {
		return Result{}, ErrInvalidContract
	}
	result.SkippedResources = make([]SkippedResource, 0, len(skippedItems))
	for _, item := range skippedItems {
		skipped, parseErr := parseSkippedResource(item)
		if parseErr != nil {
			return Result{}, ErrInvalidContract
		}
		result.SkippedResources = append(result.SkippedResources, skipped)
	}

	diagnosticItems, err := requiredArray(object, "diagnostics")
	if err != nil || len(diagnosticItems) > 1024 {
		return Result{}, ErrInvalidContract
	}
	result.Diagnostics = make([]Diagnostic, 0, len(diagnosticItems))
	for _, item := range diagnosticItems {
		diagnostic, parseErr := parseDiagnostic(item)
		if parseErr != nil {
			return Result{}, ErrInvalidContract
		}
		result.Diagnostics = append(result.Diagnostics, diagnostic)
	}

	if !validStatusCounts(result) {
		return Result{}, ErrInvalidContract
	}
	return result, nil
}

func validStatusCounts(result Result) bool {
	partialSkip := false
	for _, skipped := range result.SkippedResources {
		if skipped.Reason == "UNSUPPORTED_KIND" || skipped.Reason == "WINDOWS_LINUX_RULES_UNSUPPORTED" {
			partialSkip = true
		}
		if result.Status == StatusCompleted && skipped.Reason == "SCAN_FAILED" {
			return false
		}
	}
	hasPartialDiagnostic := false
	for _, diagnostic := range result.Diagnostics {
		if diagnostic.Code == "PARTIAL_COVERAGE" {
			hasPartialDiagnostic = true
		}
	}
	switch result.Status {
	case StatusCompleted:
		return result.ResourceCounts.Scanned > 0 && !partialSkip && len(result.Diagnostics) == 0
	case StatusPartial:
		return result.ResourceCounts.Scanned > 0 && partialSkip && hasPartialDiagnostic
	case StatusFailed:
		return result.ResourceCounts.Scanned == 0 && len(result.Findings) == 0 && len(result.Diagnostics) > 0 && !hasPartialDiagnostic
	default:
		return false
	}
}

func parseFinding(data json.RawMessage) (Finding, error) {
	object, err := rawObject(data)
	if err != nil {
		return Finding{}, err
	}
	var finding Finding
	if finding.RuleID, err = requiredValue[string](object, "rule_id"); err != nil || strings.TrimSpace(finding.RuleID) == "" {
		return Finding{}, ErrInvalidContract
	}
	if finding.Severity, err = requiredValue[string](object, "severity"); err != nil {
		return Finding{}, ErrInvalidContract
	}
	if _, ok := validSeverities[finding.Severity]; !ok {
		return Finding{}, ErrInvalidContract
	}
	if finding.Category, err = requiredValue[string](object, "category"); err != nil || strings.TrimSpace(finding.Category) == "" {
		return Finding{}, ErrInvalidContract
	}
	if finding.Message, err = requiredValue[string](object, "message"); err != nil {
		return Finding{}, ErrInvalidContract
	}
	if finding.Reason, err = requiredValue[string](object, "reason"); err != nil {
		return Finding{}, ErrInvalidContract
	}
	if finding.Suggestion, err = requiredValue[string](object, "suggestion"); err != nil {
		return Finding{}, ErrInvalidContract
	}
	resourceObject, err := requiredObject(object, "resource")
	if err != nil {
		return Finding{}, ErrInvalidContract
	}
	if finding.Resource, err = parseResourceIdentity(resourceObject); err != nil {
		return Finding{}, ErrInvalidContract
	}
	if finding.Path, err = requiredNullableString(object, "path"); err != nil {
		return Finding{}, ErrInvalidContract
	}
	if finding.Container, err = parseContainer(object, "container"); err != nil {
		return Finding{}, ErrInvalidContract
	}
	if finding.AutoFixable, err = requiredNullableBool(object, "auto_fixable"); err != nil {
		return Finding{}, ErrInvalidContract
	}
	return finding, nil
}

func parseContainer(object map[string]json.RawMessage, key string) (*ContainerLocator, error) {
	raw, ok := object[key]
	if !ok {
		return nil, ErrInvalidContract
	}
	if isNull(raw) {
		return nil, nil
	}
	containerObject, err := rawObject(raw)
	if err != nil {
		return nil, err
	}
	container := &ContainerLocator{}
	if container.Name, err = requiredNullableString(containerObject, "name"); err != nil {
		return nil, err
	}
	if container.Type, err = requiredNullableString(containerObject, "type"); err != nil {
		return nil, err
	}
	if container.Index, err = requiredNullableInt64(containerObject, "index"); err != nil || (container.Index != nil && *container.Index < 0) {
		return nil, ErrInvalidContract
	}
	if container.Type != nil && *container.Type != "container" && *container.Type != "initContainer" {
		return nil, ErrInvalidContract
	}
	return container, nil
}

func parseResourceIdentity(object map[string]json.RawMessage) (ResourceIdentity, error) {
	var identity ResourceIdentity
	var err error
	if identity.Kind, err = requiredNullableString(object, "kind"); err != nil {
		return ResourceIdentity{}, err
	}
	if identity.Namespace, err = requiredNullableString(object, "namespace"); err != nil {
		return ResourceIdentity{}, err
	}
	if identity.Name, err = requiredNullableString(object, "name"); err != nil {
		return ResourceIdentity{}, err
	}
	return identity, nil
}

func parseSkippedResource(data json.RawMessage) (SkippedResource, error) {
	object, err := rawObject(data)
	if err != nil {
		return SkippedResource{}, err
	}
	resourceObject, err := requiredObject(object, "resource")
	if err != nil {
		return SkippedResource{}, err
	}
	resource, err := parseResourceIdentity(resourceObject)
	if err != nil {
		return SkippedResource{}, err
	}
	reason, err := requiredValue[string](object, "reason")
	if err != nil {
		return SkippedResource{}, err
	}
	if _, ok := validSkippedReasons[reason]; !ok {
		return SkippedResource{}, ErrInvalidContract
	}
	return SkippedResource{Resource: resource, Reason: reason}, nil
}

func parseDiagnostic(data json.RawMessage) (Diagnostic, error) {
	object, err := rawObject(data)
	if err != nil {
		return Diagnostic{}, err
	}
	diagnostic := Diagnostic{}
	if diagnostic.Code, err = requiredValue[string](object, "code"); err != nil {
		return Diagnostic{}, err
	}
	if _, ok := validDiagnosticCodes[diagnostic.Code]; !ok {
		return Diagnostic{}, ErrInvalidContract
	}
	if diagnostic.Message, err = requiredValue[string](object, "message"); err != nil || diagnostic.Message == "" {
		return Diagnostic{}, ErrInvalidContract
	}
	return diagnostic, nil
}

func requiredObject(object map[string]json.RawMessage, key string) (map[string]json.RawMessage, error) {
	raw, ok := object[key]
	if !ok || isNull(raw) {
		return nil, ErrInvalidContract
	}
	return rawObject(raw)
}

func rawObject(data json.RawMessage) (map[string]json.RawMessage, error) {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil || object == nil {
		return nil, ErrInvalidContract
	}
	return object, nil
}

func requiredArray(object map[string]json.RawMessage, key string) ([]json.RawMessage, error) {
	raw, ok := object[key]
	if !ok || isNull(raw) {
		return nil, ErrInvalidContract
	}
	var result []json.RawMessage
	if err := json.Unmarshal(raw, &result); err != nil || result == nil {
		return nil, ErrInvalidContract
	}
	return result, nil
}

func requiredValue[T any](object map[string]json.RawMessage, key string) (T, error) {
	var result T
	raw, ok := object[key]
	if !ok || isNull(raw) {
		return result, ErrInvalidContract
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return result, ErrInvalidContract
	}
	return result, nil
}

func requiredNullableString(object map[string]json.RawMessage, key string) (*string, error) {
	raw, ok := object[key]
	if !ok {
		return nil, ErrInvalidContract
	}
	if isNull(raw) {
		return nil, nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, ErrInvalidContract
	}
	return &value, nil
}

func requiredNullableBool(object map[string]json.RawMessage, key string) (*bool, error) {
	raw, ok := object[key]
	if !ok {
		return nil, ErrInvalidContract
	}
	if isNull(raw) {
		return nil, nil
	}
	var value bool
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, ErrInvalidContract
	}
	return &value, nil
}

func requiredNullableInt64(object map[string]json.RawMessage, key string) (*int64, error) {
	raw, ok := object[key]
	if !ok {
		return nil, ErrInvalidContract
	}
	if isNull(raw) {
		return nil, nil
	}
	var value int64
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, ErrInvalidContract
	}
	return &value, nil
}

func isNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

// validateJSONDocument checks one JSON value and rejects duplicate object
// members, malformed UTF-8, and trailing JSON without retaining the payload.
func validateJSONDocument(data []byte) (bool, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	first, err := decoder.Token()
	if err != nil {
		return false, err
	}
	rootIsObject := false
	if delimiter, ok := first.(json.Delim); ok {
		rootIsObject = delimiter == '{'
		if err := walkJSONValue(decoder, delimiter); err != nil {
			return false, err
		}
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return false, io.ErrUnexpectedEOF
		}
		return false, err
	}
	return rootIsObject, nil
}

func walkJSONValue(decoder *json.Decoder, opening json.Delim) error {
	switch opening {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return ErrInvalidJSON
			}
			if _, exists := seen[key]; exists {
				return ErrInvalidJSON
			}
			seen[key] = struct{}{}
			valueToken, err := decoder.Token()
			if err != nil {
				return err
			}
			if delimiter, ok := valueToken.(json.Delim); ok {
				if err := walkJSONValue(decoder, delimiter); err != nil {
					return err
				}
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim('}') {
			return ErrInvalidJSON
		}
	case '[':
		for decoder.More() {
			valueToken, err := decoder.Token()
			if err != nil {
				return err
			}
			if delimiter, ok := valueToken.(json.Delim); ok {
				if err := walkJSONValue(decoder, delimiter); err != nil {
					return err
				}
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim(']') {
			return ErrInvalidJSON
		}
	default:
		return ErrInvalidJSON
	}
	return nil
}
