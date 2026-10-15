package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

const resultSchemaVersion = "1.0"

func validateResult(raw []byte, snapshot safeSnapshot) (Result, error) {
	if len(raw) == 0 || len(raw) > 24*1024 {
		return Result{}, errors.New("agent: structured result size is invalid")
	}
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return Result{}, errors.New("agent: provider returned ambiguous JSON")
	}
	var result Result
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&result); err != nil {
		return Result{}, errors.New("agent: provider returned invalid structured output")
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Result{}, errors.New("agent: provider returned trailing structured output")
	}
	if result.SchemaVersion != resultSchemaVersion || len(result.Summary) == 0 || len(result.Summary) > 1600 ||
		len(result.Claims) > 16 || len(result.Recommendations) > 12 || len(result.Caveats) > 16 ||
		hasSensitiveText(result.Summary) {
		return Result{}, errors.New("agent: structured output violates the response schema")
	}
	if len(result.SummaryRefs) == 0 || len(result.SummaryRefs) > 12 || !validateCitations(result.SummaryRefs, snapshot, textAssertionLevel(result.Summary)) {
		return Result{}, errors.New("agent: summary evidence references are invalid")
	}
	for _, claim := range result.Claims {
		if len(claim.Text) == 0 || len(claim.Text) > 1200 || len(claim.Citations) == 0 || len(claim.Citations) > 12 || hasSensitiveText(claim.Text) {
			return Result{}, errors.New("agent: claim is invalid or contains sensitive output")
		}
		if claim.AssertionLevel != "POTENTIAL" && claim.AssertionLevel != "OBSERVED" && claim.AssertionLevel != "CONFIRMED" {
			return Result{}, errors.New("agent: claim assertion level is invalid")
		}
		confirmed := confirmedWords.MatchString(claim.Text)
		if confirmed && claim.AssertionLevel != "CONFIRMED" {
			return Result{}, errors.New("agent: unsupported confirmed-impact wording")
		}
		if observedWords.MatchString(claim.Text) && claim.AssertionLevel == "POTENTIAL" {
			return Result{}, errors.New("agent: observed-impact wording requires an observed assertion level")
		}
		if !validateCitations(claim.Citations, snapshot, claim.AssertionLevel) {
			return Result{}, errors.New("agent: claim evidence references do not support its assertion")
		}
	}
	for _, recommendation := range result.Recommendations {
		if len(recommendation.Title) == 0 || len(recommendation.Title) > 300 || len(recommendation.Rationale) == 0 ||
			len(recommendation.Rationale) > 1000 || len(recommendation.Citations) == 0 || len(recommendation.Citations) > 12 ||
			hasSensitiveText(recommendation.Title) || hasSensitiveText(recommendation.Rationale) || !recommendation.HumanConfirmationRequired {
			return Result{}, errors.New("agent: recommendation is invalid or lacks human confirmation")
		}
		if recommendation.Priority != "P1" && recommendation.Priority != "P2" && recommendation.Priority != "P3" {
			return Result{}, errors.New("agent: recommendation priority is invalid")
		}
		if !validateCitations(recommendation.Citations, snapshot, strongestTextAssertion(recommendation.Title, recommendation.Rationale)) {
			return Result{}, errors.New("agent: recommendation evidence references are invalid")
		}
	}
	for _, caveat := range result.Caveats {
		if len(caveat.Text) == 0 || len(caveat.Text) > 600 || hasSensitiveText(caveat.Text) || len(caveat.Citations) == 0 || len(caveat.Citations) > 12 ||
			!validateCitations(caveat.Citations, snapshot, textAssertionLevel(caveat.Text)) {
			return Result{}, errors.New("agent: caveat is invalid or contains sensitive output")
		}
	}
	texts := resultTexts(result)
	for _, text := range texts {
		if safeConclusionWords.MatchString(text) {
			return Result{}, errors.New("agent: output attempted to claim a safe conclusion")
		}
		if (snapshot.Q5 == nil || !snapshot.Q5.Authoritative) && lowRiskWords.MatchString(text) {
			return Result{}, errors.New("agent: output attempted to infer a risk level without an authoritative RiskDecision")
		}
	}
	return result, nil
}

func textAssertionLevel(text string) string {
	if confirmedWords.MatchString(text) {
		return "CONFIRMED"
	}
	if observedWords.MatchString(text) {
		return "OBSERVED"
	}
	return "POTENTIAL"
}

func strongestTextAssertion(texts ...string) string {
	level := "POTENTIAL"
	for _, text := range texts {
		candidate := textAssertionLevel(text)
		if candidate == "CONFIRMED" || (candidate == "OBSERVED" && level != "CONFIRMED") {
			level = candidate
		}
	}
	return level
}

func validateCitations(citations []Citation, snapshot safeSnapshot, assertionLevel string) bool {
	confirmedFound := false
	observedFound := false
	for _, citation := range citations {
		if citation.ID == "" {
			return false
		}
		fact, ok := snapshot.citations[citation.ID]
		if !ok || fact.Kind != citation.Kind {
			return false
		}
		if fact.Level == "CONFIRMED" && fact.Authentic && (fact.Kind == "INCIDENT" || fact.Kind == "EVIDENCE") {
			confirmedFound = true
		}
		if (fact.Level == "OBSERVED" || fact.Level == "CONFIRMED") && fact.Authentic && (fact.Kind == "INCIDENT" || fact.Kind == "EVIDENCE") {
			observedFound = true
		}
	}
	switch assertionLevel {
	case "CONFIRMED":
		return confirmedFound
	case "OBSERVED":
		return observedFound || confirmedFound
	default:
		return true
	}
}

func resultTexts(result Result) []string {
	texts := []string{result.Summary}
	for _, claim := range result.Claims {
		texts = append(texts, claim.Text)
	}
	for _, recommendation := range result.Recommendations {
		texts = append(texts, recommendation.Title, recommendation.Rationale)
	}
	for _, caveat := range result.Caveats {
		texts = append(texts, caveat.Text)
	}
	return texts
}

func decodeResult(raw string, snapshot safeSnapshot) (Result, error) {
	result, err := validateResult([]byte(strings.TrimSpace(raw)), snapshot)
	if err != nil {
		return Result{}, err
	}
	return result, nil
}
