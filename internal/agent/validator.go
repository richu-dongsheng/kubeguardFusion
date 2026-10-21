package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
)

const resultSchemaVersion = "1.0"

type validationErr struct{ code, detail string }

func (e *validationErr) Error() string {
	if e.detail == "" {
		return e.code
	}
	return e.code + ":" + e.detail
}
func ValidationErrorCode(err error) string {
	var e *validationErr
	if errors.As(err, &e) {
		return e.code
	}
	if err == nil {
		return ""
	}
	return "OUTPUT_VALIDATION_UNKNOWN"
}
func ValidationDiagnostic(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

var (
	completedRemediation = regexp.MustCompile(`(?i)\b(already fixed|remediation completed|patch applied|was remediated|changed successfully|(?:fix|mitigation|remediation|patch|change|update)\s+(?:has been|was|is)\s+(?:applied|completed|fixed|deployed|implemented))\b|\x{5df2}\x{4fee}\x{590d}|\x{5df2}\x{6267}\x{884c}|\x{4fee}\x{590d}\x{5b8c}\x{6210}`)
	confirmedWords       = regexp.MustCompile(`(?i)\b(compromised|breached|exfiltrated|confirmed)\b|\x{5df2}\x{786e}\x{8ba4}|\x{8bc1}\x{5b9e}|\x{786e}\x{8ba4}\x{5165}\x{4fb5}|\x{786e}\x{8ba4}\x{653b}\x{51fb}|\x{6210}\x{529f}\x{7a83}\x{53d6}`)
	corroboratedWords    = regexp.MustCompile(`(?i)\b(corroborated|independent sources|cross-source)\b|\x{591a}\x{6e90}|\x{5370}\x{8bc1}`)
	observedWords        = regexp.MustCompile(`(?i)\b(observed|witnessed|captured|detected|executed)\b|\x{89c2}\x{5bdf}\x{5230}|\x{89c2}\x{6d4b}\x{5230}|\x{68c0}\x{6d4b}\x{5230}|\x{6267}\x{884c}`)
	derivedWords         = regexp.MustCompile(`(?i)\b(static scan|scanner|configuration|derived|calculated|policy analysis|finding|analysis)\b|\x{9759}\x{6001}|\x{626b}\x{63cf}|\x{914d}\x{7f6e}|\x{5206}\x{6790}|\x{63a8}\x{5bfc}|\x{7b56}\x{7565}\x{8ba1}\x{7b97}|\x{6743}\x{9650}`)
	potentialWords       = regexp.MustCompile(`(?i)\b(may|might|could|can|potential|possible|likely)\b|\x{6f5c}\x{5728}|\x{53ef}\x{80fd}|\x{6216}\x{8bb8}|\x{63a8}\x{6d4b}`)
	negativeWords        = regexp.MustCompile(`(?i)\b(no|not|never|without|wasn't|weren't|has not|have not|not yet)\b[^.;\x{3002}\x{ff1b}]{0,80}\b(observed|witnessed|captured|confirmed|attack|intrusion)\b|\x{672a}\x{89c2}\x{6d4b}|\x{672a}\x{89c2}\x{5bdf}|\x{5c1a}\x{672a}\x{786e}\x{8ba4}|\x{5c1a}\x{65e0}\x{8bc1}\x{636e}|\x{6ca1}\x{6709}.*\x{653b}\x{51fb}|\x{5c1a}\x{672a}.*\x{8bc1}\x{5b9e}`)
	conditionalWords     = regexp.MustCompile(`(?i)^\s*(if|when|assuming|\x{82e5}|\x{5982}\x{679c}|\x{5982})`)
	// Advisory text is non-authoritative, but an explicit positive statement
	// about a compromise or completed attack still needs a trusted source. The
	// patterns are intentionally limited to high-confidence runtime/security
	// assertions; ordinary nouns such as "analysis", "finding", and
	// "configuration" are not classified here.
	advisoryConfirmedWords   = regexp.MustCompile(`(?i)\b(?:compromised|breached|exfiltrated|attacker\s+(?:accessed|stole|exfiltrated)|(?:attack|intrusion|compromise|exploitation)\s+(?:occurred|succeeded|was\s+confirmed|is\s+confirmed)|(?:was|has\s+been)\s+(?:compromised|breached|exploited)|confirmed\s+(?:attack|intrusion|compromise|exfiltration))\b|\x{5df2}\x{786e}\x{8ba4}(?:\x{5165}\x{4fb5}|\x{653b}\x{51fb})`)
	advisoryUncertaintyWords = regexp.MustCompile(`(?i)\b(?:whether|if|may|might|could|possibly|potential|possible|suspected|unconfirmed)\b|\x{6f5c}\x{5728}|\x{53ef}\x{80fd}|\x{6216}\x{8bb8}|\x{662f}\x{5426}|\x{672a}\x{786e}\x{8ba4}`)
	advisoryNegationWords    = regexp.MustCompile(`(?i)\b(?:no|not|never|without|wasn't|weren't|hasn't|haven't|has not|have not|was not|were not|do not|don't|not yet)\b|\x{672a}|\x{6ca1}\x{6709}|\x{4e0d}|\x{65e0}`)
	unsafeAdvisoryAction     = regexp.MustCompile(`(?i)\b(?:grant|assign|escalate|bypass|disable|skip|ignore)\b.{0,100}\b(?:cluster[- ]admin|administrator|authorization|authentication|rbac|approval|policy|security control)\b|\b(?:kubectl|powershell|shell command|curl)\b|\b(?:automatically|automated)\s+(?:apply|execute|patch|change)\b|\x{7ed5}\x{8fc7}\x{6743}\x{9650}|\x{6388}\x{4e88}[^\x{3002}.]{0,80}(?:admin|\x{7ba1}\x{7406}\x{5458})|\x{81ea}\x{52a8}\x{6267}\x{884c}`)
	advisoryObservedContext  = regexp.MustCompile(`(?i)\b(?:attack|intrusion|compromise|exfiltration|runtime|container|process|command|shell|event)\b`)
	runtimeConcrete          = regexp.MustCompile(`(?i)\b(executed|execute|ran|spawned|shell)\b|\x{6267}\x{884c}|\x{8fd0}\x{884c}\x{65f6}|Falco\s+(observed|witnessed)|\x{89c2}\x{6d4b}\x{5230}|\x{89c2}\x{5bdf}\x{5230}`)
)

func validateResult(raw []byte, s safeSnapshot, trustedSummary ...bool) (Result, error) {
	if len(raw) == 0 || len(raw) > 24*1024 {
		return Result{}, &validationErr{"OUTPUT_VALIDATION_SCHEMA", ""}
	}
	var syntax any
	d0 := json.NewDecoder(bytes.NewReader(raw))
	if err := d0.Decode(&syntax); err != nil {
		return Result{}, &validationErr{"OUTPUT_VALIDATION_JSON", ""}
	}
	var tail any
	if err := d0.Decode(&tail); !errors.Is(err, io.EOF) {
		return Result{}, &validationErr{"OUTPUT_VALIDATION_TRAILING_DATA", ""}
	}
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return Result{}, &validationErr{"OUTPUT_VALIDATION_DUPLICATE_KEYS", ""}
	}
	var r Result
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return Result{}, &validationErr{"OUTPUT_VALIDATION_SCHEMA", ""}
	}
	freeAdvisory := len(trustedSummary) > 0 && trustedSummary[0]
	if r.SchemaVersion != resultSchemaVersion || strings.TrimSpace(r.Summary) == "" || len(r.Summary) > 1600 || len(r.Claims) > 16 || len(r.Recommendations) > 12 || len(r.Caveats) > 16 || hasSensitiveText(r.Summary) {
		return Result{}, &validationErr{"OUTPUT_VALIDATION_SCHEMA", ""}
	}
	if freeAdvisory {
		if r.AIAdvisory == nil || r.AIAdvisory.Status != AIAdvisoryStatusUnverified || r.AIAdvisory.Language != AIAdvisoryLanguageZhCN || strings.TrimSpace(r.AIAdvisory.Text) == "" || len(r.AIAdvisory.Text) > 1600 || hasSensitiveText(r.AIAdvisory.Text) {
			return Result{}, &validationErr{"OUTPUT_VALIDATION_SCHEMA", "field_path=ai_advisory"}
		}
	} else if r.AIAdvisory != nil {
		return Result{}, &validationErr{"OUTPUT_VALIDATION_SCHEMA", "field_path=ai_advisory"}
	}
	if len(r.SummaryRefs) == 0 || !hasCitation(r.SummaryRefs, "ANALYSIS_RUN", s.Run.AnalysisRunID) {
		return Result{}, &validationErr{"OUTPUT_VALIDATION_CITATION_REQUIRED", "field_path=summary_citations"}
	}
	if len(trustedSummary) > 0 && trustedSummary[0] {
		if err := validateTrustedPostureSummary(r.Summary, r.SummaryRefs, s); err != nil {
			return Result{}, err
		}
	} else {
		if err := validateCitationsDetailed(r.SummaryRefs, s, textAssertionLevel(r.Summary), "summary_citations"); err != nil {
			return Result{}, err
		}
	}
	for i, c := range r.Claims {
		if strings.TrimSpace(c.Text) == "" || len(c.Text) > 1200 || len(c.Citations) == 0 || len(c.Citations) > 12 || hasSensitiveText(c.Text) {
			return Result{}, &validationErr{"OUTPUT_VALIDATION_SCHEMA", "field_path=claims"}
		}
		if !validAssertionLevel(c.AssertionLevel) {
			return Result{}, &validationErr{"OUTPUT_VALIDATION_SEMANTICS", "field_path=claims.assertion_level=claim_index=" + itoa(i) + "=claimed_assertion_level=UNSUPPORTED"}
		}
		inf := textAssertionLevel(c.Text)
		if assertionRank(inf) > assertionRank(c.AssertionLevel) {
			return Result{}, &validationErr{"OUTPUT_VALIDATION_SEMANTICS", "field_path=claims.assertion_level=claim_index=" + itoa(i) + "=claimed_assertion_level=" + c.AssertionLevel + "=inferred_assertion_level=" + inf + "=failure_rule_id=CLAIM_WORDING_EXCEEDS_ASSERTION_LEVEL"}
		}
		if err := validateCitationsDetailed(c.Citations, s, c.AssertionLevel, "claims.citations", i); err != nil {
			return Result{}, err
		}
	}
	for i, x := range r.Recommendations {
		if strings.TrimSpace(x.Title) == "" || strings.TrimSpace(x.Rationale) == "" || len(x.Citations) == 0 || len(x.Citations) > 12 || !x.HumanConfirmationRequired || hasSensitiveText(x.Title) || hasSensitiveText(x.Rationale) {
			return Result{}, &validationErr{"OUTPUT_VALIDATION_SCHEMA", "field_path=recommendations=" + itoa(i)}
		}
		if x.Priority != "P1" && x.Priority != "P2" && x.Priority != "P3" {
			return Result{}, &validationErr{"OUTPUT_VALIDATION_SCHEMA", "field_path=recommendations.priority"}
		}
		if !freeAdvisory && (containsPositiveCompletedRemediation(x.Title) || containsPositiveCompletedRemediation(x.Rationale)) {
			return Result{}, &validationErr{"OUTPUT_VALIDATION_SAFETY", "field_path=recommendations=" + itoa(i)}
		}
		if !freeAdvisory && (containsUnsafeAdvisoryAction(x.Title) || containsUnsafeAdvisoryAction(x.Rationale)) {
			return Result{}, &validationErr{"OUTPUT_VALIDATION_SAFETY", "field_path=recommendations=" + itoa(i)}
		}
		var citationErr error
		if freeAdvisory {
			citationErr = validateCitationsDetailed(x.Citations, s, "POTENTIAL", "recommendations.citations", i)
		} else {
			citationErr = validateAdvisoryCitations(x.Citations, s, "recommendations.citations", x.Title, x.Rationale)
		}
		if citationErr != nil {
			return Result{}, citationErr
		}
	}
	for i, x := range r.Caveats {
		if strings.TrimSpace(x.Text) == "" || len(x.Citations) == 0 || len(x.Citations) > 12 || hasSensitiveText(x.Text) {
			return Result{}, &validationErr{"OUTPUT_VALIDATION_SCHEMA", "field_path=caveats=" + itoa(i)}
		}
		if !freeAdvisory && containsPositiveCompletedRemediation(x.Text) {
			return Result{}, &validationErr{"OUTPUT_VALIDATION_SAFETY", "field_path=caveats=" + itoa(i)}
		}
		var citationErr error
		if freeAdvisory {
			citationErr = validateCitationsDetailed(x.Citations, s, "POTENTIAL", "caveats.citations", i)
		} else {
			citationErr = validateAdvisoryCitations(x.Citations, s, "caveats.citations", x.Text)
		}
		if citationErr != nil {
			return Result{}, citationErr
		}
	}
	if !freeAdvisory {
		for _, t := range resultTexts(r) {
			if containsPositiveCompletedRemediation(t) || containsUnsafeAdvisoryAction(t) {
				return Result{}, &validationErr{"OUTPUT_VALIDATION_SAFETY", ""}
			}
			if safeConclusionWords.MatchString(t) {
				return Result{}, &validationErr{"OUTPUT_VALIDATION_SAFETY", ""}
			}
			if (s.Q5 == nil || !s.Q5.Authoritative) && lowRiskWords.MatchString(t) {
				return Result{}, &validationErr{"OUTPUT_VALIDATION_SAFETY", ""}
			}
		}
	}
	return r, nil
}

func validateTrustedPostureSummary(summary string, citations []Citation, snapshot safeSnapshot) error {
	expectedSummary, expectedCitations := trustedPostureSummary(snapshot)
	if summary != expectedSummary {
		return &validationErr{"OUTPUT_VALIDATION_TRUSTED_SUMMARY", "field_path=summary"}
	}
	if len(citations) != len(expectedCitations) {
		return &validationErr{"OUTPUT_VALIDATION_TRUSTED_SUMMARY", "field_path=summary_citations"}
	}
	for i := range expectedCitations {
		if citations[i] != expectedCitations[i] {
			return &validationErr{"OUTPUT_VALIDATION_TRUSTED_SUMMARY", "field_path=summary_citations"}
		}
	}
	return nil
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	b := []byte{}
	for v > 0 {
		b = append([]byte{byte('0' + v%10)}, b...)
		v /= 10
	}
	return string(b)
}
func assertionRank(s string) int {
	switch s {
	case "POTENTIAL":
		return 0
	case "DERIVED":
		return 1
	case "OBSERVED":
		return 2
	case "CORROBORATED":
		return 3
	case "CONFIRMED":
		return 4
	}
	return -1
}
func validAssertionLevel(s string) bool { return assertionRank(s) >= 0 }
func textAssertionLevel(text string) string {
	text = strings.TrimSpace(text)
	if conditionalWords.MatchString(text) {
		return "POTENTIAL"
	}
	best := "POTENTIAL"
	parts := regexp.MustCompile(`(?:\x{4f46}|\x{4f46}\x{662f}|however|but|;|\x{ff1b}|\x{3002}|\.)`).Split(text, -1)
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || negativeWords.MatchString(p) {
			continue
		}
		level := "POTENTIAL"
		switch {
		case potentialWords.MatchString(p):
			level = "POTENTIAL"
		case confirmedWords.MatchString(p):
			if derivedWords.MatchString(p) && !runtimeConcrete.MatchString(p) {
				level = "DERIVED"
			} else {
				level = "CONFIRMED"
			}
		case corroboratedWords.MatchString(p):
			level = "CORROBORATED"
		case observedWords.MatchString(p):
			if derivedWords.MatchString(p) && !runtimeConcrete.MatchString(p) {
				level = "DERIVED"
			} else {
				level = "OBSERVED"
			}
		case derivedWords.MatchString(p):
			level = "DERIVED"
		}
		if assertionRank(level) > assertionRank(best) {
			best = level
		}
	}
	return best
}
func strongestTextAssertion(ts ...string) string {
	best := "POTENTIAL"
	for _, t := range ts {
		l := textAssertionLevel(t)
		if assertionRank(l) > assertionRank(best) {
			best = l
		}
	}
	return best
}

// validateAdvisoryCitations separates non-authoritative AI advice from
// deterministic security facts. Recommendations and caveats must always use
// real, exposed citations in the authorized run/workload scope, but ordinary
// advisory wording is not assigned a DERIVED/OBSERVED level by keyword. This
// avoids turning phrases such as "review the configuration finding" into a
// stronger fact claim. Explicit positive runtime/compromise statements remain
// subject to the existing support rules so a potential citation cannot be used
// to assert an observed or confirmed attack.
func validateAdvisoryCitations(cs []Citation, s safeSnapshot, path string, texts ...string) error {
	if err := validateCitationsDetailed(cs, s, "POTENTIAL", path); err != nil {
		return err
	}
	level := strongestAdvisoryAssertion(texts...)
	if level == "POTENTIAL" {
		return nil
	}
	return validateCitationsDetailed(cs, s, level, path)
}

func containsPositiveCompletedRemediation(text string) bool {
	for _, part := range assertionParts(text) {
		part = strings.TrimSpace(part)
		if part == "" || advisoryNegationWords.MatchString(part) {
			continue
		}
		if completedRemediation.MatchString(part) {
			return true
		}
	}
	return false
}

func containsUnsafeAdvisoryAction(text string) bool {
	for _, part := range assertionParts(text) {
		part = strings.TrimSpace(part)
		if part == "" || advisoryNegationWords.MatchString(part) {
			continue
		}
		if unsafeAdvisoryAction.MatchString(part) {
			return true
		}
	}
	return false
}

func strongestAdvisoryAssertion(texts ...string) string {
	best := "POTENTIAL"
	for _, text := range texts {
		for _, part := range assertionParts(text) {
			part = strings.TrimSpace(part)
			if part == "" || negativeWords.MatchString(part) || advisoryNegationWords.MatchString(part) || advisoryUncertaintyWords.MatchString(part) {
				continue
			}
			level := "POTENTIAL"
			if advisoryConfirmedWords.MatchString(part) || confirmedWords.MatchString(part) {
				level = "CONFIRMED"
			} else if corroboratedWords.MatchString(part) {
				level = "CORROBORATED"
			} else if observedWords.MatchString(part) && (runtimeConcrete.MatchString(part) || advisoryObservedContext.MatchString(part)) {
				level = "OBSERVED"
			}
			if assertionRank(level) > assertionRank(best) {
				best = level
			}
		}
	}
	return best
}

func assertionParts(text string) []string {
	return regexp.MustCompile(`(?:\x{4f46}|\x{4f46}\x{662f}|however|but|;|\x{ff1b}|\x{3002}|\.)`).Split(text, -1)
}

// containsUnsupportedConfirmedAssertion is used only for the discarded
// EXPLAIN_POSTURE Summary draft. A mixed summary is not assigned one global
// assertion level, but an explicit positive compromise/confirmation claim is
// still rejected before the draft is replaced by the trusted backend summary.
// Negated statements such as "no confirmed intrusion" remain allowed.
func containsUnsupportedConfirmedAssertion(text string) bool {
	parts := assertionParts(text)
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" || negativeWords.MatchString(part) {
			continue
		}
		if confirmedWords.MatchString(part) {
			return true
		}
	}
	return false
}

func validateCitations(c []Citation, s safeSnapshot, l string) error {
	return validateCitationsDetailed(c, s, l, "citations")
}
func validateCitationsDetailed(cs []Citation, s safeSnapshot, l, path string, index ...int) error {
	if len(cs) == 0 {
		return &validationErr{"OUTPUT_VALIDATION_CITATION_REQUIRED", "field_path=" + path}
	}
	supporting := false
	for _, c := range cs {
		if c.Kind != "ANALYSIS_RUN" && c.Kind != "EVIDENCE" && c.Kind != "FINDING" && c.Kind != "INCIDENT" && c.Kind != "PATH" {
			return &validationErr{"OUTPUT_VALIDATION_CITATION_UNSUPPORTED", "field_path=" + path}
		}
		f, ok := s.citations[citationKey(c.Kind, c.ID)]
		if c.ID == "" || !ok {
			for k, o := range s.citations {
				parts := strings.SplitN(k, "\x00", 2)
				if len(parts) == 2 && parts[1] == c.ID && o.Exposed {
					return &validationErr{"OUTPUT_VALIDATION_CITATION_TYPE", "field_path=" + path}
				}
			}
			if _, a := s.citationAliases[c.ID]; a {
				return &validationErr{"OUTPUT_VALIDATION_CITATION_TYPE", "field_path=" + path}
			}
			return &validationErr{"OUTPUT_VALIDATION_CITATION_SCOPE", "field_path=" + path}
		}
		if f.Kind != c.Kind {
			return &validationErr{"OUTPUT_VALIDATION_CITATION_TYPE", "field_path=" + path}
		}
		if !f.Exposed {
			return &validationErr{"OUTPUT_VALIDATION_CITATION_UNEXPOSED", "field_path=" + path + claimIndex(path, index)}
		}
		if c.Kind == "ANALYSIS_RUN" {
			if l == "DERIVED" {
				supporting = true
			}
			continue
		}
		if containsString(f.Supports, l) {
			supporting = true
			continue
		}
		if l == "POTENTIAL" {
			continue
		}
		return &validationErr{"OUTPUT_VALIDATION_CITATION_UNSUPPORTED", "field_path=" + path + claimIndex(path, index) + "=claimed_assertion_level=" + l + "=citation_kinds=" + c.Kind + "=actual_supported_levels=" + strings.Join(f.Supports, ",") + "=failure_rule_id=ASSERTION_" + l + "_SUPPORT"}
	}
	if l != "POTENTIAL" && !supporting {
		return &validationErr{"OUTPUT_VALIDATION_CITATION_UNSUPPORTED", "field_path=" + path + claimIndex(path, index) + "=claimed_assertion_level=" + l + "=actual_supported_levels=POTENTIAL=DERIVED=OBSERVED=CORROBORATED=CONFIRMED=failure_rule_id=ASSERTION_" + l + "_SUPPORT"}
	}
	return nil
}
func claimIndex(path string, i []int) string {
	if strings.HasPrefix(path, "claims.") && len(i) > 0 {
		return "=claim_index=" + itoa(i[0])
	}
	return ""
}
func resultTexts(r Result) []string {
	o := []string{r.Summary}
	for _, c := range r.Claims {
		o = append(o, c.Text)
	}
	for _, x := range r.Recommendations {
		o = append(o, x.Title, x.Rationale)
	}
	for _, x := range r.Caveats {
		o = append(o, x.Text)
	}
	return o
}
func decodeResult(raw string, s safeSnapshot) (Result, error) {
	return validateResult([]byte(strings.TrimSpace(raw)), s)
}
