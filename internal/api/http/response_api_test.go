package http_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	httpapi "github.com/richu-dongsheng/kubeguard-fusion/internal/api/http"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/response"
)

type fakeResponseGateway struct {
	action       domain.ResponseAction
	previewErr   error
	transition   error
	lastOperator string
	lastOp       string
}

func (f *fakeResponseGateway) Preview(_ context.Context, a domain.ResponseAction, _ domain.RequestedBy, operator string) (domain.ResponseAction, error) {
	f.lastOperator, f.lastOp = operator, "preview"
	if f.previewErr != nil {
		return domain.ResponseAction{}, f.previewErr
	}
	f.action = a
	f.action.ActionState = domain.ResponseActionProposed
	return f.action, nil
}
func (f *fakeResponseGateway) Get(context.Context, string) (domain.ResponseAction, bool, error) {
	return f.action, f.action.ActionID != "", nil
}
func (f *fakeResponseGateway) Audit(context.Context, string) ([]response.AuditEntry, error) {
	return []response.AuditEntry{{ActionID: f.action.ActionID, Event: "PREVIEW"}}, nil
}
func (f *fakeResponseGateway) Authorize(_ context.Context, _ string, operator string) (domain.ResponseAction, error) {
	f.lastOperator, f.lastOp = operator, "approve"
	if f.transition != nil {
		return f.action, f.transition
	}
	f.action.ActionState = domain.ResponseActionAuthorized
	return f.action, nil
}
func (f *fakeResponseGateway) Reject(_ context.Context, _ string, operator, _ string) (domain.ResponseAction, error) {
	f.lastOperator, f.lastOp = operator, "reject"
	f.action.ActionState = domain.ResponseActionDenied
	return f.action, nil
}
func (f *fakeResponseGateway) Execute(_ context.Context, _ string, operator string) (domain.ResponseAction, error) {
	f.lastOperator, f.lastOp = operator, "execute"
	if f.transition != nil {
		return f.action, f.transition
	}
	f.action.ActionState = domain.ResponseActionVerified
	return f.action, nil
}
func (f *fakeResponseGateway) Verify(_ context.Context, _ string, operator string) (domain.ResponseAction, error) {
	f.lastOperator, f.lastOp = operator, "verify"
	return f.action, f.transition
}
func (f *fakeResponseGateway) Rollback(_ context.Context, _ string, operator string) (domain.ResponseAction, error) {
	f.lastOperator, f.lastOp = operator, "rollback"
	return f.action, f.transition
}

var _ httpapi.ResponseGateway = (*fakeResponseGateway)(nil)

func responseRequest(t *testing.T, handler http.Handler, method, path, token, body, remote string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = remote
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestOperatorAPIRequiresIndependentLoopbackToken(t *testing.T) {
	fake := &fakeResponseGateway{}
	h := httpapi.New(httpapi.Options{Response: fake, OperatorBearerToken: "operator-token-012345678901234567890", AgentBearerToken: "agent-token-012345678901234567890"}).Routes()
	body := `{"action_id":"act-1","action_type":"ADD_REVIEW_LABEL","workload_ref":{"cluster":"lab","namespace":"kgf","kind":"Deployment","name":"demo","uid":"uid-1"}}`
	if got := responseRequest(t, h, http.MethodPost, "/api/v1/response-actions/preview", "", body, "127.0.0.1:5000").Code; got != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d", got)
	}
	if got := responseRequest(t, h, http.MethodPost, "/api/v1/response-actions/preview", "agent-token-012345678901234567890", body, "127.0.0.1:5000").Code; got != http.StatusUnauthorized {
		t.Fatalf("Agent token status = %d", got)
	}
	if got := responseRequest(t, h, http.MethodPost, "/api/v1/response-actions/preview", "operator-token-012345678901234567890", body, "10.0.0.8:5000").Code; got != http.StatusForbidden {
		t.Fatalf("remote status = %d", got)
	}
	if got := responseRequest(t, h, http.MethodPost, "/api/v1/response-actions/preview", "operator-token-012345678901234567890", body, "127.0.0.1:5000").Code; got != http.StatusOK {
		t.Fatalf("operator preview status = %d", got)
	}
	if fake.lastOperator != "operator-api" || fake.lastOp != "preview" {
		t.Fatalf("operator identity leaked or not bound: %q %q", fake.lastOperator, fake.lastOp)
	}
}

func TestOperatorAPILifecycleRoutesAndRejectsUnknownFields(t *testing.T) {
	fake := &fakeResponseGateway{}
	h := httpapi.New(httpapi.Options{Response: fake, OperatorBearerToken: "operator-token-012345678901234567890"}).Routes()
	body := `{"action_id":"act-2","action_type":"ADD_REVIEW_LABEL","workload_ref":{"cluster":"lab","namespace":"kgf","kind":"Deployment","name":"demo","uid":"uid-2"},"patch":"forbidden"}`
	if got := responseRequest(t, h, http.MethodPost, "/api/v1/response-actions/preview", "operator-token-012345678901234567890", body, "[::1]:5000").Code; got != http.StatusBadRequest {
		t.Fatalf("raw patch field status = %d", got)
	}
	body = `{"action_id":"act-2","action_type":"ADD_REVIEW_LABEL","workload_ref":{"cluster":"lab","namespace":"kgf","kind":"Deployment","name":"demo","uid":"uid-2"}}`
	if got := responseRequest(t, h, http.MethodPost, "/api/v1/response-actions/preview", "operator-token-012345678901234567890", body, "[::1]:5000").Code; got != http.StatusOK {
		t.Fatalf("preview status = %d", got)
	}
	for _, op := range []string{"approve", "execute", "verify", "rollback"} {
		if got := responseRequest(t, h, http.MethodPost, "/api/v1/response-actions/act-2/"+op, "operator-token-012345678901234567890", "", "127.0.0.1:5000").Code; got != http.StatusOK {
			t.Fatalf("%s status = %d", op, got)
		}
	}
	if got := responseRequest(t, h, http.MethodGet, "/api/v1/response-actions/act-2/audit", "operator-token-012345678901234567890", "", "127.0.0.1:5000").Code; got != http.StatusOK {
		t.Fatalf("audit status = %d", got)
	}
}

func TestOperatorAPIR3DeniedWithoutLeakingDetails(t *testing.T) {
	fake := &fakeResponseGateway{previewErr: errors.New("unexpected raw internal error")}
	h := httpapi.New(httpapi.Options{Response: fake, OperatorBearerToken: "operator-token-012345678901234567890"}).Routes()
	body := `{"action_id":"act-r3","action_type":"DELETE_CLUSTER","workload_ref":{"cluster":"lab","namespace":"kgf","kind":"Deployment","name":"demo","uid":"uid"}}`
	rec := responseRequest(t, h, http.MethodPost, "/api/v1/response-actions/preview", "operator-token-012345678901234567890", body, "127.0.0.1:5000")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("R3/unknown action request status = %d", rec.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rec.Body.String(), "unexpected raw internal error") {
		t.Fatal("internal error leaked")
	}
}
