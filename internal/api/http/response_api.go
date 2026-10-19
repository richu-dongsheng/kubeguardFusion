package http

import (
	"context"
	"crypto/subtle"
	"errors"
	"net"
	"net/http"
	"strings"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/response"
)

// ResponseGateway is the only application port exposed to the Operator HTTP
// layer. It contains no arbitrary Kubernetes patch or command operation.
type ResponseGateway interface {
	Preview(context.Context, domain.ResponseAction, domain.RequestedBy, string) (domain.ResponseAction, error)
	Get(context.Context, string) (domain.ResponseAction, bool, error)
	Audit(context.Context, string) ([]response.AuditEntry, error)
	Authorize(context.Context, string, string) (domain.ResponseAction, error)
	Reject(context.Context, string, string, string) (domain.ResponseAction, error)
	Execute(context.Context, string, string) (domain.ResponseAction, error)
	Verify(context.Context, string, string) (domain.ResponseAction, error)
	Rollback(context.Context, string, string) (domain.ResponseAction, error)
}

const operatorIdentity = "operator-api"

type responsePreviewRequest struct {
	ActionID   string             `json:"action_id"`
	ActionType domain.ActionType  `json:"action_type"`
	Workload   domain.WorkloadRef `json:"workload_ref"`
	SourceRefs []domain.ObjectRef `json:"source_refs,omitempty"`
	Scope      string             `json:"scope,omitempty"`
}

type responseRejectRequest struct {
	Reason string `json:"reason"`
}

type responseAuditResponse struct {
	ActionID string                `json:"action_id"`
	Entries  []response.AuditEntry `json:"entries"`
}

func (h *Handlers) handleResponseActions(w http.ResponseWriter, r *http.Request) {
	if h.response == nil || strings.TrimSpace(h.operatorBearerToken) == "" {
		writeError(w, http.StatusServiceUnavailable, "operator response API is unavailable")
		return
	}
	if !isLoopbackRequest(r) {
		writeError(w, http.StatusForbidden, "operator API is restricted to localhost")
		return
	}
	if !h.authenticateOperator(r) {
		writeError(w, http.StatusUnauthorized, "operator bearer token is invalid")
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/response-actions")
	path = strings.TrimPrefix(path, "/")
	if path == "" {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h.handleResponsePreview(w, r)
		return
	}
	segments := splitPath(path)
	if len(segments) == 1 {
		if segments[0] == "preview" {
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			h.handleResponsePreview(w, r)
			return
		}
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h.handleResponseGet(w, r, segments[0])
		return
	}
	if len(segments) != 2 {
		writeError(w, http.StatusNotFound, "unknown response action path")
		return
	}
	id, operation := segments[0], segments[1]
	switch operation {
	case "audit":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h.handleResponseAudit(w, r, id)
	case "approve", "authorize":
		h.handleResponseTransition(w, r, id, "approve")
	case "reject":
		h.handleResponseReject(w, r, id)
	case "execute", "verify", "rollback":
		h.handleResponseTransition(w, r, id, operation)
	default:
		writeError(w, http.StatusNotFound, "unknown response action operation")
	}
}

func (h *Handlers) handleResponsePreview(w http.ResponseWriter, r *http.Request) {
	var req responsePreviewRequest
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	if err := decodeJSON(r, &req); err != nil || !validResponsePreview(req) {
		writeError(w, http.StatusBadRequest, "invalid response action preview")
		return
	}
	if req.Scope == "" {
		req.Scope = req.Workload.LogicalKey()
	}
	action := domain.ResponseAction{
		SchemaVersion: domain.SchemaVersion,
		ActionID:      strings.TrimSpace(req.ActionID),
		ActionType:    req.ActionType,
		TargetRef: domain.Subject{
			Kind:     domain.SubjectKindWorkload,
			Workload: &req.Workload,
		},
		SourceRefs: req.SourceRefs,
		Scope:      req.Scope,
	}
	action, err := h.response.Preview(r.Context(), action, domain.RequestedByUser, operatorIdentity)
	if err != nil {
		writeResponseError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, action)
}

func validResponsePreview(req responsePreviewRequest) bool {
	if strings.TrimSpace(req.ActionID) == "" || len(req.ActionID) > 128 || !req.ActionType.IsValid() {
		return false
	}
	if req.Workload.Cluster == "" || req.Workload.Namespace == "" || req.Workload.Kind != "Deployment" || req.Workload.Name == "" || req.Workload.UID == "" {
		return false
	}
	if len(req.Scope) > 512 || (req.Scope != "" && req.Scope != req.Workload.LogicalKey()) || len(req.SourceRefs) > 32 {
		return false
	}
	for _, ref := range req.SourceRefs {
		if !ref.Type.IsValid() || strings.TrimSpace(ref.ID) == "" || len(ref.ID) > 256 {
			return false
		}
	}
	return true
}

func (h *Handlers) handleResponseGet(w http.ResponseWriter, r *http.Request, id string) {
	action, ok, err := h.response.Get(r.Context(), id)
	if err != nil {
		writeResponseError(w, err)
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "response action not found")
		return
	}
	writeJSON(w, http.StatusOK, action)
}

func (h *Handlers) handleResponseAudit(w http.ResponseWriter, r *http.Request, id string) {
	if _, ok, err := h.response.Get(r.Context(), id); err != nil {
		writeResponseError(w, err)
		return
	} else if !ok {
		writeError(w, http.StatusNotFound, "response action not found")
		return
	}
	entries, err := h.response.Audit(r.Context(), id)
	if err != nil {
		writeResponseError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, responseAuditResponse{ActionID: id, Entries: entries})
}

func (h *Handlers) handleResponseTransition(w http.ResponseWriter, r *http.Request, id, operation string) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var (
		action domain.ResponseAction
		err    error
	)
	switch operation {
	case "approve":
		action, err = h.response.Authorize(r.Context(), id, operatorIdentity)
	case "execute":
		action, err = h.response.Execute(r.Context(), id, operatorIdentity)
	case "verify":
		action, err = h.response.Verify(r.Context(), id, operatorIdentity)
	case "rollback":
		action, err = h.response.Rollback(r.Context(), id, operatorIdentity)
	}
	if err != nil {
		writeResponseError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, action)
}

func (h *Handlers) handleResponseReject(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req responseRejectRequest
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	if err := decodeJSON(r, &req); err != nil || len(req.Reason) > 512 {
		writeError(w, http.StatusBadRequest, "invalid response action rejection")
		return
	}
	action, err := h.response.Reject(r.Context(), id, operatorIdentity, strings.TrimSpace(req.Reason))
	if err != nil {
		writeResponseError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, action)
}

func (h *Handlers) authenticateOperator(r *http.Request) bool {
	provided := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	if !strings.HasPrefix(provided, prefix) {
		return false
	}
	token := strings.TrimSpace(strings.TrimPrefix(provided, prefix))
	if token == "" || h.agentBearerToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(h.agentBearerToken)) == 1 {
		return false
	}
	return len(token) == len(h.operatorBearerToken) && subtle.ConstantTimeCompare([]byte(token), []byte(h.operatorBearerToken)) == 1
}

func isLoopbackRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func writeResponseError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, response.ErrInvalidRequest):
		writeError(w, http.StatusBadRequest, "invalid response action request")
	case errors.Is(err, response.ErrOperatorRequired):
		writeError(w, http.StatusUnauthorized, "operator authentication is required")
	case errors.Is(err, response.ErrNotFound):
		writeError(w, http.StatusNotFound, "response action not found")
	case errors.Is(err, response.ErrDenied):
		writeError(w, http.StatusForbidden, "response action denied")
	case errors.Is(err, response.ErrExpired), errors.Is(err, response.ErrConflict):
		writeError(w, http.StatusConflict, "response action state conflict")
	case errors.Is(err, response.ErrUnavailable):
		writeError(w, http.StatusServiceUnavailable, "operator response API is unavailable")
	default:
		writeError(w, http.StatusUnprocessableEntity, "response action operation failed")
	}
}
