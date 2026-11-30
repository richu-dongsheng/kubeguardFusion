package analysis

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage"
)

var (
	ErrHistoryUnavailable    = errors.New("analysis: history repository is unavailable")
	ErrInvalidHistoryRequest = errors.New("analysis: invalid history request")
)

type HistoryItem struct {
	Run               domain.AnalysisRun
	SnapshotAvailable bool
}

type HistoryPage struct {
	Items      []HistoryItem
	TotalCount int
	Page       int
	PageSize   int
}

const MaxHistoryPageSize = 100

// ListHistory returns a bounded page of AnalysisRuns tied to the exact live
// Workload UID. It reads only persisted metadata and never contacts Kubernetes.
func (s *Service) ListHistory(ctx context.Context, ref domain.WorkloadRef, runIDPrefix string, page, pageSize int) (HistoryPage, error) {
	if s == nil || s.runs == nil {
		return HistoryPage{}, ErrHistoryUnavailable
	}
	if err := validateRef(ref); err != nil || ref.UID == "" || page < 1 || pageSize < 1 || pageSize > MaxHistoryPageSize || utf8.RuneCountInString(runIDPrefix) > 128 {
		return HistoryPage{}, ErrInvalidHistoryRequest
	}
	maxInt := int(^uint(0) >> 1)
	if page-1 > maxInt/pageSize {
		return HistoryPage{}, ErrInvalidHistoryRequest
	}
	repository, ok := s.runs.(storage.AnalysisRunHistoryRepository)
	if !ok {
		return HistoryPage{}, ErrHistoryUnavailable
	}
	stored, err := repository.ListHistory(ctx, ref, strings.TrimSpace(runIDPrefix), (page-1)*pageSize, pageSize)
	if err != nil {
		if errors.Is(err, storage.ErrInvalidArgument) {
			return HistoryPage{}, ErrInvalidHistoryRequest
		}
		return HistoryPage{}, fmt.Errorf("analysis: list AnalysisRun history: %w", err)
	}
	items := make([]HistoryItem, 0, len(stored.Items))
	for _, item := range stored.Items {
		items = append(items, HistoryItem{Run: item.Run, SnapshotAvailable: item.SnapshotAvailable})
	}
	return HistoryPage{Items: items, TotalCount: stored.TotalCount, Page: page, PageSize: pageSize}, nil
}

// ProfileForWorkloadRun reads a stored Profile only after verifying both the
// persisted AnalysisRun and its snapshot UID against the selected Workload.
func (s *Service) ProfileForWorkloadRun(ctx context.Context, ref domain.WorkloadRef, analysisRunID string) (ProfileSkeleton, error) {
	if s == nil || ref.UID == "" || validateRef(ref) != nil || strings.TrimSpace(analysisRunID) == "" {
		return ProfileSkeleton{}, ErrInvalidHistoryRequest
	}
	run, err := s.Get(ctx, analysisRunID)
	if err != nil {
		return ProfileSkeleton{}, err
	}
	if run.WorkloadRef.LogicalKey() != ref.LogicalKey() || !runIdentityHasUID(run, ref.UID) {
		return ProfileSkeleton{}, ErrRunNotFound
	}
	profile, err := s.ProfileByRun(ctx, analysisRunID)
	if err != nil {
		return ProfileSkeleton{}, err
	}
	if profile.AnalysisRunID != analysisRunID || profile.Profile.WorkloadRef.LogicalKey() != ref.LogicalKey() || !profileIdentityHasUID(profile, ref.UID) {
		return ProfileSkeleton{}, ErrRunNotFound
	}
	return profile, nil
}

func runIdentityHasUID(run domain.AnalysisRun, uid string) bool {
	workloadUID := run.WorkloadRef.UID
	if run.InputBasis != nil && run.InputBasis.WorkloadUID != "" {
		if workloadUID != "" && workloadUID != run.InputBasis.WorkloadUID {
			return false
		}
		workloadUID = run.InputBasis.WorkloadUID
	}
	return workloadUID != "" && workloadUID == uid
}

func profileIdentityHasUID(profile ProfileSkeleton, uid string) bool {
	workloadUID := profile.Profile.WorkloadRef.UID
	if profile.AnalysisBasis != nil && profile.AnalysisBasis.WorkloadUID != "" {
		if workloadUID != "" && workloadUID != profile.AnalysisBasis.WorkloadUID {
			return false
		}
		workloadUID = profile.AnalysisBasis.WorkloadUID
	}
	return workloadUID != "" && workloadUID == uid
}
