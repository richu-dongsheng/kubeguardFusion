// Command runtime-events imports bounded Falco/Tetragon JSONL exports and
// queries the resulting Q4 event records. It never exposes a network receiver.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	k8sadapter "github.com/richu-dongsheng/kubeguard-fusion/internal/adapters/kubernetes"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/config"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/domain"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/cluster"
	rawEvidence "github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/evidence"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/foundation/workload"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/clock"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/platform/idgen"
	q4runtime "github.com/richu-dongsheng/kubeguard-fusion/internal/q4/runtime"
	"github.com/richu-dongsheng/kubeguard-fusion/internal/storage/sqlite"
)

const defaultConfigPath = "configs/app.example.yaml"

func main() {
	if err := run(os.Args[1:]); err != nil {
		// Error strings are intentionally classified; never echo paths, event
		// content, Kubernetes client errors, or credentials to the terminal.
		fmt.Fprintf(os.Stderr, "runtime-events: operation failed: %s\n", safeDiagnostic(err))
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("missing operation")
	}
	switch args[0] {
	case "import":
		return runImport(args[1:])
	case "list":
		return runList(args[1:])
	case "reattribute":
		return runReattribute(args[1:])
	case "attempts":
		return runAttributionAttempts(args[1:])
	default:
		return errors.New("unsupported operation")
	}
}

func runReattribute(args []string) error {
	flags := flag.NewFlagSet("runtime-events reattribute", flag.ContinueOnError)
	configPath := flags.String("config", defaultConfigPath, "Fusion config path")
	sourceName := flags.String("source", "", "falco or tetragon")
	eventKey := flags.String("event-key", "", "event key printed by runtime-events list")
	if err := flags.Parse(args); err != nil {
		return err
	}
	source, err := normalizeSource(*sourceName)
	if err != nil {
		return err
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	store, _, err := openDependencies(ctx, cfg)
	if err != nil {
		return err
	}
	defer store.Close()
	reader, resolver, err := openReadPlaneRequired(cfg)
	if err != nil {
		return err
	}
	service, err := q4runtime.NewAttributionService(store.RuntimeEvents(), q4runtime.KubernetesAttributor{Reader: reader, Owners: resolver}, clock.System{})
	if err != nil {
		return errors.New("attribution service unavailable")
	}
	event, err := service.Reattribute(ctx, source, *eventKey)
	if err != nil {
		return err
	}
	workload := "UNRESOLVED"
	if event.WorkloadRef != nil {
		workload = event.WorkloadRef.LogicalKey() + " uid=" + event.WorkloadRef.UID
	}
	fmt.Printf("source=%s event=%s assignment=%s workload=%q resolution=%s diagnostics=%s evidence=%s\n",
		event.Source, event.EventKey, event.Assignment, workload, event.Resolution,
		strings.Join(event.DiagnosticCodes, ","), evidenceID(event.Evidence))
	return nil
}

func runAttributionAttempts(args []string) error {
	flags := flag.NewFlagSet("runtime-events attempts", flag.ContinueOnError)
	configPath := flags.String("config", defaultConfigPath, "Fusion config path")
	sourceName := flags.String("source", "", "falco or tetragon")
	eventKey := flags.String("event-key", "", "event key printed by runtime-events list")
	if err := flags.Parse(args); err != nil {
		return err
	}
	source, err := normalizeSource(*sourceName)
	if err != nil {
		return err
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	store, _, err := openDependencies(ctx, cfg)
	if err != nil {
		return err
	}
	defer store.Close()
	attempts, err := store.RuntimeEvents().ListAttributionAttempts(ctx, source, *eventKey)
	if err != nil {
		return err
	}
	for _, attempt := range attempts {
		workload := "UNRESOLVED"
		if attempt.WorkloadRef != nil {
			workload = attempt.WorkloadRef.LogicalKey() + " uid=" + attempt.WorkloadRef.UID
		}
		fmt.Printf("attempt=%d at=%s %s->%s pod_uid=%s workload=%q resolution=%s diagnostics=%s\n",
			attempt.ID, attempt.AttemptedAt.UTC().Format(time.RFC3339Nano), attempt.PreviousAssignment,
			attempt.Assignment, attempt.PodUID, workload, attempt.Resolution, strings.Join(attempt.DiagnosticCodes, ","))
	}
	return nil
}

func normalizeSource(sourceName string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(sourceName)) {
	case "FALCO":
		return q4runtime.SourceFalco, nil
	case "TETRAGON":
		return q4runtime.SourceTetragon, nil
	default:
		return "", errors.New("invalid source")
	}
}

func evidenceID(evidence *domain.Evidence) string {
	if evidence == nil {
		return "NONE"
	}
	return evidence.EvidenceID
}

func runImport(args []string) error {
	flags := flag.NewFlagSet("runtime-events import", flag.ContinueOnError)
	configPath := flags.String("config", defaultConfigPath, "Fusion config path")
	sourceName := flags.String("source", "", "falco or tetragon")
	file := flags.String("file", "", "JSONL file relative to q4.runtime_import_dir")
	provenance := flags.String("provenance", q4runtime.ProvenanceManual, "MANUAL_IMPORT or FIXTURE")
	collector := flags.String("collector", "", "declared exporter or collector name")
	clusterName := flags.String("cluster", "", "declared logical cluster for this export")
	collected := flags.String("collected-at", "", "RFC3339 source collection time")
	windowStart := flags.String("window-start", "", "RFC3339 collection window start")
	windowEnd := flags.String("window-end", "", "RFC3339 collection window end")
	analysisStart := flags.String("analysis-start", "", "RFC3339 analysis window start")
	analysisEnd := flags.String("analysis-end", "", "RFC3339 analysis window end")
	if err := flags.Parse(args); err != nil {
		return err
	}
	source := strings.ToUpper(strings.TrimSpace(*sourceName))
	if source == "FALCO" {
		source = q4runtime.SourceFalco
	}
	if source == "TETRAGON" {
		source = q4runtime.SourceTetragon
	}
	if source != q4runtime.SourceFalco && source != q4runtime.SourceTetragon {
		return errors.New("invalid source")
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	store, raw, err := openDependencies(ctx, cfg)
	if err != nil {
		return err
	}
	defer store.Close()
	reader, resolver := openReadPlane(cfg)
	var window *q4runtime.CollectionWindow
	if *windowStart != "" || *windowEnd != "" {
		start, startErr := time.Parse(time.RFC3339Nano, *windowStart)
		end, endErr := time.Parse(time.RFC3339Nano, *windowEnd)
		if startErr != nil || endErr != nil {
			return errors.New("invalid collection window")
		}
		window = &q4runtime.CollectionWindow{Start: start, End: end}
	}
	var analysisWindow *q4runtime.CollectionWindow
	if *analysisStart != "" || *analysisEnd != "" {
		start, startErr := time.Parse(time.RFC3339Nano, *analysisStart)
		end, endErr := time.Parse(time.RFC3339Nano, *analysisEnd)
		if startErr != nil || endErr != nil {
			return errors.New("invalid analysis window")
		}
		analysisWindow = &q4runtime.CollectionWindow{Start: start, End: end}
	}
	var collectedAt *time.Time
	if *collected != "" {
		value, parseErr := time.Parse(time.RFC3339Nano, *collected)
		err = parseErr
		if err != nil {
			return errors.New("invalid collection time")
		}
		collectedAt = &value
	}
	sourceFiles, err := q4runtime.NewJSONLFileSource(cfg.Q4.RuntimeImportDir, q4runtime.DefaultMaxFileBytes)
	if err != nil {
		return err
	}
	var attributor q4runtime.EventAttributor
	if reader != nil && resolver != nil {
		attributor = q4runtime.KubernetesAttributor{Reader: reader, Owners: resolver}
	}
	importer, err := q4runtime.NewImporter(q4runtime.ImporterOptions{
		Source: sourceFiles, Attributor: attributor, Repository: store.RuntimeEvents(), Raw: raw,
		IDs: idgen.New(clock.System{}), Clock: clock.System{},
	})
	if err != nil {
		return err
	}
	record, err := importer.Import(ctx, q4runtime.ImportRequest{
		Source: source, RelativePath: *file, ProvenanceKind: strings.ToUpper(strings.TrimSpace(*provenance)),
		DeclaredCollector: strings.TrimSpace(*collector), DeclaredCluster: strings.TrimSpace(*clusterName),
		CollectedAt: collectedAt, CollectionWindow: window, AnalysisWindow: analysisWindow,
	})
	if err != nil {
		return err
	}
	fmt.Printf("source=%s import=%s events=%d new_events=%d resolved=%d unresolved=%d authenticity_verified=%t\n", record.Source, record.SourceFileSHA256, record.EventCount, record.NewEventCount, record.ResolvedCount, record.UnresolvedCount, record.Provenance.AuthenticityVerified)
	return nil
}

func runList(args []string) error {
	flags := flag.NewFlagSet("runtime-events list", flag.ContinueOnError)
	configPath := flags.String("config", defaultConfigPath, "Fusion config path")
	sourceName := flags.String("source", "", "optional falco or tetragon filter")
	importKey := flags.String("import", "", "optional import key from the import command")
	clusterName := flags.String("cluster", "", "optional cluster filter in workload logical key")
	namespace := flags.String("namespace", "", "optional namespace filter")
	kind := flags.String("kind", "Deployment", "workload kind filter")
	name := flags.String("workload", "", "optional workload name filter")
	unresolved := flags.Bool("unresolved", false, "list only unresolved events")
	limit := flags.Int("limit", 100, "maximum records, 1-1000")
	if err := flags.Parse(args); err != nil {
		return err
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	store, _, err := openDependencies(ctx, cfg)
	if err != nil {
		return err
	}
	defer store.Close()
	source := strings.ToUpper(strings.TrimSpace(*sourceName))
	if source == "FALCO" {
		source = q4runtime.SourceFalco
	}
	if source == "TETRAGON" {
		source = q4runtime.SourceTetragon
	}
	workloadKey := ""
	if *name != "" {
		workloadKey = *clusterName + "/" + *namespace + "/" + *kind + "/" + *name
	}
	events, err := store.RuntimeEvents().ListEvents(ctx, q4runtime.ImportFilter{Source: source, ImportKey: strings.TrimSpace(*importKey), WorkloadKey: workloadKey, Unresolved: *unresolved, Limit: *limit})
	if err != nil {
		return err
	}
	for _, event := range events {
		workload := "UNRESOLVED"
		if event.WorkloadRef != nil {
			workload = event.WorkloadRef.LogicalKey()
		}
		evidenceID := "NONE"
		if event.Evidence != nil {
			evidenceID = event.Evidence.EvidenceID
		}
		fmt.Printf("%s %s %s %s evidence=%s pod_uid=%s node=%s provenance=%s event_time=%s rule=%q priority=%q diagnostics=%s\n",
			event.Source, event.EventType, event.EventKey, workload, evidenceID, event.PodUID, event.Node, event.Provenance.Kind,
			event.ObservedAt.UTC().Format(time.RFC3339Nano), event.RuleName, event.Priority, strings.Join(event.DiagnosticCodes, ","))
	}
	return nil
}

func loadConfig(path string) (config.Config, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return config.Config{}, errors.New("configuration unavailable")
	}
	resolved, err := cfg.ResolvePaths("")
	if err != nil {
		return config.Config{}, errors.New("configuration unavailable")
	}
	return resolved, nil
}

func openDependencies(ctx context.Context, cfg config.Config) (*sqlite.Store, *rawEvidence.Store, error) {
	if cfg.ReplayMode() {
		return nil, nil, errors.New("replay configuration does not allow runtime event imports or changes")
	}
	store, err := sqlite.Open(ctx, sqlite.Options{Path: cfg.Storage.SQLitePath})
	if err != nil {
		return nil, nil, errors.New("SQLite unavailable")
	}
	raw, err := rawEvidence.New(rawEvidence.Options{Root: cfg.Storage.EvidenceDir, MaxBytes: cfg.EvidenceStore.MaxBytes})
	if err != nil {
		_ = store.Close()
		return nil, nil, errors.New("EvidenceFS unavailable")
	}
	return store, raw, nil
}

func openReadPlane(cfg config.Config) (cluster.Reader, *workload.OwnerResolver) {
	reader, resolver, err := openReadPlaneRequired(cfg)
	if err != nil {
		return nil, nil
	}
	return reader, resolver
}

func openReadPlaneRequired(cfg config.Config) (cluster.Reader, *workload.OwnerResolver, error) {
	if !cfg.Cluster.ReadPlaneConfigured() {
		return nil, nil, errors.New("read plane unavailable")
	}
	var reader cluster.Reader
	var resolver *workload.OwnerResolver
	opened, err := k8sadapter.Open(k8sadapter.Options{KubeconfigPath: cfg.Cluster.ReadKubeconfigPath, Context: cfg.Cluster.Context})
	if err != nil {
		return nil, nil, errors.New("read plane unavailable")
	}
	reader = opened
	resolver, err = workload.NewOwnerResolver(opened, workload.NewPodOwnerCache(clock.System{}, 0, 0))
	if err != nil {
		return nil, nil, errors.New("owner resolver unavailable")
	}
	return reader, resolver, nil
}

func safeDiagnostic(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "CANCELED"
	case errors.Is(err, context.DeadlineExceeded):
		return "TIMEOUT"
	case errors.Is(err, q4runtime.ErrInvalidSourcePath):
		return "INVALID_IMPORT_PATH"
	case errors.Is(err, q4runtime.ErrSourceTooLarge):
		return "IMPORT_FILE_TOO_LARGE"
	case errors.Is(err, q4runtime.ErrLineTooLarge):
		return "EVENT_LINE_TOO_LARGE"
	case errors.Is(err, q4runtime.ErrTooManyEvents):
		return "EVENT_COUNT_LIMIT_EXCEEDED"
	case errors.Is(err, q4runtime.ErrInvalidJSON):
		return "INVALID_EVENT_JSON"
	case errors.Is(err, q4runtime.ErrInvalidTimestamp):
		return "INVALID_EVENT_TIMESTAMP"
	case errors.Is(err, q4runtime.ErrUnsupportedEvent):
		return "UNSUPPORTED_EVENT_TYPE"
	case errors.Is(err, q4runtime.ErrImportExists):
		return "IMPORT_ALREADY_EXISTS"
	case errors.Is(err, q4runtime.ErrEventNotFound):
		return "RUNTIME_EVENT_NOT_FOUND"
	case errors.Is(err, q4runtime.ErrAttributionConflict):
		return "ATTRIBUTION_CONFLICT"
	case errors.Is(err, cluster.ErrUnauthorized):
		return "KUBERNETES_UNAUTHORIZED"
	case errors.Is(err, cluster.ErrForbidden):
		return "KUBERNETES_FORBIDDEN"
	case errors.Is(err, cluster.ErrTimeout):
		return "KUBERNETES_READ_TIMEOUT"
	case errors.Is(err, q4runtime.ErrPersistence):
		return "PERSISTENCE_FAILED"
	case strings.Contains(err.Error(), "configuration unavailable"):
		return "CONFIGURATION_UNAVAILABLE"
	case strings.Contains(err.Error(), "SQLite unavailable"):
		return "SQLITE_UNAVAILABLE"
	case strings.Contains(err.Error(), "EvidenceFS unavailable"):
		return "EVIDENCE_STORE_UNAVAILABLE"
	default:
		return "OPERATION_FAILED"
	}
}
