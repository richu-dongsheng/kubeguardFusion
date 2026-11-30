# Trivy Database Preflight

Q1 image scans keep `--skip-db-update` so an AnalysisRun never starts an
unbounded database download. The Fusion backend checks the configured Trivy
database asynchronously at startup, repeats the metadata check on the
configured interval (12 hours by default), and checks again before each Q1
scan. An outdated or unavailable DB blocks scanning and cannot become a
zero-vulnerability result. The preflight CLI remains available for an optional
manual check before a demonstration. Stop the Fusion server before running the
CLI so a separate process cannot race its Trivy cache. Both paths use the Q1
executable, proxy allowlist, cache, and configured repository priority; an
empty `trivy_cache_dir` means Trivy's platform default cache.

From the repository root in PowerShell:

```powershell
go run ./cmd/trivy-db-preflight -config ./configs/local/app.yaml
```

This checks that Trivy reports a database version and update time within Q1's
approved 24-hour window. A missing or stale database triggers at most two
`trivy image --download-db-only` attempts, each bounded to five minutes. The
adapter then reads `trivy --version` again and reports an updated metadata
state only when the approved freshness check passes. It does not remove or
replace the cache itself. Update errors are emitted as fixed diagnostic codes;
raw stderr and proxy credentials are not printed.

To also prove that the configured Trivy binary can load the DB while scanning
the immutable digest selected for the demonstration, pass the full digest
reference:

```powershell
go run ./cmd/trivy-db-preflight `
  -config ./configs/local/app.yaml `
  -verify-image registry.example/team/app@sha256:<64-hex-digest>
```

`TRIVY_DB_READY` is printed only after both the freshness check and this scan
complete. The scan output reports only target and vulnerability counts. A zero
target count does not establish complete Q1 coverage; the normal Q1 target,
identity, severity, Cosign, and Gate checks still apply. This command does not
create an AnalysisRun or Evidence.

The freshness-only form prints `TRIVY_DB_METADATA_READY` or
`TRIVY_DB_UPDATED_METADATA_VERIFIED`. Those statuses mean the version field is
present and the DB timestamp passes the approved window; compatibility with
the selected image is confirmed only by the optional scan or the subsequent
normal Q1 scan. A DB update does not change an existing AnalysisRun snapshot;
reanalyze the Workload to create a new snapshot.
