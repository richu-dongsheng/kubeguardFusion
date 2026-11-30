"""Export a fixed competition cohort from disposable SQLite snapshots."""

import argparse
import contextlib
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import sqlite3
import tempfile


RUNS = (
    "run_01M5PM8DDT24EWGV2FCA57348J",  # Nginx and static config findings
    "run_01M5J30V08MYVD1HNTTPKM2BXC",  # Kyverno verification
    "run_01M5PFS9VWTEVTGVRBCMMHCGWP",  # RBAC positive
    "run_01M5PJM8Z8CSYNZK407X74ZY5N",  # RBAC revoked
    "run_01M5MH37CRMSW2E5QJ2YSNA6V4",  # original q4-007 result
    "run_01M5PKP3GD33E3N9KQNXDG3NXM",  # historical Q5 and Agent binding
)
AGENT_ID = "agent_961d72760ee0b46d9c0ad773"
ACTION_ID = "act_acceptance_review_20261130"
TABLES = (
    "schema_migrations", "analysis_runs", "analysis_bases", "workload_profiles",
    "workload_contexts", "findings", "evidence", "risk_decisions",
    "q4_runtime_imports", "q4_runtime_events", "q4_runtime_import_events",
    "q4_runtime_attribution_attempts", "q4_incident_analyses",
    "q4_runtime_incidents", "q4_incident_analysis_links", "q4_incident_events",
    "agent_runs", "response_actions", "response_action_audit",
)
ARTIFACT_PREFIXES = {"trivy", "kubeguard", "q3", "q3-network", "q3-hubble", "q4"}
SENSITIVE = re.compile(
    r"(?i)-----BEGIN [^-]{0,60}PRIVATE KEY-----|"
    r"\bsk-[a-z0-9_-]{20,}|\bgh[pousr]_[a-z0-9]{25,}|"
    r"\beyJ[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}|"
    r"\bAKIA[A-Z0-9]{16}\b|"
    r"://[^/\s\"@]{1,100}:[^/\s\"@]{1,100}@|"
    r"\bBearer\s+[a-z0-9._~+/-]{20,}|"
    r"\b(?:password|passwd|api[_-]?key|client[_-]?secret|authorization)\s*=\s*[a-z0-9._~+/-]{10,}|"
    r"\b(?:[A-Z]:[\\/]+Users[\\/]+|/home/[^/\s]+/)|"
    r"\"(?:client-key-data|client-certificate-data|certificate-authority-data|kubeconfig)\"\s*:\s*\"[^\" ]"
)


def check_text(value, label):
    if SENSITIVE.search(value):
        raise ValueError(f"blocked possible sensitive data in {label}; review before export")


def digest(contents):
    return hashlib.sha256(contents).hexdigest()


@contextlib.contextmanager
def frozen_source(path):
    """Read source bytes only. SQLite opens a private DB/WAL copy."""
    with tempfile.TemporaryDirectory(prefix="kgf-read-source-") as tmp:
        copy = Path(tmp, "source.db")
        companions = [(path, copy), (Path(str(path) + "-wal"), Path(str(copy) + "-wal"))]
        expected = {}
        for original, target in companions:
            if original.is_file():
                contents = original.read_bytes()
                expected[original] = digest(contents)
                target.write_bytes(contents)
            else:
                expected[original] = None
        for original, expected_hash in expected.items():
            current = digest(original.read_bytes()) if original.is_file() else None
            if current != expected_hash:
                raise ValueError("source changed while copying SQLite and WAL; stop its writer and retry")
        with contextlib.closing(sqlite3.connect(copy)) as db:
            if db.execute("PRAGMA quick_check").fetchone() != ("ok",):
                raise ValueError("private SQLite snapshot failed quick_check")
            yield db


def rows_for(table, source):
    parameters = RUNS
    chosen = "analysis_run_id IN (" + ",".join("?" for _ in RUNS) + ")"
    by_run = {
        "analysis_runs", "analysis_bases", "workload_profiles", "workload_contexts",
        "findings", "risk_decisions", "q4_incident_analyses", "q4_incident_analysis_links",
    }
    if table in by_run:
        clause = chosen
    elif table == "evidence":
        clause = chosen + " OR evidence_id IN (SELECT evidence_id FROM q4_runtime_events)"
    elif table == "q4_runtime_incidents":
        clause = chosen.replace("analysis_run_id", "first_analysis_run_id")
    elif table == "q4_incident_events":
        clause = "incident_id IN (SELECT incident_id FROM q4_runtime_incidents WHERE " + chosen.replace(
            "analysis_run_id", "first_analysis_run_id") + ")"
    elif table in {"agent_runs", "response_actions", "response_action_audit"}:
        return []
    else:
        clause, parameters = "1", ()
    return source.execute(f"SELECT * FROM {table} WHERE {clause}", parameters).fetchall()


def export_history(source, evidence_dir, output):
    destination = output / "history.db"
    with contextlib.closing(sqlite3.connect(destination)) as db:
        for table in TABLES:
            schema, = source.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)
            ).fetchone()
            db.execute(schema)
            rows = rows_for(table, source)
            for row in rows:
                for field in row:
                    if isinstance(field, str):
                        check_text(field, table)
            if rows:
                placeholders = ",".join("?" for _ in rows[0])
                db.executemany(f"INSERT INTO {table} VALUES ({placeholders})", rows)
        for (schema,) in source.execute("SELECT sql FROM sqlite_master WHERE type='index' AND sql IS NOT NULL"):
            db.execute(schema)
        if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise ValueError("replay cohort has dangling database references")
        if db.execute("SELECT COUNT(*) FROM workload_profiles").fetchone() != (len(RUNS),):
            raise ValueError("one or more selected historical Profiles are unavailable")
        export_evidence(db, evidence_dir, output / "evidence")
        db.commit()
        if db.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise ValueError("exported history database failed integrity check")


def export_evidence(db, source_root, destination):
    destination.mkdir()
    artifacts = {}
    for raw_ref, sensitive, redacted, doc in db.execute(
        "SELECT raw_ref,sensitive,redacted,doc FROM evidence WHERE raw_ref != ''"
    ):
        if sensitive or not redacted:
            raise ValueError("cohort includes evidence without documented redaction")
        artifacts.setdefault(raw_ref, []).append(json.loads(doc).get("attributes", {}).get("artifact_sha256"))
    for raw_ref, artifact_hash in db.execute("SELECT raw_ref,json_extract(doc,'$.artifact_sha256') FROM q4_runtime_imports"):
        artifacts.setdefault(raw_ref, []).append(artifact_hash)
    for raw_ref, hashes in sorted(artifacts.items()):
        path = PurePosixPath(raw_ref)
        if not path.parts or path.parts[0] not in ARTIFACT_PREFIXES or any(
            not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", part) for part in raw_ref.split("/")
        ) or path.suffix != ".json":
            raise ValueError("unexpected evidence reference in cohort")
        source = (source_root / Path(*path.parts)).resolve(strict=True)
        if not source.is_relative_to(source_root):
            raise ValueError("evidence reference escapes source directory")
        contents = source.read_bytes()
        check_text(contents.decode("utf-8"), path.parts[0] + " artifact")
        if any(sha and sha != digest(contents) for sha in hashes):
            raise ValueError("evidence content differs from persisted digest")
        target = destination / Path(*path.parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(contents)


def export_agent(source):
    doc, = source.execute("SELECT doc FROM agent_runs WHERE request_id=?", (AGENT_ID,)).fetchone()
    record = json.loads(doc)
    if (
        record["analysis_run_id"] != RUNS[-1]
        or record["status"] != "SUCCEEDED"
        or not record["non_authoritative"]
        or record["result"]["ai_advisory"]["status"] != "UNVERIFIED"
    ):
        raise ValueError("unexpected historical Agent record binding or status")
    return {key: record[key] for key in ("request_id", "analysis_run_id", "created_at", "result")}


def export_response(source):
    doc, = source.execute("SELECT doc FROM response_actions WHERE action_id=?", (ACTION_ID,)).fetchone()
    action = json.loads(doc)
    steps = [{"event": event, "at": at} for event, at in source.execute(
        "SELECT event,at FROM response_action_audit WHERE action_id=? ORDER BY audit_id", (ACTION_ID,)
    )]
    if action["action_state"] != "ROLLED_BACK" or [s["event"] for s in steps] != [
        "PREVIEW", "AUTHORIZED", "EXECUTING", "SUCCEEDED", "VERIFIED", "ROLLED_BACK",
    ]:
        raise ValueError("selected real Response audit is incomplete")
    projection = {key: action[key] for key in (
        "action_id", "action_type", "risk_class", "action_state", "created_at",
        "updated_at", "source_refs", "verification_evidence_refs",
    )}
    projection["audit"] = steps
    return projection


def write_reviewed(path, record):
    contents = json.dumps(record, ensure_ascii=False, indent=2) + "\n"
    check_text(contents, path.name)
    path.write_text(contents, encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("history", "evidence", "agent", "response", "output"):
        parser.add_argument("--" + flag, type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists():
        parser.error("choose a new output directory")
    evidence_dir = args.evidence.resolve(strict=True)
    # Publish only after review and integrity checks succeed.
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="kgf-replay-export-", dir=output.parent) as scratch:
        reviewed = Path(scratch, "reviewed")
        reviewed.mkdir()
        with frozen_source(args.history) as source:
            export_history(source, evidence_dir, reviewed)
        with frozen_source(args.agent) as source:
            write_reviewed(reviewed / "agent.json", export_agent(source))
        with frozen_source(args.response) as source:
            write_reviewed(reviewed / "response.json", export_response(source))
        shutil.move(reviewed, output)
    print(f"Exported {len(RUNS)} historical Runs and reviewed Agent and Response evidence.")


if __name__ == "__main__":
    main()
