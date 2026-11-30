"""Package a committed Windows build and the reviewed competition archive."""

import argparse
from contextlib import closing
from io import BytesIO
import json
from pathlib import Path, PurePosixPath
import re
import runpy
import shutil
import sqlite3
import subprocess
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile


ROOT = Path(__file__).resolve().parent.parent
REVIEW = runpy.run_path(str(ROOT / "scripts/build-replay.py"))
ENGINE = "engines/kubeguard-lite"
SOURCE_ROOTS = {"cmd", "configs", "docs", "internal", "scripts", "web"}
SOURCE_FILES = {".gitignore", ".gitmodules", "PROJECT_STATE.md", "agent.md", "go.mod", "go.sum",
                "README_快速开始.txt", "启动演示.cmd", "停止演示.cmd", "环境诊断.cmd"}
RUNTIME_FILES = {"KubeGuardFusion.exe", "KubeGuardDoctor.exe", "BUILD.json", "启动演示.cmd", "停止演示.cmd",
                 "环境诊断.cmd", "configs/app.demo.yaml", "configs/app.replay.yaml", "scripts/start-demo.ps1",
                 "scripts/doctor.ps1", "web/dist/index.html", "web/dist/favicon.svg", "web/dist/icons.svg"}
GUIDES = ("M7-部署.md", "M7-实验复现.md", "M7-六分钟演示.md", "M7-版本与验收.md")
ARCHIVE_FILES = ("history.db", "reproduction.db", "catalog.json", "agent.json", "response.json", "reproduction.json")
TEST_MARKERS = {"internal/app/bootstrap/health_semantics_test.go"}


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args])


def file_bytes(root, name):
    path = root / name
    if not path.is_file() or path.resolve(strict=True) != path.absolute():
        raise ValueError(f"missing or redirected file: {name}")
    return path.read_bytes()


def source_allowed(name):
    path = PurePosixPath(name)
    if len(path.parts) == 1:
        return name in SOURCE_FILES
    return (path.parts[0] in SOURCE_ROOTS
            and not {"local", "node_modules", "dist", ".playwright-mcp", "__pycache__"}.intersection(path.parts)
            and not path.name.startswith(".env")
            and path.suffix.lower() not in {".db", ".sqlite", ".sqlite3", ".jsonl", ".pem", ".key", ".pfx", ".exe"})


def copy_git_tree(output, repo, revision, prefix, allowed):
    with ZipFile(BytesIO(git(repo, "archive", "--format=zip", revision))) as source:
        for member in source.infolist():
            if member.is_dir():
                continue
            name = member.filename
            if not prefix and name == "var/.gitkeep":
                continue
            if not allowed(name) or (member.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError(f"source entry outside the release whitelist: {prefix}{name}")
            data = source.read(member)
            if PurePosixPath(name).suffix.lower() != ".png" and name not in TEST_MARKERS:
                # Source templates and tests contain examples of field names. Screen actual key formats.
                encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
                try:
                    decoded = data.decode(encoding)
                except UnicodeDecodeError as error:
                    raise ValueError(f"unreviewed source encoding: {prefix}{name}") from error
                matches = re.search(r"(?i)\bsk-[a-z0-9_-]{20,}|\bgh[pousr]_[a-z0-9]{25,}|"
                                    r"-----BEGIN [^-]{0,60}PRIVATE KEY-----|"
                                    r"\beyJ[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}", decoded)
                if matches:
                    raise ValueError(f"possible credential in {prefix}{name}")
            output.writestr(prefix + name, data)


def replay_files(root):
    files = {f"replay/{name}": file_bytes(root, name) for name in ARCHIVE_FILES}
    for name in ARCHIVE_FILES:
        if name.endswith(".json"):
            REVIEW["check_text"](files[f"replay/{name}"].decode("utf-8"), name)
    for database, directory in (("history.db", "evidence"), ("reproduction.db", "reproduction-evidence")):
        with closing(sqlite3.connect((root / database).as_uri() + "?immutable=1", uri=True)) as db:
            if db.execute("PRAGMA integrity_check").fetchone() != ("ok",) or db.execute("PRAGMA foreign_key_check").fetchone():
                raise ValueError(f"database integrity check failed: {database}")
            for (table,) in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"):
                if table not in REVIEW["TABLES"]:
                    raise ValueError(f"unexpected archive table: {table}")
                for row in db.execute(f'SELECT * FROM "{table}"'):
                    for field in row:
                        if isinstance(field, str):
                            REVIEW["check_text"](field, table)
                        elif isinstance(field, bytes):
                            raise ValueError(f"unreviewed binary field in {table}")
            if db.execute("SELECT 1 FROM evidence WHERE sensitive != 0 OR redacted != 1").fetchone():
                raise ValueError(f"unreviewed evidence: {database}")
            refs = db.execute("SELECT raw_ref,json_extract(doc,'$.attributes.artifact_sha256') FROM evidence WHERE raw_ref != '' "
                              "UNION SELECT raw_ref,json_extract(doc,'$.artifact_sha256') FROM q4_runtime_imports")
            for name, expected in refs:
                parts = name.split("/")
                if (parts[0] not in REVIEW["ARTIFACT_PREFIXES"] or not name.endswith(".json")
                        or any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", part) for part in parts)):
                    raise ValueError("unexpected Evidence path")
                path = f"{directory}/{name}"
                data = file_bytes(root, path)
                REVIEW["check_text"](data.decode("utf-8"), path)
                if expected and REVIEW["digest"](data) != expected:
                    raise ValueError(f"archived Evidence digest mismatch: {path}")
                files[f"replay/{path}"] = data
    return files


def runtime_files(build, revision):
    members = {name: file_bytes(build, name) for name in RUNTIME_FILES}
    metadata = json.loads(members["BUILD.json"])
    if metadata["revision"] != revision or metadata["target"] != "windows/amd64":
        raise ValueError("runtime build targets a different revision or platform")
    for role, executable in (("server", "KubeGuardFusion.exe"), ("doctor", "KubeGuardDoctor.exe")):
        if REVIEW["digest"](members[executable]) != metadata[f"{role}_sha256"]:
            raise ValueError(f"runtime digest mismatch: {executable}")
    assets = sorted((build / "web/dist/assets").iterdir())
    if {asset.suffix for asset in assets} != {".css", ".js"}:
        raise ValueError("unexpected Vite runtime assets")
    for asset in assets:
        if not re.fullmatch(r"index-[A-Za-z0-9_-]+\.(css|js)", asset.name):
            raise ValueError("unexpected Vite runtime asset name")
        name = asset.relative_to(build).as_posix()
        members[name] = file_bytes(build, name)
    return members


def write_zip(path, files):
    with ZipFile(path, "w", ZIP_DEFLATED) as archive:
        for name, data in sorted(files.items()):
            archive.writestr(name, data)


def checksums(files):
    return "".join(f"{REVIEW['digest'](data)}  {name}\n" for name, data in sorted(files.items())).encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("build", "replay", "output", "test-record"):
        parser.add_argument("--" + arg, type=Path, required=True)
    parser.add_argument("--revision", default="HEAD")
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists():
        parser.error("choose a new output directory")
    revision = git(ROOT, "rev-parse", "--verify", "--end-of-options", args.revision + "^{commit}").decode().strip()
    pin = git(ROOT, "rev-parse", f"{revision}:{ENGINE}").decode().strip()
    if git(ROOT, "ls-tree", revision, ENGINE).decode().split()[:3] != ["160000", "commit", pin]:
        raise ValueError("expected a pinned KubeGuard-Lite gitlink")

    runtime = runtime_files(args.build.resolve(strict=True), revision)
    replay = replay_files(args.replay.resolve(strict=True))
    replay["REPLAY-SHA256SUMS.txt"] = checksums(replay)
    guides = {name: git(ROOT, "show", f"{revision}:docs/competition/{name}") for name in GUIDES}
    record = args.test_record.read_bytes()
    REVIEW["check_text"](record.decode("utf-8"), "test record")
    guides["本版本验收记录.md"] = record

    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="kgf-package-", dir=output.parent) as scratch:
        release = Path(scratch, "release")
        release.mkdir()
        write_zip(release / "A-KubeGuard-Fusion-Windows-amd64.zip", {**runtime, **replay, **guides})
        write_zip(release / "C-KubeGuard-Fusion-Replay-Data.zip", replay)
        write_zip(release / "D-KubeGuard-Fusion-Guides.zip", guides)
        with ZipFile(release / "B-KubeGuard-Fusion-Source.zip", "w", ZIP_DEFLATED) as source:
            copy_git_tree(source, ROOT, revision, "", source_allowed)
            copy_git_tree(source, ROOT / ENGINE, pin, ENGINE + "/", lambda name: not name.startswith(".git/"))
            source.writestr("SOURCE-VERSIONS.txt", f"KubeGuard-Fusion {revision}\nKubeGuard-Lite {pin}\n")
        (release / "E-版本变更.md").write_bytes(guides["M7-版本与验收.md"])
        (release / "E-验收记录.md").write_bytes(record)
        (release / "BUILD.json").write_bytes(runtime["BUILD.json"])
        manifest = checksums({path.name: path.read_bytes() for path in release.iterdir()})
        # Antivirus can hold ZIP handles on Windows. Publish through new files
        # and write the checksum manifest last so interrupted copies are visible.
        output.mkdir()
        for path in release.iterdir():
            with path.open("rb") as source, (output / path.name).open("xb") as target:
                shutil.copyfileobj(source, target)
        (output / "SHA256SUMS.txt").write_bytes(manifest)
    print(f"Packaged revision {revision} and KubeGuard-Lite {pin}.")


if __name__ == "__main__":
    main()
