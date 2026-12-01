"""Publish the Windows runtime and reviewed Replay data to a new ZIP."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import re


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("build", "replay", "output"):
        parser.add_argument("--" + arg, type=Path, required=True)
    args = parser.parse_args()
    common = runpy.run_path(str(Path(__file__).with_name("package-m7.py")))
    build = args.build.resolve(strict=True)
    archive = args.replay.resolve(strict=True)
    build_info = json.loads((build / "BUILD.json").read_bytes())
    revision = build_info["revision"]
    version = build_info["version"]
    if not re.fullmatch(r"M7\.1\.\d+", version):
        raise ValueError("the runtime must be built as M7.1.x")
    runtime = common["runtime_files"](build, revision)
    replay = common["replay_files"](archive)
    replay["REPLAY-SHA256SUMS.txt"] = common["checksums"](replay)
    guide = "M7.1-集群连接.md"
    runtime[guide] = common["git"](common["ROOT"], "show", f"{revision}:docs/competition/{guide}")
    launcher = "启动 Live.cmd"
    runtime[launcher] = common["file_bytes"](build, launcher)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    zip_path = output / f"KubeGuard-Fusion-{version}-Windows-amd64.zip"
    common["write_zip"](zip_path, {**runtime, **replay})
    (output / "BUILD.json").write_bytes(runtime["BUILD.json"])
    with zip_path.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    (output / "SHA256SUMS.txt").write_text(f"{digest}  {zip_path.name}\n", encoding="utf-8")
    print(f"Packaged {version} {revision} ({digest})")


if __name__ == "__main__":
    main()
