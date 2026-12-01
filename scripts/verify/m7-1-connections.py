"""Verify Windows supervision with two synthetic Kubernetes HTTPS APIs."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import ipaddress
from http.cookies import SimpleCookie
import json
import os
from pathlib import Path
import re
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


class FixtureAPI:
    def __init__(self, directory, label, uid):
        self.fail = False
        self.deny_review = False
        self.deny_permissions = False
        self.uid = uid
        self.label = label
        self.token = "fixture-" + uuid.uuid4().hex
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
        now = datetime.now(timezone.utc)
        certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                       .public_key(key.public_key()).serial_number(x509.random_serial_number())
                       .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(hours=2))
                       .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
                       .sign(key, hashes.SHA256()))
        self.pem = certificate.public_bytes(serialization.Encoding.PEM)
        pem_path, key_path = directory / (label + ".crt"), directory / (label + ".key")
        pem_path.write_bytes(self.pem)
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()))
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                self.respond(False)

            def do_POST(self):
                self.respond(True)

            def respond(self, post):
                if fixture.fail or self.headers.get("Authorization") != "Bearer " + fixture.token:
                    self.reply(401, {"apiVersion": "v1", "kind": "Status", "code": 401, "reason": "Unauthorized"})
                    return
                path = self.path.split("?", 1)[0]
                if post:
                    self.rfile.read(int(self.headers.get("Content-Length", "0")))
                    if path == "/apis/authentication.k8s.io/v1/selfsubjectreviews":
                        if fixture.deny_review:
                            self.reply(403, {"apiVersion": "v1", "kind": "Status", "code": 403, "reason": "Forbidden"})
                            return
                        self.reply(200, {"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview",
                                         "status": {"userInfo": {"username": "fixture-reader"}}})
                    elif path == "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews":
                        self.reply(200, {"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview",
                                         "status": {"allowed": not fixture.deny_permissions}})
                    else:
                        self.reply(405, {})
                elif path == "/version":
                    self.reply(200, {"gitVersion": "v1.35.9", "major": "1", "minor": "35"})
                elif path.endswith("/deployments"):
                    self.reply(200, {"apiVersion": "apps/v1", "kind": "DeploymentList",
                                     "metadata": {"resourceVersion": "1"}, "items": [fixture.deployment()]})
                elif path.endswith("/deployments/example"):
                    self.reply(200, fixture.deployment())
                elif path.endswith("/namespaces/lab"):
                    self.reply(200, {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "lab",
                                                                                           "uid": fixture.uid}})
                else:
                    self.reply(404, {"apiVersion": "v1", "kind": "Status", "code": 404, "reason": "NotFound"})

            def reply(self, status, value):
                wire = json.dumps(value).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(wire)))
                self.end_headers()
                self.wfile.write(wire)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(pem_path, key_path)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.endpoint = f"https://127.0.0.1:{self.server.server_port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def deployment(self):
        return {"apiVersion": "apps/v1", "kind": "Deployment",
                "metadata": {"name": "example", "namespace": "lab", "uid": self.uid, "generation": 1,
                             "resourceVersion": "1"},
                "spec": {"replicas": 1, "selector": {"matchLabels": {"app": "example"}},
                         "template": {"metadata": {"labels": {"app": "example"}},
                                      "spec": {"containers": [{"name": "app", "image": "example.invalid/app:1"}]}}},
                "status": {"readyReplicas": 1}}

    def bundle(self):
        return json.dumps({"apiVersion": "v1", "kind": "Config", "current-context": "default",
                           "clusters": [{"name": "fixture", "cluster": {"server": self.endpoint,
                                        "certificate-authority-data": base64.b64encode(self.pem).decode()}}],
                           "contexts": [{"name": name, "context": {"cluster": "fixture", "user": "reader"}}
                                        for name in ("default", "explicit")],
                           "users": [{"name": "reader", "user": {"token": self.token}}]})

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


class RejectRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


def prepare_handoff(root, origin):
    record = json.loads((root / "var/desktop/process.json").read_bytes())
    env = {**os.environ, "KGF_LIVE_ADDRESS": origin, "KGF_SUPERVISOR_ID": record["id"]}
    encoded = subprocess.check_output([root / "KubeGuardFusion.exe", "--prepare-browser"], cwd=root, env=env)
    return Path(base64.b64decode(encoded).decode())


def exchange_handoff(root, origin):
    path = prepare_handoff(root, origin)
    proof = re.search(r'name="proof" value="([a-f0-9]{64})"', path.read_text(encoding="utf-8"))[1]
    request = Request(origin + "/api/v1/connections/session", urlencode({"proof": proof}).encode(),
                      headers={"Origin": "null", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document",
                               "Content-Type": "application/x-www-form-urlencoded"})
    browser = build_opener(ProxyHandler({}), RejectRedirect())
    try:
        browser.open(request, timeout=3)
    except HTTPError as response:
        assert response.code == 303 and response.headers["Location"] == "/"
        flags = response.headers["Set-Cookie"]
        cookie = SimpleCookie(flags)["__Secure-kgf_connection"]
        assert cookie["httponly"] and cookie["secure"] and cookie["samesite"] == "Strict"
        assert proof not in response.read().decode()
    assert not path.exists()
    try:
        browser.open(request, timeout=3)
    except HTTPError as response:
        assert response.code == 401
    else:
        raise AssertionError("launcher handoff was reusable")
    return cookie.key, cookie.value, proof


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--hold-for-browser", action="store_true")
    args = parser.parse_args()
    root = args.directory.resolve(strict=True)
    script = root / "scripts/start-demo.ps1"
    origin = "http://127.0.0.1:18087"
    launcher = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)]
    opener = build_opener(ProxyHandler({}))
    operator = None
    proof = None

    def request(path, data=None, expected=200, version=None):
        headers = {"Origin": origin, "Sec-Fetch-Site": "same-origin",
                   "X-KGF-Connection-Request": "settings", "Content-Type": "application/json"}
        if path.startswith("/api/v1/connections") and operator:
            headers["Cookie"] = operator[0] + "=" + operator[1]
        if version:
            headers["X-KGF-Connection-Version"] = version
        body = json.dumps(data).encode() if data is not None else None
        try:
            with opener.open(Request(origin + path, data=body, headers=headers), timeout=28) as response:
                status, content = response.status, response.read()
        except HTTPError as error:
            status, content = error.code, error.read()
        assert status in (expected if isinstance(expected, tuple) else (expected,)), (path, status, expected)
        assert all(marker.encode() not in content for marker in (proof, operator[1], one.token, two.token) if marker)
        return json.loads(content)

    def management(route="", data=None, expected=200):
        return request("/api/v1/connections" + route, data, expected)

    def validate(fixture, name, explicit="default"):
        payload = {"kubeconfig": fixture.bundle(), "display_name": name, "context_name": explicit}
        profile = management("/validate", payload)
        assert profile["validation"]["state"] == "CONNECTED", profile["validation"]["code"]
        return {key: profile[key] for key in ("connection_id", "config_version")}

    def result(change, state):
        deadline = time.monotonic() + 100
        while time.monotonic() < deadline:
            try:
                info = management()
                current = info["switch"]
                if current["id"] == change["id"] and current["state"] in ("APPLIED", "ROLLED_BACK", "FAILED"):
                    assert current["state"] == state, current
                    return info, current
            except (URLError, TimeoutError, ConnectionResetError):
                pass
            time.sleep(.25)
        raise AssertionError("supervisor transition did not complete")

    with tempfile.TemporaryDirectory(prefix="kgf-m7-1-fixture-") as temp:
        directory = Path(temp)
        one = FixtureAPI(directory, "one", str(uuid.uuid4()))
        two = FixtureAPI(directory, "two", str(uuid.uuid4()))
        try:
            subprocess.run([*launcher, "-Live", "-NoBrowser"],
                           cwd=root, check=True, timeout=60)
            cookie_name, value, proof = exchange_handoff(root, origin)
            operator = (cookie_name, value)
            assert request("/health")["connection_management"]
            inspection = management("/inspect", {"kubeconfig": one.bundle()})
            assert inspection["contexts"] == ["default", "explicit"]
            a = validate(one, "Fixture A", "")
            b = validate(two, "Fixture B")
            assert a["connection_id"] != b["connection_id"]
            result(management("/apply", a, 202), "APPLIED")
            deployment = request("/api/v1/workloads?namespace=lab")["items"][0]
            assert deployment["uid"] == one.uid
            created = request("/api/v1/analyses", {"workload_ref": deployment["workload_ref"]}, 202)
            run = created["analysis_run_id"]

            two.fail = True
            result(management("/apply", b, 202), "ROLLED_BACK")
            assert request("/health")["connection"] == a
            assert request("/api/v1/analyses/" + run)["analysis_run_id"] == run

            two.fail = False
            b = validate(two, "Fixture B")
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(lambda _: management("/apply", b, (202, 409)), range(2)))
            assert sum(item.get("code") == "CONNECTION_SWITCH_PENDING" for item in results) == 1
            result(next(item for item in results if "id" in item), "APPLIED")
            assert request("/api/v1/workloads?namespace=lab")["items"][0]["uid"] == two.uid
            request("/api/v1/analyses/" + run, expected=404)
            request("/api/v1/workloads?namespace=lab", expected=409, version=a["config_version"])
            install = hashlib.sha256(str(root).lower().encode()).hexdigest()[:32]
            registry = Path(os.environ["APPDATA"]) / "KubeGuardFusion" / "connections" / install
            for selection, expected_runs in ((a, 1), (b, 0)):
                data = registry / "data" / selection["connection_id"]
                assert (data / "evidence").is_dir() and (data / "runtime-import").is_dir()
                with sqlite3.connect((data / "fusion.db").as_uri() + "?mode=ro", uri=True) as db:
                    assert db.execute("SELECT COUNT(*) FROM analysis_runs").fetchone()[0] == expected_runs
            for file in [*registry.glob("*.json"), *registry.glob("*.dpapi"),
                         *(root / "var/desktop").glob("*.log"), *registry.glob("data/*/*.db*")]:
                content = file.read_bytes()
                assert all(secret.encode() not in content for secret in (operator[1], proof, one.token, two.token)), file.name
            print("PASS supervised activation, rejected concurrent apply, failed-candidate rollback, "
                  "independent Workload UID, SQLite/EvidenceFS/runtime paths, inaccessible prior Run, "
                  "and credential sentinel checks", flush=True)

            if args.hold_for_browser:
                # Browser QA uses synthetic credentials and this explicitly
                # supplied staging directory. Neither file belongs in a ZIP.
                (root / "browser-fixture.yaml").write_text(one.bundle(), encoding="utf-8")
                print("READY browser fixture; close the browser test by creating browser-done", flush=True)
                deadline = time.monotonic() + 240
                while time.monotonic() < deadline and not (root / "browser-done").exists():
                    time.sleep(.5)
        finally:
            subprocess.run([*launcher, "-Action", "Stop"], cwd=root, check=True, timeout=35)
            one.close()
            two.close()


if __name__ == "__main__":
    main()
