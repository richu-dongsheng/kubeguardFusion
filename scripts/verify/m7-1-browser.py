"""Run Playwright against an unpacked Windows release using synthetic credentials."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import socket
import subprocess
import tempfile
import uuid

from playwright.sync_api import Error, expect, sync_playwright


fixtures = runpy.run_path(str(Path(__file__).with_name("m7-1-connections.py")))
LIVE = "http://127.0.0.1:18087"
REPLAY = "http://127.0.0.1:18086"
MANAGE = "/api/v1/connections"


def launched(root, name, *options, check=True):
    # The Windows supervisor is long-lived and can inherit a capture pipe.
    # A file lets the launcher exit while the managed server stays running.
    with tempfile.TemporaryFile() as log:
        completed = subprocess.run(["cmd.exe", "/d", "/c", "call", root / name, *options],
                                   cwd=root, stdout=log, stderr=subprocess.STDOUT,
                                   stdin=subprocess.DEVNULL, timeout=110)
        if check and completed.returncode:
            log.seek(0)
            raise RuntimeError(log.read().decode(errors="replace"))
        return completed.returncode


def select_settings(page):
    page.get_by_role("button", name="设置", exact=True).click()
    expect(page.get_by_role("heading", name="Kubernetes 集群连接")).to_be_visible()


def read_desktop_record(root):
    return json.loads((root / "var/desktop/process.json").read_bytes())


def set_file(page, fixture, name="测试集群.kubeconfig"):
    data = fixture.bundle() if hasattr(fixture, "bundle") else json.dumps(fixture)
    page.locator("#connection-file").set_input_files(
        {"name": name, "mimeType": "application/json", "buffer": data.encode()})
    expect(page.locator("#connection-context")).to_have_value("default")
    page.locator("#connection-context").select_option("explicit")
    expect(page.get_by_role("button", name="验证连接", exact=True)).to_be_enabled()


def verify_live_agent_ui(page, out):
    """Exercise production React with fixture responses; Agent itself is tested in Go."""
    page.get_by_role("button", name="选择工作负载 lab/example").click()
    with page.expect_response(lambda response: response.url.endswith("/api/v1/analyses") and
                              response.request.method == "POST") as created:
        page.get_by_role("button", name="运行安全分析", exact=True).click()
    run = created.value.json()["analysis_run_id"]
    expect(page.get_by_role("button", name="运行安全分析", exact=True)).to_be_enabled(timeout=45000)
    select_settings(page)
    sentinel = "browser-agent-fixture-" + uuid.uuid4().hex
    page.locator("#provider-api-key").fill(sentinel)
    page.get_by_role("button", name=re.compile("^AI 分析")).click()
    expect(page.get_by_text(run, exact=True).first).to_be_visible()

    endpoint = LIVE + "/api/v1/analyses/" + run + "/agent"
    citation = {"kind": "ANALYSIS_RUN", "id": run}
    calls = []
    summary = "离线测试响应。快照资料有限，权威结论仍不可用。"
    usage = {"token_source": "PROVIDER", "input_tokens": 20, "output_tokens": 10, "total_tokens": 30}
    base = {"request_id": "agent_fixture", "analysis_run_id": run, "status": "SUCCEEDED",
            "ai_generated": True, "non_authoritative": True, "usage": usage}
    def mock_agent(route):
        request = route.request
        assert request.method == "POST" and request.post_data_json["provider_api_key"] == sentinel
        calls.append(request.url)
        if request.url.endswith("/chat"):
            assert request.post_data_json["message"] == "这个 Run 有哪些局限？"
            route.fulfill(json={**base, "scope_notice": summary, "answer": "离线测试答复，当前资料有限。",
                                "citations": [citation], "advisory_status": "UNVERIFIED"})
        else:
            assert request.post_data_json["task"] == "EXPLAIN_POSTURE"
            route.fulfill(json={**base, "result": {"schema_version": "1.0", "summary": summary,
                                "summary_citations": [citation], "claims": [], "recommendations": [], "caveats": [],
                                "ai_advisory": {"status": "UNVERIFIED", "language": "zh-CN",
                                                "text": "离线测试报告。", "citations": [citation]}}})
    page.route(endpoint, mock_agent)
    page.route(endpoint + "/chat", mock_agent)
    page.get_by_role("button", name="生成快照分析", exact=True).click()
    page.get_by_text("快照分析 · 展开 Trusted Facts 与 AI 解读", exact=True).click()
    expect(page.get_by_text("离线测试报告。", exact=True)).to_be_visible()
    page.locator("#agent-chat-input").fill("这个 Run 有哪些局限？")
    page.get_by_role("button", name="发送", exact=True).click()
    expect(page.get_by_text("离线测试答复，当前资料有限。", exact=True)).to_be_visible()
    expect(page.get_by_text("ANALYSIS_RUN:" + run, exact=True).last).to_be_visible()
    assert calls == [endpoint, endpoint + "/chat"]
    stored = page.evaluate("() => [Object.entries(localStorage), Object.entries(sessionStorage), document.cookie, location.href]")
    assert sentinel not in json.dumps(stored)
    page.screenshot(path=out / "06-live-agent-fixture.png")
    page.unroute(endpoint)
    page.unroute(endpoint + "/chat")
    print("PASS Live browser Agent snapshot and chat rendering, same Run and in-memory Provider key (mock HTTP)")


def live_flow(browser, root, out, first, second, build):
    context = browser.new_context(viewport={"width": 1440, "height": 900})
    page = context.new_page()
    statuses = []
    errors = []
    console = []
    exchange = []
    responses = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on("console", lambda message: console.append(message.text) if message.type == "error" else None)
    def response(event):
        if event.url.startswith(LIVE + MANAGE):
            if event.url.endswith("/session"):
                exchange.append(event.status)
        if event.status >= 400 and event.url.startswith(LIVE):
            statuses.append((event.url.removeprefix(LIVE).split("?")[0], event.status))
    page.on("response", response)
    def finished(request):
        if not request.url.startswith(LIVE + MANAGE) or request.url.endswith("/session"):
            return
        event = request.response()
        if event:
            try:
                responses.append((request.url.removeprefix(LIVE + MANAGE), event.body()))
            except Error:
                pass
    page.on("requestfinished", finished)

    page.goto(LIVE)
    expect(page.get_by_text("尚未连接 Kubernetes 集群。")).to_be_visible()
    select_settings(page)
    expect(page.get_by_role("alert")).to_contain_text("尚未建立")
    expect(page.locator("#connection-file")).to_be_disabled()

    # Use the same one-time handoff page that the desktop launcher opens.
    handoff = fixtures["prepare_handoff"](root, LIVE)
    proof = re.search(r'name="proof" value="([a-f0-9]{64})"', handoff.read_text("utf-8"))[1]
    try:
        page.goto(handoff.as_uri(), wait_until="commit")
    except Exception as error:
        if "ERR_ABORTED" not in str(error):
            raise
    page.wait_for_url(LIVE + "/", timeout=15000)
    expect(page.get_by_text(f"版本 {build['version']} · Build ID {build['revision'][:12]}")).to_be_visible()
    assert exchange == [303] and not handoff.exists()
    cookies = context.cookies(LIVE + MANAGE)
    session = next(cookie for cookie in cookies if cookie["name"] == "__Secure-kgf_connection")
    assert session["secure"] and session["httpOnly"] and session["sameSite"] == "Strict"
    assert session["path"] == MANAGE
    select_settings(page)
    expect(page.locator("#connection-file")).to_be_enabled()
    expect(page.locator("#connection-operator")).to_have_count(0)
    page.screenshot(path=out / "01-live-settings.png")

    button = page.get_by_role("button", name="验证连接", exact=True)
    apply = page.get_by_role("button", name="应用配置", exact=True)
    invalid_tls = json.loads(first.bundle())
    invalid_tls["clusters"][0]["cluster"]["certificate-authority-data"] = (
        json.loads(second.bundle())["clusters"][0]["cluster"]["certificate-authority-data"])
    set_file(page, invalid_tls)
    button.click()
    expect(page.get_by_text("TLS 验证失败", exact=False)).to_be_visible(timeout=25000)
    expect(apply).to_be_disabled()
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        unavailable = json.loads(first.bundle())
        unavailable["clusters"][0]["cluster"]["server"] = f"https://127.0.0.1:{unused.getsockname()[1]}"
        set_file(page, unavailable)
        button.click()
        expect(page.get_by_text("API Server 不可达", exact=False)).to_be_visible(timeout=25000)
        expect(apply).to_be_disabled()

    set_file(page, first)
    first.fail = True
    button.click()
    expect(page.get_by_text("Kubernetes 认证失败（HTTP 401）", exact=False)).to_be_visible(timeout=25000)
    expect(apply).to_be_disabled()
    first.fail = False
    first.deny_review = True
    button.click()
    expect(page.get_by_text("Kubernetes 拒绝权限探测（HTTP 403）")).to_be_visible(timeout=25000)
    expect(apply).to_be_disabled()
    first.deny_review = False
    first.deny_permissions = True
    button.click()
    expect(page.get_by_role("table")).to_be_visible(timeout=25000)
    expect(page.get_by_text("DENIED", exact=True).first).to_be_visible()
    expect(apply).to_be_disabled()
    first.deny_permissions = False
    button.click()
    expect(apply).to_be_enabled(timeout=25000)
    page.screenshot(path=out / "02-validated-context.png")
    apply.click()
    expect(page.get_by_text("新连接已生效", exact=True)).to_be_visible(timeout=55000)
    expect(page.get_by_role("button", name="选择工作负载 lab/example")).to_be_visible(timeout=25000)
    applied = page.request.get(LIVE + "/health").json()["connection"]
    select_settings(page)
    expect(page.locator("#connection-file")).to_be_enabled()
    first.fail = True
    page.get_by_role("button", name="工作负载", exact=True).click()
    page.reload()
    expect(page.get_by_text("AUTHENTICATION_FAILED", exact=False)).to_be_visible(timeout=20000)
    first.fail = False
    page.get_by_role("button", name="重试读取").click()
    expect(page.get_by_role("button", name="选择工作负载 lab/example")).to_be_visible()

    select_settings(page)
    expect(page.locator("#connection-file")).to_be_enabled()
    set_file(page, second)
    button.click()
    expect(apply).to_be_enabled(timeout=25000)
    second.fail = True
    apply.click()
    expect(page.get_by_text("已恢复上一连接", exact=False)).to_be_visible(timeout=70000)
    assert page.request.get(LIVE + "/health").json()["connection"] == applied
    page.screenshot(path=out / "03-rollback.png")

    sentinels = (proof, session["value"], first.token, second.token)
    assert all(value not in page.content() for value in sentinels)
    assert all(value not in json.dumps(page.evaluate("() => [Object.entries(localStorage), Object.entries(sessionStorage), document.cookie, location.href]"))
               for value in sentinels)
    assert {"", "/inspect", "/validate", "/apply"} <= {route for route, _ in responses}
    for _, body in responses:
        assert all(value.encode() not in body for value in sentinels)
    install = hashlib.sha256(str(root).lower().encode()).hexdigest()[:32]
    registry = Path(os.environ["APPDATA"]) / "KubeGuardFusion/connections" / install
    files = [*registry.glob("*.dpapi"), *registry.glob("*.json"), *registry.glob("data/*/*.db*"),
             *root.glob("var/desktop/*.log")]
    assert any(file.suffix == ".db" for file in files)
    for file in files:
        wire = file.read_bytes()
        assert all(value.encode() not in wire for value in sentinels), file.name
    assert not errors, errors
    assert all(message.startswith("Failed to load resource:") for message in console), console
    expected = {
        (MANAGE, 401), ("/api/v1/workloads", 503), ("/api/v1/workloads", 409),
    }
    assert set(statuses) <= expected, statuses
    context.close()
    print("PASS browser handoff, strict cookie, 401/403/partial permission UI, activation, workload retry, rollback and sentinel checks")
    print("Live HTTP negative controls observed:", sorted(set(statuses)))

    agent_context = browser.new_context(viewport={"width": 1440, "height": 900})
    try:
        agent_page = agent_context.new_page()
        agent_page.goto(LIVE)
        verify_live_agent_ui(agent_page, out)
    finally:
        agent_context.close()


def replay_flow(browser, out):
    context = browser.new_context(viewport={"width": 1440, "height": 900})
    context.route("**/*", lambda route: route.continue_() if route.request.url.startswith(REPLAY + "/") else route.abort())
    page = context.new_page()
    errors = []
    failures = []
    requests = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on("console", lambda message: errors.append(message.text) if message.type == "error" else None)
    page.on("response", lambda response: failures.append(response.status) if response.status >= 400 else None)
    page.on("request", lambda request: requests.append(request.url))
    page.goto(REPLAY)
    expect(page.get_by_text("Replay Mode · 历史回放 · 非实时集群状态")).to_be_visible()
    expect(page.get_by_role("button", name="设置", exact=True)).to_have_count(0)
    catalog = page.request.get(REPLAY + "/api/v1/replay/catalog").json()["cases"]
    for case in catalog:
        for entry in case["entries"]:
            page.get_by_role("button", name="查看" + entry["label"], exact=True).click()
            expect(page.get_by_label("实验详情")).to_be_visible()
            expect(page.get_by_text("Evidence 引用", exact=True)).to_be_visible()
            if case["id"] == "agent":
                expect(page.get_by_role("heading", name="存档 Agent 结果")).to_be_visible()
                expect(page.get_by_text("UNVERIFIED", exact=True)).to_be_visible()
                with page.expect_response(lambda response: response.url.endswith("/analyses/" + entry["analysis_run_id"])) as bound:
                    page.get_by_role("button", name="查看同一 Run 的 Q5 快照").click()
                assert bound.value.json()["analysis_run_id"] == entry["analysis_run_id"]
                page.screenshot(path=out / "04-replay-agent.png")
            elif case["id"] == "response":
                expect(page.get_by_role("heading", name="Response Gateway 审计")).to_be_visible()
                expect(page.get_by_text("ROLLED_BACK", exact=True)).to_be_visible()
            else:
                expect(page.get_by_role("tab").first).to_be_visible()
                if case["id"] == "q5":
                    expect(page.get_by_text(re.compile(r"45\s*/\s*100")).first).to_be_visible()
            page.get_by_role("button", name="返回实验案例").click()
    for route in (MANAGE + "/session", MANAGE + "/inspect", MANAGE + "/apply", "/api/v1/analyses",
                  "/api/v1/analyses/fixture/agent", "/api/v1/response-actions/preview"):
        response = page.request.post(REPLAY + route, data={})
        assert response.status == 403 and response.json()["code"] == "REPLAY_READ_ONLY"
    assert not errors and not failures and all(url.startswith(REPLAY + "/") for url in requests), (errors, failures)
    page.set_viewport_size({"width": 430, "height": 900})
    assert page.evaluate("() => document.documentElement.scrollWidth <= innerWidth")
    page.screenshot(path=out / "05-replay-narrow.png")
    context.close()
    print(f"PASS offline Replay {sum(len(case['entries']) for case in catalog)} entries, Q1–Q5, Evidence, Agent same Run, Response audit and write prohibition")


def verify_port_conflict(root):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 18087))
        listener.listen()
        assert launched(root, "启动 Live.cmd", "-NoBrowser", check=False) != 0
        with socket.create_connection(("127.0.0.1", 18087), timeout=2):
            peer, _ = listener.accept()
            peer.close()
    print("PASS unrelated listener remains running on port conflict")


def verify_replay_hashes(root):
    digest_file = root / "REPLAY-SHA256SUMS.txt"
    for line in digest_file.read_text("utf-8").splitlines():
        digest, relative = line.split("  ", 1)
        with (root / relative).open("rb") as artifact:
            assert hashlib.file_digest(artifact, "sha256").hexdigest() == digest, relative
    print("PASS Replay databases, metadata and evidence SHA-256 after browser use")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    root = args.package.resolve(strict=True)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=True)
    build = json.loads((root / "BUILD.json").read_bytes())
    with sync_playwright() as playwright, tempfile.TemporaryDirectory(prefix="kgf-browser-qa-") as tmp:
        browser = playwright.chromium.launch(channel="msedge")
        first = fixtures["FixtureAPI"](Path(tmp), "browser-a", str(uuid.uuid4()))
        second = fixtures["FixtureAPI"](Path(tmp), "browser-b", str(uuid.uuid4()))
        try:
            launched(root, "启动 Live.cmd", "-NoBrowser")
            pid = read_desktop_record(root)["pid"]
            launched(root, "启动 Live.cmd", "-NoBrowser")
            assert read_desktop_record(root)["pid"] == pid
            print("PASS Windows launcher and duplicate start reuse one supervisor")
            live_flow(browser, root, out, first, second, build)
            launched(root, "停止演示.cmd")
            verify_port_conflict(root)
            launched(root, "启动演示.cmd", "-NoBrowser")
            replay_flow(browser, out)
            verify_replay_hashes(root)
        finally:
            launched(root, "停止演示.cmd")
            first.close()
            second.close()
            browser.close()


if __name__ == "__main__":
    main()
