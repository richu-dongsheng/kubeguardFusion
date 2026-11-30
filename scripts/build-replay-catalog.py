"""Build the competition index from reviewed archive records."""

import argparse
from contextlib import closing
import json
from pathlib import Path
import runpy
import sqlite3


EXPORT = runpy.run_path(str(Path(__file__).with_name("build-replay.py")))


def open_archive(path):
    return sqlite3.connect(path.resolve(strict=True).as_uri() + "?immutable=1", uri=True)


def read(path):
    return json.loads(path.read_bytes())


def evidence(db, run, *sources):
    marks = ",".join("?" for _ in sources)
    rows = db.execute(
        f"SELECT doc FROM evidence WHERE analysis_run_id=? AND source IN ({marks}) ORDER BY evidence_id",
        (run, *sources),
    )
    return [json.loads(doc) for (doc,) in rows]


def entry(label, acquisition_at, result, evidence_ids, **identity):
    return dict(label=label, acquisition_at=acquisition_at, kind="历史回放",
                result=result, evidence_ids=evidence_ids, **identity)


def run_entry(label, run, result, records):
    return entry(label, max(row["collected_at"] for row in records), result,
                 [row["evidence_id"] for row in records], analysis_run_id=run)


def case(case_id, title, purpose, boundary, entries, stage=None):
    return dict(id=case_id, title=title, purpose=purpose, boundary=boundary, entries=entries, stage=stage)


def incident(db, run):
    doc, = db.execute("SELECT doc FROM q4_runtime_incidents WHERE first_analysis_run_id=?", (run,)).fetchone()
    return json.loads(doc)


def build(root, history, reproduction):
    nginx, kyverno, positive, revoked, old_run, risk_run = EXPORT["RUNS"]
    nginx_evidence, = evidence(history, nginx, "TRIVY")
    nginx_scan = nginx_evidence["attributes"]
    kyverno_evidence, = evidence(history, kyverno, "TRIVY")
    signature = kyverno_evidence["attributes"]["image_summaries"][0]["signature_status"]
    config_evidence, = evidence(history, nginx, "KUBEGUARD")

    paths = []
    for label, run in (("授权正例", positive), ("撤权负例", revoked)):
        records = evidence(history, run, "NETWORK_ANALYZER", "RBAC_ANALYZER")
        network, = (record for record in records if record["source"] == "NETWORK_ANALYZER")
        artifact = read(root / "evidence" / network["raw_ref"])
        paths.append(run_entry(label, run, f"潜在攻击路径 {len(artifact.get('potential_paths') or [])} 条。", records))

    manifest = read(root / "reproduction.json")
    if manifest["historical_run_id"] != old_run:
        raise ValueError("Q4 reproduction references a different historical Run")
    new_run = manifest["analysis_run_id"]
    old_incident = incident(history, old_run)
    new_incident = incident(reproduction, new_run)
    old_ids = [row[0] for row in history.execute(
        "SELECT e.evidence_id FROM q4_incident_events e JOIN q4_runtime_incidents i USING(incident_id) "
        "WHERE i.first_analysis_run_id=? ORDER BY e.evidence_id", (old_run,)
    )]
    new_ids = [row["evidence_id"] for row in manifest["evidence_ids"]]
    old_result = entry("原始历史结果", manifest["historical_analysis_at"],
                       f"原始 Incident 时间线 {len(old_incident['timeline'])} 条记录。", old_ids,
                       analysis_run_id=old_run, historical_analysis_at=manifest["historical_analysis_at"])
    new_result = entry("修复后离线复现", manifest["first_event_at"],
                       f"双源 Incident 时间线 {len(new_incident['timeline'])} 条记录。手工导入真实性未验证。",
                       new_ids, analysis_run_id=new_run)
    new_result.update(kind="离线复现", **{key: manifest[key] for key in (
        "first_event_at", "last_event_at", "historical_analysis_at", "reproduced_at",
    )})

    doc, = history.execute("SELECT doc FROM workload_profiles WHERE analysis_run_id=?", (risk_run,)).fetchone()
    profile = json.loads(doc)
    assessment = profile["q5_risk"]
    score = assessment["reference_score"]
    risk_ids = [row[0] for row in history.execute(
        "SELECT evidence_id FROM evidence WHERE analysis_run_id=? ORDER BY evidence_id", (risk_run,)
    )]
    risk_result = (f"参考风险 {score['score']}/100 · {score['risk_level']} · "
                   f"{len(assessment['blockers'])} 项 Gate Blockers。")
    agent = read(root / "agent.json")
    if agent["analysis_run_id"] != risk_run:
        raise ValueError("Agent record references a different historical Run")
    advisory = agent["result"]["ai_advisory"]
    agent_ids = [citation["id"] for citation in advisory.get("citations", []) if citation["kind"] == "EVIDENCE"]
    response = read(root / "response.json")

    return {"cases": [
        case("q1-nginx", "Q1 · Nginx 镜像扫描", "核查 Trivy 扫描结果与实际镜像快照。",
             "归档覆盖状态与漏洞明细以该 Run 为准。", [run_entry(
                 "Nginx 扫描", nginx, f"Trivy 记录 {nginx_scan['vulnerability_count']} 条漏洞。", [nginx_evidence],
             )], "Q1"),
        case("q1-cosign", "Q1 · Kyverno 签名验证", "查看历史 Cosign 验证状态和镜像 Digest。",
             "VERIFIED 针对当次镜像签名。归档保留历史 Q1 原因码及覆盖状态。", [run_entry(
                 "Kyverno Cosign", kyverno, f"Cosign 签名状态 {signature}。", [kyverno_evidence],
             )], "Q1"),
        case("q2", "Q2 · Deployment 配置 Finding", "核查实际部署的静态配置发现。",
             "Finding 对应该 Run 采集的配置。", [run_entry(
                 "部署配置 Finding", nginx, f"KubeGuard-Lite 记录 {config_evidence['attributes']['finding_count']} 项 Finding。", [config_evidence],
             )], "Q2"),
        case("q3", "Q3 · RBAC 正例与撤权负例", "对比同一实验对象两次采集的潜在路径。",
             "路径属于模型推导。两个结果分别属于各自 Run。", paths, "Q3"),
        case("q4", "Q4 · 双源 Incident", "对照历史原始结果和修复后的离线复现。",
             "MANUAL_IMPORT 的 authenticity_verified=false。可信状态保持 OPEN / POTENTIAL / LOW。", [old_result, new_result], "Q4"),
        case("q5", "Q5 · 参考风险与可信 Gate", "同时核对参考分和权威风险决策门禁。",
             "参考分是非权威指标。该 Run 的权威 RiskDecision 被 Gate 阻断。", [entry(
                 "参考风险", profile["completed_at"], risk_result, risk_ids, analysis_run_id=risk_run,
             )], "Q5"),
        case("agent", "Agent · 历史只读分析", "核对历史建议及其绑定的 Q5 快照。",
             "归档保留一条实际模型响应。引用类型和 ID 在详情展示。", [entry(
                 "历史 Agent 结果", agent["created_at"], f"AI Advisory · {advisory['status']}。", agent_ids,
                 analysis_run_id=risk_run, agent_id=agent["request_id"],
             )], "Q5"),
        case("response", "Response Gateway · 审批与回滚", "读取真实实验的有序审计记录。",
             "此历史 Action 的源引用与验证 Evidence 列表为空。回放界面仅展示审计记录。", [entry(
                 "历史响应审计", response["created_at"], f"{response['action_type']} · {response['action_state']}。",
                 response["verification_evidence_refs"] or [], action_id=response["action_id"],
             )]),
    ]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    root = parser.parse_args().archive
    with closing(open_archive(root / "history.db")) as history, closing(open_archive(root / "reproduction.db")) as reproduction:
        catalog = build(root, history, reproduction)
    EXPORT["write_reviewed"](root / "catalog.json", catalog)
    print(f"Indexed {len(catalog['cases'])} competition cases.")


if __name__ == "__main__":
    main()
