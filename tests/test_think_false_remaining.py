"""The remaining qwen3 calls: WF1, WF3, WF5, WF6, WF8 and the narrative drafter.

Ollama 0.35 ignores the /no_think prompt prefix, so a request has to carry
"think": false or qwen3 reasons before it answers (see test_wf10_wf11_digests).
Each test runs the node straight out of the export against the mock Ollama and
checks every /api/generate request it sends, retries included. It then builds
the Discord and TheHive bodies the way Shuffle does, because a body that is not
valid JSON is a silent 400 and a missing message.
"""
import json

import pytest

from shuffle_harness import MockLab, http_body, run_node, upstream

WF1 = "wf1-threat-enrichment.json"
WF3 = "wf3-detection-gaps.json"
WF5 = "wf5-daily-triage.json"
WF6 = "wf6-model-drift.json"
WF8 = "wf8-log-anomaly.json"
NARRATIVE = "wf-narrative.json"

THINKING_ONLY = "<think>only reasoning</think>"  # stripped to nothing, which is what triggers a retry
ELK = {"elk_user": "elastic", "elk_pass": "not-a-real-password"}


@pytest.fixture
def lab_factory():
    labs = []

    def make(script, search=None):
        lab = MockLab(script, search)
        labs.append(lab)
        return lab

    yield make
    for lab in labs:
        lab.close()


def thinking_off(lab, calls, model="qwen3:8b"):
    """The node made `calls` generate requests and every one of them turns thinking off."""
    flags = [r.get("think", "missing") for r in lab.requests]
    assert flags == [False] * calls and all(flag is False for flag in flags), flags
    assert all(r["model"] == model for r in lab.requests)
    assert all(r["prompt"].startswith("/no_think ") for r in lab.requests)


# --- WF1: Threat Enrichment, evaluate_score (two separate payloads) ---

# The alert has flow fields, so evaluate_score asks the ML scorer about it (see test_wf1_threat_enrichment).
ALERT = {"rule": {"id": "5712", "level": 10, "description": "sshd: brute force trying to get access to the system"},
         "agent": {"name": "smokehouse"}, "data": {"src_ip": "203.0.113.50", "dest_ip": "192.168.1.20"}}
PARSED = {"src_ip": "203.0.113.50", "rule_level": 10, "rule_id": "5712",
          "rule_description": "sshd: brute force trying to get access to the system",
          "agent_name": "smokehouse", "timestamp": "2026-11-29T12:00:00Z", "should_enrich": "true"}
# Below the auto-block bar (score 90), so the run alerts without blocking.
ABUSEIPDB = {"abuseConfidenceScore": 85, "totalReports": 40, "countryCode": "NL", "isp": "Example Hosting",
             "domain": "example.net", "isWhitelisted": False}
HIGH_ML = {"ml_score": 0.93, "ml_label": "malicious", "features": {"failed_logins_1h": 212, "distinct_users": 14}}
LOW_ML = {"ml_score": 0.12, "ml_label": "benign", "features": {}}
TRIAGE = "Brute force from a hosting range. Block the address and review smokehouse auth logs."
EXPLANATION = "A burst of failed logins across many users drove the score."


def evaluate_score(lab):
    # evaluate_score has brisket's address written into it, so each call is pointed
    # at the mock lab. Every pattern has to match exactly once (see run_node).
    hosts = [
        (r'"http://[\d.]+:5002/score"', f'"{lab.url}/score"'),
        (r'"http://[\d.]+:11434/api/generate",(\s+data=payload\.encode\(\))', rf'"{lab.url}/api/generate",\1'),
        (r'"http://[\d.]+:11434/api/generate",(\s+data=payload, headers)', rf'"{lab.url}/api/generate",\1'),
    ]
    abuseipdb = {"action": {"label": "abuseipdb_check"},
                 "result": json.dumps({"success": True, "status": 200, "body": {"data": ABUSEIPDB}})}
    result, _ = run_node(WF1, "evaluate_score", {}, [upstream("parse_alert", PARSED), abuseipdb],
                         execution_argument=json.dumps(ALERT), retime=hosts)
    return result


def test_wf1_triage_and_ml_explainer_both_turn_thinking_off(lab_factory):
    lab = lab_factory([("ok", TRIAGE), ("ok", EXPLANATION)], search={"/score": HIGH_ML})
    result = evaluate_score(lab)

    thinking_off(lab, 2, model="gemma4:e4b")  # WF1 is the trial for this model
    assert (result["triage"], result["ml_explanation"]) == (TRIAGE, EXPLANATION)
    assert (result["should_alert"], result["should_block"]) == ("true", "false")
    alert = http_body(WF1, "discord_alert", {"evaluate_score": result})  # raises on invalid JSON
    case = http_body(WF1, "thehive_case", {"evaluate_score": result})
    assert TRIAGE in alert["content"] and EXPLANATION in alert["content"]
    assert EXPLANATION in case["description"] and case["severity"] == 2


def test_wf1_triage_alone_turns_thinking_off(lab_factory):
    lab = lab_factory([("ok", TRIAGE)], search={"/score": LOW_ML})
    result = evaluate_score(lab)

    thinking_off(lab, 1, model="gemma4:e4b")  # the ML explainer only runs at ml_score 0.7 and up
    assert (result["triage"], result["ml_explanation"]) == (TRIAGE, "")
    assert TRIAGE in http_body(WF1, "discord_alert", {"evaluate_score": result})["content"]


# --- WF3: Detection Gap Analyzer, analyze_gaps ---

CALDERA = {"operation": "discovery-drill", "total_links": 12, "techniques": [
    {"id": "T1018", "name": "Remote System Discovery"},
    {"id": "T1057", "name": "Process Discovery"},
    {"id": "T1082", "name": "System Information Discovery"}]}
WAZUH = {"detected_techniques": [{"id": "T1057", "count": 4}]}
ADVICE = "T1018: alert on arp and net view sweeps.\nT1082: alert on systeminfo from workstations."


def test_wf3_gap_recommendations_turn_thinking_off(lab_factory):
    lab = lab_factory([("ok", ADVICE)])
    result, _ = run_node(WF3, "analyze_gaps", {"ollama_url": lab.url},
                         [upstream("query_caldera", CALDERA), upstream("query_wazuh_detections", WAZUH)])

    thinking_off(lab, 1)
    assert (result["gap_count"], result["detected_count"]) == (2, 1)
    case = http_body(WF3, "create_thehive_case", {"analyze_gaps": result})
    report = http_body(WF3, "discord_report", {"analyze_gaps": result})
    assert "T1018: alert on arp and net view sweeps." in case["description"]
    assert "Gaps: 2 techniques undetected" in report["content"]


# --- WF5: Daily Alert Cluster Triage, classify_clusters (one payload, reused by the retry) ---

CLUSTERS = {"clusters": [
    {"rule_description": "sshd: authentication failed", "agent": "smokehouse", "count": 1240, "max_level": 5},
    {"rule_description": "Windows logon failure", "agent": "DC01", "count": 37, "max_level": 10}]}
VERDICTS = json.dumps({"clusters": [
    {"id": 1, "classification": "ROUTINE", "reason": "known noisy scanner"},
    {"id": 2, "classification": "INVESTIGATE", "reason": "unusual for this host"}]})


@pytest.mark.parametrize("script, calls", [
    ([("ok", VERDICTS)], 1),
    ([("ok", THINKING_ONLY), ("ok", VERDICTS)], 2),
], ids=["first reply", "retry after an empty reply"])
def test_wf5_cluster_triage_turns_thinking_off(lab_factory, script, calls):
    lab = lab_factory(script)
    result, _ = run_node(WF5, "classify_clusters", {"ollama_url": lab.url}, [upstream("query_clusters", CLUSTERS)])

    thinking_off(lab, calls)
    assert [c["classification"] for c in result["classifications"]] == ["ROUTINE", "INVESTIGATE"]
    report = http_body(WF5, "discord_report", {"classify_clusters": result})
    assert "known noisy scanner" in report["content"]


# --- WF6: Model Drift Detector, detect_drift (the LLM only runs on significant drift) ---

DRIFT = {"stats": {"mean_score": 0.62, "median_score": 0.6, "p95_score": 0.97, "pct_above_threshold": 58.0,
                   "pct_malicious": 55.0, "sample_size": 500},
         "baseline": {"mean_score": 0.30, "p95_score": 0.70, "pct_malicious": 20.0, "consecutive_stable": 3}}
CAUSE = "Scores rose after the new scanner rules landed."


def test_wf6_drift_explanation_turns_thinking_off(lab_factory):
    lab = lab_factory([("ok", CAUSE)])
    result, _ = run_node(WF6, "detect_drift", {"ollama_url": lab.url}, [upstream("sample_and_score", DRIFT)])

    thinking_off(lab, 1)
    assert (result["drift_status"], result["llm_explanation"]) == ("SIGNIFICANT_DRIFT", CAUSE)
    # The explanation reaches Discord through write_elk, so build the body from its output.
    written, _ = run_node(WF6, "write_elk", {"elk_url": lab.url, **ELK}, [upstream("detect_drift", result)])
    notice = http_body(WF6, "discord_notify", {"write_elk": written})
    assert notice["content"].endswith("\n" + CAUSE)


# --- WF8: Log Anomaly Finder, classify_anomalies (one payload, sent per group and again on retry) ---

def candidate(rule, agent):
    return {"type": "new_rule", "rule_id": "100200", "rule_description": rule, "agent": agent, "count": 2,
            "sample": {"full_log": "service installed", "rule": {"mitre": {"technique": ["T1543"]}}}}


RARE = {"internal_candidates": [candidate("New service installed", "DC01")],
        "honeypot_candidates": [candidate("WordPress login burst", "gcp-vm")]}
ITEMS = json.dumps({"items": [{"id": 1, "classification": "ANOMALOUS", "reason": "service is new on this host"}]})


@pytest.mark.parametrize("script, calls", [
    ([("ok", ITEMS), ("ok", ITEMS)], 2),
    ([("ok", ""), ("ok", ITEMS), ("ok", ""), ("ok", ITEMS)], 4),
], ids=["one call per group", "each group retries after an empty reply"])
def test_wf8_anomaly_classification_turns_thinking_off(lab_factory, script, calls):
    lab = lab_factory(script)
    result, _ = run_node(WF8, "classify_anomalies", {"ollama_url": lab.url}, [upstream("query_rare_patterns", RARE)])

    thinking_off(lab, calls)
    assert result["summary"]["anomalous_count"] == 2
    # The report reaches Discord through write_elk, so build the body from its output.
    written, _ = run_node(WF8, "write_elk", {"elk_url": lab.url, **ELK}, [upstream("classify_anomalies", result)])
    report = http_body(WF8, "discord_internal", {"write_elk": written})
    assert "service is new on this host" in report["content"]


# --- WF-NARRATIVE: Escalation Narrative Drafter, draft_narrative (one payload, two attempts) ---

CASE = {"_id": "~4242", "caseId": 42, "title": "SSH brute force against smokehouse", "severity": 2,
        "status": "Open", "tags": ["ssh", "brute-force"],
        "description": "Repeated failed logins from one external address.", "customFields": {}}
OBSERVABLE = {"dataType": "ip", "data": "203.0.113.50", "ioc": True}
DRAFT = "Summary: repeated failed SSH logins against smokehouse.\nNext steps: confirm no successful login."


@pytest.mark.parametrize("script, calls", [
    ([("ok", DRAFT)], 1),
    ([("ok", THINKING_ONLY), ("ok", DRAFT)], 2),
], ids=["first attempt", "second attempt after an empty reply"])
def test_narrative_draft_turns_thinking_off(lab_factory, script, calls):
    lab = lab_factory(script, search={"/api/case/_search": [CASE], "/api/case/artifact/_search": [OBSERVABLE]})
    variables = {"thehive_url": lab.url, "thehive_api_key": "not-a-real-key", "ollama_url": lab.url}
    result, _ = run_node(NARRATIVE, "draft_narrative", variables, execution_argument='{"case_number": 42}')

    thinking_off(lab, calls)
    assert (result["found"], result["observable_count"]) == ("true", 1)
    post = http_body(NARRATIVE, "post_discord", {"draft_narrative": result})
    assert post["content"].endswith("Next steps: confirm no successful login.")
