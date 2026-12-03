"""Text that reaches a Discord or TheHive body is spliced in raw by Shuffle.

A double quote, a backslash, a tab or a newline in that text makes the body
invalid JSON. Discord answers 400 and the message is lost, while Shuffle still
marks the send as SUCCESS. Model replies, rule descriptions, ISP names and
error text all carry such characters sooner or later, so each test feeds a
node hostile text and builds the body the way Shuffle does (http_body raises
on invalid JSON).

Three related faults are covered too: a report clipped between the backslash
and the n of a line separator, WF3 losing its line breaks, and WF8 reporting
a failed LLM call as "all noise".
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

HOSTILE = 'He said "block it" at C:\\Temp\\x\tnow.\nSecond line.'
CLEAN = "He said 'block it' at C:Tempx now. Second line."  # the same text made safe, on one line
ELK = {"elk_user": "elastic", "elk_pass": "not-a-real-password"}


@pytest.fixture
def lab_factory():
    labs = []

    def make(script=(), search=None):
        lab = MockLab(script, search)
        labs.append(lab)
        return lab

    yield make
    for lab in labs:
        lab.close()


def never_cut_mid_separator(texts, limit):
    """Every clipped text fits the limit, ends with the ellipsis and never ends in half a separator.

    `texts` comes from a sweep that slides the line separators across the cut one
    character at a time, so one of them is guaranteed to straddle it.
    """
    texts = list(texts)
    assert texts and all(len(t) <= limit and t.endswith("...") for t in texts)
    assert not any(t.endswith("\\...") for t in texts)


# --- WF1: evaluate_score feeds the Discord alert and the TheHive case ---

# The alert has flow fields, so evaluate_score asks the ML scorer about it (see test_wf1_threat_enrichment).
ALERT = {"rule": {"id": "5712", "level": 10, "description": "sshd: brute force trying to get access to the system"},
         "agent": {"name": "smokehouse"}, "data": {"src_ip": "203.0.113.50", "dest_ip": "192.168.1.20"}}
PARSED = {"src_ip": "203.0.113.50", "rule_level": 10, "rule_id": "5712",
          "rule_description": 'sshd: "brute force" on C:\\hosts', "agent_name": "smokehouse",
          "timestamp": "2026-11-29T12:00:00Z", "should_enrich": "true"}
ABUSEIPDB = {"abuseConfidenceScore": 85, "totalReports": 40, "countryCode": "NL", "isp": 'Evil "Hosting" Ltd',
             "domain": "evil\\example.net", "isWhitelisted": False}
HIGH_ML = {"ml_score": 0.93, "ml_label": "malicious", "features": {"failed_logins_1h": 212}}


def test_wf1_hostile_text_keeps_the_alert_and_case_bodies_valid(lab_factory):
    lab = lab_factory([("ok", HOSTILE), ("ok", HOSTILE)], search={"/score": HIGH_ML})
    hosts = [  # evaluate_score has brisket's address written into it; each pattern must match exactly once
        (r'"http://[\d.]+:5002/score"', f'"{lab.url}/score"'),
        (r'"http://[\d.]+:11434/api/generate",(\s+data=payload\.encode\(\))', rf'"{lab.url}/api/generate",\1'),
        (r'"http://[\d.]+:11434/api/generate",(\s+data=payload, headers)', rf'"{lab.url}/api/generate",\1'),
    ]
    abuseipdb = {"action": {"label": "abuseipdb_check"},
                 "result": json.dumps({"success": True, "status": 200, "body": {"data": ABUSEIPDB}})}
    result, _ = run_node(WF1, "evaluate_score", {}, [upstream("parse_alert", PARSED), abuseipdb],
                         execution_argument=json.dumps(ALERT), retime=hosts)

    assert (result["triage"], result["ml_explanation"]) == (CLEAN, CLEAN)
    assert (result["isp"], result["domain"]) == ("Evil 'Hosting' Ltd", "evilexample.net")
    assert result["rule_description"] == "sshd: 'brute force' on C:hosts"
    alert = http_body(WF1, "discord_alert", {"evaluate_score": result})  # raises on invalid JSON
    case = http_body(WF1, "thehive_case", {"evaluate_score": result})
    assert CLEAN in alert["content"] and "Evil 'Hosting' Ltd" in alert["content"]
    assert CLEAN in case["description"] and case["title"].startswith("[Auto] sshd: 'brute force'")
    assert (result["should_alert"], result["severity"], case["severity"]) == ("true", 2, 2)  # non-strings untouched


# --- WF3: analyze_gaps feeds the TheHive case and the Discord summary ---

CALDERA = {"operation": "discovery-drill", "total_links": 12, "techniques": [
    {"id": "T1018", "name": "Remote System Discovery"},
    {"id": "T1057", "name": "Process Discovery"},
    {"id": "T1082", "name": "System Information Discovery"}]}
WAZUH = {"detected_techniques": [{"id": "T1057", "count": 4}]}


def analyze_gaps(lab, caldera=CALDERA):
    result, _ = run_node(WF3, "analyze_gaps", {"ollama_url": lab.url},
                         [upstream("query_caldera", caldera), upstream("query_wazuh_detections", WAZUH)])
    return result


def test_wf3_report_and_summary_keep_their_line_breaks(lab_factory):
    advice = "T1018: alert on arp and net view sweeps.\nT1082: alert on systeminfo from workstations."
    result = analyze_gaps(lab_factory([("ok", advice)]))

    summary = http_body(WF3, "discord_report", {"analyze_gaps": result})
    case = http_body(WF3, "create_thehive_case", {"analyze_gaps": result})
    assert summary["content"].split("\n") == [
        "**Detection Gap Analysis: discovery-drill**",
        "Coverage: 33.3% (1/3 techniques detected)",
        "Gaps: 2 techniques undetected",
        "Top gaps: T1018, T1082",
    ]
    assert case["description"].split("\n") == [
        "Detection Gap Analysis: discovery-drill",
        "Executed: 3 techniques (12 links) | Detected: 1 | Gaps: 2 | Coverage: 33.3%",
        "",
        "DETECTED:",
        "[OK] T1057 Process Discovery (4 alerts)",
        "",
        "GAPS (not detected):",
        "[MISS] T1018 Remote System Discovery",
        "[MISS] T1082 System Information Discovery",
        "",
        "RECOMMENDATIONS:",
        "T1018: alert on arp and net view sweeps.",
        "T1082: alert on systeminfo from workstations.",
    ]


def test_wf3_hostile_advice_keeps_both_bodies_valid(lab_factory):
    result = analyze_gaps(lab_factory([("ok", "T1018: " + HOSTILE)]))

    case = http_body(WF3, "create_thehive_case", {"analyze_gaps": result})
    http_body(WF3, "discord_report", {"analyze_gaps": result})
    assert case["description"].split("\n")[-2:] == ["T1018: He said 'block it' at C:Tempx now.", "Second line."]


def test_wf3_long_report_is_never_clipped_mid_separator(lab_factory):
    lab = lab_factory()
    names = [{"id": f"T{1000 + i}", "name": f"Technique number {i}"} for i in range(140)]
    clipped = []
    for pad in range(60):  # the operation name sits on line one, so each step slides every separator by one
        result = analyze_gaps(lab, {"operation": "x" * pad, "total_links": 1, "techniques": names})
        http_body(WF3, "create_thehive_case", {"analyze_gaps": result})  # raises on a dangling backslash
        clipped.append(result["thehive_description"])
    never_cut_mid_separator(clipped, 3000)


# --- WF5: classify_clusters builds the Discord report ---

def clusters(count, agent="smokehouse"):
    return {"clusters": [{"rule_description": f'sshd: "auth" failed C:\\x {i}', "agent": agent, "count": 1240 + i,
                          "max_level": 5} for i in range(count)]}


def classify_clusters(lab, data):
    result, _ = run_node(WF5, "classify_clusters", {"ollama_url": lab.url}, [upstream("query_clusters", data)])
    return result


def test_wf5_hostile_text_keeps_the_report_body_valid(lab_factory):
    verdicts = json.dumps({"clusters": [{"id": 1, "classification": "ROUTINE", "reason": 'known "noisy"\tscanner \\ ok'}]})
    result = classify_clusters(lab_factory([("ok", verdicts)]), clusters(1))

    report = http_body(WF5, "discord_report", {"classify_clusters": result})
    assert report["content"].split("\n") == [
        "**Daily Alert Cluster Triage (last 24h)**",
        "ROUTINE: 1",
        "[RTN] sshd: 'auth' failed C:x 0 on smokehouse (1,240 alerts) - known 'noisy' scanner  ok",
    ]


def test_wf5_long_report_is_never_clipped_mid_separator(lab_factory):
    lab = lab_factory()  # the fallback reply is not JSON, so every cluster is kept for review
    clipped = []
    for pad in range(130):  # longer than one report line, so a separator crosses the cut
        result = classify_clusters(lab, clusters(30, agent="a" * pad))
        http_body(WF5, "discord_report", {"classify_clusters": result})
        clipped.append(result["discord_report"])
    never_cut_mid_separator(clipped, 1900)


# --- WF6: write_elk builds the Discord notice from detect_drift's output ---

DRIFT = {"stats": {"mean_score": 0.62, "median_score": 0.6, "p95_score": 0.97, "pct_above_threshold": 58.0,
                   "pct_malicious": 55.0, "sample_size": 500},
         "baseline": {"mean_score": 0.30, "p95_score": 0.70, "pct_malicious": 20.0, "consecutive_stable": 3}}


def drift_notice(lab, drift_result):
    written, _ = run_node(WF6, "write_elk", {"elk_url": lab.url, **ELK}, [upstream("detect_drift", drift_result)])
    return http_body(WF6, "discord_notify", {"write_elk": written})["content"]


def test_wf6_hostile_explanation_keeps_the_notice_body_valid(lab_factory):
    lab = lab_factory([("ok", HOSTILE)])
    result, _ = run_node(WF6, "detect_drift", {"ollama_url": lab.url}, [upstream("sample_and_score", DRIFT)])

    assert result["drift_status"] == "SIGNIFICANT_DRIFT"
    assert drift_notice(lab, result).split("\n") == [
        "Model Drift: SIGNIFICANT DRIFT | mean shift=0.32 | p95 shift=0.27", CLEAN]


def test_wf6_hostile_error_text_keeps_the_notice_body_valid(lab_factory):
    failed = {"drift_status": "ERROR", "error": 'No stats from sample_and_score: {"error":"index\\missing"}'}

    assert drift_notice(lab_factory(), failed) == (
        "Model Drift: CHECK FAILED | No stats from sample_and_score: {'error':'indexmissing'} | ")


# --- WF8: classify_anomalies builds the Discord report, write_elk passes it on ---

def candidate(rule, agent="DC01"):
    return {"type": "new_rule", "rule_id": "100200", "rule_description": rule, "agent": agent, "count": 2,
            "sample": {"full_log": "service installed", "rule": {"mitre": {"technique": ["T1543"]}}}}


def items(*rows):
    return json.dumps({"items": [{"id": i + 1, "classification": c, "reason": r} for i, (c, r) in enumerate(rows)]})


def anomaly_report(lab, internal):
    rare = {"internal_candidates": internal, "honeypot_candidates": []}
    result, _ = run_node(WF8, "classify_anomalies", {"ollama_url": lab.url}, [upstream("query_rare_patterns", rare)])
    written, _ = run_node(WF8, "write_elk", {"elk_url": lab.url, **ELK}, [upstream("classify_anomalies", result)])
    return result, http_body(WF8, "discord_internal", {"write_elk": written})["content"]


def test_wf8_hostile_text_keeps_the_report_body_valid(lab_factory):
    lab = lab_factory([("ok", items(("ANOMALOUS", HOSTILE)))])
    _, content = anomaly_report(lab, [candidate('New "service" installed C:\\svc')])

    assert content.split("\n") == [
        "**Log Anomaly Finder - Internal (last 24h)**",
        "1 rare patterns | ANOMALOUS: 1",
        "**ANOMALOUS:**",
        "- New 'service' installed C:svc on DC01 - " + CLEAN,
    ]


@pytest.mark.parametrize("script, reason", [
    ([("http", (500, "model exploded"))], "HTTP Error 500: Internal Server Error"),
    ([("ok", items())], "no usable classification returned"),
    ([("ok", "not json at all")], "Expecting value: line 1 column 1 (char 0)"),
], ids=["the call fails", "the model returns no items", "the reply is not JSON"])
def test_wf8_a_failed_classification_is_reported_not_called_noise(lab_factory, script, reason):
    result, content = anomaly_report(lab_factory(script), [candidate("New service installed")])

    assert result["internal_classifications"] == []
    assert content.split("\n") == [
        "**Log Anomaly Finder - Internal (last 24h)**",
        "1 rare patterns |",
        f"LLM unavailable: {reason}. None of these patterns were classified.",
    ]


def test_wf8_a_clean_run_still_says_all_noise(lab_factory):
    _, content = anomaly_report(lab_factory([("ok", items(("TRANSIENT", "one-off")))]), [candidate("New service installed")])

    assert content.split("\n")[-1] == "All patterns transient/noise/misconfig."
    assert "LLM unavailable" not in content


def test_wf8_long_report_is_never_clipped_mid_separator(lab_factory):
    six = items(*[("ANOMALOUS", "r" * 150)] * 3, *[("BLIND_SPOT", "r" * 150)] * 3)
    lab = lab_factory([("ok", six)] * 300)
    clipped = []
    for pad in range(300):  # longer than one report line, so a separator crosses the cut
        internal = [candidate("d" * 80, agent="a" * (150 + pad))] + [candidate("d" * 80, agent="a" * 150)] * 5
        result, _ = run_node(WF8, "classify_anomalies", {"ollama_url": lab.url},
                             [upstream("query_rare_patterns", {"internal_candidates": internal, "honeypot_candidates": []})])
        http_body(WF8, "discord_internal", {"write_elk": {"discord_internal": result["discord_internal"]}})
        clipped.append(result["discord_internal"])
    never_cut_mid_separator(clipped, 1950)


# --- WF-NARRATIVE: draft_narrative builds the Discord post ---

CASE = {"_id": "~4242", "caseId": 42, "title": 'SSH "brute force" on C:\\host', "severity": 2, "status": "Open",
        "tags": ["ssh"], "description": "Repeated failed logins from one external address.", "customFields": {}}


def narrative(lab, case=CASE):
    lab.search = {"/api/case/_search": [case], "/api/case/artifact/_search": []}
    variables = {"thehive_url": lab.url, "thehive_api_key": "not-a-real-key", "ollama_url": lab.url}
    result, _ = run_node(NARRATIVE, "draft_narrative", variables, execution_argument='{"case_number": 42}')
    return result


def test_narrative_hostile_draft_and_title_keep_the_post_body_valid(lab_factory):
    draft = 'Summary: "quoted" C:\\Temp\tpath.\r\n\nNext steps:\tcheck "auth".'
    result = narrative(lab_factory([("ok", draft)]))

    post = http_body(NARRATIVE, "post_discord", {"draft_narrative": result})
    assert post["content"].split("\n") == [
        "**DRAFT INCIDENT NARRATIVE - case #42: SSH 'brute force' on C:host**",
        "_AI draft from logged evidence. EDIT AND APPROVE before it goes in the ticket._",
        "",
        "Summary: 'quoted' C:Temp path.",
        "",
        "Next steps: check 'auth'.",
    ]


def test_narrative_long_draft_is_never_clipped_mid_separator(lab_factory):
    draft = "\n".join(f"Line {i:03d} of the narrative body." for i in range(90))
    lab = lab_factory([("ok", draft)] * 45)
    clipped = []
    for pad in range(45):  # longer than one draft line, so a separator crosses the cut
        result = narrative(lab, {**CASE, "title": "T" * (10 + pad)})
        http_body(NARRATIVE, "post_discord", {"draft_narrative": result})
        clipped.append(result["narrative_msg"])
    never_cut_mid_separator(clipped, 1900)
