"""WF1 Threat Enrichment & Auto-Block: wiring faults that a single-node test does not see.

The TheHive nodes referenced $thehive_url and $thehive_api_key, which WF1 never
defined, while thehive_case carried the host and the key as literals. Shuffle
leaves an undefined $variable in place, so the existing-case lookup called a
URL that does not exist and every alert fell through to "create a new case".

Wazuh's Shuffle integration does not post the alert itself. It posts an envelope
(title, text, severity...) with the alert under all_fields. parse_alert read the
top level, so every alert looked like level 0 with no source IP, should_enrich
was always false and nothing after parse_alert ever ran.
"""
import json
import re

import pytest

from shuffle_harness import MockLab, http_body, load_workflow, node_param, run_node, upstream

WF1 = "wf1-threat-enrichment.json"


class RecordingLab(MockLab):
    """A MockLab that also keeps what was posted to the stand-in ML scorer."""

    def __init__(self, *args, **kwargs):
        self.scored = []
        super().__init__(*args, **kwargs)

    def search_reply(self, path, body):
        if path.endswith("/score"):
            self.scored.append(json.loads(body))
        return super().search_reply(path, body)


@pytest.fixture
def lab_factory():
    labs = []

    def make(script=(), search=None, kind=MockLab):
        lab = kind(script, search)
        labs.append(lab)
        return lab

    yield make
    for lab in labs:
        lab.close()


# --- TheHive wiring ---

def defined_variables(lab):
    """Only what the workflow defines, the way Shuffle substitutes: an undefined $name stays in the code as is."""
    names = [v["name"] for v in load_workflow(WF1)["workflow_variables"]]
    return {name: (lab.url if name.endswith("_url") else "not-a-real-value") for name in names}


def test_wf1_every_variable_a_node_uses_is_defined():
    wf = load_workflow(WF1)
    defined = {v["name"] for v in wf["workflow_variables"]}
    nodes = {a["label"] for a in wf["actions"]}
    used = set()
    for action in wf["actions"]:
        for param in action["parameters"]:
            used |= set(re.findall(r"\$([a-z_][a-z0-9_]*)", str(param.get("value", ""))))

    assert used - nodes - defined == set()


def test_wf1_thehive_case_takes_its_host_and_key_from_the_variables():
    wf = load_workflow(WF1)

    assert node_param(wf, "thehive_case", "url") == "$thehive_url/api/case"
    assert node_param(wf, "thehive_case", "headers").split("\n") == [
        "Authorization: Bearer $thehive_api_key", "Content-Type: application/json"]


def test_wf1_existing_case_lookup_reaches_thehive(lab_factory):
    open_case = {"id": "~77", "caseId": 12, "status": "Open", "title": "[Auto] sshd brute force from 203.0.113.50"}
    lab = lab_factory(search={"/api/case/_search": [open_case]})
    scored = {"src_ip": "203.0.113.50", "rule_description": "sshd brute force", "agent_name": "smokehouse",
              "timestamp": "2026-11-29T12:00:00Z"}
    result, _ = run_node(WF1, "check_existing_case", defined_variables(lab), [upstream("evaluate_score", scored)])

    assert result == {"action": "updated_existing", "case_id": "~77", "case_number": "12"}


# --- the Wazuh integration envelope ---

# 9.9.9.9 is a public resolver: the documentation ranges count as private, and the source has to be external.
ALERT = {"timestamp": "2026-11-29T14:00:04.123+0000",
         "rule": {"level": 10, "id": "5712", "description": "sshd: brute force trying to get access to the system",
                  "groups": ["syslog", "sshd", "authentication_failures"]},
         "agent": {"id": "009", "name": "gcp-vm"},
         "data": {"srcip": "9.9.9.9", "srcport": "51234"},
         "location": "/var/log/auth.log"}
# What Wazuh's Shuffle integration posts to the webhook.
ENVELOPE = {"severity": 2, "pretext": "WAZUH Alert", "title": ALERT["rule"]["description"], "text": "sshd log line",
            "rule_id": "5712", "timestamp": ALERT["timestamp"], "id": "1795960804.123456", "all_fields": ALERT}
ABUSEIPDB = {"abuseConfidenceScore": 85, "totalReports": 40, "countryCode": "NL", "isp": "Example Hosting",
             "domain": "example.net", "isWhitelisted": False}
# The live scorer answers with a score and a label, no feature list.
SCORE = {"ml_score": 0.12, "ml_label": "benign", "ml_prediction": 0, "model_version": "test", "scored_at": "2026-11-29T14:00:05Z"}
TRIAGE = "Brute force from one address. Review gcp-vm auth logs."


@pytest.mark.parametrize("posted", [ENVELOPE, ALERT], ids=["integration envelope", "bare alert"])
def test_wf1_parse_alert_finds_the_alert_in_either_shape(posted):
    result, _ = run_node(WF1, "parse_alert", {}, execution_argument=json.dumps(posted))

    assert result == {
        "src_ip": "9.9.9.9", "is_external": "true", "rule_level": 10, "rule_id": "5712",
        "rule_description": "sshd: brute force trying to get access to the system",
        "agent_name": "gcp-vm", "timestamp": "2026-11-29T14:00:04.123+0000", "should_enrich": "true",
    }


def test_wf1_enveloped_alert_runs_the_whole_enrichment_path(lab_factory):
    lab = lab_factory([("ok", TRIAGE)], search={"/score": SCORE}, kind=RecordingLab)
    parsed, _ = run_node(WF1, "parse_alert", {}, execution_argument=json.dumps(ENVELOPE))
    assert parsed["should_enrich"] == "true"  # the branch condition into abuseipdb_check

    hosts = [  # evaluate_score has brisket's address written into it; each pattern must match exactly once
        (r'"http://[\d.]+:5002/score"', f'"{lab.url}/score"'),
        (r'"http://[\d.]+:11434/api/generate",(\s+data=payload\.encode\(\))', rf'"{lab.url}/api/generate",\1'),
        (r'"http://[\d.]+:11434/api/generate",(\s+data=payload, headers)', rf'"{lab.url}/api/generate",\1'),
    ]
    abuseipdb = {"action": {"label": "abuseipdb_check"},
                 "result": json.dumps({"success": True, "status": 200, "body": {"data": ABUSEIPDB}})}
    result, _ = run_node(WF1, "evaluate_score", {}, [upstream("parse_alert", parsed), abuseipdb],
                         execution_argument=json.dumps(ENVELOPE), retime=hosts)

    assert lab.scored == [ALERT]  # the scorer gets the alert, not the envelope around it
    assert [r["think"] for r in lab.requests] == [False]
    assert (result["src_ip"], result["agent_name"], result["triage"]) == ("9.9.9.9", "gcp-vm", TRIAGE)
    assert (result["should_alert"], result["should_block"]) == ("true", "false")
    alert = http_body(WF1, "discord_alert", {"evaluate_score": result})
    case = http_body(WF1, "thehive_case", {"evaluate_score": result})
    assert TRIAGE in alert["content"] and "**Agent:** gcp-vm" in alert["content"]
    assert case["title"] == "[Auto] sshd: brute force trying to get access to the system from 9.9.9.9"
