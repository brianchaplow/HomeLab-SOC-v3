"""WF1 Threat Enrichment & Auto-Block: wiring faults that a single-node test does not see.

The TheHive nodes referenced $thehive_url and $thehive_api_key, which WF1 never
defined, while thehive_case carried the host and the key as literals. Shuffle
leaves an undefined $variable in place, so the existing-case lookup called a
URL that does not exist and every alert fell through to "create a new case".
"""
import re

import pytest

from shuffle_harness import MockLab, load_workflow, node_param, run_node, upstream

WF1 = "wf1-threat-enrichment.json"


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
