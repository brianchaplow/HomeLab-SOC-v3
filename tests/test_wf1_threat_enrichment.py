"""WF1 Threat Enrichment & Auto-Block: wiring faults that a single-node test does not see.

The TheHive nodes referenced $thehive_url and $thehive_api_key, which WF1 never
defined, while thehive_case carried the host and the key as literals. Shuffle
leaves an undefined $variable in place, so the existing-case lookup called a
URL that does not exist and every alert fell through to "create a new case".

Wazuh's Shuffle integration does not post the alert itself. It posts an envelope
(title, text, severity...) with the alert under all_fields. parse_alert read the
top level, so every alert looked like level 0 with no source IP, should_enrich
was always false and nothing after parse_alert ever ran.

TheHive 4 ignores the "_string" query the existing-case lookup sent and answers
with unrelated old cases. No alert ever found its open case, so each one opened
a new case. The lookup now asks for the open cases and matches the address itself.

discord_alert hung off evaluate_score, so a repeat alert posted to Discord again
even when the lookup had joined it to its open case. It now hangs off
check_existing_case, on the same condition as thehive_case.

An alert about an outbound connection has one of the lab's own public addresses
as its source. WF1 worked on the source, so it looked up the lab's own address
and filed every such alert under it: one case, whatever the destination. For
those alerts WF1 now works on the destination.

The lab's detection canary makes synthetic test connections to documentation-range
addresses and checks that Wazuh raises the alert. Its design says those alerts
must never reach TheHive or Discord. WF1 enriched them like any other alert, so
parse_alert now marks an alert with a documentation-range address as a synthetic
test and leaves it alone.

The ML scorer's model reads Suricata and Zeek flow fields. WF1 sent it every alert,
and all of them were firewall or sshd alerts, which name their fields differently:
the model scored an empty row and every alert came back "benign", in the Discord
alert, in the TheHive case and in the prompt for the LLM's triage note. WF1 now asks
the scorer only about an alert that has flow fields and reports the rest as "not scored".

Every rule that reaches WF1's scoring step is level 10 or higher, and a level of 10
was enough to raise an alert, so the reputation check decided nothing: every scored
alert opened a case or added a task. A level 12 rule (a threat-intel match) is still
raised whatever the address's reputation. A level 10 or 11 rule (repeated firewall
blocks, sshd brute force) is now raised only when the combined score is 0.7 or more.

A reputation lookup that fails (an HTTP error, a rate limit) leaves the score at 0,
which reads like an address nobody has reported. With the rule above that would
silently drop a level 10 alert whenever AbuseIPDB is down. The result now says
whether the reputation is known, and a level 10 or 11 rule is raised when it is not.

The messages showed such a lookup as "Score: 0/100" with 0 reports, and the LLM was
told the same, so an alert raised because nothing is known about the address read as
an alert about a clean one. The Discord alert, the TheHive case and the prompt now say
that the lookup failed. For an answered lookup all three read exactly as before.

WF1 is the trial for a different local model: evaluate_score asks gemma4:e4b for the
triage note and for the ML explanation, and its result says which model wrote them.
The other workflows still call qwen3:8b.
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
        "agent_name": "gcp-vm", "timestamp": "2026-11-29T14:00:04.123+0000", "should_enrich": "true", "direction": "inbound", "synthetic_test": "false",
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

    assert lab.scored == []  # an sshd alert has none of the model's fields: the scorer is not asked
    assert [r["think"] for r in lab.requests] == [False]
    assert (result["src_ip"], result["agent_name"], result["triage"]) == ("9.9.9.9", "gcp-vm", TRIAGE)
    assert (result["should_alert"], result["should_block"]) == ("true", "false")
    alert = http_body(WF1, "discord_alert", {"evaluate_score": result})
    case = http_body(WF1, "thehive_case", {"evaluate_score": result})
    assert TRIAGE in alert["content"] and "**Agent:** gcp-vm" in alert["content"]
    assert case["title"] == "[Auto] sshd: brute force trying to get access to the system from 9.9.9.9"


# --- the existing-case lookup against TheHive 4 ---

class TheHive4Lab(MockLab):
    """A stand-in for TheHive 4.1's /api/case/_search, as it was seen to behave.

    A status filter, a range and a sort are honoured. A "_string" query is not: TheHive 4
    ignores it and answers with the oldest cases, whatever they are. Tasks posted to a
    case are kept in `tasks`.
    """

    def __init__(self, cases):
        self.cases = list(cases)  # oldest first, the order they were created in
        self.tasks = []
        super().__init__()

    def search_reply(self, path, body):
        task = re.search(r"/api/case/([^/]+)/task$", path)
        if task:
            self.tasks.append((task.group(1), json.loads(body)))
            return {"id": "~task"}
        if "/api/case/_search" not in path:
            return super().search_reply(path, body)
        query = json.loads(body)["query"]
        asked = dict(pair.split("=", 1) for pair in path.split("?", 1)[1].split("&"))
        first, last = (int(n) for n in asked["range"].split("-"))
        found = list(self.cases)
        if "_string" not in query:
            if query.get("_field") == "status":
                found = [c for c in found if c["status"] == query["_value"]]
            if asked.get("sort") == "-createdAt":
                found.sort(key=lambda c: -c["createdAt"])
        return found[first:last]


@pytest.fixture
def thehive():
    labs = []

    def make(cases):
        labs.append(TheHive4Lab(cases))
        return labs[-1]

    yield make
    for lab in labs:
        lab.close()


def case(number, title, status="Open"):
    return {"id": f"~{number}", "_id": f"~{number}", "caseId": number, "status": status, "title": title,
            "createdAt": 1795000000000 + number}


# A dozen old closed cases: what TheHive 4 hands back for a query it does not understand.
CLOSED = [case(n, f"[Auto] port scan from 198.51.100.{n}", "Resolved") for n in range(1, 13)]
SCORED = {"src_ip": "203.0.113.50", "rule_description": "sshd brute force", "agent_name": "smokehouse",
          "timestamp": "2026-11-29T12:00:00Z"}
NEW_CASE = {"action": "create_new", "case_id": "none"}
# The lab's own address is the destination in one rule's description and the source of another rule's alerts.
INBOUND = "[Auto] threat-intel IP at perimeter (inbound src 203.0.113.50 -> 192.0.2.9) from 203.0.113.50"
OUTBOUND = "[Auto] outbound connection to threat-intel IP (192.0.2.9 -> 198.51.100.200) from 192.0.2.9"


def lookup(lab, **changed):
    scored = {**SCORED, **changed}
    result, _ = run_node(WF1, "check_existing_case", defined_variables(lab), [upstream("evaluate_score", scored)])
    return result


def test_wf1_repeat_alert_joins_its_open_case_on_thehive_4(thehive):
    lab = thehive(CLOSED + [case(40, "[Auto] sshd brute force from 203.0.113.50")])

    assert lookup(lab) == {"action": "updated_existing", "case_id": "~40", "case_number": "40"}
    assert lab.tasks == [("~40", {"title": "Additional alert: sshd brute force on smokehouse at 2026-11-29T12:00:00Z",
                                  "status": "Waiting", "flag": False})]


def test_wf1_first_alert_from_an_address_opens_a_case(thehive):
    lab = thehive(CLOSED + [case(40, "[Auto] sshd brute force from 198.51.100.77")])

    assert lookup(lab) == NEW_CASE
    assert lab.tasks == []


def test_wf1_lookup_joins_the_newest_of_several_open_cases(thehive):
    lab = thehive([case(40, "[Auto] sshd brute force from 203.0.113.50"), case(41, "[Auto] port scan from 203.0.113.50"),
                   case(42, "[Auto] port scan from 198.51.100.7")])

    assert lookup(lab)["case_number"] == "41"


def test_wf1_lookup_finds_an_open_case_behind_many_newer_cases(thehive):
    other_open = [case(n, f"[Auto] port scan from 198.51.100.{n}") for n in range(41, 71)]
    newer_closed = [case(n, f"[Auto] port scan from 192.0.2.{n - 70}", "Resolved") for n in range(71, 321)]
    lab = thehive(CLOSED + [case(40, "[Auto] sshd brute force from 203.0.113.50")] + other_open + newer_closed)

    assert lookup(lab)["case_number"] == "40"


def test_wf1_lookup_leaves_a_closed_case_closed(thehive):
    lab = thehive([case(40, "[Auto] sshd brute force from 203.0.113.50", "Resolved")])

    assert lookup(lab) == NEW_CASE
    assert lab.tasks == []


@pytest.mark.parametrize("src_ip", ["203.0.113.5", "3.0.113.50", "192.0.2.9"],
                         ids=["start of the case's address", "end of the case's address", "only named in the description"])
def test_wf1_lookup_does_not_join_another_address_s_case(thehive, src_ip):
    lab = thehive([case(40, INBOUND)])

    assert lookup(lab, src_ip=src_ip) == NEW_CASE
    assert lab.tasks == []


def test_wf1_lookup_joins_its_own_case_not_a_newer_one_that_names_it(thehive):
    lab = thehive([case(40, OUTBOUND), case(41, INBOUND)])

    assert lookup(lab, src_ip="192.0.2.9")["case_number"] == "40"
    assert lookup(lab, src_ip="203.0.113.50")["case_number"] == "41"


# --- which nodes run ---

def nodes_that_run(messages):
    """The nodes Shuffle runs, given each node's message.

    Every WF1 node has one parent. It runs when the parent ran and every condition on the
    branch into it holds.
    """
    wf = load_workflow(WF1)
    label = {a["id"]: a["label"] for a in wf["actions"]}

    def holds(condition):
        node, key = re.fullmatch(r"\$(\w+)\.message\.(\w+)", condition["source"]["value"]).groups()
        assert condition["condition"]["value"] == "equals"
        return str(messages.get(node, {}).get(key)) == condition["destination"]["value"]

    ran, grew = {label[wf["start"]]}, True
    while grew:
        grew = False
        for branch in wf["branches"]:
            parent, child = label[branch["source_id"]], label[branch["destination_id"]]
            if parent in ran and child not in ran and all(holds(c) for c in branch["conditions"]):
                ran.add(child)
                grew = True
    return ran


ENRICHED = {"parse_alert", "abuseipdb_check", "evaluate_score"}
QUALIFIES = {"parse_alert": {"should_enrich": "true"}, "evaluate_score": {"should_alert": "true", "should_block": "false"}}
JOINED = {"action": "updated_existing", "case_id": "~40", "case_number": "40"}


def test_wf1_every_branch_condition_reads_its_own_parent():
    wf = load_workflow(WF1)
    label = {a["id"]: a["label"] for a in wf["actions"]}

    for branch in wf["branches"]:
        for condition in branch["conditions"]:
            assert condition["source"]["value"].startswith("$" + label[branch["source_id"]] + ".message.")


def test_wf1_first_alert_opens_a_case_and_posts_to_discord():
    ran = nodes_that_run({**QUALIFIES, "check_existing_case": NEW_CASE})

    assert ran == ENRICHED | {"check_existing_case", "thehive_case", "discord_alert"}


def test_wf1_repeat_alert_joins_its_case_without_another_discord_post():
    ran = nodes_that_run({**QUALIFIES, "check_existing_case": JOINED})

    assert ran == ENRICHED | {"check_existing_case"}


def test_wf1_repeat_alert_can_still_block():
    blocks = {"parse_alert": {"should_enrich": "true"}, "evaluate_score": {"should_alert": "true", "should_block": "true"}}
    ran = nodes_that_run({**blocks, "check_existing_case": JOINED})

    assert ran == ENRICHED | {"check_existing_case", "cloudflare_block"}


def test_wf1_alert_that_does_not_qualify_reaches_neither_thehive_nor_discord():
    quiet = {"parse_alert": {"should_enrich": "true"}, "evaluate_score": {"should_alert": "false", "should_block": "false"}}

    assert nodes_that_run(quiet) == ENRICHED


def test_wf1_alert_still_posts_when_thehive_cannot_be_reached():
    nowhere = {"thehive_url": "http://127.0.0.1:9", "thehive_api_key": "not-a-real-value"}
    result, _ = run_node(WF1, "check_existing_case", nowhere, [upstream("evaluate_score", SCORED)])
    assert result["action"] == "create_new" and result["error"]

    assert {"thehive_case", "discord_alert"} <= nodes_that_run({**QUALIFIES, "check_existing_case": result})


# --- outbound alerts ---

# Stand-ins that are globally routable, as the real addresses are: two public DNS resolvers.
OWN_IP = "149.112.112.112"  # the lab's own public address
OUT_DEST = "208.67.222.222"  # where the outbound connection goes
OWN = {"own_public_ips": OWN_IP}
OUT_RULE = f"Outbound connection to threat-intel IP - possible C2 ({OWN_IP} -> {OUT_DEST})"
# The lab's firewall logs a connection going out with the lab's own public address as its source.
OUT_ALERT = {"timestamp": "2026-12-01T10:00:02.000+0000",
             "rule": {"level": 12, "id": "100203", "description": OUT_RULE, "groups": ["threat_intel", "firewall_ti"]},
             "agent": {"id": "001", "name": "brisket"},
             "data": {"action": "pass", "protocol": "tcp", "srcip": OWN_IP, "srcport": "40000", "dstip": OUT_DEST, "dstport": "80"},
             "location": "/var/log/opnsense-filterlog.log"}
WORST = {**ABUSEIPDB, "abuseConfidenceScore": 100, "totalReports": 50}  # enough to block an inbound source


def parse(alert, variables=OWN):
    result, _ = run_node(WF1, "parse_alert", variables, execution_argument=json.dumps(alert))
    return result


def evaluate(lab, parsed, alert, abuse=ABUSEIPDB, also=()):
    hosts = [(r'"http://[\d.]+:5002/score"', f'"{lab.url}/score"'),
             (r'"http://[\d.]+:11434/api/generate",(\s+data=payload\.encode\(\))', rf'"{lab.url}/api/generate",\1'),
             (r'"http://[\d.]+:11434/api/generate",(\s+data=payload, headers)', rf'"{lab.url}/api/generate",\1')]
    abuseipdb = {"action": {"label": "abuseipdb_check"}, "result": json.dumps({"success": True, "status": 200, "body": {"data": abuse}})}
    result, _ = run_node(WF1, "evaluate_score", {}, [upstream("parse_alert", parsed), abuseipdb],
                         execution_argument=json.dumps(alert), retime=hosts + list(also))
    return result


def test_wf1_outbound_alert_is_worked_on_its_destination():
    result = parse(OUT_ALERT)

    assert (result["src_ip"], result["direction"], result["synthetic_test"]) == (OUT_DEST, "outbound", "false")
    assert (result["is_external"], result["should_enrich"]) == ("true", "true")


STAYS = {"destination inside the lab": {"srcip": OWN_IP, "dstip": "192.168.1.20"},
         "destination is the lab's own too": {"srcip": OWN_IP, "dstip": "149.112.112.115"},
         "multicast destination": {"srcip": OWN_IP, "dstip": "224.0.1.1"},
         "destination is not an address": {"srcip": OWN_IP, "dstip": "gateway"},
         "no destination": {"srcip": OWN_IP}}


@pytest.mark.parametrize("data", STAYS.values(), ids=STAYS.keys())
def test_wf1_alert_from_the_lab_stays_on_its_source_without_a_remote_destination(data):
    result = parse({**OUT_ALERT, "data": data}, {"own_public_ips": "208.67.220.220, 149.112.112.112/29"})

    assert (result["src_ip"], result["direction"]) == (OWN_IP, "inbound")


@pytest.mark.parametrize("destination", [OWN_IP, OUT_DEST], ids=["to the lab", "to somewhere else"])
def test_wf1_alert_from_outside_is_still_worked_on_its_source(destination):
    result = parse({**OUT_ALERT, "data": {"srcip": "9.9.9.9", "dstip": destination}})

    assert (result["src_ip"], result["direction"], result["should_enrich"]) == ("9.9.9.9", "inbound", "true")


@pytest.mark.parametrize("variables", [{}, {"own_public_ips": ""}], ids=["variable not defined", "variable empty"])
def test_wf1_without_own_addresses_every_alert_is_worked_on_its_source(variables):
    result = parse(OUT_ALERT, variables)

    assert (result["src_ip"], result["direction"]) == (OWN_IP, "inbound")


def test_wf1_outbound_alert_is_reported_as_a_destination(lab_factory):
    lab = lab_factory([("ok", TRIAGE)], search={"/score": SCORE})
    parsed = parse(OUT_ALERT)
    result = evaluate(lab, parsed, OUT_ALERT, WORST)

    assert (result["src_ip"], result["direction"], result["ip_label"], result["ip_relation"]) == (OUT_DEST, "outbound", "Destination:", "to")
    assert (result["should_alert"], result["should_block"], result["severity"]) == ("true", "false", 2)
    assert f"Destination IP: {OUT_DEST} (" in lab.requests[0]["prompt"] and "Source IP" not in lab.requests[0]["prompt"]
    opened = http_body(WF1, "thehive_case", {"evaluate_score": result})
    assert opened["title"] == f"[Auto] {OUT_RULE} to {OUT_DEST}"
    assert opened["description"].startswith(f"Destination: {OUT_DEST}\n")
    ran = nodes_that_run({"parse_alert": parsed, "evaluate_score": result, "check_existing_case": NEW_CASE})
    assert ran == ENRICHED | {"check_existing_case", "thehive_case", "discord_alert"}


def test_wf1_outbound_alert_does_not_block_an_address_an_inbound_alert_would(lab_factory):
    lab = lab_factory(search={"/score": SCORE})
    # The export hides one network of evaluate_score's never-block check. Any valid network lets the check run.
    runnable = [(r'ip_network\("<REDACTED>/10"\)', 'ip_network("192.0.2.0/24")')]
    inbound = {**OUT_ALERT, "data": {"srcip": "9.9.9.10"}}
    outbound = {**OUT_ALERT, "data": {**OUT_ALERT["data"], "dstip": "9.9.9.10"}}

    assert evaluate(lab, parse(inbound), inbound, WORST, runnable)["should_block"] == "true"
    assert evaluate(lab, parse(outbound), outbound, WORST, runnable)["should_block"] == "false"


def test_wf1_inbound_alert_is_still_reported_as_a_source(lab_factory):
    lab = lab_factory([("ok", TRIAGE)], search={"/score": SCORE})
    result = evaluate(lab, parse(ALERT), ALERT)

    assert (result["src_ip"], result["direction"], result["ip_label"], result["ip_relation"]) == ("9.9.9.9", "inbound", "Source:", "from")
    assert "Source IP: 9.9.9.9 (" in lab.requests[0]["prompt"]
    opened = http_body(WF1, "thehive_case", {"evaluate_score": result})
    assert opened["title"] == "[Auto] sshd: brute force trying to get access to the system from 9.9.9.9"
    assert opened["description"].startswith("Source: 9.9.9.9\n")


def test_wf1_outbound_alert_joins_the_case_for_its_destination(thehive):
    lab = thehive([case(40, f"[Auto] {OUT_RULE} from {OWN_IP}"),  # how such a case was titled before
                   case(41, f"[Auto] {OUT_RULE} to {OUT_DEST}"), case(42, f"[Auto] port scan from {OUT_DEST}")])

    assert lookup(lab, src_ip=OUT_DEST, ip_relation="to")["case_number"] == "41"
    assert lookup(lab, src_ip=OUT_DEST, ip_relation="from")["case_number"] == "42"
    assert lookup(lab, src_ip=OUT_DEST)["case_number"] == "42"  # scored before this change: no relation word


def test_wf1_outbound_alert_to_a_new_destination_opens_its_own_case(thehive):
    lab = thehive([case(40, f"[Auto] {OUT_RULE} from {OWN_IP}"), case(41, f"[Auto] {OUT_RULE} to {OUT_DEST}")])

    assert lookup(lab, src_ip="9.9.9.10", ip_relation="to") == NEW_CASE
    assert lab.tasks == []


# --- synthetic test alerts ---

# What the lab's detection canary produces: a connection from the lab to a documentation-range address.
CANARY = {**OUT_ALERT, "data": {**OUT_ALERT["data"], "dstip": "203.0.113.9"}}


def test_wf1_detection_canary_alert_is_recognised_and_left_alone():
    result = parse(CANARY)

    assert (result["src_ip"], result["direction"]) == ("203.0.113.9", "outbound")
    assert (result["synthetic_test"], result["should_enrich"]) == ("true", "false")
    assert nodes_that_run({"parse_alert": result}) == {"parse_alert"}


SYNTHETIC = {"from the lab to a documentation address": {"srcip": OWN_IP, "dstip": "192.0.2.5"},
             "from outside to a documentation address": {"srcip": "9.9.9.9", "dstip": "198.51.100.20"},
             "from a documentation address": {"srcip": "203.0.113.50"},
             "from a documentation address to the lab": {"srcip": "203.0.113.50", "dstip": OWN_IP}}


@pytest.mark.parametrize("data", SYNTHETIC.values(), ids=SYNTHETIC.keys())
def test_wf1_alert_with_a_documentation_range_address_is_a_synthetic_test(data):
    result = parse({**OUT_ALERT, "data": data})

    assert (result["synthetic_test"], result["should_enrich"]) == ("true", "false")


def test_wf1_real_alerts_are_not_synthetic_tests():
    assert parse(OUT_ALERT)["synthetic_test"] == "false"
    assert parse(ALERT)["synthetic_test"] == "false"
    assert parse({**OUT_ALERT, "data": {"srcip": "192.168.1.20", "dstip": OUT_DEST}})["synthetic_test"] == "false"


# --- the ML scorer ---

# A Suricata alert as Wazuh files it, with the flow fields the model was trained on.
FLOW_ALERT = {"timestamp": "2026-12-02T09:00:00.000+0000",
              "rule": {"level": 10, "id": "86601", "description": "Suricata: Alert - ET SCAN Suspicious inbound to MySQL port 3306",
                       "groups": ["ids", "suricata"]},
              "agent": {"id": "001", "name": "brisket"},
              "data": {"event_type": "alert", "src_ip": "9.9.9.9", "src_port": "44123", "dest_ip": "192.168.1.20", "dest_port": "3306",
                       "proto": "TCP", "flow": {"pkts_toserver": "3", "pkts_toclient": "0", "bytes_toserver": "186", "bytes_toclient": "0"},
                       "alert": {"signature": "ET SCAN Suspicious inbound to MySQL port 3306", "category": "Potentially Bad Traffic"}},
              "location": "/var/log/suricata/eve.json"}
FLOW_ENVELOPE = {**ENVELOPE, "title": FLOW_ALERT["rule"]["description"], "rule_id": "86601", "all_fields": FLOW_ALERT}
ATTACK = {**SCORE, "ml_score": 0.9731, "ml_label": "attack", "ml_prediction": 1}  # what the stand-in scorer says, if it is asked
UNKNOWN_ADDRESS = {**ABUSEIPDB, "abuseConfidenceScore": 0, "totalReports": 0}
NOT_SCORED = "not scored (the model does not read this alert type)"
FIREWALL_IN = {**OUT_ALERT, "data": {**OUT_ALERT["data"], "action": "block", "srcip": "9.9.9.10", "dstip": OWN_IP}}


@pytest.mark.parametrize("alert", [ALERT, FIREWALL_IN, OUT_ALERT], ids=["sshd", "firewall, inbound", "firewall, outbound"])
def test_wf1_alert_without_flow_fields_is_not_sent_to_the_ml_scorer(lab_factory, alert):
    lab = lab_factory([("ok", TRIAGE)], search={"/score": ATTACK}, kind=RecordingLab)
    result = evaluate(lab, parse(alert), alert)

    assert lab.scored == []
    assert (result["ml_score"], result["ml_label"], result["ml_text"]) == (0.0, "not scored", NOT_SCORED)
    assert result["combined_score"] == 0.85  # the address's reputation alone
    prompt = lab.requests[0]["prompt"]
    assert prompt.endswith("AbuseIPDB score: 85/100 (40 reports).") and "ML score" not in prompt
    assert f"\n**ML Score:** {NOT_SCORED}\n" in http_body(WF1, "discord_alert", {"evaluate_score": result})["content"]
    assert f"\nML Score: {NOT_SCORED}\n" in http_body(WF1, "thehive_case", {"evaluate_score": result})["description"]


@pytest.mark.parametrize("posted", [FLOW_ENVELOPE, FLOW_ALERT], ids=["integration envelope", "bare alert"])
def test_wf1_suricata_alert_is_scored_and_reported_with_its_score(lab_factory, posted):
    lab = lab_factory([("ok", TRIAGE)], search={"/score": ATTACK}, kind=RecordingLab)
    result = evaluate(lab, parse(posted), posted, UNKNOWN_ADDRESS)

    assert lab.scored == [FLOW_ALERT]  # asked once, with the alert and not the envelope around it
    assert (result["ml_score"], result["ml_label"], result["ml_text"]) == (0.9731, "attack", "0.9731 (attack)")
    assert (result["combined_score"], result["should_alert"]) == (0.9731, "true")  # nothing is known about the address: the model's score decides
    assert lab.requests[0]["prompt"].endswith("AbuseIPDB score: 0/100 (0 reports). ML score: 0.9731 (attack).")
    assert "\n**ML Score:** 0.9731 (attack)\n" in http_body(WF1, "discord_alert", {"evaluate_score": result})["content"]
    assert "\nML Score: 0.9731 (attack)\n" in http_body(WF1, "thehive_case", {"evaluate_score": result})["description"]


def test_wf1_scorer_failure_is_reported_as_not_scored_with_the_error(lab_factory):
    lab = lab_factory([("ok", TRIAGE)], search={"/score": {"ml_score": "no number"}}, kind=RecordingLab)
    result = evaluate(lab, parse(FLOW_ALERT), FLOW_ALERT)

    assert len(lab.scored) == 1 and result["ml_score"] == 0.0
    assert result["ml_label"].startswith("error: ") and result["ml_text"] == f"not scored ({result['ml_label']})"
    assert "ML score" not in lab.requests[0]["prompt"]


PARTIAL = {"source only": {"src_ip": "9.9.9.9", "src_port": "44123"},
           "destination only": {"dest_ip": "192.168.1.20", "dest_port": "3306"},
           "firewall field names": {"srcip": "9.9.9.9", "dstip": "192.168.1.20"},
           "no data at all": None}


@pytest.mark.parametrize("data", PARTIAL.values(), ids=PARTIAL.keys())
def test_wf1_alert_needs_both_flow_addresses_to_be_scored(lab_factory, data):
    alert = {k: v for k, v in {**FLOW_ALERT, "data": data}.items() if v is not None}
    lab = lab_factory([("ok", TRIAGE)], search={"/score": ATTACK}, kind=RecordingLab)
    result = evaluate(lab, parse(FLOW_ALERT), alert)

    assert lab.scored == [] and (result["ml_label"], result["ml_text"]) == ("not scored", NOT_SCORED)


# --- which alerts are raised ---

# Rule level and AbuseIPDB score -> raised or not. Level 12 is a threat-intel match. Level 10 is a rule the
# firewall or sshd has already acted on: repeated blocks, brute force.
RAISED = {"level 12, unknown address": (12, 0, "true"),
          "level 12, bad reputation": (12, 85, "true"),
          "level 13, unknown address": (13, 0, "true"),
          "level 10, bad reputation": (10, 85, "true"),
          "level 10, reputation at the bar": (10, 70, "true"),
          "level 10, reputation just under the bar": (10, 69, "false"),
          "level 10, unknown address": (10, 0, "false"),
          "level 11, unknown address": (11, 0, "false"),
          "level 8, bad reputation": (8, 85, "true"),
          "level 8, unknown address": (8, 0, "false")}


@pytest.mark.parametrize("level, reputation, raised", RAISED.values(), ids=RAISED.keys())
def test_wf1_level_10_rule_is_raised_only_for_a_bad_reputation(lab_factory, level, reputation, raised):
    alert = {**ALERT, "rule": {**ALERT["rule"], "level": level}}
    lab = lab_factory([("ok", TRIAGE)], search={"/score": SCORE})
    result = evaluate(lab, parse(alert), alert, {**ABUSEIPDB, "abuseConfidenceScore": reputation})

    assert (result["rule_level"], result["abuse_score"], result["should_alert"]) == (level, reputation, raised)
    assert result["severity"] == (2 if raised == "true" else 1)
    assert result["reputation_known"] == "true"  # AbuseIPDB answered, also when its answer is 0


# What abuseipdb_check hands on when the lookup did not work. The first is what the lab has seen:
# Cloudflare answering for AbuseIPDB, with a JSON error and no data.
FAILED_LOOKUPS = {
    "HTTP 520 from Cloudflare": {"success": True, "status": 520, "url": "https://api.abuseipdb.com/api/v2/check", "headers": {}, "cookies": {},
                                 "body": {"cloudflare_error": True, "error_code": 520, "error_name": "unknown_error", "detail": "origin error"}},
    "HTTP 429, rate limited": {"success": True, "status": 429, "body": {"errors": [{"detail": "Daily rate limit of 1000 requests exceeded", "status": 429}]}},
    "an error page, not JSON": {"success": False, "status": 502, "body": "<html>Bad gateway</html>"},
    "no answer at all": {"success": False, "reason": "connection timed out"},
}


def evaluate_after_lookup(lab, alert, lookup):
    """evaluate_score, given exactly what abuseipdb_check handed on."""
    hosts = [(r'"http://[\d.]+:5002/score"', f'"{lab.url}/score"'),
             (r'"http://[\d.]+:11434/api/generate",(\s+data=payload\.encode\(\))', rf'"{lab.url}/api/generate",\1'),
             (r'"http://[\d.]+:11434/api/generate",(\s+data=payload, headers)', rf'"{lab.url}/api/generate",\1')]
    handed_on = {"action": {"label": "abuseipdb_check"}, "result": json.dumps(lookup)}
    result, _ = run_node(WF1, "evaluate_score", {}, [upstream("parse_alert", parse(alert)), handed_on],
                         execution_argument=json.dumps(alert), retime=hosts)
    return result


@pytest.mark.parametrize("lookup", FAILED_LOOKUPS.values(), ids=FAILED_LOOKUPS.keys())
@pytest.mark.parametrize("level", [10, 11])
def test_wf1_level_10_rule_is_raised_when_the_reputation_lookup_failed(lab_factory, level, lookup):
    alert = {**ALERT, "rule": {**ALERT["rule"], "level": level}}
    lab = lab_factory([("ok", TRIAGE)], search={"/score": SCORE})
    result = evaluate_after_lookup(lab, alert, lookup)

    assert (result["abuse_score"], result["reputation_known"]) == (0, "false")
    assert (result["should_alert"], result["should_block"], result["severity"]) == ("true", "false", 2)


def test_wf1_failed_lookup_does_not_raise_a_rule_below_level_10(lab_factory):
    alert = {**ALERT, "rule": {**ALERT["rule"], "level": 8}}
    lab = lab_factory([("ok", TRIAGE)], search={"/score": SCORE})
    result = evaluate_after_lookup(lab, alert, FAILED_LOOKUPS["HTTP 520 from Cloudflare"])

    assert (result["reputation_known"], result["should_alert"], result["severity"]) == ("false", "false", 1)


# --- what the messages say about the reputation ---

def test_wf1_messages_say_the_lookup_failed_instead_of_a_score_of_zero(lab_factory):
    lab = lab_factory([("ok", TRIAGE)], search={"/score": SCORE})
    result = evaluate_after_lookup(lab, ALERT, FAILED_LOOKUPS["HTTP 520 from Cloudflare"])

    assert (result["score_text"], result["reports_text"], result["abuse_score"]) == ("lookup failed", "unknown", 0)
    prompt = lab.requests[0]["prompt"]
    assert prompt.endswith("Source IP: 9.9.9.9 (XX, Unknown). The AbuseIPDB lookup failed, so the reputation of the address is unknown.")
    alert = http_body(WF1, "discord_alert", {"evaluate_score": result})["content"]
    case = http_body(WF1, "thehive_case", {"evaluate_score": result})["description"]
    assert "**IP:** 9.9.9.9 | **Score:** lookup failed | **Reports:** unknown\n" in alert
    assert "\nAbuseIPDB: lookup failed (unknown reports)\n" in case
    assert not any("0/100" in text or "0 reports" in text for text in (prompt, alert, case))


@pytest.mark.parametrize("score, reports", [(85, 40), (0, 0)], ids=["an address with a bad reputation", "an address nobody has reported"])
def test_wf1_messages_show_an_answered_lookup_as_before(lab_factory, score, reports):
    lab = lab_factory([("ok", TRIAGE)], search={"/score": SCORE})
    result = evaluate(lab, parse(ALERT), ALERT, {**ABUSEIPDB, "abuseConfidenceScore": score, "totalReports": reports})

    assert (result["score_text"], result["reports_text"]) == (f"{score}/100", str(reports))
    assert lab.requests[0]["prompt"].endswith(f"Source IP: 9.9.9.9 (NL, Example Hosting). AbuseIPDB score: {score}/100 ({reports} reports).")
    alert = http_body(WF1, "discord_alert", {"evaluate_score": result})["content"]
    case = http_body(WF1, "thehive_case", {"evaluate_score": result})["description"]
    assert f"**IP:** 9.9.9.9 | **Score:** {score}/100 | **Reports:** {reports}\n" in alert
    assert f"\nAbuseIPDB: {score}/100 ({reports} reports)\n" in case


# --- the LLM ---

TRIAL_MODEL = "gemma4:e4b"


def test_wf1_triage_asks_the_trial_model_with_thinking_off(lab_factory):
    lab = lab_factory([("ok", TRIAGE)], search={"/score": SCORE})
    result = evaluate(lab, parse(ALERT), ALERT)

    assert [(r["model"], r["think"], r["stream"]) for r in lab.requests] == [(TRIAL_MODEL, False, False)]
    assert (result["llm_model"], result["triage"]) == (TRIAL_MODEL, TRIAGE)


def test_wf1_ml_explainer_asks_the_trial_model_too(lab_factory):
    explained = {**ATTACK, "features": {"bytes_toclient": 0.41, "dest_is_winrm": 0.22}}  # a scorer that names its features
    lab = lab_factory([("ok", TRIAGE), ("ok", "Mostly the reply size.")], search={"/score": explained})
    result = evaluate(lab, parse(FLOW_ALERT), FLOW_ALERT, UNKNOWN_ADDRESS)

    assert [(r["model"], r["think"]) for r in lab.requests] == [(TRIAL_MODEL, False), (TRIAL_MODEL, False)]
    assert (result["llm_model"], result["triage"], result["ml_explanation"]) == (TRIAL_MODEL, TRIAGE, "Mostly the reply size.")
