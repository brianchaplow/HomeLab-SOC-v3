"""WF10 Morning Briefing and WF11 Evening Digest: the compose_message LLM call.

Ollama 0.35 ignores the /no_think prompt prefix. Without "think": false in the
request body qwen3 reasons before it answers, which more than doubles the run
time and is what pushed the evening digest past its 180s timeout
("LLM unavailable: timed out").

The assessment is posted one labelled section per line. The model's line breaks
used to be flattened into spaces, which ran the whole assessment together.
"""
import pytest

from shuffle_harness import MockLab, http_body, run_node, upstream

SECTIONS = {
    "security_data": "Alerts: 120 (0 crit, 3 high) | Open Cases: 1 | Top Rule: sshd auth failure",
    "infra_data": "Hosts: 5/5 HEALTHY | Services: 21/21 UP | Disk Watch: brisket (41%)",
    "projects_data": "Capitol Signals: OK",
    "websites_data": "brianchaplow.com: UP (131ms) | Internal services: 14/14 UP",
    "overnight_data": "Threat Intel IOCs synced: 310 | No high-score ML events",
}
HACCP = {"stats_line": "HACCP: 10 events, 0 TI match, 5 novel",
         "embed": {"title": "HACCP tier 2", "description": "nominal"}}

DIGESTS = {
    "wf10-morning-briefing.json": ["security_data", "infra_data", "overnight_data"],
    "wf11-evening-digest.json": ["security_data", "infra_data", "projects_data", "websites_data",
                                 "overnight_data"],
}
# The line labels each prompt asks the model for.
LABELS = {
    "wf10-morning-briefing.json": ["Security", "Infrastructure", "Notable", "Action"],
    "wf11-evening-digest.json": ["Security", "Infrastructure", "Projects", "Websites", "Watch"],
}


@pytest.fixture
def lab_factory():
    labs = []

    def make(script):
        lab = MockLab(script)
        labs.append(lab)
        return lab

    yield make
    for lab in labs:
        lab.close()


def compose(filename, lab):
    results = [upstream(label, {"section": SECTIONS[label]}) for label in DIGESTS[filename]]
    if filename.startswith("wf10"):
        results.append(upstream("haccp_briefing", HACCP))
    result, _ = run_node(filename, "compose_message", {"ollama_url": lab.url}, results)
    return result, http_body(filename, "discord_send", {"compose_message": result})["content"]


def assessment(content):
    """The posted lines between the assessment heading and the next rule."""
    lines = content.split("\n")
    start = lines.index("__Watch Officer Assessment__") + 1
    return lines[start:lines.index("---", start)]


@pytest.mark.parametrize("filename", DIGESTS)
def test_compose_message_turns_thinking_off(lab_factory, filename):
    lab = lab_factory([("ok", "Security: 120 alerts, 3 high.\nInfrastructure: 5/5 hosts healthy.")])
    _, content = compose(filename, lab)

    assert assessment(content) == ["Security: 120 alerts, 3 high.", "Infrastructure: 5/5 hosts healthy."]
    assert len(lab.requests) == 1
    assert lab.requests[0]["think"] is False
    assert lab.requests[0]["prompt"].startswith("/no_think ")


@pytest.mark.parametrize("filename", DIGESTS)
def test_retry_after_an_empty_reply_also_turns_thinking_off(lab_factory, filename):
    lab = lab_factory([("ok", "<think>only reasoning</think>"), ("ok", "Security: fine.")])
    _, content = compose(filename, lab)

    assert assessment(content) == ["Security: fine."]
    assert [r["think"] for r in lab.requests] == [False, False]


@pytest.mark.parametrize("filename", DIGESTS)
def test_hostile_reply_keeps_the_discord_body_valid(lab_factory, filename):
    lab = lab_factory([("ok", 'Security: "quoted" C:\\Temp\tpath.\nInfrastructure: none.')])
    _, content = compose(filename, lab)  # http_body raises on invalid JSON

    assert assessment(content) == ["Security: 'quoted' C:Temp path.", "Infrastructure: none."]


@pytest.mark.parametrize("filename", DIGESTS)
def test_each_assessment_section_is_posted_on_its_own_line(lab_factory, filename):
    wanted = [f"{label}: value {i}" for i, label in enumerate(LABELS[filename])]
    # Markdown-style trailing spaces, blank lines and a Windows line ending between sections.
    reply = wanted[0] + "  \n\n" + wanted[1] + "\r\n" + "\n".join(wanted[2:]) + "\n"
    lab = lab_factory([("ok", reply)])
    _, content = compose(filename, lab)

    assert assessment(content) == wanted


@pytest.mark.parametrize("filename", DIGESTS)
def test_sections_the_model_runs_together_are_split_before_each_label(lab_factory, filename):
    wanted = [f"{label}: value {i}" for i, label in enumerate(LABELS[filename])]
    lab = lab_factory([("ok", "   ".join(wanted))])
    _, content = compose(filename, lab)

    assert assessment(content) == wanted


@pytest.mark.parametrize("filename", DIGESTS)
def test_a_label_word_inside_a_sentence_does_not_start_a_new_line(lab_factory, filename):
    lab = lab_factory([("ok", "Security: Infrastructure team closed 3 alerts.\nInfrastructure: nominal.")])
    _, content = compose(filename, lab)

    assert assessment(content) == ["Security: Infrastructure team closed 3 alerts.", "Infrastructure: nominal."]


@pytest.mark.parametrize("shift", range(-2, 3))
@pytest.mark.parametrize("filename", DIGESTS)
def test_truncation_never_leaves_a_dangling_escape(lab_factory, filename, shift):
    # Find where the assessment line starts in the raw body, then size it so the
    # backslash-n separator after it lands on the 1947-char cut (shift 0 puts the
    # backslash last), and sweep a few characters either side.
    probe, _ = compose(filename, lab_factory([("ok", "Security: x")]))
    start = probe["content"].index("Security: x")
    filler = 1946 - start - len("Security: ") + shift
    lab = lab_factory([("ok", "Security: " + "A" * filler)])
    result, content = compose(filename, lab)  # http_body raises on a bad escape

    assert result["content"].index("A" * 8) == start + len("Security: ")
    assert len(result["content"]) <= 1950
    assert content.endswith("...")
