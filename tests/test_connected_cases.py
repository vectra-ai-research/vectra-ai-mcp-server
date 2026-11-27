"""Connected cases, evidence completeness, and leads.

Three optional additions to case schema 1. Each exists to stop a specific
misreading:

* ``completeness`` stops a truncated or timed-out query reading like a full one.
* ``connections`` stops two cases being merged because they sit close in time.
* ``leads`` gives something seen-but-not-attached a place to live, with the
  condition that would attach it.

The renderer is standard library only, so these run without the server.
"""

from __future__ import annotations

import copy

import pytest

from vectra_mcp_server.report import CaseError, render, validate

BASE = {
    "schema": 1,
    "entity": {"name": "credential-cluster", "kind": "host"},
    "tenant": {"label": "example-tenant.us1"},
    "verdict": {"code": "TP-High"},
    "answer": "One external host replayed stolen workload credentials.",
    "next_action": "Revoke sessions and rotate credentials.",
    "timeline": [{"title": "Key used externally", "grade": "supporting", "provenance": "E1"}],
    # A decision tree and rule accounting, so the baseline is warning-free and
    # `validate(c) == []` means something.
    "decisions": [{
        "id": "D1", "question": "Were the credentials used outside their workload?",
        "concluded": "Yes", "confidence": "high", "load_bearing": True,
        "rests_on": ["E1"], "would_change_if": "An engagement record covers the address",
    }],
    "coverage": {f"R{i}": "n/a" for i in range(1, 8)},
    "evidence": [
        {"id": "E1", "what": "First key", "grade": "supporting",
         "completeness": {"state": "complete", "returned": 62, "total": 62}},
        {"id": "E2", "what": "Enumeration", "grade": "supporting",
         "completeness": {"state": "partial", "reason": "row_cap", "returned": 1000}},
    ],
}

CONNECTIONS = {
    "basis": "Linked by shared infrastructure and client behavior.",
    "related": [{"entity": "Second key", "tenant": {"label": "example-tenant.us1"}, "verdict": "TP-High"}],
    "bridge": [
        {"kind": "infrastructure", "fact": "Same external address", "provenance": ["E1"]},
        {"kind": "behavior", "fact": "Same client fingerprint", "provenance": ["E1"]},
    ],
}

LEAD = {
    "id": "L1", "title": "Snapshot discovery from a second address", "provenance": ["9000003"],
    "why_separated": "No matching key or source.",
    "would_link_if": "A re-run for the right time slice shows a matching key.",
}


def case(**kw):
    c = copy.deepcopy(BASE)
    c.update(copy.deepcopy(kw))
    return c


def evidence_with(**completeness):
    c = case()
    c["evidence"][0]["completeness"] = completeness
    return c


# ------------------------------------------------------------ backwards compat

def test_a_case_without_the_new_fields_renders_without_their_sections():
    c = case()
    c["evidence"] = [{"id": "E1", "what": "x", "grade": "supporting"}]
    page = render(c, validate(c))
    assert "Completeness" not in page
    assert "belong together" not in page
    assert "Leads kept separate" not in page


# ---------------------------------------------------------------- completeness

def test_the_baseline_is_clean():
    assert validate(case()) == []


def test_completeness_column_appears_only_when_a_row_carries_it():
    page = render(case(), [])
    assert "<th>Completeness</th>" in page
    assert "Partial" in page and "row cap" in page


@pytest.mark.parametrize("bad, why", [
    ({"state": "mostly"}, "state outside its set"),
    ({"state": "partial"}, "partial with no reason"),
    ({"state": "unknown", "reason": "vibes"}, "reason outside its set"),
    ({"state": "partial", "reason": "row_cap", "returned": 90, "total": 89}, "returned over total"),
    ({"state": "complete", "returned": 59, "total": 89}, "complete but not everything returned"),
    ({"state": "partial", "reason": "row_cap", "returned": -1}, "negative count"),
])
def test_incoherent_completeness_is_refused(bad, why):
    with pytest.raises(CaseError):
        validate(evidence_with(**bad))


def test_a_decisive_row_that_is_not_complete_warns():
    c = case()
    c["evidence"][1]["grade"] = "decisive"
    assert any("decisive" in w and "E2" in w for w in validate(c))


def test_a_no_data_gap_on_partial_evidence_warns():
    c = case(gaps=[{"question": "Persistence?", "outcome": "NO DATA", "evidence": ["E2"]}])
    assert any("NO DATA" in w and "E2" in w for w in validate(c))


def test_a_no_data_gap_on_complete_evidence_does_not_warn():
    c = case(gaps=[{"question": "Persistence?", "outcome": "NO DATA", "evidence": ["E1"]}])
    assert validate(c) == []


def test_a_gap_citing_an_unknown_evidence_id_is_refused():
    with pytest.raises(CaseError):
        validate(case(gaps=[{"question": "q", "outcome": "CLOSED", "evidence": ["E99"]}]))


def test_a_load_bearing_decision_on_partial_evidence_warns():
    c = case()
    c["decisions"][0]["rests_on"] = ["E2"]
    assert any("D1" in w and "partial" in w for w in validate(c))


# ----------------------------------------------------------------- connections

def test_a_valid_connection_renders_its_section():
    c = case(connections=CONNECTIONS)
    assert validate(c) == []
    page = render(c, [])
    assert "Why these cases belong together" in page


def test_time_proximity_alone_does_not_link_cases():
    conn = copy.deepcopy(CONNECTIONS)
    conn["bridge"] = [
        {"kind": "infrastructure", "fact": "Same address", "provenance": ["E1"]},
        {"kind": "temporal", "fact": "Same 48 hours", "provenance": ["E1"]},
    ]
    with pytest.raises(CaseError, match="two distinct non-temporal"):
        validate(case(connections=conn))


def test_two_facts_of_the_same_kind_are_one_kind():
    conn = copy.deepcopy(CONNECTIONS)
    conn["bridge"] = [
        {"kind": "infrastructure", "fact": "Same address", "provenance": ["E1"]},
        {"kind": "infrastructure", "fact": "Same certificate", "provenance": ["E1"]},
    ]
    with pytest.raises(CaseError):
        validate(case(connections=conn))


def test_a_bridge_fact_with_no_provenance_is_refused():
    conn = copy.deepcopy(CONNECTIONS)
    del conn["bridge"][0]["provenance"]
    with pytest.raises(CaseError, match="provenance"):
        validate(case(connections=conn))


def test_a_related_case_with_no_tenant_is_refused():
    conn = copy.deepcopy(CONNECTIONS)
    del conn["related"][0]["tenant"]
    with pytest.raises(CaseError, match="tenant"):
        validate(case(connections=conn))


def test_a_bridge_kind_outside_the_set_is_refused():
    conn = copy.deepcopy(CONNECTIONS)
    conn["bridge"][0]["kind"] = "vibes"
    with pytest.raises(CaseError):
        validate(case(connections=conn))


def test_a_related_case_in_another_tenant_warns_but_renders():
    conn = copy.deepcopy(CONNECTIONS)
    conn["related"][0]["tenant"]["label"] = "other-tenant.eu1"
    c = case(connections=conn)
    assert any("tenant" in w for w in validate(c))
    assert "belong together" in render(c, validate(c))


def test_a_combined_verdict_milder_than_a_member_warns():
    c = case(connections=CONNECTIONS)
    c["verdict"] = {"code": "TP-Low"}
    assert any("milder" in w for w in validate(c))


def test_a_combined_verdict_at_least_as_severe_does_not_warn():
    assert validate(case(connections=CONNECTIONS)) == []


# ----------------------------------------------------------------------- leads

def test_a_valid_lead_renders_and_is_labeled_as_not_attached():
    c = case(leads=[LEAD])
    assert validate(c) == []
    page = render(c, [])
    assert "Leads kept separate" in page and "not</strong> attached" in page


@pytest.mark.parametrize("missing", ["id", "title", "why_separated", "would_link_if", "provenance"])
def test_a_lead_missing_a_required_field_is_refused(missing):
    lead = {k: v for k, v in LEAD.items() if k != missing}
    with pytest.raises(CaseError):
        validate(case(leads=[lead]))


def test_duplicate_lead_ids_are_refused():
    with pytest.raises(CaseError, match="duplicate"):
        validate(case(leads=[LEAD, dict(LEAD)]))


def test_lead_text_is_escaped():
    lead = dict(LEAD, title="<script>alert(1)</script>")
    page = render(case(leads=[lead]), [])
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page
