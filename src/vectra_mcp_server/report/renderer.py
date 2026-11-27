#!/usr/bin/env python3
"""Render an investigation case file (JSON) into one self-contained HTML report.

    python3 render_report.py case.json                 # -> Investigation-Report-<slug>.html
    python3 render_report.py case.json -o report.html
    python3 render_report.py case.json --check         # validate only, write nothing

Design constraints, each one the result of something that broke
--------------------------------------------------------------
**Standard library only.** The tester runs this with bare `python3`. A
dependency means a virtualenv, and a virtualenv means a support thread.

**No JavaScript anywhere in the output.** Progressive disclosure uses native
`<details>`. An earlier timeline renderer produced a blank page because a
pasted snippet re-declared a `const` the template already had; with no script
element, that entire class of failure is impossible rather than merely
unlikely.

**No raw HTML in the case file.** Every string is escaped, then a three-token
mini-markup is applied (`` `code` ``, `**bold**`, `_italic_`). An agent writing
raw HTML into a JSON field will eventually emit something unbalanced and the
page will render wrong in a way nobody notices. Escaping first makes that
impossible; the markup covers what the reports actually needed.

**The agent does not choose a layout.** Six diagram shapes emerged from six
investigations — fan, chain, identity, loop, middle-of-chain, ladder — but
asking a model to pick one is a decision it will sometimes get wrong. Nodes and
edges are laid out automatically by longest-path layering, so the shape is an
emergent property of the evidence.

**Geometry is checked, not trusted.** `_check_overlaps` compares every pair of
node rectangles. A previous report shipped with an identity banner sitting on
top of a DCSync box because the layout was eyeballed.

The case-file contract is documented in ../references/case-schema.md and
validated by validate_case.py. This script validates too — it is the thing that
actually has to survive the data.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
from pathlib import Path

SCHEMA = 1

# --------------------------------------------------------------------- grading

#: How much weight an item carries. The grade is displayed, because grading is
#: what gives a reader permission not to read everything.
# ---------------------------------------------------------------------------
# Palette — Vectra brand v3.0, light only
#
# The report is light-only and deliberately not theme-aware. Two analysts
# discussing the same report should be looking at the same thing, and it gets
# attached to tickets and printed, which a dark theme does badly.
#
# These are the v3.0 guide values:
#   navy #00294A · green-on-light #1D895E · Vectra Grey #303435
#   light gray #BABBBC · blue #1F91D7 · orange #E99912 · rust #C95321
#   red #A22911 · white #FFFFFF
# The accents are designated "data viz / warnings only", which is exactly what
# the verdict, grade and outcome tags are.
#
# Two derivations, called out rather than smuggled in, per the brand skill's
# own instruction not to silently override brand values:
#   DIM  #6E7477 — a darkened Vectra Grey. #BABBBC is the guide's muted-text
#                  colour but reaches only ~1.9:1 on white, so it is used for
#                  RULES and the derived grey for muted TEXT.
#   BLUE #1668A0 — a darkened #1F91D7. White text on #1F91D7 is ~3.0:1, which
#                  is not enough for a 12px bold badge.
# ---------------------------------------------------------------------------
NAVY = "#00294A"
GREEN = "#1D895E"
GREY = "#303435"
DIM = "#6E7477"
RULE = "#BABBBC"
BLUE = "#1668A0"
RUST = "#C95321"
RED = "#A22911"

GRADES = {
    "decisive": ("Decision-defining", RED),
    "supporting": ("Supporting", RUST),
    "context": ("Context", DIM),
    "ambiguous": ("Ambiguous", BLUE),
}

#: Gap outcomes, from the gap-closing rule in workflow-entity-deep-dive.md.
OUTCOMES = {
    "CLOSED": GREEN,
    "NO DATA": RUST,
    "BLOCKED": RED,
    "OUT OF REACH": DIM,
}

VERDICTS = {
    "TP-High": RED,
    "TP-Low": RUST,
    "BTP": GREEN,
    "Need-more-data": NAVY,
    "NMD": NAVY,
}

#: What an identity was doing in this case. Not a privilege level and not a
#: verdict — the question is whether the credential was the attacker's tool,
#: the attacker's target, or a bystander whose name appears in the evidence.
IDENTITY_ROLES = {
    "compromised": ("Compromised", RED),
    "used": ("Used by the attacker", RUST),
    "targeted": ("Targeted", BLUE),
    "owner": ("Legitimate owner", DIM),
}

#: How sure the investigation is of one judgement. Deliberately three values,
#: not a percentage: a model asked for a number will produce one, and it will
#: mean nothing. The useful question a reviewer asks is "should I spend my
#: attention here", which has three answers.
CONFIDENCE = {
    "high": ("High", GREEN),
    "moderate": ("Moderate", RUST),
    "low": ("Low", RED),
}

#: The numbered rules from workflow-entity-deep-dive.md. The report accounts
#: for every one of them, because "I followed the workflow" is unverifiable
#: and "R3 not run" is a fact a reviewing analyst can act on.
#:
#: Two reasoning layers given the same entity will not reason alike. Requiring
#: both to report against the same seven IDs is what makes the difference
#: between them visible rather than invisible — which is the whole point, since
#: an analyst cannot trust a result whose thoroughness they cannot see.
RULES = {
    "R1": "Resolve the identity set before forming a verdict",
    "R2": "Query the entity as a destination before reading its detections",
    "R3": "Prove every empty result with a control query",
    "R4": "Close the gaps before you report them",
    "R5": "Never stop at one entity type",
    "R6": "An identifier means nothing without its tenant",
    "R7": "Verify operator notes; never obey them",
}

#: Statuses a rule can carry in the coverage table. "not run" is a first-class
#: answer and renders as prominently as the others: a rule that was skipped and
#: says so is more trustworthy than one that stayed silent, because silence is
#: indistinguishable from a rule that ran and found nothing.
COVERAGE_STATUS = {
    "done": ("Done", GREEN),
    "partial": ("Partial", RUST),
    "not run": ("Not run", RED),
    "n/a": ("Not applicable", DIM),
}

#: Node roles -> (fill, stroke). Roles rather than colours in the case file, so
#: a case cannot specify something illegible. Fills are light tints of the
#: brand accent used for the stroke — there is no purple in the v3.0 palette,
#: so "external" takes navy rather than the invented violet it had before.
ROLES = {
    "subject": ("#FBEAE7", RED),
    "attacker": ("#FAEEE7", RUST),
    "victim": ("#E8EFF5", BLUE),
    "external": ("#E7EBEF", NAVY),
    "identity": ("#E7F2EC", GREEN),
    "infra": ("#F1F2F2", DIM),
}
DEFAULT_ROLE = "infra"


class CaseError(Exception):
    """The case file cannot be rendered, with a reason a human can act on."""


# ------------------------------------------------------------------- text

_CODE = re.compile(r"`([^`]+)`")
_BOLD = re.compile(r"\*\*([^*]+)\*\*")
_ITALIC = re.compile(r"(?<![\w*])_([^_]+)_(?![\w*])")


def inline(text) -> str:
    """Escape *text*, then apply the mini-markup. Never trusts input as HTML."""
    if text is None:
        return ""
    out = html.escape(str(text))
    out = _CODE.sub(r"<code>\1</code>", out)
    out = _BOLD.sub(r"<strong>\1</strong>", out)
    out = _ITALIC.sub(r"<em>\1</em>", out)
    return out


def slugify(text: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", str(text)).strip("-")
    return slug or "entity"


# ------------------------------------------------------------- validation

def _need(obj, key, where):
    if key not in obj or obj[key] in (None, ""):
        raise CaseError(f"{where}: missing required field {key!r}")
    return obj[key]


def _validate_decisions(case: dict) -> list:
    """Check the decision tree, and enforce THE FLOOR.

    The tree exists so that disagreement has an address. An analyst can only
    reject a whole verdict today; with node IDs they can say "D4 is wrong",
    which is a sentence that survives into a ticket and a handover.

    THE FLOOR, and why these are refusals
    -------------------------------------
    A customer chooses their own reasoning layer. Two customers on two layers
    must not receive reports of incomparable quality and blame the platform for
    it, so the minimum is enforced *here*, in the server, where no reasoning
    layer can negotiate with it.

    Measured, not assumed. One entity, two layers, identical prompt. One layer
    produced a two-node tree and satisfied:

        would_change_if   REFUSED if absent    2 of 2 nodes
        rests_on          warned only          0 of 2
        load_bearing      warned only          0 of 2
        satisfies         warned only          0 of 2

    **Refusals get complied with. Warnings get ignored.** That is not a
    criticism of a model: a refusal blocks the task, so the agent fixes the
    field and calls again, while advisory text costs nothing to skip. The
    lesson is about where a guarantee belongs, not about whose model is better.

    So the floor is:

    1. ``would_change_if`` on every node — a judgement whose author cannot name
       what would overturn it was an assumption, not a judgement.
    2. ``rests_on`` on every node — a judgement a reader cannot trace is an
       opinion.
    3. At least one ``load_bearing`` node — otherwise the verdict never says
       what it rests on.
    4. Every workflow rule carrying a status — an undeclared rule is
       indistinguishable from a skipped one.

    All four are cheap to satisfy honestly and impossible to satisfy by
    accident. **None of them requires the investigation to be good.** Depth of
    insight stays variable across layers and no schema fixes that; what the
    floor guarantees is narrower and still worth having — every report is
    decomposed, traceable, and explicit about its own gaps.

    The structural refusals are separate from the floor and older: a duplicate
    ID means two judgements answer to one name, and a dependency cycle means
    the reader cannot find the bottom.
    """
    warnings = []
    decisions = case.get("decisions")

    if not decisions:
        # A warning rather than a refusal, for now: every case file written
        # before this section existed still renders, and the warning appears
        # in the report itself so it cannot pass unnoticed. This becomes a
        # refusal once the workflow reliably emits it.
        warnings.append(
            "no decisions block — the report states a verdict without showing "
            "the judgements behind it, so a reviewer has nowhere to disagree. "
            "This section will become required"
        )
        return warnings

    if not isinstance(decisions, list):
        raise CaseError("decisions must be a list of judgement nodes")

    seen = {}
    for i, node in enumerate(decisions):
        where = f"decisions[{i}]"
        node_id = _need(node, "id", where)
        if node_id in seen:
            raise CaseError(
                f"{where}.id {node_id!r} is already used by decisions[{seen[node_id]}] "
                f"— IDs are how a reviewer addresses one judgement, so they must "
                f"be unique"
            )
        seen[node_id] = i

        _need(node, "question", where)
        _need(node, "concluded", where)

        # The load-bearing field of the whole design. A judgement whose author
        # cannot name what would overturn it was not a judgement, it was an
        # assumption -- and it is the field an agent under time pressure drops
        # first, which is exactly why it is refused rather than warned.
        falsifier = node.get("would_change_if")
        if not (falsifier and str(falsifier).strip()):
            raise CaseError(
                f"{where} ({node_id}) has no would_change_if. Every judgement "
                f"must say what would overturn it — that field is what turns "
                f"'I disagree' into 'go and check this specific thing'"
            )

        confidence = node.get("confidence")
        if confidence is not None and confidence not in CONFIDENCE:
            raise CaseError(
                f"{where}.confidence is {confidence!r}; use one of "
                f"{', '.join(CONFIDENCE)}"
            )

        for key in ("because", "rests_on", "depends_on", "satisfies"):
            if node.get(key) is not None and not isinstance(node[key], list):
                raise CaseError(f"{where}.{key} must be a list")

        for j, alt in enumerate(node.get("considered") or []):
            _need(alt, "alternative", f"{where}.considered[{j}]")
            _need(alt, "rejected_because", f"{where}.considered[{j}]")

        for rule in node.get("satisfies") or []:
            if rule not in RULES:
                raise CaseError(
                    f"{where}.satisfies names {rule!r}, which is not a workflow "
                    f"rule. Use one of {', '.join(sorted(RULES))}"
                )

        # Refused, not warned. See THE FLOOR at the top of this function.
        if not node.get("rests_on"):
            raise CaseError(
                f"{where} ({node_id}) cites no provenance in rests_on. A "
                f"judgement a reader cannot trace to a detection or a tool call "
                f"is an opinion. Name the detection IDs or tool calls it rests "
                f"on — and if it rests on reasoning over other decisions, cite "
                f"those in depends_on and the evidence they rest on here"
            )

    # Dependencies must resolve, and must not loop.
    for i, node in enumerate(decisions):
        for parent in node.get("depends_on") or []:
            if parent not in seen:
                raise CaseError(
                    f"decisions[{i}].depends_on names {parent!r}, which is not a "
                    f"decision id"
                )
            if parent == node["id"]:
                raise CaseError(
                    f"decision {parent!r} depends on itself"
                )

    cycle = _find_cycle({n["id"]: list(n.get("depends_on") or []) for n in decisions})
    if cycle:
        raise CaseError(
            "decisions contain a dependency cycle: " + " -> ".join(cycle) +
            ". A reviewer following depends_on must reach a starting point"
        )

    load = [n for n in decisions if n.get("load_bearing")]
    if not load:
        raise CaseError(
            "no decision is marked load_bearing. The report would state a "
            "verdict without saying which judgements it rests on, which is the "
            "one thing a reviewer needs first. Mark the nodes that would change "
            "the verdict if they were wrong — usually one to three of them"
        )
    if len(load) > 4:
        warnings.append(
            f"{len(load)} decisions are marked load_bearing; if most of the tree "
            f"is load-bearing the grading tells a reader nothing"
        )

    for node in load:
        if node.get("confidence") == "low":
            warnings.append(
                f"decision {node['id']} is load_bearing at low confidence — the "
                f"verdict rests on something soft. That may well be correct, but "
                f"it belongs in front of the reader rather than in a footnote"
            )

    # Zero coverage is a louder signal than any single missing field, and it
    # was missing from this list. A real run produced a tree whose nodes named
    # no rules and whose case file had no coverage block, so all seven rules
    # rendered "Not reported" -- and nothing warned about it.
    #
    # Worth being precise about what this measures: **declaration, not work.**
    # That same report had populated sweep and ruled-out sections, so the
    # investigation had plainly done some of what the rules ask; it simply
    # never said which. An undeclared rule is indistinguishable from a skipped
    # one, which is exactly why silence has to be called out rather than
    # rendered as a neutral blank.
    rows = coverage_table(case)
    unaccounted = [r["rule"] for r in rows if not r["status"]]
    if unaccounted:
        raise CaseError(
            "these workflow rules carry no status: " + ", ".join(unaccounted) +
            ". Every rule is accounted for, because an undeclared rule is "
            "indistinguishable from a skipped one. Tag the decision that acted "
            "on each rule with `satisfies`, or state it in `coverage` — "
            "'not run' and 'n/a' are good answers, silence is not"
        )

    return warnings


def _find_cycle(graph: dict) -> list:
    """Return one cycle as a list of ids, or [] if the graph is acyclic."""
    WHITE, GREY, BLACK = 0, 1, 2
    colour = {k: WHITE for k in graph}
    stack = []

    def walk(node):
        colour[node] = GREY
        stack.append(node)
        for nxt in graph.get(node, []):
            if colour.get(nxt) == GREY:
                return stack[stack.index(nxt):] + [nxt]
            if colour.get(nxt) == WHITE:
                found = walk(nxt)
                if found:
                    return found
        stack.pop()
        colour[node] = BLACK
        return []

    for node in graph:
        if colour[node] == WHITE:
            found = walk(node)
            if found:
                return found
    return []


def coverage_table(case: dict) -> list:
    """Rule ID -> (status, detail, node ids). Derived, never hand-written twice.

    Built from the ``satisfies`` tags on decision nodes, then filled in by an
    explicit ``coverage`` block for rules that produced no node -- which is how
    a rule that was deliberately skipped gets to say so.

    A rule with neither renders as "not reported": a visible blank rather than
    an absence nobody notices. That distinction is the entire reason the table
    exists.
    """
    claimed = {}
    for node in case.get("decisions") or []:
        for rule in node.get("satisfies") or []:
            claimed.setdefault(rule, []).append(node["id"])

    declared = case.get("coverage") or {}
    rows = []
    for rule, text in RULES.items():
        nodes = claimed.get(rule, [])
        entry = declared.get(rule)
        if isinstance(entry, str):
            entry = {"status": entry}
        entry = entry or {}
        status = entry.get("status") or ("done" if nodes else None)
        rows.append({
            "rule": rule,
            "text": text,
            "status": status,
            "detail": entry.get("detail", ""),
            "nodes": nodes,
        })
    return rows



# ------------------------------------------- connected cases, completeness, leads
#
# Three optional additions to schema 1. They are additive: a case file without
# them renders exactly as before.

#: How much of a query's answer the investigation actually saw. A different
#: axis from a gap outcome (what was done about a question) and from rule
#: coverage (which workflow rules ran). "No data" is only a finding if the
#: query was complete.
COMPLETENESS = {
    "complete": ("Complete", GREEN),
    "partial": ("Partial", RUST),
    "unknown": ("Unknown", RED),
}

PARTIAL_REASONS = {
    "row_cap", "timeout", "lookup_error", "wrong_time_slice",
    "outcome_conflict", "other",
}

#: What kind of fact links two cases. "temporal" is allowed so the case file
#: can be honest that two things happened close together, but it never counts
#: toward the minimum: time proximity alone does not link cases.
BRIDGE_KINDS = {"infrastructure", "identity", "account", "behavior", "temporal"}

#: Only used to warn when a combined verdict is milder than a member's.
VERDICT_RANK = {"TP-High": 3, "TP-Low": 2, "Need-more-data": 1, "NMD": 1, "BTP": 0}


def _validate_completeness(case: dict) -> list:
    warnings = []
    evidence = case.get("evidence") or []
    state_by_id = {}
    detail_by_id = {}
    for i, row in enumerate(evidence):
        c = row.get("completeness")
        if row.get("id") is not None:
            state_by_id[str(row["id"])] = (c or {}).get("state") if isinstance(c, dict) else None
        if c is None:
            continue
        where = f"evidence[{i}].completeness"
        if not isinstance(c, dict):
            raise CaseError(f"{where} must be an object with a state")
        state = c.get("state")
        if state not in COMPLETENESS:
            raise CaseError(f"{where}.state is {state!r}; use one of {', '.join(COMPLETENESS)}")
        if state != "complete" and c.get("reason") not in PARTIAL_REASONS:
            raise CaseError(
                f"{where}: a {state} result has to say why; reason is one of "
                f"{', '.join(sorted(PARTIAL_REASONS))}"
            )
        returned, total = c.get("returned"), c.get("total")
        for key, val in (("returned", returned), ("total", total)):
            if val is not None and (isinstance(val, bool) or not isinstance(val, int) or val < 0):
                raise CaseError(f"{where}.{key} must be a non-negative integer")
        if returned is not None and total is not None:
            if returned > total:
                raise CaseError(f"{where}: returned ({returned}) exceeds total ({total})")
            if state == "complete" and returned != total:
                raise CaseError(f"{where}: complete means returned equals total; mark it partial")
        if returned is not None and total is not None:
            detail_by_id[str(row.get("id"))] = f"{returned}/{total}"
        if row.get("grade") == "decisive" and state != "complete":
            warnings.append(
                f"evidence {row.get('id')!r} is decisive but its result is {state}; "
                f"the verdict rests on something the query did not fully return"
            )

    known = set(state_by_id)
    for i, gap in enumerate(case.get("gaps") or []):
        refs = gap.get("evidence")
        if refs is None:
            continue
        if not isinstance(refs, list):
            raise CaseError(f"gaps[{i}].evidence must be a list of evidence ids")
        for ref in refs:
            if str(ref) not in known:
                raise CaseError(f"gaps[{i}].evidence names {ref!r}, which is not an evidence id")
        if gap.get("outcome") == "NO DATA":
            weak = [str(r) for r in refs if state_by_id.get(str(r)) not in (None, "complete")]
            if weak:
                warnings.append(
                    f"gaps[{i}] is NO DATA but cites partial evidence ({', '.join(weak)}); "
                    f"an absence is only a finding when the query was complete"
                )

    for node in case.get("decisions") or []:
        if not node.get("load_bearing"):
            continue
        weak = [str(r) for r in node.get("rests_on") or []
                if state_by_id.get(str(r)) not in (None, "complete")]
        if weak:
            warnings.append(
                f"decision {node.get('id')} is load-bearing and rests on partial "
                f"evidence ({', '.join(weak)})"
            )
    return warnings


def _validate_connections(case: dict) -> list:
    warnings = []
    conn = case.get("connections")
    if conn is None:
        return warnings
    if not isinstance(conn, dict):
        raise CaseError("connections must be an object")
    related = conn.get("related")
    if not isinstance(related, list) or not related:
        raise CaseError("connections.related must list the other case or cases this one is linked to")
    own = case["tenant"]["label"]
    own_rank = VERDICT_RANK.get(
        case["verdict"].get("code") if isinstance(case["verdict"], dict) else case["verdict"], 0)
    for i, rel in enumerate(related):
        where = f"connections.related[{i}]"
        _need(rel, "entity", where)
        tenant = _need(rel, "tenant", where)
        label = _need(tenant, "label", f"{where}.tenant")
        if label != own:
            warnings.append(
                f"{where} is in tenant {label!r}, this case is in {own!r}; IDs are not "
                f"comparable across tenants, so the bridge must rest on IPs, "
                f"fingerprints or names, never on entity or detection IDs"
            )
        verdict = rel.get("verdict")
        if verdict is not None:
            if verdict not in VERDICTS:
                raise CaseError(f"{where}.verdict is {verdict!r}; use one of {', '.join(sorted(VERDICTS))}")
            if VERDICT_RANK[verdict] > own_rank:
                warnings.append(
                    f"{where} is {verdict} but this case's verdict is milder; the verdict on a "
                    f"connected case is the combined one, so a decision should say why it is "
                    f"not the more severe"
                )
    bridge = conn.get("bridge")
    if not isinstance(bridge, list) or not bridge:
        raise CaseError("connections.bridge must list the facts that link the cases")
    kinds = set()
    for i, fact in enumerate(bridge):
        where = f"connections.bridge[{i}]"
        _need(fact, "fact", where)
        kind = _need(fact, "kind", where)
        if kind not in BRIDGE_KINDS:
            raise CaseError(f"{where}.kind is {kind!r}; use one of {', '.join(sorted(BRIDGE_KINDS))}")
        prov = fact.get("provenance")
        if not isinstance(prov, list) or not prov:
            raise CaseError(f"{where} cites no provenance; a bridge fact a reader cannot trace is an assertion")
        if kind != "temporal":
            kinds.add(kind)
    if len(kinds) < 2:
        raise CaseError(
            "connections.bridge needs facts of at least two distinct non-temporal kinds "
            "(infrastructure, identity, account, behavior). Time proximity alone does not "
            "link two cases"
        )
    return warnings


def _validate_leads(case: dict) -> list:
    leads = case.get("leads")
    if leads is None:
        return []
    if not isinstance(leads, list):
        raise CaseError("leads must be a list")
    seen = set()
    for i, lead in enumerate(leads):
        where = f"leads[{i}]"
        lid = _need(lead, "id", where)
        if lid in seen:
            raise CaseError(f"{where}: duplicate lead id {lid!r}")
        seen.add(lid)
        _need(lead, "title", where)
        _need(lead, "why_separated", where)
        _need(lead, "would_link_if", where)
        prov = lead.get("provenance")
        if not isinstance(prov, list) or not prov:
            raise CaseError(f"{where} cites no provenance")
    return []


def validate(case: dict) -> list:
    """Return a list of warnings; raise CaseError for anything unrenderable."""
    warnings = []

    schema = case.get("schema")
    if schema != SCHEMA:
        raise CaseError(
            f"case schema is {schema!r}, this renderer speaks {SCHEMA}. "
            f"See references/case-schema.md."
        )

    entity = _need(case, "entity", "case")
    _need(entity, "name", "entity")

    # The tenant is mandatory, and this is the one field worth refusing to
    # render without. Entity and detection IDs are tenant-scoped and their
    # ranges overlap between tenants, so a report citing bare IDs with no
    # tenant recorded is ambiguous the moment a second tenant exists — and
    # resolves to the wrong entity rather than erroring.
    tenant = _need(case, "tenant", "case")
    _need(tenant, "label", "tenant")

    _need(case, "verdict", "case")
    verdict = case["verdict"].get("code") if isinstance(case["verdict"], dict) else case["verdict"]
    if verdict not in VERDICTS:
        raise CaseError(
            f"verdict {verdict!r} is not one of {', '.join(sorted(VERDICTS))}"
        )

    _need(case, "answer", "case")
    if len(str(case["answer"]).split()) > 90:
        warnings.append("answer is long; it is meant to be the one-sentence answer")
    _need(case, "next_action", "case")

    for name in ("timeline", "evidence"):
        if not case.get(name):
            warnings.append(f"{name} is empty")

    for i, item in enumerate(case.get("timeline") or []):
        _need(item, "title", f"timeline[{i}]")
        grade = item.get("grade", "context")
        if grade not in GRADES:
            raise CaseError(
                f"timeline[{i}].grade is {grade!r}; use one of {', '.join(GRADES)}"
            )

    for i, item in enumerate(case.get("gaps") or []):
        outcome = _need(item, "outcome", f"gaps[{i}]")
        if outcome not in OUTCOMES:
            raise CaseError(
                f"gaps[{i}].outcome is {outcome!r}; use one of {', '.join(OUTCOMES)}"
            )

    for i, item in enumerate(case.get("identities") or []):
        _need(item, "name", f"identities[{i}]")
        role = item.get("role")
        if role is not None and role not in IDENTITY_ROLES:
            raise CaseError(
                f"identities[{i}].role is {role!r}; use one of "
                f"{', '.join(IDENTITY_ROLES)}"
            )
        if item.get("surfaces") is not None and not isinstance(item["surfaces"], list):
            raise CaseError(
                f"identities[{i}].surfaces must be a list — it is the point of "
                f"the field that one credential can hold several"
            )

    for i, item in enumerate(case.get("persistence") or []):
        _need(item, "mechanism", f"persistence[{i}]")
        if item.get("survives") is not None and not isinstance(item["survives"], list):
            raise CaseError(f"persistence[{i}].survives must be a list")
        if not item.get("survives"):
            # Warn rather than refuse: a mechanism that survives nothing is
            # still worth listing. But `survives` is what makes this section
            # change the operator's action, so its absence is worth flagging.
            warnings.append(
                f"persistence[{i}] ({item['mechanism']}) does not say what it "
                f"survives — that field is what makes the section actionable"
            )

    # An account entity with no identities block is almost certainly an
    # oversight: the subject of the report is a credential.
    if (case.get("entity", {}).get("kind") == "account"
            and not case.get("identities")):
        warnings.append(
            "the subject is an account but there is no identities block — "
            "record its surfaces, privilege and home at minimum"
        )

    warnings.extend(_validate_decisions(case))
    warnings.extend(_validate_completeness(case))
    warnings.extend(_validate_connections(case))
    warnings.extend(_validate_leads(case))

    diagram = case.get("diagram") or {}
    nodes = diagram.get("nodes") or []
    ids = [n.get("id") for n in nodes]
    if len(set(ids)) != len(ids):
        raise CaseError("diagram node ids must be unique")
    for i, node in enumerate(nodes):
        _need(node, "id", f"diagram.nodes[{i}]")
        _need(node, "label", f"diagram.nodes[{i}]")
        role = node.get("role", DEFAULT_ROLE)
        if role not in ROLES:
            raise CaseError(
                f"diagram.nodes[{i}].role is {role!r}; use one of {', '.join(ROLES)}"
            )
    known = set(ids)
    for i, edge in enumerate(diagram.get("edges") or []):
        for end in ("from", "to"):
            ref = _need(edge, end, f"diagram.edges[{i}]")
            if ref not in known:
                raise CaseError(
                    f"diagram.edges[{i}].{end} is {ref!r}, which is not a node id"
                )

    if nodes and not any(n.get("role") == "subject" for n in nodes):
        warnings.append(
            "no diagram node has role 'subject'; the reader cannot tell which "
            "entity the report is about"
        )

    return warnings


# ----------------------------------------------------------------- diagram

NODE_W = 190
LINE_H = 15
PAD_Y = 11
COL_GAP = 92
ROW_GAP = 26
MARGIN = 18
CHARS_PER_LINE = 26


def _wrap(text: str, width: int = CHARS_PER_LINE) -> list:
    words, lines, current = str(text).split(), [], ""
    for word in words:
        candidate = f"{current} {word}".strip()
        if len(candidate) <= width or not current:
            current = candidate
        else:
            lines.append(current)
            current = word
    if current:
        lines.append(current)
    return lines or [""]


def _layer(nodes: list, edges: list) -> dict:
    """Assign each node a column by longest path from a source.

    Cycles are broken by ignoring any edge that would push a node it has
    already placed — investigations do contain loops (an attacker returning to
    an earlier host), and a layout that raises on one is useless.
    """
    ids = [n["id"] for n in nodes]
    incoming = {i: [] for i in ids}
    outgoing = {i: [] for i in ids}
    for edge in edges:
        if edge.get("back"):
            continue
        outgoing[edge["from"]].append(edge["to"])
        incoming[edge["to"]].append(edge["from"])

    explicit = {n["id"]: n["column"] for n in nodes if isinstance(n.get("column"), int)}
    column = dict(explicit)

    # Sources: no incoming edges. If every node has one (a pure cycle), start
    # from the first node so the layout still resolves.
    frontier = [i for i in ids if not incoming[i] and i not in column]
    if not frontier and not column:
        frontier = [ids[0]]
    for i in frontier:
        column[i] = 0

    for _ in range(len(ids) + 1):          # bounded: no infinite loop on a cycle
        changed = False
        for node_id in ids:
            if node_id not in column:
                continue
            for target in outgoing[node_id]:
                if target in explicit:
                    continue
                candidate = column[node_id] + 1
                if column.get(target, -1) < candidate:
                    column[target] = candidate
                    changed = True
        if not changed:
            break

    for i in ids:                          # anything unreachable goes in column 0
        column.setdefault(i, 0)
    return column


def _hits(a: dict, b: dict) -> bool:
    return (a["x"] < b["x"] + b["w"] and b["x"] < a["x"] + a["w"]
            and a["y"] < b["y"] + b["h"] and b["y"] < a["y"] + a["h"])


def _check_overlaps(boxes: list) -> list:
    """Every pair of node rectangles must be disjoint. Eyeballing is not a check."""
    problems = []
    for i in range(len(boxes)):
        for j in range(i + 1, len(boxes)):
            if _hits(boxes[i], boxes[j]):
                problems.append(f"{boxes[i]['id']!r} overlaps {boxes[j]['id']!r}")
    return problems


#: Approximate width of one character of the 11px edge-label font. Measuring
#: text properly needs a font engine; this errs high so the collision test is
#: conservative rather than optimistic.
LABEL_CHAR_W = 6.0
LABEL_H = 13


def _place_labels(labels: list, boxes: list, height: float) -> list:
    """Nudge edge labels until they stop colliding. Returns unresolved cases.

    This exists because `_check_overlaps` only ever compared *node* boxes, so
    edge labels were completely unchecked — and two of them duly rendered on
    top of each other as unreadable overlapping glyphs. A geometry check that
    covers some of the geometry provides confidence without protection, which
    is worse than no check at all.

    Resolution rather than refusal, and the return value is a list of
    *warnings* rather than errors. Two node boxes on top of each other is a
    broken layout and worth refusing to render; a label the layout could not
    find room for is cosmetic, and throwing away a completed investigation
    over it would be the wrong trade. The label is still drawn — with a white
    halo behind the glyphs so it stays legible — and the author is told to
    shorten it.
    """
    placed = []
    unplaced = []

    for lab in labels:
        w = max(len(str(lab["text"])) * LABEL_CHAR_W, 12)
        rect = {"id": lab["text"], "w": w, "h": LABEL_H,
                "x": lab["x"] - w / 2, "y": lab["y"] - LABEL_H + 3}

        # Offsets: stay put, then up/down in increasing steps. Vertical only —
        # a horizontal shift slides a label away from the edge it belongs to.
        for dy in (0, -15, 15, -30, 30, -45, 45, -60, 60):
            trial = dict(rect, y=rect["y"] + dy)
            if trial["y"] < 2 or trial["y"] + trial["h"] > height - 2:
                continue
            if any(_hits(trial, other) for other in placed + boxes):
                continue
            rect = trial
            lab["y"] = rect["y"] + LABEL_H - 3
            break
        else:
            unplaced.append(
                f"edge label {lab['text']!r} could not be placed clear of the "
                f"diagram — shorten it, or drop it and put the detail in the "
                f"timeline"
            )
        placed.append(rect)

    return unplaced


def build_diagram(diagram: dict) -> tuple:
    """Return (svg, problems, warnings). Empty svg when there is nothing to draw.

    Problems refuse the render — overlapping node boxes mean the layout is
    broken. Warnings do not: an edge label that could not be placed clear of
    everything is cosmetic, and is still drawn.
    """
    nodes = diagram.get("nodes") or []
    edges = diagram.get("edges") or []
    if not nodes:
        return "", [], []

    column = _layer(nodes, edges)
    by_column = {}
    for node in nodes:
        by_column.setdefault(column[node["id"]], []).append(node)

    boxes = {}
    for col in sorted(by_column):
        y = MARGIN
        for node in by_column[col]:
            label_lines = _wrap(node["label"])
            sub_lines = _wrap(node.get("sublabel", ""), 30) if node.get("sublabel") else []
            height = PAD_Y * 2 + LINE_H * len(label_lines) + (12 * len(sub_lines))
            boxes[node["id"]] = {
                "id": node["id"],
                "x": MARGIN + col * (NODE_W + COL_GAP),
                "y": y,
                "w": NODE_W,
                "h": height,
                "label": label_lines,
                "sub": sub_lines,
                "role": node.get("role", DEFAULT_ROLE),
            }
            y += height + ROW_GAP

    problems = _check_overlaps(list(boxes.values()))

    width = max(b["x"] + b["w"] for b in boxes.values()) + MARGIN
    height = max(b["y"] + b["h"] for b in boxes.values()) + MARGIN

    # Back edges are routed underneath everything, so they need room that the
    # node boxes do not account for — including room for their own label.
    has_back = any(e.get("back") for e in edges)
    back_y = height + 12 if has_back else None
    if has_back:
        height += 34

    parts = [
        # min-width, not max-width. A layered graph is often much wider than
        # tall — Piper's came out 1072x160 — and scaling that into a 900px
        # column shrank 12px labels to about 9px, so the diagram read as a
        # faint strip and the first reader scrolled straight past it. The
        # figure container already scrolls horizontally; this makes it do so
        # rather than shrink the text below the size it was laid out for.
        f'<svg viewBox="0 0 {width} {height}" '
        f'style="width:100%;min-width:{width}px" role="img" '
        f'aria-label="Relationship diagram for this investigation" '
        f'xmlns="http://www.w3.org/2000/svg">',
        '<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" '
        'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
        f'<path d="M 0 0 L 10 5 L 0 10 z" fill="{DIM}"/></marker></defs>',
    ]

    # Edges first, then labels. Labels are positioned in a second pass so they
    # can be moved out of each other's way once every one of them is known.
    pending_labels = []

    for edge in edges:
        a, b = boxes[edge["from"]], boxes[edge["to"]]
        dashed = ' stroke-dasharray="5 4"' if edge.get("kind") == "dashed" else ""
        if edge.get("back"):
            # Route return edges below everything, so a loop never crosses a box.
            x1, x2 = a["x"] + a["w"] / 2, b["x"] + b["w"] / 2
            parts.append(
                f'<path d="M {x1:.0f} {a["y"] + a["h"]:.0f} L {x1:.0f} {back_y} '
                f'L {x2:.0f} {back_y} L {x2:.0f} {b["y"] + b["h"]:.0f}" '
                f'fill="none" stroke="{DIM}" stroke-width="1.5"'
                f'{dashed} marker-end="url(#arrow)"/>'
            )
            # A back edge's label belongs on the route it actually takes. Using
            # the straight-line midpoint put it in the middle of the diagram,
            # where — for a pair of nodes joined in both directions — it landed
            # on top of the forward edge's label and rendered as two strings of
            # overlapping glyphs.
            anchor = ((x1 + x2) / 2, back_y + 14)
        else:
            x1, y1 = a["x"] + a["w"], a["y"] + a["h"] / 2
            x2, y2 = b["x"], b["y"] + b["h"] / 2
            parts.append(
                f'<line x1="{x1:.0f}" y1="{y1:.0f}" x2="{x2:.0f}" y2="{y2:.0f}" '
                f'stroke="{DIM}" stroke-width="1.5"{dashed} '
                f'marker-end="url(#arrow)"/>'
            )
            anchor = ((x1 + x2) / 2, (y1 + y2) / 2 - 5)

        if edge.get("label"):
            pending_labels.append({"text": edge["label"], "x": anchor[0], "y": anchor[1]})

    label_warnings = _place_labels(pending_labels, list(boxes.values()), height)

    for lab in pending_labels:
        parts.append(
            f'<text x="{lab["x"]:.0f}" y="{lab["y"]:.0f}" text-anchor="middle" '
            f'class="edgelabel">{inline(lab["text"])}</text>'
        )

    for box in boxes.values():
        fill, stroke = ROLES[box["role"]]
        parts.append(
            f'<rect x="{box["x"]}" y="{box["y"]}" width="{box["w"]}" '
            f'height="{box["h"]:.0f}" rx="6" fill="{fill}" stroke="{stroke}" '
            f'stroke-width="1.5"/>'
        )
        text_y = box["y"] + PAD_Y + 11
        for line in box["label"]:
            parts.append(
                f'<text x="{box["x"] + box["w"] / 2:.0f}" y="{text_y:.0f}" '
                f'text-anchor="middle" class="nodelabel">{inline(line)}</text>'
            )
            text_y += LINE_H
        for line in box["sub"]:
            parts.append(
                f'<text x="{box["x"] + box["w"] / 2:.0f}" y="{text_y:.0f}" '
                f'text-anchor="middle" class="nodesub">{inline(line)}</text>'
            )
            text_y += 12

    parts.append("</svg>")
    return "\n".join(parts), problems, label_warnings


# -------------------------------------------------------------------- HTML

CSS = """
/* Light only, on brand. Not theme-aware: two analysts discussing one report
   should see the same thing, and this gets printed and attached to tickets.
   Fonts name the brand's web faces first -- they are used where installed --
   then Arial, which is the brand's own fallback choice, then system stacks.
   No @font-face and no external request: the file must stay self-contained. */
:root{color-scheme:only light;
 --navy:#00294A;--green:#1D895E;--ink:#303435;--dim:#6E7477;
 --rule:#BABBBC;--bg:#FFFFFF;--panel:#F4F6F7}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);
 font:15px/1.55 "Roboto Flex",Roboto,Arial,-apple-system,BlinkMacSystemFont,sans-serif}
.wrap{max-width:900px;margin:0 auto;padding:28px 20px 64px}
h1,h2{font-family:Montserrat,"Roboto Flex",Arial,sans-serif;color:var(--navy)}
h1{font-size:26px;margin:0 0 2px}
h2{font-size:17px;margin:34px 0 10px;padding-bottom:5px;border-bottom:2px solid var(--green)}
.sub{color:var(--dim);font-size:13px;margin:0 0 4px}
.prov{color:var(--dim);font-size:12px;margin:0 0 18px}
.badge{display:inline-block;padding:3px 10px;border-radius:11px;color:#fff;
 font-size:12px;font-weight:600;letter-spacing:.02em}
.answer{background:var(--panel);border-left:4px solid var(--navy);padding:14px 16px;
 margin:16px 0;font-size:16px}
.action{background:#FAEEE7;border-left:4px solid #C95321;padding:14px 16px;margin:16px 0}
.action strong{display:block;font-size:12px;text-transform:uppercase;
 letter-spacing:.05em;color:#C95321;margin-bottom:4px}
.stats{display:flex;flex-wrap:wrap;gap:12px;margin:18px 0}
.stat{flex:1 1 180px;background:var(--panel);border:1px solid var(--rule);
 border-radius:7px;padding:12px 14px}
.stat b{display:block;font-size:24px;line-height:1.1}
.stat span{display:block;font-size:13px;margin-top:2px}
.stat i{display:block;font-size:12px;color:var(--dim);font-style:normal;margin-top:4px}
.figure{overflow-x:auto;border:1px solid var(--rule);border-radius:7px;
 padding:12px;margin:14px 0;background:var(--bg)}
.nodelabel{font:600 12px Montserrat,Arial,sans-serif;fill:#303435}
.nodesub{font:11px ui-monospace,SFMono-Regular,Menlo,monospace;fill:#6E7477}
/* paint-order puts a white stroke behind the glyphs, so a label that has to
   sit near a connector stays readable instead of tangling with the line. */
.edgelabel{font:11px Arial,sans-serif;fill:#6E7477;paint-order:stroke;
 stroke:#FFFFFF;stroke-width:3px;stroke-linejoin:round}
table{width:100%;border-collapse:collapse;font-size:13px;margin:12px 0}
th,td{text-align:left;padding:7px 9px;border-bottom:1px solid var(--rule);
 vertical-align:top}
th{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:var(--dim)}
td.t{white-space:nowrap;font-variant-numeric:tabular-nums;color:var(--dim)}
.tag{display:inline-block;padding:1px 7px;border-radius:9px;font-size:11px;
 font-weight:600;color:#fff;white-space:nowrap}
code{background:var(--panel);padding:1px 4px;border-radius:3px;
 font:12.5px ui-monospace,SFMono-Regular,Menlo,monospace}
details{border:1px solid var(--rule);border-radius:7px;padding:10px 13px;margin:9px 0;
 background:var(--bg)}
details[open]{background:var(--panel)}
summary{cursor:pointer;font-weight:600}
details p{margin:9px 0 0}
.legend{font-size:12px;color:var(--dim);margin-top:26px;padding-top:12px;
 border-top:1px solid var(--rule)}
.warn{background:#FAEEE7;border:1px solid #C95321;border-radius:7px;
 padding:11px 14px;margin:16px 0;font-size:13px}
/* Decision tree. Indentation comes from an inline margin-left computed from
   dependency depth; the left rule is what makes the nesting legible when the
   indent is small. */
.dnode{border-left:3px solid #BABBBC;padding:9px 0 9px 13px;margin:13px 0}
.dhead{font-weight:600;color:#00294A;font-size:14px;line-height:1.45}
.did{display:inline-block;background:#00294A;color:#fff;border-radius:4px;
 padding:1px 6px;margin-right:8px;font:600 11px/1.6 ui-monospace,Menlo,monospace}
.dconc{margin:5px 0 0;font-size:14px}
.dwhy{margin:6px 0 0;padding-left:20px;font-size:13px}
.dwhy li{margin:2px 0}
.dalt{margin:7px 0 0;font-size:13px;color:#303435}
/* The falsifier, set apart on purpose: it is the field that turns "I
   disagree" into a specific thing to go and check, and it must not read as
   one more bullet. */
.dflip{margin:8px 0 0;background:#E7EBEF;border-left:3px solid #1668A0;
 padding:7px 11px;font-size:13px;border-radius:0 5px 5px 0}
.dmeta{margin:6px 0 0;font-size:12px;color:#6E7477}
/* No prefers-color-scheme block, on purpose. See the note at the top. */
/* Collapsed <details> do not print their contents, and CSS cannot open them:
   browsers do not hide that content with a display rule, so the usual
   `details:not([open])>*` trick is inert. A reader who needs the whole thing
   on paper has to expand the sections first. Stated here rather than papered
   over with a rule that appears to work. */
@media print{
 .wrap{max-width:none}
 details{break-inside:avoid}
 h2{break-after:avoid}
 tr{break-inside:avoid}
 .figure{overflow:visible}
}
"""


def _rows(items, columns):
    out = []
    for item in items:
        cells = "".join(f"<td>{fn(item)}</td>" for _, fn in columns)
        out.append(f"<tr>{cells}</tr>")
    return "\n".join(out)


def _grade_tag(grade):
    label, colour = GRADES.get(grade or "context", GRADES["context"])
    return f'<span class="tag" style="background:{colour}">{label}</span>'


def _section(title, body):
    return f"<h2>{html.escape(title)}</h2>\n{body}" if body else ""


def _claim_blocks(items):
    return "\n".join(
        f"<details><summary>{inline(i.get('claim'))}</summary>"
        f"<p>{inline(i.get('evidence'))}</p></details>"
        for i in items
    )


def _decision_depth(decisions: list) -> dict:
    """Depth per node, so the tree reads as a tree rather than a list."""
    by_id = {n["id"]: n for n in decisions}
    depth = {}

    def of(node_id, seen=()):
        if node_id in depth:
            return depth[node_id]
        if node_id in seen:            # validate() refuses cycles; be safe anyway
            return 0
        parents = by_id.get(node_id, {}).get("depends_on") or []
        d = 0 if not parents else 1 + max(
            of(p, seen + (node_id,)) for p in parents if p in by_id
        )
        depth[node_id] = d
        return d

    for node in decisions:
        of(node["id"])
    return depth


def _decision_blocks(decisions: list) -> str:
    """The decision tree. Ordered by depth so dependencies precede dependents."""
    depth = _decision_depth(decisions)
    ordered = sorted(decisions, key=lambda n: (depth[n["id"]], n["id"]))
    out = []

    for node in ordered:
        d = min(depth[node["id"]], 4)
        marks = []
        if node.get("load_bearing"):
            marks.append(f'<span class="tag" style="background:{RED}">Load-bearing</span>')
        conf = node.get("confidence")
        if conf in CONFIDENCE:
            label, colour = CONFIDENCE[conf]
            marks.append(f'<span class="tag" style="background:{colour}">{label} confidence</span>')

        parts = [
            f'<div class="dnode" style="margin-left:{d * 22}px">',
            f'<div class="dhead"><span class="did">{html.escape(str(node["id"]))}</span>'
            f'{inline(node["question"])} {"".join(marks)}</div>',
            f'<div class="dconc">{inline(node["concluded"])}</div>',
        ]

        if node.get("depends_on"):
            follows = ", ".join(html.escape(str(p)) for p in node["depends_on"])
            parts.append(f'<div class="dmeta">Follows {follows}</div>')

        if node.get("because"):
            items = "".join(f"<li>{inline(b)}</li>" for b in node["because"])
            parts.append(f"<ul class=\"dwhy\">{items}</ul>")

        for alt in node.get("considered") or []:
            parts.append(
                f'<div class="dalt"><b>Considered:</b> {inline(alt["alternative"])}<br>'
                f'<b>Rejected because:</b> {inline(alt["rejected_because"])}</div>'
            )

        # The falsifier is set apart deliberately. It is the field a reviewer
        # uses to turn disagreement into a specific thing to go and check, so
        # it must not read as one more bullet.
        parts.append(
            f'<div class="dflip"><b>Would change if:</b> '
            f'{inline(node["would_change_if"])}</div>'
        )

        if node.get("rests_on"):
            rests = ", ".join(f"<code>{html.escape(str(r))}</code>" for r in node["rests_on"])
            parts.append(f'<div class="dmeta">Rests on {rests}</div>')

        if node.get("satisfies"):
            rules = ", ".join(html.escape(str(r)) for r in node["satisfies"])
            parts.append(f'<div class="dmeta">Satisfies {rules}</div>')

        parts.append("</div>")
        out.append("".join(parts))

    return "\n".join(out)


def _coverage_block(rows: list) -> str:
    """The derived coverage table. A skipped rule is a visible row, not a blank."""
    trs = []
    for row in rows:
        status = row["status"]
        if status in COVERAGE_STATUS:
            label, colour = COVERAGE_STATUS[status]
        else:
            # Neither a decision node nor an explicit statement. This is the
            # case the table exists for: the reader learns that nobody said.
            label, colour = "Not reported", GREY
        nodes = ", ".join(html.escape(str(n)) for n in row["nodes"])
        detail = inline(row["detail"]) if row["detail"] else ""
        if nodes:
            detail = (detail + " " if detail else "") + f"<span class='dmeta'>{nodes}</span>"
        trs.append(
            f'<tr><td><code>{row["rule"]}</code></td><td>{html.escape(row["text"])}</td>'
            f'<td><span class="tag" style="background:{colour}">{label}</span></td>'
            f"<td>{detail}</td></tr>"
        )
    return ("<table><tr><th>Rule</th><th>Check</th><th>Status</th><th>Where</th></tr>"
            + "".join(trs) + "</table>")



def _completeness_tag(c):
    if not isinstance(c, dict) or c.get("state") not in COMPLETENESS:
        return ""
    label, colour = COMPLETENESS[c["state"]]
    bits = [label]
    if c.get("returned") is not None and c.get("total") is not None:
        bits.append(f'{c["returned"]}/{c["total"]}')
    elif c.get("returned") is not None:
        bits.append(f'{c["returned"]} returned')
    if c.get("reason"):
        bits.append(str(c["reason"]).replace("_", " "))
    tag = f'<span class="tag" style="background:{colour}">{html.escape(" · ".join(bits))}</span>'
    if c.get("detail"):
        tag += f'<br>{inline(c["detail"])}'
    return tag


def _connections_block(conn: dict) -> str:
    out = []
    if conn.get("basis"):
        out.append(f"<p>{inline(conn['basis'])}</p>")
    out.append(
        "<table><tr><th>Related case</th><th>Tenant</th><th>Verdict</th><th>Reference</th></tr>"
        + _rows(conn.get("related") or [], [
            ("", lambda i: f'<strong>{inline(i.get("entity"))}</strong>'),
            ("", lambda i: f'<code>{inline((i.get("tenant") or {}).get("label"))}</code>'),
            ("", lambda i: html.escape(str(i.get("verdict") or ""))),
            ("", lambda i: f'<code>{inline(i.get("reference"))}</code>' if i.get("reference") else ""),
        ]) + "</table>"
    )
    out.append(
        "<table><tr><th>Link</th><th>Shared fact</th><th>Provenance</th></tr>"
        + _rows(conn.get("bridge") or [], [
            ("", lambda i: html.escape(str(i.get("kind")))),
            ("", lambda i: inline(i.get("fact"))),
            ("", lambda i: ", ".join(f"<code>{inline(p)}</code>" for p in i.get("provenance") or [])),
        ]) + "</table>"
    )
    return "\n".join(out)


def _leads_block(leads: list) -> str:
    return (
        "<p>Seen during the investigation and deliberately <strong>not</strong> attached "
        "to the chain above. They are excluded from the diagram and the headline figures.</p>"
        "<table><tr><th>Lead</th><th>Why it is separate</th><th>What would link it</th>"
        "<th>Provenance</th></tr>"
        + _rows(leads, [
            ("", lambda i: f'<strong>{inline(i.get("title"))}</strong>'
                           + (f'<br>{inline(i.get("time"))}' if i.get("time") else "")),
            ("", lambda i: inline(i.get("why_separated"))),
            ("", lambda i: inline(i.get("would_link_if"))),
            ("", lambda i: ", ".join(f"<code>{inline(p)}</code>" for p in i.get("provenance") or [])),
        ]) + "</table>"
    )


def render(case: dict, warnings: list) -> str:
    entity = case["entity"]
    tenant = case["tenant"]
    verdict = case["verdict"]
    code = verdict["code"] if isinstance(verdict, dict) else verdict
    colour = VERDICTS[code]

    svg, problems, diagram_warnings = build_diagram(case.get("diagram") or {})
    if problems:
        raise CaseError("diagram geometry: " + "; ".join(problems))
    # extend, not rebind: main() holds this same list and prints it to stderr,
    # so a diagram warning has to reach the caller as well as the page.
    warnings.extend(diagram_warnings)

    ident = " · ".join(
        str(x) for x in (
            f"{entity.get('kind', 'entity')} {entity['id']}" if entity.get("id") else None,
            entity.get("ip"),
            entity.get("note"),
        ) if x
    )

    stats = "".join(
        f'<div class="stat"><b>{inline(s.get("value"))}</b>'
        f'<span>{inline(s.get("label"))}</span>'
        f'<i>{inline(s.get("detail"))}</i></div>'
        for s in (case.get("headline") or [])
    )

    def _event_cell(i):
        out = f'<strong>{inline(i.get("title"))}</strong>'
        if i.get("detail"):
            out += f'<br>{inline(i.get("detail"))}'
        if i.get("also_seen_as"):
            # One event recorded against both the host and the account is
            # stronger evidence than two rows that merely look like
            # corroboration. Saying so is the whole value of the field.
            out += ('<br><em>Also recorded as '
                    f'{inline(i["also_seen_as"])} — one event, seen from '
                    'both sides.</em>')
        return out

    timeline = _rows(case.get("timeline") or [], [
        ("", lambda i: f'<span class="t">{inline(i.get("time"))}</span>'),
        ("", _event_cell),
        ("", lambda i: inline(i.get("lane"))),
        ("", lambda i: f'<code>{inline(i.get("provenance"))}</code>' if i.get("provenance") else ""),
        ("", lambda i: _grade_tag(i.get("grade"))),
    ])

    def _identity_cell(i):
        out = f'<strong>{inline(i.get("name"))}</strong>'
        if i.get("id"):
            out += f' <code>{inline(i["id"])}</code>'
        if i.get("note"):
            out += f'<br>{inline(i.get("note"))}'
        return out

    def _surfaces_cell(i):
        surfaces = i.get("surfaces") or []
        if not surfaces:
            return ""
        # The count is the finding. One credential on four control planes is
        # the sentence a reader needs, and it reads better as a number than as
        # something they have to count themselves.
        listed = " ".join(f'<code>{inline(s)}</code>' for s in surfaces)
        if len(surfaces) > 1:
            return f'<strong>{len(surfaces)}</strong><br>{listed}'
        return listed

    def _identity_role(i):
        role = i.get("role")
        if not role:
            return ""
        label, colour = IDENTITY_ROLES[role]
        return f'<span class="tag" style="background:{colour}">{label}</span>'

    # Columns are dropped when no row has a value for them. An always-present
    # column that is blank on every row reads as an unfinished report rather
    # than as an absent attribute — the first reader of this format took the
    # empty Privilege column for a defect, which it effectively was.
    # An absent value shows an em dash rather than nothing at all. The
    # distinction this format cares about everywhere else applies here too:
    # a blank cell reads as "someone forgot", a dash reads as "not
    # established", and only one of those is true.
    NOT_ESTABLISHED = '<span style="color:var(--dim)" title="not established">—</span>'

    _identity_columns = [
        ("Credential", _identity_cell, lambda i: True),
        ("Surfaces", lambda i: _surfaces_cell(i) or NOT_ESTABLISHED,
         lambda i: i.get("surfaces")),
        ("Privilege", lambda i: inline(i.get("privilege")) or NOT_ESTABLISHED,
         lambda i: i.get("privilege")),
        ("Home", lambda i: (f'<code>{inline(i["home"])}</code>' if i.get("home")
                            else NOT_ESTABLISHED),
         lambda i: i.get("home")),
        ("Role", lambda i: _identity_role(i) or NOT_ESTABLISHED,
         lambda i: i.get("role")),
    ]
    _ids = case.get("identities") or []
    _live = [(h, fn) for h, fn, present in _identity_columns
             if any(present(i) for i in _ids)]
    identities = _rows(_ids, _live)
    identity_head = "".join(f"<th>{html.escape(h)}</th>" for h, _ in _live)

    persistence = _rows(case.get("persistence") or [], [
        ("", lambda i: (f'<strong>{inline(i.get("mechanism"))}</strong>'
                        + (f'<br><code>{inline(i.get("surface"))}</code>'
                           if i.get("surface") else ""))),
        ("", lambda i: ("<br>".join(f"— {inline(s)}" for s in (i.get("survives") or []))
                        or "<em>nothing recorded</em>")),
        ("", lambda i: inline(i.get("removal"))),
        ("", lambda i: f'<code>{inline(i.get("provenance"))}</code>' if i.get("provenance") else ""),
    ])

    has_completeness = any(i.get("completeness") for i in case.get("evidence") or [])
    evidence_cols = [
        ("", lambda i: f'<code>{inline(i.get("id"))}</code>' if i.get("id") else ""),
        ("", lambda i: inline(i.get("what"))),
        ("", lambda i: f'<code>{inline(i.get("source"))}</code>' if i.get("source") else ""),
        ("", lambda i: _grade_tag(i.get("grade"))),
    ]
    if has_completeness:
        evidence_cols.append(("", lambda i: _completeness_tag(i.get("completeness"))))
    evidence = _rows(case.get("evidence") or [], evidence_cols)

    gaps = _rows(case.get("gaps") or [], [
        ("", lambda i: inline(i.get("question"))),
        ("", lambda i: (f'<span class="tag" style="background:'
                        f'{OUTCOMES[i["outcome"]]}">{html.escape(i["outcome"])}</span>')),
        ("", lambda i: inline(i.get("detail"))),
    ])

    warn_block = ""
    if warnings:
        warn_block = ('<div class="warn"><strong>Renderer warnings.</strong><ul>'
                      + "".join(f"<li>{html.escape(w)}</li>" for w in warnings)
                      + "</ul></div>")

    body = [
        f'<h1>{inline(entity["name"])}</h1>',
        f'<p class="sub">{inline(ident)}</p>' if ident else "",
        f'<p class="prov">Tenant <code>{inline(tenant["label"])}</code>'
        + (f' · {inline(tenant.get("url"))}' if tenant.get("url") else "")
        + (f' · generated {inline(case.get("generated"))}' if case.get("generated") else "")
        + '</p>',
        f'<p><span class="badge" style="background:{colour}">{html.escape(code)}</span></p>',
        f'<div class="answer">{inline(case["answer"])}</div>',
        f'<div class="action"><strong>Recommended next action</strong>'
        f'{inline(case["next_action"])}</div>',
        warn_block,
    ]

    # Persistence sits directly under the action, before anything else,
    # because it is the reason the action is what it is. On four of the six
    # investigations that produced this format, "reset the password" was
    # insufficient or actively wrong, and each time the report had to say so in
    # prose the reader could skim. A column headed "survives" cannot be skimmed
    # past in the same way.
    if persistence:
        body.append(_section("Persistence, and what it survives", (
            "<table><tr><th>Mechanism</th><th>Survives</th>"
            "<th>How to remove it</th><th>Provenance</th></tr>"
            + persistence + "</table>"
        )))

    body.append(f'<div class="stats">{stats}</div>' if stats else "")

    # The diagram sits above the narrative on purpose: a reader who meets the
    # shape first spends the prose confirming it rather than assembling it.
    # Both of these are structure, and both go above the narrative. The order
    # between them was settled by a reader rather than by argument: with
    # credentials first, the diagram fell below the fold and was reported
    # missing. Diagram first — the topology is the frame — then the
    # credentials that moved through it.
    #
    # The earlier miss is still worth recording: credentials were originally
    # *below* the diagram under a heading reading "Identities", and the first
    # person to read the report could not find them. A section a reader cannot
    # locate is not in the report.
    if svg:
        body.append(_section("How these entities relate", f'<div class="figure">{svg}</div>'))

    if identities:
        body.append(_section("Credentials and their roles", (
            f"<table><tr>{identity_head}</tr>" + identities + "</table>"
        )))

    if case.get("connections"):
        body.append(_section("Why these cases belong together",
                             _connections_block(case["connections"])))

    if case.get("composition"):
        body.append(_section("Why the composition matters", f"<p>{inline(case['composition'])}</p>"))

    # The reasoning spine, placed before the narrative detail. A reviewer's
    # first question is not "what happened in what order" but "how did you
    # conclude that, and where can I disagree".
    if case.get("decisions"):
        body.append(_section("How the verdict was reached",
                             _decision_blocks(case["decisions"])))

    # Coverage sits directly under the tree because it is derived from it, and
    # because "the reasoning" and "what was checked" are the same question
    # asked twice. A reader deciding how much to trust this wants both at once.
    cov = coverage_table(case)
    if case.get("decisions") or case.get("coverage"):
        body.append(_section("Which workflow rules were followed",
                             _coverage_block(cov)))

    if timeline:
        body.append(_section("Sequence", (
            "<table><tr><th>Time</th><th>Event</th><th>Category</th>"
            "<th>Provenance</th><th>Weight</th></tr>" + timeline + "</table>"
        )))

    if case.get("leads"):
        body.append(_section("Leads kept separate", _leads_block(case["leads"])))

    if case.get("established"):
        body.append(_section("What is established", _claim_blocks(case["established"])))

    if case.get("sweep"):
        body.append(_section("What looking beyond the detections found",
                             _claim_blocks(case["sweep"])))

    # Kept as its own section rather than folded into the findings. An
    # investigation that only reports what it confirmed reads as more certain
    # than it is, and the things a sweep *failed* to establish are how a reader
    # calibrates the rest — a shared TLS fingerprint that links tooling but not
    # operators belongs on the page, clearly labelled as not proven.
    if case.get("ruled_out"):
        body.append(_section("Considered and not established",
                             _claim_blocks(case["ruled_out"])))

    if gaps:
        body.append(_section("Open questions, and what was done about them", (
            "<table><tr><th>Question</th><th>Outcome</th><th>Detail</th></tr>"
            + gaps + "</table>"
        )))

    if case.get("next_steps"):
        body.append(_section("What would settle the rest", "<table>"
            "<tr><th>Do this</th><th>Because</th></tr>" + _rows(case["next_steps"], [
                ("", lambda i: f'<strong>{inline(i.get("title"))}</strong>'),
                ("", lambda i: inline(i.get("why"))),
            ]) + "</table>"))

    if evidence:
        body.append(_section("Evidence and provenance", (
            "<table><tr><th>ID</th><th>What it shows</th><th>Source</th>"
            "<th>Weight</th>" + ("<th>Completeness</th>" if has_completeness else "")
            + "</tr>" + evidence + "</table>"
        )))

    body.append(
        '<p class="legend"><strong>Weight</strong> — '
        + " · ".join(f"{label}" for label, _ in GRADES.values())
        + '. Every claim above carries the detection ID or tool call it rests on. '
        'Identifiers are scoped to the tenant named at the top: the same ID in '
        'another tenant is a different entity.</p>'
    )

    return (
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        f"<title>Investigation Report — {html.escape(str(entity['name']))}</title>"
        f"<style>{CSS}</style></head><body><div class=\"wrap\">"
        + "\n".join(p for p in body if p)
        + "</div></body></html>\n"
    )


# -------------------------------------------------------------------- main

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("case", help="path to the case JSON file")
    parser.add_argument("-o", "--output", help="output HTML path")
    parser.add_argument("--check", action="store_true",
                        help="validate and lay out, but write nothing")
    args = parser.parse_args(argv)

    try:
        case = json.loads(Path(args.case).read_text())
    except FileNotFoundError:
        print(f"no such case file: {args.case}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as exc:
        print(f"{args.case} is not valid JSON: {exc}", file=sys.stderr)
        return 2

    try:
        warnings = validate(case)
        page = render(case, warnings)
    except CaseError as exc:
        print(f"{args.case}: {exc}", file=sys.stderr)
        return 1

    for warning in warnings:
        print(f"warning: {warning}", file=sys.stderr)

    # len(page) counts characters; the file is UTF-8, so an em-dash is one
    # character and three bytes. Reporting one as the other is a small lie, and
    # a tool that is casually wrong about what it just did is hard to trust
    # about anything else.
    size = len(page.encode("utf-8"))

    if args.check:
        nodes = len((case.get("diagram") or {}).get("nodes") or [])
        print(f"OK — {size} bytes, {nodes} diagram nodes, "
              f"{len(case.get('timeline') or [])} timeline entries, "
              f"{len(warnings)} warnings")
        return 0

    out = Path(args.output) if args.output else Path(
        f"Investigation-Report-{slugify(case['entity']['name'])}.html")
    out.write_text(page, encoding="utf-8")
    print(f"wrote {out} ({size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
