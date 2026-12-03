"""Shape the EDR process context carried on v3.5 detection events.

On API v3.5 `process_context_data` is no longer on the detection resource. It is
on the events endpoint (`GET /events/detections/`) at `size=regular` or larger.
Every event of a detection repeats it, and a busy host can list dozens of
near-identical processes, so the raw form is mostly noise.

This module turns the events into something an analyst, or an agent deciding
whether to act, can read:

* one block per EDR source (`crowdstrike`, `sentinelone`, ...), de-duplicated
  across events;
* a `groups` list that collapses the processes into the distinct binaries
  (name + hash + path + account) with a count and a time range, so 66 rows of
  one binary read as one line;
* the raw `processes`, capped.

Nothing here judges a process. In particular a name or a path proves nothing:
a binary can sit in a trusted directory under a trusted name and still be a
replacement. The hash is the thing to check.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Tuple

#: How many raw processes are returned per EDR source unless the caller asks.
DEFAULT_PROCESS_LIMIT = 50

#: Example values kept per group, so a long-running binary does not bloat output.
_SAMPLE_LIMIT = 3


def _edr_blocks(context: Any) -> Iterable[Tuple[str, Dict[str, Any]]]:
    """Yield (edr_type, block) from a `process_context_data` value.

    The documented shape is `{<edr_type>: {urls, query_status, processes, ...}}`.
    Be forgiving about a flat block that carries `processes` directly.
    """
    if not isinstance(context, dict):
        return
    if "processes" in context:
        yield "unknown", context
        return
    for edr_type, block in context.items():
        if isinstance(block, dict):
            yield str(edr_type), block


def _process_key(p: Dict[str, Any]) -> Tuple[Any, ...]:
    return (p.get("process_id"), p.get("creation_time"), p.get("name"), p.get("sha256_hash"))


def _group_key(p: Dict[str, Any]) -> Tuple[Any, ...]:
    return (
        (p.get("name") or "").lower(),
        (p.get("sha256_hash") or "").lower(),
        (p.get("file_path") or "").lower(),
        (p.get("account") or "").lower(),
    )


def _group(processes: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    groups: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
    for p in processes:
        g = groups.setdefault(_group_key(p), {
            "name": p.get("name"),
            "sha256_hash": p.get("sha256_hash"),
            "md5_hash": p.get("md5_hash"),
            "file_path": p.get("file_path"),
            "account": p.get("account"),
            "count": 0,
            "first_seen": None,
            "last_seen": None,
            "parent_process_ids": set(),
            "process_ids": [],
            "sample_commands": [],
        })
        g["count"] += 1
        ts = p.get("creation_time")
        if ts:
            g["first_seen"] = ts if g["first_seen"] is None else min(g["first_seen"], ts)
            g["last_seen"] = ts if g["last_seen"] is None else max(g["last_seen"], ts)
        if p.get("parent_process_id") is not None:
            g["parent_process_ids"].add(p["parent_process_id"])
        if p.get("process_id") is not None and len(g["process_ids"]) < _SAMPLE_LIMIT:
            g["process_ids"].append(p["process_id"])
        cmd = p.get("command")
        if cmd and cmd not in g["sample_commands"] and len(g["sample_commands"]) < _SAMPLE_LIMIT:
            g["sample_commands"].append(cmd)

    out = []
    for g in groups.values():
        g["parent_process_ids"] = sorted(g["parent_process_ids"])
        out.append(g)
    # Most active binary first; ties by name for a stable order.
    out.sort(key=lambda g: (-g["count"], (g["name"] or "").lower()))
    return out


def shape_detection_context(
    events: List[Dict[str, Any]],
    detection_id: int,
    process_limit: Optional[int] = None,
) -> Dict[str, Any]:
    """Build the result for `get_detection_context` from a list of events."""
    limit = DEFAULT_PROCESS_LIMIT if process_limit is None else max(0, int(process_limit))

    # Oldest first, so the *last* write for an EDR source is the newest query state.
    ordered = sorted(events, key=lambda e: (e.get("event_timestamp") or "", e.get("id") or 0))

    sources: Dict[str, Dict[str, Any]] = {}
    seen: Dict[str, set] = {}
    summary = None

    for ev in ordered:
        if ev.get("summary") and ev.get("change_type") in ("new", "append"):
            summary = ev["summary"]  # complete snapshot; keep the newest
        for edr_type, block in _edr_blocks(ev.get("process_context_data")):
            src = sources.setdefault(edr_type, {
                "query_status": None,
                "date_created": None,
                "error_message": None,
                "urls": None,
                "processes": [],
            })
            seen.setdefault(edr_type, set())
            for field in ("query_status", "date_created", "error_message", "urls"):
                if block.get(field) is not None:
                    src[field] = block[field]
            for p in block.get("processes") or []:
                if not isinstance(p, dict):
                    continue
                k = _process_key(p)
                if k in seen[edr_type]:
                    continue
                seen[edr_type].add(k)
                src["processes"].append(p)

    process_context: Dict[str, Any] = {}
    for edr_type, src in sources.items():
        procs = sorted(src["processes"], key=lambda p: p.get("creation_time") or "")
        process_context[edr_type] = {
            "query_status": src["query_status"],
            "date_created": src["date_created"],
            "error_message": src["error_message"],
            "urls": src["urls"],
            "process_count": len(procs),
            "distinct_binaries": len({_group_key(p) for p in procs}),
            "groups": _group(procs),
            "processes": procs[:limit],
            "processes_truncated": len(procs) > limit,
        }

    result: Dict[str, Any] = {
        "detection_id": detection_id,
        "events_examined": len(events),
        "process_context": process_context,
        "summary": summary,
    }
    if not process_context:
        result["note"] = (
            "No process context on any event for this detection. Either no EDR "
            "integration is configured for this tenant, the process query has not "
            "returned (query_status inflight or error), or this detection type "
            "carries none."
        )
    else:
        result["note"] = (
            "Process context lists processes seen on the host around the detection's "
            "time window. It is a set of candidates, not a verdict. Judge a binary by "
            "its sha256_hash and signer, never by its name or path alone: a trusted "
            "name in a trusted folder can be a replacement."
        )
    return result
