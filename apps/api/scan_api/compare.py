"""Diff two scans' findings into new / fixed / unchanged.

Line-shift design note
-----------------------
A finding's ``fingerprint`` is ``sha256(tool | rule | relative path | line)``
(see ``orchestrator._fingerprint``), so inserting or deleting lines above a
finding changes its fingerprint even though the underlying issue is unchanged.
Matching on the fingerprint alone would report such a finding as one fixed +
one new finding, which is noise after almost any edit.

Matching therefore runs in two passes:

1. Exact fingerprint matches are ``unchanged`` (``moved=False``). Duplicate
   fingerprints (the same tool/rule/path/line reported more than once) are
   paired one-to-one in a stable order.
2. Remaining findings are grouped by ``(tool, rule_id, file_path)`` — the
   fingerprint without the line — and paired greedily by smallest absolute
   line distance (ties broken by line, then finding id, so the result is
   deterministic). A pair formed here is ``unchanged`` with ``moved=True``
   and a ``line_shift`` (current line minus baseline line), so the UI can show
   "moved" findings instead of hiding the shift. Whatever is left over after
   both passes is genuinely ``new`` (current only) or ``fixed`` (baseline
   only).

Limitations, deliberately accepted: pass 2 cannot distinguish "the finding
moved" from "the old finding was fixed and an identical rule fired elsewhere
in the same file". Nearest-line pairing minimises that risk, and exposing
``moved``/``line_shift`` keeps the heuristic auditable rather than silent.
Evidence/title changes are not considered; a moved pair is reported with the
current scan's finding.
"""

from collections import defaultdict
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol


class FindingLike(Protocol):
    id: str
    engine: str
    tool: str
    rule_id: str
    file_path: str
    line_start: int | None
    fingerprint: str


class Change(StrEnum):
    NEW = "new"
    FIXED = "fixed"
    UNCHANGED = "unchanged"


@dataclass(frozen=True)
class ComparedFinding:
    change: Change
    finding: FindingLike  # current finding, except for FIXED where it is the baseline one
    baseline_line_start: int | None = None
    moved: bool = False
    line_shift: int | None = None


def _line(f: FindingLike) -> int:
    return f.line_start or 0


def _distance(a: FindingLike, b: FindingLike) -> int:
    if a.line_start is None or b.line_start is None:
        return 0
    return abs(a.line_start - b.line_start)


def _by_fingerprint(findings: list[FindingLike]) -> dict[str, list[FindingLike]]:
    groups: dict[str, list[FindingLike]] = defaultdict(list)
    for f in sorted(findings, key=lambda x: (_line(x), x.id)):
        groups[f.fingerprint].append(f)
    return groups


def _by_key(findings: list[FindingLike]) -> dict[tuple[str, str, str], list[FindingLike]]:
    groups: dict[tuple[str, str, str], list[FindingLike]] = defaultdict(list)
    for f in findings:
        groups[(f.tool, f.rule_id, f.file_path)].append(f)
    return groups


def diff_findings(baseline: list[FindingLike], current: list[FindingLike]) -> list[ComparedFinding]:
    """Return new/fixed/unchanged for *baseline* -> *current* (see module docstring)."""
    results: list[ComparedFinding] = []

    # Pass 1: exact fingerprint, one-to-one, stable order within duplicates.
    base_by_fp, curr_by_fp = _by_fingerprint(baseline), _by_fingerprint(current)
    base_used: set[str] = set()
    curr_used: set[str] = set()
    for fp in sorted(base_by_fp.keys() & curr_by_fp.keys()):
        for b, c in zip(base_by_fp[fp], curr_by_fp[fp], strict=False):
            results.append(ComparedFinding(Change.UNCHANGED, c, baseline_line_start=b.line_start))
            base_used.add(b.id)
            curr_used.add(c.id)
    base_left = [f for f in baseline if f.id not in base_used]
    curr_left = [f for f in current if f.id not in curr_used]

    # Pass 2: same tool/rule/path at a (probably) shifted line.
    base_by_key, curr_by_key = _by_key(base_left), _by_key(curr_left)
    paired_base: set[str] = set()
    paired_curr: set[str] = set()
    for key in sorted(base_by_key.keys() & curr_by_key.keys()):
        candidates = sorted(
            (
                (_distance(b, c), _line(b), _line(c), b.id, c.id, b, c)
                for b in base_by_key[key]
                for c in curr_by_key[key]
            ),
            key=lambda t: t[:5],
        )
        for _dist, _bl, _cl, _bid, _cid, b, c in candidates:
            if b.id in paired_base or c.id in paired_curr:
                continue
            paired_base.add(b.id)
            paired_curr.add(c.id)
            shift = (
                c.line_start - b.line_start
                if c.line_start is not None and b.line_start is not None
                else None
            )
            results.append(
                ComparedFinding(
                    Change.UNCHANGED,
                    c,
                    baseline_line_start=b.line_start,
                    moved=b.line_start != c.line_start,
                    line_shift=shift,
                )
            )
    for f in base_left:
        if f.id not in paired_base:
            results.append(ComparedFinding(Change.FIXED, f))
    for f in curr_left:
        if f.id not in paired_curr:
            results.append(ComparedFinding(Change.NEW, f))
    return results


def engine_run_matches_finding(run_engine: str, finding: FindingLike) -> bool:
    """Map an ``EngineRun.engine`` (``security/semgrep``, ``engineering``) to a finding.

    Findings carry ``engine``/``tool`` (``security``/``semgrep``,
    ``engineering``/``scan-engineering``), so a run matches when it equals the
    finding's engine or is ``"<engine>/<tool>"`` — the latter checked both as
    an exact ``engine/tool`` string and as a ``/<tool>`` suffix, which covers
    both shapes.
    """
    return (
        run_engine == finding.engine
        or run_engine == f"{finding.engine}/{finding.tool}"
        or (bool(finding.tool) and run_engine.endswith(f"/{finding.tool}"))
    )


def comparable_runs(
    baseline_statuses: dict[str, str], current_statuses: dict[str, str]
) -> set[str] | None:
    """Engine names completed in both scans, or ``None`` when neither scan
    recorded any runs (legacy scans carry no completion info, so all of their
    findings stay comparable rather than being silently dropped)."""
    if not baseline_statuses and not current_statuses:
        return None
    # A scan with no recorded runs carries no completion info: treat it as
    # having completed everything the other side recorded.
    if not baseline_statuses:
        return {n for n, s in current_statuses.items() if s == "completed"}
    if not current_statuses:
        return {n for n, s in baseline_statuses.items() if s == "completed"}
    return {
        name
        for name in baseline_statuses.keys() & current_statuses.keys()
        if baseline_statuses[name] == "completed" and current_statuses[name] == "completed"
    }


def partition_comparable(
    baseline: list[FindingLike],
    current: list[FindingLike],
    runs: set[str] | None,
) -> tuple[list[FindingLike], list[FindingLike], int, int]:
    """Split findings by whether their engine completed in both scans.

    Findings from engines that did not complete in both scans are excluded
    (counted, not silently treated as new/fixed): a missing scanner is never
    a clean result. ``runs=None`` means every finding is comparable.
    Returns ``(baselineComparable, currentComparable, excludedBase, excludedCurr)``.
    """
    if runs is None:
        return list(baseline), list(current), 0, 0

    def ok(f: FindingLike) -> bool:
        return any(engine_run_matches_finding(run, f) for run in runs)

    base_ok = [f for f in baseline if ok(f)]
    curr_ok = [f for f in current if ok(f)]
    return base_ok, curr_ok, len(baseline) - len(base_ok), len(current) - len(curr_ok)
