"""Pure rules of the Exposure service (spec stage 1, sections 1, 3, 9, 10, 11, 14).

Nothing here touches the network, the clock or the journal: these are the arithmetic of
versions, ranges, days, fix-by dates, weights and the daily plan, so they can be read as
the specification they implement.
"""
from __future__ import annotations

import functools
import re

# §3 Versions: MAJOR.MINOR.PATCH, at most 9 digits each, no leading zero.
VERSION = re.compile(r"(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})")
# §3 Names.
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def is_version(text) -> bool:
    """Whether `text` is a version (§3)."""
    return isinstance(text, str) and VERSION.fullmatch(text) is not None


def is_package(text) -> bool:
    """Whether `text` is a package name (§3)."""
    return isinstance(text, str) and PACKAGE.fullmatch(text) is not None


def is_id(text) -> bool:
    """Whether `text` is an id (§3)."""
    return isinstance(text, str) and IDENT.fullmatch(text) is not None


@functools.lru_cache(maxsize=131072)
def _parts(text: str) -> tuple[int, int, int]:
    major, minor, patch = text.split(".")
    return int(major), int(minor), int(patch)


def version(text: str) -> tuple[int, int, int]:
    """A version as comparable numbers (§3). Raises ValueError for anything else."""
    if not is_version(text):
        raise ValueError(f"not a version: {text!r}")
    return _parts(text)


@functools.lru_cache(maxsize=65536)
def _bounds(introduced, fixed) -> tuple:
    return (version(introduced) if introduced is not None else None,
            version(fixed) if fixed is not None else None)


def bounds(one_range: dict) -> tuple:
    """One range as (introduced, fixed) in comparable numbers; either may be None (§3)."""
    return _bounds(one_range["introduced"], one_range["fixed"])


def inside_one(bound: tuple, at: tuple) -> bool:
    """Whether version `at` lies inside one compiled range (§3)."""
    introduced, fixed = bound
    return (introduced is None or at >= introduced) and (fixed is None or at < fixed)


def inside(bound_list: list, text: str) -> bool:
    """Whether version `text` lies inside any of `bound_list` (§3)."""
    at = version(text)
    return any(inside_one(one, at) for one in bound_list)


def inside_any(bound_list: list, at: tuple) -> bool:
    """Whether the parsed version `at` lies inside any of `bound_list` (§3)."""
    return any(inside_one(one, at) for one in bound_list)


def coverage(one_advisory: dict) -> list:
    """An advisory's ranges as compiled bounds, in order (§3, §7)."""
    return [bounds(one) for one in one_advisory["ranges"]]


def covers(one_advisory: dict, text: str) -> bool:
    """Whether the advisory's ranges contain version `text` (§3, §7)."""
    at = version(text)
    return any(inside_one(one, at) for one in coverage(one_advisory))


def fix_by(opened_day: int, severity: int) -> int:
    """The fix-by day of an exposure opened on `opened_day` (§9)."""
    if severity >= 90:
        return opened_day + 7
    if severity >= 70:
        return opened_day + 30
    if severity >= 40:
        return opened_day + 90
    return opened_day + 180


def weight(criticality: int, severity: int, exploited_day, day: int, due: int) -> int:
    """An open exposure's weight on `day` (§11)."""
    risk = criticality * severity
    if exploited_day is not None and exploited_day <= day:
        risk *= 10
    if day > due:
        risk *= 5
    return risk


def windowed(day: int, windows) -> bool:
    """Whether `day` falls in a deployment's maintenance windows (§3)."""
    return day % 7 in windows


def ascending(versions) -> list:
    """`versions` in version order, oldest first."""
    return sorted(versions, key=version)


def plan_upgrades(state: dict, day: int, slots: int) -> list:
    """The upgrades of a plan for `day` (§1 rules 3 and 4, §10).

    Every open exposure that a windowed deployment could close with a released, newer
    version names one candidate (deployment, package) pair. A pair's target version is the
    one closing the most weight on that day, oldest first on a tie, which is never worse
    than the starting policy of §14 for that pair. Pairs are taken by weight closed, then
    `deployment_id`, then `package`, up to `slots`; when every pair fits, all of them are
    used, which is what rule 4 requires.
    """
    deployments, advisories = state["deployments"], state["advisories"]
    released = state["releases"]
    pairs: dict[tuple, dict] = {}
    for (deployment_id, advisory_id), exposure in state["exposures"].items():
        deployment = deployments[deployment_id]
        if not windowed(day, deployment["windows"]):
            continue
        package = exposure["package"]
        advisory = advisories[advisory_id]
        entry = pairs.setdefault((deployment_id, package),
                                 {"running": exposure["version"], "rows": []})
        entry["rows"].append((coverage(advisory), weight(
            deployment["criticality"], advisory["severity"], advisory["exploited_day"],
            day, exposure["fix_by"])))
    candidates = []
    for (deployment_id, package), entry in pairs.items():
        running = version(entry["running"])
        best_closed, best_version, closable = -1, None, False
        for target in ascending(released.get(package, ())):
            at = version(target)
            if at <= running:
                continue
            closed = 0
            for bound, one_weight in entry["rows"]:
                if not inside_any(bound, at):
                    closed += one_weight
                    closable = True
            if closed > best_closed:
                best_closed, best_version = closed, target
        if closable and best_version is not None:
            candidates.append((best_closed, deployment_id, package, best_version))
    candidates.sort(key=lambda one: (-one[0], one[1], one[2]))
    return [{"deployment_id": deployment_id, "package": package, "version": target}
            for _, deployment_id, package, target in candidates[:slots]]


def baseline_upgrades(state: dict, day: int, slots: int) -> list:
    """The starting policy of §14, verbatim: the baseline a better plan must beat."""
    deployments, advisories = state["deployments"], state["advisories"]
    ranked = []
    for (deployment_id, advisory_id), exposure in state["exposures"].items():
        deployment = deployments[deployment_id]
        if not windowed(day, deployment["windows"]):
            continue
        advisory = advisories[advisory_id]
        running = version(exposure["version"])
        if not any(version(target) > running and not inside(coverage(advisory), target)
                   for target in state["releases"].get(exposure["package"], ())):
            continue
        ranked.append((-weight(deployment["criticality"], advisory["severity"],
                               advisory["exploited_day"], day, exposure["fix_by"]),
                       deployment_id, advisory_id, exposure["package"], exposure["version"],
                       advisory))
    ranked.sort(key=lambda one: one[:3])
    upgrades, done = [], set()
    for _, deployment_id, _, package, running, advisory in ranked:
        if len(upgrades) >= slots:
            break
        if (deployment_id, package) in done:
            continue
        running_at = version(running)
        target = next((candidate for candidate in ascending(
            state["releases"].get(package, ()))
                       if version(candidate) > running_at
                       and not inside(coverage(advisory), candidate)), None)
        if target is None:
            continue
        done.add((deployment_id, package))
        upgrades.append({"deployment_id": deployment_id, "package": package,
                         "version": target})
    return upgrades
