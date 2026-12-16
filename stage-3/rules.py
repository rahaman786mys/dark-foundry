"""Pure rules of the Exposure service (spec stage 2, with stage 1's sections retained).

Nothing here touches the network, the clock or the journal: these are the arithmetic of
ecosystems, versions, ranges, days, fix-by dates, weights, slot costs and the daily plan,
so they can be read as the specification they implement.
"""
from __future__ import annotations

import functools
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LONGEST = 64
_N = r"(?:0|[1-9][0-9]{0,8})"

PLAIN = re.compile(rf"{_N}\.{_N}\.{_N}")
WREN = re.compile(rf"({_N})\.({_N})\.({_N})"
                  r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
                  r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
HERON = re.compile(rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})"
                   rf"(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?")
CRANE = re.compile(rf"(?:({_N}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_END = ((0,), 0)

PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def is_ecosystem(text) -> bool:
    """Whether `text` is one of the four ecosystems (stage 2, Ecosystems)."""
    return isinstance(text, str) and text in ECOSYSTEMS


def is_package(text) -> bool:
    """Whether `text` is a package name (stage 1, section 3)."""
    return isinstance(text, str) and PACKAGE.fullmatch(text) is not None


def is_id(text) -> bool:
    """Whether `text` is an id (stage 1, section 3)."""
    return isinstance(text, str) and IDENT.fullmatch(text) is not None


def _wren(text: str) -> tuple:
    found = WREN.fullmatch(text)
    if not found:
        raise ValueError(f"not a wren version: {text!r}")
    core = tuple(int(n) for n in found.groups()[:3])
    if found[4] is None:
        return core, 1, ()
    ids = []
    for identifier in found[4].split("."):
        if identifier.isdigit():
            if re.fullmatch(_N, identifier) is None:
                raise ValueError(f"not a wren version: {text!r}")
            ids.append((1, int(identifier)))
        else:
            ids.append((0, identifier))
    return core, 0, tuple(ids)


def _heron(text: str) -> tuple:
    found = HERON.fullmatch(text)
    if not found:
        raise ValueError(f"not a heron version: {text!r}")
    epoch, release, pre, pre_n, other, other_n = found.groups()
    numbers = [int(n) for n in release.split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    kind, number = (pre, pre_n) if pre else (other, other_n)
    return int(epoch or 0), tuple(numbers), _RANK[kind], int(number or 0)


def _weight(char: str) -> int:
    """Spec stage 2, crane: `~` < end of a run < letters < `.` < `+`."""
    return {"~": -1, ".": 300, "+": 301}.get(char, ord(char))


def _part(text: str) -> tuple:
    runs = [((*map(_weight, letters), 0), int(digits or 0))
            for letters, digits in re.findall(r"([^0-9]*)([0-9]*)", text)
            if letters or digits]
    return (*runs, _END)


def _crane(text: str) -> tuple:
    found = CRANE.fullmatch(text)
    if not found or re.search(r"[0-9]{10}", text):
        raise ValueError(f"not a crane version: {text!r}")
    epoch, upstream, revision = found.groups()
    return int(epoch or 0), _part(upstream), _part(revision or "0")


_ORDERS = {"plain": lambda text: tuple(int(n) for n in text.split(".")),
           "wren": _wren, "heron": _heron, "crane": _crane}


@functools.lru_cache(maxsize=None)
def order(ecosystem: str, text: str) -> tuple:
    """What a version of `ecosystem` sorts by. Raises ValueError for anything else."""
    if ecosystem not in _ORDERS or not isinstance(text, str) or not text.isascii() \
            or len(text) > LONGEST:
        raise ValueError(f"not a {ecosystem} version: {text!r}")
    if ecosystem == "plain" and PLAIN.fullmatch(text) is None:
        raise ValueError(f"not a plain version: {text!r}")
    return _ORDERS[ecosystem](text)


def is_version(ecosystem: str, text) -> bool:
    """Whether `text` is a version of `ecosystem` (stage 2, Versions)."""
    try:
        order(ecosystem, text)
    except (ValueError, TypeError):
        return False
    return True


def same(ecosystem: str, a: str, b: str) -> bool:
    """Whether `a` and `b` are the same version, however they are written."""
    return order(ecosystem, a) == order(ecosystem, b)


def ascending(ecosystem: str, versions) -> list:
    """`versions` in the ecosystem's order, oldest first."""
    return sorted(versions, key=lambda text: order(ecosystem, text))


def inside(ecosystem: str, text: str, ranges) -> bool:
    """Whether version `text` lies inside any of `ranges` (stage 1, section 3)."""
    at = order(ecosystem, text)
    return any((one["introduced"] is None or at >= order(ecosystem, one["introduced"]))
               and (one["fixed"] is None or at < order(ecosystem, one["fixed"]))
               for one in ranges)


def covers(advisory: dict, text: str) -> bool:
    """Whether the advisory's ranges contain version `text` (stage 1, sections 3 and 7)."""
    return inside(advisory["ecosystem"], text, advisory["ranges"])


def fix_by(opened_day: int, severity: int) -> int:
    """The fix-by day of an exposure opened on `opened_day` (stage 1, section 9)."""
    if severity >= 90:
        return opened_day + 7
    if severity >= 70:
        return opened_day + 30
    if severity >= 40:
        return opened_day + 90
    return opened_day + 180


def weight(criticality: int, severity: int, exploited_day, day: int, due: int) -> int:
    """An open exposure's weight on `day` (stage 1, section 11)."""
    risk = criticality * severity
    if exploited_day is not None and exploited_day <= day:
        risk *= 10
    if day > due:
        risk *= 5
    return risk


def windowed(day: int, windows) -> bool:
    """Whether `day` falls in a deployment's maintenance windows (stage 1, section 3)."""
    return day % 7 in windows


def frozen(state: dict, deployment_id: str, day: int) -> bool:
    """Whether a deployment is frozen on `day` (stage 2, Freezes)."""
    return any(start <= day <= until
               for start, until in state.get("freezes", {}).get(deployment_id, ()))


def yanked(state: dict, ecosystem: str, package: str, text: str) -> bool:
    """Whether a released version is yanked (stage 2, Yanked releases)."""
    return order(ecosystem, text) in state.get("yanked", {}).get((ecosystem, package), ())


def cost(upgrades) -> int:
    """The slots `upgrades` take (stage 2, Plans)."""
    groups = {(one["ecosystem"], one["package"], order(one["ecosystem"], one["version"]))
              for one in upgrades if one["ecosystem"] != "plain"}
    return len(groups) + sum(one["ecosystem"] == "plain" for one in upgrades)


def _plan_pairs(state: dict, day: int) -> dict:
    """Open exposures a plan may act on, as (deployment, key) -> running version and rows."""
    deploys, advisories = state["deployments"], state["advisories"]
    pairs: dict[tuple, dict] = {}
    bounds: dict[str, tuple] = {}
    for (deployment_id, advisory_id), exposure in state["exposures"].items():
        deployment = deploys[deployment_id]
        if not windowed(day, deployment["windows"]) or frozen(state, deployment_id, day):
            continue
        key = (exposure["ecosystem"], exposure["package"])
        entry = pairs.setdefault((deployment_id, key),
                                 {"running": exposure["version"], "rows": []})
        advisory = advisories[advisory_id]
        compiled = bounds.get(advisory_id)
        if compiled is None:
            ecosystem = advisory["ecosystem"]
            compiled = tuple((None if one["introduced"] is None
                              else order(ecosystem, one["introduced"]),
                              None if one["fixed"] is None
                              else order(ecosystem, one["fixed"]))
                             for one in advisory["ranges"])
            bounds[advisory_id] = compiled
        entry["rows"].append((compiled, weight(
            deployment["criticality"], advisory["severity"], advisory["exploited_day"],
            day, exposure["fix_by"])))
    return pairs


def plan_upgrades(state: dict, day: int, slots: int) -> list:
    """The upgrades of a plan for `day` (rules 3 and 4, stage 2, Plans)."""
    pairs = _plan_pairs(state, day)
    targets: dict[tuple, list] = {}
    for key, versions in state["releases"].items():
        gone = state["yanked"].get(key, ())
        ecosystem = key[0]
        targets[key] = sorted(((order(ecosystem, one), one) for one in versions
                               if order(ecosystem, one) not in gone),
                              key=lambda one: one[0])
    candidates = []
    for (deployment_id, key), entry in pairs.items():
        ecosystem, package = key
        running = order(ecosystem, entry["running"])
        best_closed, best_version, closable = -1, None, False
        for at, target in targets.get(key, ()):
            if at <= running:
                continue
            closed = 0
            for compiled, one_weight in entry["rows"]:
                covered = False
                for introduced, fixed in compiled:
                    if (introduced is None or at >= introduced) and \
                            (fixed is None or at < fixed):
                        covered = True
                        break
                if not covered:
                    closed += one_weight
                    closable = True
            if closed > best_closed:
                best_closed, best_version = closed, target
        if closable and best_version is not None:
            candidates.append((best_closed, deployment_id, ecosystem, package, best_version))
    candidates.sort(key=lambda one: (-one[0], one[1], one[2], one[3]))
    upgrades, done = [], set()
    groups, used = set(), 0
    for _, deployment_id, ecosystem, package, target in candidates:
        if (deployment_id, ecosystem, package) in done:
            continue
        if ecosystem == "plain":
            added = 1
        else:
            group = (ecosystem, package, order(ecosystem, target))
            added = 0 if group in groups else 1
        if used + added > slots:
            continue
        used += added
        if ecosystem != "plain":
            groups.add((ecosystem, package, order(ecosystem, target)))
        done.add((deployment_id, ecosystem, package))
        upgrades.append({"deployment_id": deployment_id, "ecosystem": ecosystem,
                         "package": package, "version": target})
    upgrades.sort(key=lambda one: (one["deployment_id"], one["ecosystem"], one["package"]))
    return upgrades


def baseline_upgrades(state: dict, day: int, slots: int) -> list:
    """The starting policy (stage 1 section 14, with stage 2's ecosystem and slot rules)."""
    deploys, advisories, released = (state["deployments"], state["advisories"],
                                     state["releases"])
    ranked = []
    for (deployment_id, advisory_id), exposure in state["exposures"].items():
        deployment = deploys[deployment_id]
        if not windowed(day, deployment["windows"]) or frozen(state, deployment_id, day):
            continue
        advisory = advisories[advisory_id]
        ecosystem, package = exposure["ecosystem"], exposure["package"]
        running = order(ecosystem, exposure["version"])
        target = next((one for one in ascending(ecosystem,
                                                released.get((ecosystem, package), ()))
                       if not yanked(state, ecosystem, package, one)
                       and order(ecosystem, one) > running
                       and not inside(ecosystem, one, advisory["ranges"])), None)
        if target is None:
            continue
        ranked.append((-weight(deployment["criticality"], advisory["severity"],
                               advisory["exploited_day"], day, exposure["fix_by"]),
                       deployment_id, advisory_id, ecosystem, package, target))
    ranked.sort(key=lambda one: one[:3])
    upgrades, done = [], set()
    groups, used = set(), 0
    for _, deployment_id, _, ecosystem, package, target in ranked:
        if (deployment_id, ecosystem, package) in done:
            continue
        if ecosystem == "plain":
            added = 1
        else:
            group = (ecosystem, package, order(ecosystem, target))
            added = 0 if group in groups else 1
        if used + added > slots:
            continue
        used += added
        if ecosystem != "plain":
            groups.add((ecosystem, package, order(ecosystem, target)))
        done.add((deployment_id, ecosystem, package))
        upgrades.append({"deployment_id": deployment_id, "ecosystem": ecosystem,
                         "package": package, "version": target})
    return upgrades

