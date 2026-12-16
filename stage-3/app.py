"""Exposure, stage 2: the HTTP service of `challenges/exposure/spec/stage-2.md`, which is
stage 1 carried forward with ecosystems, version orders, shared slots, yanks, freezes,
stage-1 import and a dashboard.

One process, a threaded HTTP server, one lock around all state. Every change is appended to
a journal on disk and fsynced before the response is sent, so a container killed without a
graceful shutdown replays to exactly the state its responses promised. Standard library only.
"""
from __future__ import annotations

import json
import os
import re
import gzip
import threading
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import dashboard
import rules

# The marker an export carries so an import can tell a document this service produced from
# one it did not (§13). A stage-1 export is imported through its own marker (stage 2,
# Upgrades).
FORMAT = "exposure.stage-3"
SCHEMA = 1
STAGE2_FORMAT = "exposure.stage-2"
STAGE1_FORMAT = "exposure.stage-1"

STATUS = {
    "validation_failed": 422,
    "unauthenticated": 401,
    "forbidden": 403,
    "not_found": 404,
    "stale_time": 409,
    "already_released": 409,
    "already_exists": 409,
    "already_exploited": 409,
    "unknown_release": 409,
    "already_yanked": 409,
    "already_planned": 409,
    "token_taken": 409,
    "idempotency_key_reuse": 409,
    "internal": 500,
}


class ApiError(Exception):
    """A refusal: `status` and `code` as the spec gives them (§4)."""

    def __init__(self, code: str):
        super().__init__(code)
        self.status = STATUS[code]
        self.code = code


def refuse(code: str):
    """Raise the refusal `code`."""
    raise ApiError(code)


# --- small validators: every one raises validation_failed --------------------------------

def check(ok: bool) -> None:
    """Refuse with validation_failed unless `ok`."""
    if not ok:
        refuse("validation_failed")


def one_int(value) -> int:
    """`value` as an integer (a JSON boolean is not one)."""
    check(isinstance(value, int) and not isinstance(value, bool))
    return value


def one_day(value) -> int:
    """A `day`: an integer 0 or more (§3)."""
    day = one_int(value)
    check(day >= 0)
    return day


def one_criticality(value) -> int:
    """A criticality: an integer 1 to 5 (§4)."""
    number = one_int(value)
    check(1 <= number <= 5)
    return number


def one_windows(value) -> list:
    """A non-empty list of distinct integers 0 to 6 (§4)."""
    check(isinstance(value, list) and bool(value))
    days = [one_int(day) for day in value]
    check(all(0 <= day <= 6 for day in days))
    check(len(set(days)) == len(days))
    return list(days)


def one_version(ecosystem: str, value) -> str:
    """A version of `ecosystem` (stage 2, Versions)."""
    check(rules.is_version(ecosystem, value))
    return value


def one_ecosystem(value) -> str:
    """An ecosystem, defaulted to `plain` when absent by the caller (stage 2, Ecosystems)."""
    check(rules.is_ecosystem(value))
    return value


def one_package(value) -> str:
    """A package name (§3)."""
    check(rules.is_package(value))
    return value


def one_id(value) -> str:
    """An id (§3)."""
    check(rules.is_id(value))
    return value


def one_token(value) -> str:
    """A token: a non-empty string (§4)."""
    check(isinstance(value, str) and bool(value))
    return value


def object_of(value) -> dict:
    """`value` when it is a JSON object."""
    check(isinstance(value, dict))
    return value


def strict(body: dict, names) -> dict:
    """`body` when every field in it is one of `names` (§4, strict objects)."""
    check(set(body) <= set(names))
    return body


def required(body: dict, *names) -> None:
    """Every name is present in `body`."""
    check(all(name in body for name in names))


def parse_json(raw: bytes) -> dict:
    """The JSON object in the request body; anything else is validation_failed (§4)."""
    check(bool(raw))
    try:
        body = json.loads(raw)
    except ValueError:
        refuse("validation_failed")
    return object_of(body)


# --- state --------------------------------------------------------------------------------

def empty_state() -> dict:
    """The state of a service that has never been reset."""
    return {
        "feed": "", "scanner": "", "ops": "",
        "teams": {},        # team_id -> its current token
        "tokens": {},       # token -> principal, "feed" | "scanner" | "ops" | "team:<id>"
        "spent": set(),     # every token a caller has held
        "deployments": {},  # id -> {team_id, criticality, windows, changes [[day,c,w]]}
        "releases": {},     # (ecosystem, package) -> [version] in release order
        "released": {},     # (ecosystem, package) -> {order: version as released}
        "requires": {},     # (ecosystem, package) -> {order: [(dep name, range)]}
        "advisories": {},   # id -> {advisory_id, ecosystem, package, ranges, severity, ...}
        "by_package": {},   # (ecosystem, package) -> [advisory_id]
        "scans": {},        # id -> {day: int|None, packages: {(eco, package): version}}
        "scan_log": {},     # id -> [(day, {(eco, package): version})] oldest first
        "exposures": {},    # (deployment_id, advisory_id) -> {ecosystem, package, version, ...}
        "plans": {},        # day -> {day, slots, upgrades}
        "yanks": [],        # every yank, as it was answered
        "yanked": {},       # (ecosystem, package) -> {order of a yanked version}
        "freezes": {},      # deployment_id -> [(from, until)]
        "freeze_log": [],   # every freeze, as it was answered
        "as_of_floor": 0,   # the earliest day a read of the past may name
        "highest": 0,       # the highest day accepted so far (§3)
        "idem": {},         # principal -> {key: {path, raw, norm, status, response}}
    }


def principal_token(state: dict, principal: str) -> str:
    """The token `principal` holds now."""
    if principal.startswith("team:"):
        return state["teams"].get(principal[5:], "")
    return state[principal]


def validate_reset(body: dict) -> dict:
    """A `POST /_test/reset` body (§4), refused with validation_failed when invalid."""
    strict(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    required(body, "teams", "deployments", "feed_token", "scanner_token", "ops_token")
    check(isinstance(body["teams"], list))
    check(isinstance(body["deployments"], list))
    teams, tokens = [], set()
    for team in body["teams"]:
        object_of(team)
        strict(team, ("team_id", "token"))
        required(team, "team_id", "token")
        team_id = one_id(team["team_id"])
        token = one_token(team["token"])
        teams.append({"team_id": team_id, "token": token})
        tokens.add(token)
    check(len({team["team_id"] for team in teams}) == len(teams))
    check(len(tokens) == len(teams))
    deployments = []
    for row in body["deployments"]:
        object_of(row)
        strict(row, ("deployment_id", "team_id", "criticality", "windows"))
        required(row, "deployment_id", "team_id", "criticality", "windows")
        deployments.append({
            "deployment_id": one_id(row["deployment_id"]),
            "team_id": one_id(row["team_id"]),
            "criticality": one_criticality(row["criticality"]),
            "windows": one_windows(row["windows"]),
        })
    check(len({row["deployment_id"] for row in deployments}) == len(deployments))
    known = {team["team_id"] for team in teams}
    check(all(row["team_id"] in known for row in deployments))
    also = [one_token(body["feed_token"]), one_token(body["scanner_token"]),
            one_token(body["ops_token"])]
    check(not (set(also) & tokens))
    check(len(set(also)) == 3)
    return {"teams": teams, "deployments": deployments, "feed_token": also[0],
            "scanner_token": also[1], "ops_token": also[2]}


def state_from_reset(body: dict) -> dict:
    """The state a validated reset body describes (§4)."""
    state = empty_state()
    state["feed"], state["scanner"], state["ops"] = (body["feed_token"],
                                                     body["scanner_token"],
                                                     body["ops_token"])
    for role in ("feed", "scanner", "ops"):
        state["tokens"][state[role]] = role
        state["spent"].add(state[role])
    for team in body["teams"]:
        state["teams"][team["team_id"]] = team["token"]
        state["tokens"][team["token"]] = "team:" + team["team_id"]
        state["spent"].add(team["token"])
    for row in body["deployments"]:
        state["deployments"][row["deployment_id"]] = {
            "team_id": row["team_id"], "criticality": row["criticality"],
            "windows": list(row["windows"]),
            "changes": [[0, row["criticality"], list(row["windows"])]]}
        state["scans"][row["deployment_id"]] = {"day": None, "packages": {}}
    return state


def advisory_view(advisory: dict) -> dict:
    """An advisory as the API shows it (§7)."""
    return {"advisory_id": advisory["advisory_id"],
            "ecosystem": advisory["ecosystem"], "package": advisory["package"],
            "ranges": advisory["ranges"], "severity": advisory["severity"],
            "likelihood": advisory["likelihood"],
            "published_day": advisory["published_day"],
            "exploited_day": advisory["exploited_day"]}


def deployment_view(state: dict, deployment_id: str) -> dict:
    """A deployment as the API shows it (§8)."""
    deployment = state["deployments"][deployment_id]
    scan = state["scans"].get(deployment_id) or {"day": None, "packages": {}}
    return deployment_view_of(state, deployment_id, scan["packages"], scan["day"])


def deployment_view_of(state: dict, deployment_id: str, packages: dict, day) -> dict:
    """A deployment as it reads with `packages` run since `day` (§8): its post-write view."""
    deployment = state["deployments"][deployment_id]
    return {"deployment_id": deployment_id, "team_id": deployment["team_id"],
            "criticality": deployment["criticality"],
            "windows": list(deployment["windows"]),
            "packages": [{"ecosystem": ecosystem, "package": package, "version": version}
                         for (ecosystem, package), version in sorted(packages.items())],
            "last_scan_day": day}


def exposure_rows(state: dict) -> list:
    """Every open exposure as the API shows it, in (§9) order."""
    rows, reached = [], {}
    for (deployment_id, advisory_id), exposure in state["exposures"].items():
        advisory = state["advisories"][advisory_id]
        if deployment_id not in reached:
            running = state["scans"].get(deployment_id, {}).get("packages", {})
            reached[deployment_id] = rules.via(state, running)
        rows.append({
            "deployment_id": deployment_id, "advisory_id": advisory_id,
            "ecosystem": exposure["ecosystem"], "package": exposure["package"],
            "version": exposure["version"],
            "opened_day": exposure["opened_day"], "fix_by": exposure["fix_by"],
            "via": reached[deployment_id].get(
                (exposure["ecosystem"], exposure["package"]), []),
            "exploited": advisory["exploited_day"] is not None,
            "overdue": state["highest"] > exposure["fix_by"]})
    rows.sort(key=lambda row: (row["deployment_id"], row["advisory_id"]))
    return rows


def open_exposure(state: dict, deployment_id: str, advisory_id: str, day: int,
                  ecosystem: str, package: str, running: str) -> None:
    """Open one exposure, fixing its fix-by day now and never again (§1 rule 5, §9)."""
    advisory = state["advisories"][advisory_id]
    state["exposures"][(deployment_id, advisory_id)] = {
        "ecosystem": ecosystem, "package": package, "version": running, "opened_day": day,
        "fix_by": rules.fix_by(day, advisory["severity"])}


def reexpose(state: dict, deployment_id: str, day: int) -> None:
    """Open, update and close the exposures a deployment holds after a scan (§1 rule 2)."""
    running = state["scans"][deployment_id]["packages"]
    holding: dict[str, tuple] = {}
    for (ecosystem, package), version in running.items():
        for advisory_id in state["by_package"].get((ecosystem, package), ()):
            advisory = state["advisories"][advisory_id]
            if rules.covers(advisory, version):
                holding[advisory_id] = (ecosystem, package, version)
    for advisory_id in [pair[1] for pair in state["exposures"] if pair[0] == deployment_id]:
        if advisory_id not in holding:
            del state["exposures"][(deployment_id, advisory_id)]
    for advisory_id, (ecosystem, package, version) in holding.items():
        exposure = state["exposures"].get((deployment_id, advisory_id))
        if exposure is None:
            open_exposure(state, deployment_id, advisory_id, day, ecosystem, package,
                          version)
        else:
            exposure["version"] = version


def publish_exposure(state: dict, advisory_id: str, day: int) -> None:
    """Open the exposures a newly published advisory starts (§9, through publication)."""
    advisory = state["advisories"][advisory_id]
    key = (advisory["ecosystem"], advisory["package"])
    for deployment_id, scan in state["scans"].items():
        running = scan["packages"].get(key)
        if running is not None and rules.covers(advisory, running) and \
                (deployment_id, advisory_id) not in state["exposures"]:
            open_exposure(state, deployment_id, advisory_id, day, advisory["ecosystem"],
                          advisory["package"], running)


def summary(state: dict) -> dict:
    """`GET /summary` (§11)."""
    day = state["highest"]
    risk = 0
    overdue = exploited = 0
    for (deployment_id, advisory_id), exposure in state["exposures"].items():
        advisory = state["advisories"][advisory_id]
        if advisory["exploited_day"] is not None:
            exploited += 1
        if day > exposure["fix_by"]:
            overdue += 1
        risk += rules.weight(state["deployments"][deployment_id]["criticality"],
                             advisory["severity"], advisory["exploited_day"], day,
                             exposure["fix_by"])
    return {"day": day, "open_exposures": len(state["exposures"]), "overdue": overdue,
            "exploited_open": exploited, "risk": risk}


def criticality_at(state: dict, deployment_id: str, day: int) -> int:
    """A deployment's criticality at the end of `day` (stage 1, Changes)."""
    changes = state["deployments"][deployment_id]["changes"]
    return [change for change in changes if change[0] <= day][-1][1]


def deployment_at(state: dict, deployment_id: str, day: int) -> dict:
    """A deployment as it stood at the end of `day` (stage 3, Reading the past)."""
    deployment = state["deployments"][deployment_id]
    _, criticality, windows = [change for change in deployment["changes"]
                               if change[0] <= day][-1]
    log = [(when, packages) for when, packages in state["scan_log"].get(deployment_id, [])
           if when <= day]
    if not log:
        scan = state["scans"].get(deployment_id) or {"day": None, "packages": {}}
        if scan["day"] is not None and scan["day"] <= day:
            log = [(scan["day"], scan["packages"])]
    last, packages = (log[-1] if log else (None, {}))
    return {"deployment_id": deployment_id, "team_id": deployment["team_id"],
            "criticality": criticality, "windows": list(windows),
            "packages": [{"ecosystem": ecosystem, "package": package, "version": version}
                         for (ecosystem, package), version in sorted(packages.items())],
            "last_scan_day": last}


def scan_runs(state: dict) -> dict:
    """Each (deployment, package) to the days its reported version changed.

    `None` marks a scan that stopped running the package. Only a change can start or end an
    exposure, so a read of the past walks these, not every scan.
    """
    made = {}
    for deployment_id, log in state["scan_log"].items():
        before: dict = {}
        for day, packages in log:
            for key in set(before) | set(packages):
                old, new = before.get(key), packages.get(key)
                if old != new:
                    made.setdefault((deployment_id, key), []).append((day, new))
            before = packages
    return made


def past_rows(state: dict, day: int, runs: dict) -> list:
    """The exposures open at the end of `day`, with the `via` and state they had then."""
    bounds = {}
    for advisory_id, advisory in state["advisories"].items():
        ecosystem = advisory["ecosystem"]
        bounds[advisory_id] = tuple(
            (None if one["introduced"] is None
             else rules.order(ecosystem, one["introduced"]),
             None if one["fixed"] is None else rules.order(ecosystem, one["fixed"]))
            for one in advisory["ranges"])

    seen: dict[tuple, bool] = {}

    def hit(advisory_id: str, at) -> bool:
        marker = (advisory_id, at)
        found = seen.get(marker)
        if found is None:
            found = seen[marker] = any(
                (introduced is None or at >= introduced)
                and (fixed is None or at < fixed)
                for introduced, fixed in bounds[advisory_id])
        return found

    rows = []
    for deployment_id in state["deployments"]:
        log = [entry for entry in state["scan_log"].get(deployment_id, [])
               if entry[0] <= day]
        if not log:
            continue
        running = log[-1][1]
        reached = rules.via(state, running)
        for (ecosystem, package), version in running.items():
            order_at = rules.order(ecosystem, version)
            for advisory_id in state["by_package"].get((ecosystem, package), ()):
                advisory = state["advisories"][advisory_id]
                if advisory["published_day"] > day or not hit(advisory_id, order_at):
                    continue
                history = runs.get((deployment_id, (ecosystem, package)), ())
                index = len(history) - 1
                while index >= 0 and history[index][0] > day:
                    index -= 1
                opened = history[index][0] if index >= 0 else log[0][0]
                index -= 1
                while index >= 0 and history[index][1] is not None:
                    before = history[index][1]
                    if not hit(advisory_id, rules.order(ecosystem, before)):
                        break
                    opened = history[index][0]
                    index -= 1
                opened = max(opened, advisory["published_day"])
                due = rules.fix_by(opened, advisory["severity"])
                rows.append({
                    "deployment_id": deployment_id, "advisory_id": advisory_id,
                    "ecosystem": ecosystem, "package": package, "version": version,
                    "opened_day": opened, "fix_by": due,
                    "via": reached.get((ecosystem, package), []),
                    "exploited": advisory["exploited_day"] is not None
                    and advisory["exploited_day"] <= day,
                    "overdue": day > due})
    rows.sort(key=lambda row: (row["deployment_id"], row["advisory_id"]))
    return rows


def summary_of(state: dict, day: int, rows: list) -> dict:
    """`GET /summary` as of `day`, worked out from `rows` with that day's weights."""
    risk = 0
    for row in rows:
        advisory = state["advisories"][row["advisory_id"]]
        risk += rules.weight(criticality_at(state, row["deployment_id"], day),
                             advisory["severity"], advisory["exploited_day"], day,
                             row["fix_by"])
    return {"day": day, "open_exposures": len(rows),
            "overdue": sum(row["overdue"] for row in rows),
            "exploited_open": sum(row["exploited"] for row in rows), "risk": risk}


# --- state transfer (§13) -------------------------------------------------------------------

def state_to_export(state: dict) -> dict:
    """The document `GET /_test/export` returns; `POST /_test/import` restores from it."""
    return {
        "format": FORMAT, "schema": SCHEMA,
        "feed_token": state["feed"], "scanner_token": state["scanner"],
        "ops_token": state["ops"],
        "teams": [{"team_id": team_id, "token": token}
                  for team_id, token in sorted(state["teams"].items())],
        "spent": sorted(state["spent"]),
        "deployments": [{"deployment_id": deployment_id,
                         "team_id": deployment["team_id"],
                         "criticality": deployment["criticality"],
                         "windows": list(deployment["windows"]),
                         "changes": [list(change) for change in deployment["changes"]]}
                        for deployment_id, deployment in sorted(
                            state["deployments"].items())],
        "releases": [{"ecosystem": ecosystem, "package": package, "version": version,
                      "requires": [{"package": one["package"],
                                    "range": dict(one["range"])}
                                   for one in state["requires"].get(
                                       (ecosystem, package), {}).get(
                                           rules.order(ecosystem, version), [])]}
                     for (ecosystem, package), versions in sorted(state["releases"].items())
                     for version in versions],
        "advisories": [advisory_view(advisory)
                       for _, advisory in sorted(state["advisories"].items())],
        "scans": [{"deployment_id": deployment_id, "day": day,
                   "packages": [{"ecosystem": ecosystem, "package": package, "version": version}
                                for (ecosystem, package), version in sorted(packages.items())]}
                  for deployment_id in sorted(state["scans"])
                  for day, packages in state["scan_log"].get(deployment_id, [])],
        "exposures": [{"deployment_id": deployment_id, "advisory_id": advisory_id,
                       "ecosystem": exposure["ecosystem"], "package": exposure["package"],
                       "version": exposure["version"],
                       "opened_day": exposure["opened_day"], "fix_by": exposure["fix_by"]}
                      for (deployment_id, advisory_id), exposure in sorted(
                          state["exposures"].items())],
        "plans": [dict(plan) for _, plan in sorted(state["plans"].items())],
        "yanks": [dict(yank) for yank in state["yanks"]],
        "freezes": [dict(freeze) for freeze in state["freeze_log"]],
        "idem": [{"principal": principal, "key": key, **entry}
                 for principal, entries in sorted(state["idem"].items())
                 for key, entry in sorted(entries.items())],
        "highest": state["highest"],
    }


def _check_ranges(value, ecosystem: str) -> list:
    """A list of 1 to 10 ranges in `ecosystem`'s order (§7, §3, stage 2 Versions)."""
    check(isinstance(value, list) and 1 <= len(value) <= 10)
    ranges = []
    for one in value:
        object_of(one)
        strict(one, ("introduced", "fixed"))
        required(one, "introduced", "fixed")
        introduced, fixed = one["introduced"], one["fixed"]
        if introduced is not None:
            one_version(ecosystem, introduced)
        if fixed is not None:
            one_version(ecosystem, fixed)
        if introduced is not None and fixed is not None:
            check(rules.order(ecosystem, introduced) < rules.order(ecosystem, fixed))
        ranges.append({"introduced": introduced, "fixed": fixed})
    return ranges


def _check_requires(value, ecosystem: str, package: str) -> list:
    """A release's `requires` (stage 3, Requirements): up to ten distinct other packages."""
    check(isinstance(value, list) and len(value) <= 10)
    made, seen = [], set()
    for one in value:
        object_of(one)
        strict(one, ("package", "range"))
        required(one, "package", "range")
        dep = one_package(one["package"])
        check(dep != package and dep not in seen)
        seen.add(dep)
        wanted = object_of(one["range"])
        strict(wanted, ("introduced", "fixed"))
        required(wanted, "introduced", "fixed")
        introduced, fixed = wanted["introduced"], wanted["fixed"]
        if introduced is not None:
            one_version(ecosystem, introduced)
        if fixed is not None:
            one_version(ecosystem, fixed)
        if introduced is not None and fixed is not None:
            check(rules.order(ecosystem, introduced) < rules.order(ecosystem, fixed))
        made.append({"package": dep,
                     "range": {"introduced": introduced, "fixed": fixed}})
    return made


def _released(state: dict, ecosystem: str, package: str, text: str) -> bool:
    """Whether `text` is a released version of the package, however written."""
    return rules.order(ecosystem, text) in state["released"].get((ecosystem, package), ())


def _load_principals(state: dict, document: dict) -> None:
    """The tokens, teams and spent tokens of an export document (§13)."""
    roles = (document["feed_token"], document["scanner_token"], document["ops_token"])
    check(all(isinstance(token, str) for token in roles))
    state["feed"], state["scanner"], state["ops"] = roles
    for role in ("feed", "scanner", "ops"):
        if state[role]:
            state["tokens"][state[role]] = role
            state["spent"].add(state[role])
    check(isinstance(document["teams"], list))
    for team in document["teams"]:
        object_of(team)
        strict(team, ("team_id", "token"))
        required(team, "team_id", "token")
        team_id, token = one_id(team["team_id"]), one_token(team["token"])
        check(team_id not in state["teams"])
        state["teams"][team_id] = token
        state["tokens"][token] = "team:" + team_id
        state["spent"].add(token)
    check(isinstance(document["spent"], list))
    for token in document["spent"]:
        state["spent"].add(one_token(token))
    check(set(state["tokens"]) <= state["spent"])


def _load_deployments(state: dict, document: dict) -> None:
    """The deployments of an export document (§13)."""
    check(isinstance(document["deployments"], list))
    for row in document["deployments"]:
        object_of(row)
        strict(row, ("deployment_id", "team_id", "criticality", "windows", "changes"))
        required(row, "deployment_id", "team_id", "criticality", "windows", "changes")
        deployment_id = one_id(row["deployment_id"])
        check(deployment_id not in state["deployments"])
        windows = one_windows(row["windows"])
        check(row["team_id"] in state["teams"])
        check(isinstance(row["changes"], list))
        changes = []
        for change in row["changes"]:
            check(isinstance(change, list) and len(change) == 3)
            changes.append([one_day(change[0]), one_criticality(change[1]),
                            one_windows(change[2])])
        state["deployments"][deployment_id] = {
            "team_id": one_id(row["team_id"]), "criticality": one_criticality(
                row["criticality"]), "windows": windows, "changes": changes}
        state["scans"][deployment_id] = {"day": None, "packages": {}}


def _load_idem(state: dict, document: dict) -> None:
    """The completed responses of §12 an export carries (§13)."""
    check(isinstance(document["idem"], list))
    for entry in document["idem"]:
        object_of(entry)
        strict(entry, ("principal", "key", "path", "raw", "norm", "status", "response"))
        required(entry, "principal", "key", "path", "raw", "norm", "status", "response")
        principal, key = entry["principal"], entry["key"]
        check(isinstance(principal, str) and isinstance(key, str) and key)
        check(one_int(entry["status"]) in (200, 201, 204, *STATUS.values()))
        stored = state["idem"].setdefault(principal, {})
        check(key not in stored)
        stored[key] = {"path": one_id_or_text(entry["path"]),
                       "raw": one_id_or_text(entry["raw"]),
                       "norm": None if entry["norm"] is None else one_id_or_text(entry["norm"]),
                       "status": entry["status"], "response": entry["response"]}


def state_from_stage1(document) -> dict:
    """A stage-1 export as stage-2 state: every package is `plain` (stage 2, Upgrades)."""
    object_of(document)
    check(document.get("schema") == SCHEMA)
    fields = ("format", "schema", "feed_token", "scanner_token", "ops_token", "teams",
              "spent", "deployments", "releases", "advisories", "scans", "exposures",
              "plans", "idem", "highest")
    strict(document, fields)
    required(document, *fields[2:])
    state = empty_state()
    _load_principals(state, document)
    _load_deployments(state, document)
    check(isinstance(document["releases"], list))
    for row in document["releases"]:
        object_of(row)
        strict(row, ("package", "version"))
        required(row, "package", "version")
        package, version = one_package(row["package"]), one_version("plain", row["version"])
        key = ("plain", package)
        at = rules.order("plain", version)
        check(at not in state["released"].setdefault(key, {}))
        state["releases"].setdefault(key, []).append(version)
        state["released"][key][at] = version
    check(isinstance(document["advisories"], list))
    for row in document["advisories"]:
        advisory = _advisory_from_row(row, "plain")
        check(advisory["advisory_id"] not in state["advisories"])
        state["advisories"][advisory["advisory_id"]] = advisory
        state["by_package"].setdefault(
            (advisory["ecosystem"], advisory["package"]), []).append(
                advisory["advisory_id"])
    check(isinstance(document["scans"], list))
    for row in document["scans"]:
        object_of(row)
        strict(row, ("deployment_id", "day", "packages"))
        required(row, "deployment_id", "day", "packages")
        deployment_id = one_id(row["deployment_id"])
        check(deployment_id in state["deployments"])
        day = None if row["day"] is None else one_day(row["day"])
        check(isinstance(row["packages"], list))
        packages = {}
        for item in row["packages"]:
            object_of(item)
            strict(item, ("package", "version"))
            required(item, "package", "version")
            package, version = one_package(item["package"]), one_version("plain",
                                                                         item["version"])
            check(("plain", package) not in packages)
            check(_released(state, "plain", package, version))
            packages[("plain", package)] = version
        state["scans"][deployment_id] = {"day": day, "packages": packages}
    check(isinstance(document["exposures"], list))
    for row in document["exposures"]:
        object_of(row)
        strict(row, ("deployment_id", "advisory_id", "package", "version", "opened_day",
                     "fix_by"))
        required(row, "deployment_id", "advisory_id", "package", "version", "opened_day",
                 "fix_by")
        deployment_id, advisory_id = one_id(row["deployment_id"]), one_id(row["advisory_id"])
        check(deployment_id in state["deployments"] and advisory_id in state["advisories"])
        key = (deployment_id, advisory_id)
        check(key not in state["exposures"])
        state["exposures"][key] = {"ecosystem": "plain",
                                   "package": one_package(row["package"]),
                                   "version": one_version("plain", row["version"]),
                                   "opened_day": one_day(row["opened_day"]),
                                   "fix_by": one_int(row["fix_by"])}
    check(isinstance(document["plans"], list))
    for row in document["plans"]:
        object_of(row)
        strict(row, ("day", "slots", "upgrades"))
        required(row, "day", "slots", "upgrades")
        day, slots = one_day(row["day"]), one_int(row["slots"])
        check(0 <= slots <= 1000)
        check(day not in state["plans"])
        check(isinstance(row["upgrades"], list))
        upgrades = []
        for upgrade in row["upgrades"]:
            object_of(upgrade)
            strict(upgrade, ("deployment_id", "package", "version"))
            required(upgrade, "deployment_id", "package", "version")
            upgrades.append({"deployment_id": one_id(upgrade["deployment_id"]),
                             "ecosystem": "plain",
                             "package": one_package(upgrade["package"]),
                             "version": one_version("plain", upgrade["version"])})
        state["plans"][day] = {"day": day, "slots": slots, "upgrades": upgrades}
    _load_idem(state, document)
    state["highest"] = one_day(document["highest"])
    state["as_of_floor"] = state["highest"]
    return state


def _advisory_from_row(row: dict, ecosystem: str) -> dict:
    """One advisory row of an export (§7, §13)."""
    object_of(row)
    strict(row, ("advisory_id", "package", "ranges", "severity", "likelihood",
                 "published_day", "exploited_day"))
    required(row, "advisory_id", "package", "ranges", "severity", "likelihood",
             "published_day", "exploited_day")
    severity = one_int(row["severity"])
    check(0 <= severity <= 100)
    likelihood = one_int(row["likelihood"])
    check(0 <= likelihood <= 1000)
    exploited = row["exploited_day"]
    if exploited is not None:
        exploited = one_day(exploited)
    return {"advisory_id": one_id(row["advisory_id"]), "ecosystem": ecosystem,
            "package": one_package(row["package"]),
            "ranges": _check_ranges(row["ranges"], ecosystem), "severity": severity,
            "likelihood": likelihood, "published_day": one_day(row["published_day"]),
            "exploited_day": exploited}


def state_from_stage2(document) -> dict:
    """A stage-2 export as state; validation_failed when foreign (§13)."""
    object_of(document)
    check(document.get("schema") == SCHEMA)
    fields = ("format", "schema", "feed_token", "scanner_token", "ops_token", "teams",
              "spent", "deployments", "releases", "advisories", "scans", "exposures",
              "plans", "yanks", "freezes", "idem", "highest")
    strict(document, fields)
    required(document, *fields[2:])
    state = empty_state()
    _load_principals(state, document)
    _load_deployments(state, document)
    check(isinstance(document["releases"], list))
    for row in document["releases"]:
        object_of(row)
        strict(row, ("ecosystem", "package", "version"))
        required(row, "ecosystem", "package", "version")
        ecosystem = one_ecosystem(row["ecosystem"])
        package = one_package(row["package"])
        version = one_version(ecosystem, row["version"])
        key = (ecosystem, package)
        at = rules.order(ecosystem, version)
        check(at not in state["released"].setdefault(key, {}))
        state["releases"].setdefault(key, []).append(version)
        state["released"][key][at] = version
    check(isinstance(document["advisories"], list))
    for row in document["advisories"]:
        object_of(row)
        strict(row, ("advisory_id", "ecosystem", "package", "ranges", "severity",
                     "likelihood", "published_day", "exploited_day"))
        required(row, *("advisory_id", "ecosystem", "package", "ranges", "severity",
                       "likelihood", "published_day", "exploited_day"))
        ecosystem = one_ecosystem(row["ecosystem"])
        inner = {name: row[name] for name in ("advisory_id", "package", "ranges",
                                              "severity", "likelihood", "published_day",
                                              "exploited_day")}
        advisory = _advisory_from_row(inner, ecosystem)
        check(advisory["advisory_id"] not in state["advisories"])
        state["advisories"][advisory["advisory_id"]] = advisory
        state["by_package"].setdefault((ecosystem, advisory["package"]), []).append(
            advisory["advisory_id"])
    check(isinstance(document["scans"], list))
    for row in document["scans"]:
        object_of(row)
        strict(row, ("deployment_id", "day", "packages"))
        required(row, "deployment_id", "day", "packages")
        deployment_id = one_id(row["deployment_id"])
        check(deployment_id in state["deployments"])
        day = None if row["day"] is None else one_day(row["day"])
        check(isinstance(row["packages"], list))
        packages = {}
        for item in row["packages"]:
            object_of(item)
            strict(item, ("ecosystem", "package", "version"))
            required(item, "ecosystem", "package", "version")
            ecosystem = one_ecosystem(item["ecosystem"])
            package = one_package(item["package"])
            version = one_version(ecosystem, item["version"])
            key = (ecosystem, package)
            check(key not in packages)
            check(_released(state, ecosystem, package, version))
            packages[key] = version
        state["scans"][deployment_id] = {"day": day, "packages": packages}
        if day is not None:
            state["scan_log"][deployment_id] = [(day, dict(packages))]
    check(isinstance(document["exposures"], list))
    for row in document["exposures"]:
        object_of(row)
        strict(row, ("deployment_id", "advisory_id", "ecosystem", "package", "version",
                     "opened_day", "fix_by"))
        required(row, *("deployment_id", "advisory_id", "ecosystem", "package", "version",
                       "opened_day", "fix_by"))
        deployment_id, advisory_id = one_id(row["deployment_id"]), one_id(row["advisory_id"])
        check(deployment_id in state["deployments"] and advisory_id in state["advisories"])
        ecosystem = one_ecosystem(row["ecosystem"])
        package = one_package(row["package"])
        check(state["advisories"][advisory_id]["ecosystem"] == ecosystem
              and state["advisories"][advisory_id]["package"] == package)
        key = (deployment_id, advisory_id)
        check(key not in state["exposures"])
        state["exposures"][key] = {"ecosystem": ecosystem, "package": package,
                                   "version": one_version(ecosystem, row["version"]),
                                   "opened_day": one_day(row["opened_day"]),
                                   "fix_by": one_int(row["fix_by"])}
    check(isinstance(document["plans"], list))
    for row in document["plans"]:
        object_of(row)
        strict(row, ("day", "slots", "upgrades"))
        required(row, "day", "slots", "upgrades")
        day, slots = one_day(row["day"]), one_int(row["slots"])
        check(0 <= slots <= 1000)
        check(day not in state["plans"])
        check(isinstance(row["upgrades"], list))
        upgrades = []
        for upgrade in row["upgrades"]:
            object_of(upgrade)
            strict(upgrade, ("deployment_id", "ecosystem", "package", "version"))
            required(upgrade, "deployment_id", "ecosystem", "package", "version")
            ecosystem = one_ecosystem(upgrade["ecosystem"])
            package = one_package(upgrade["package"])
            version = one_version(ecosystem, upgrade["version"])
            check(upgrade["deployment_id"] in state["deployments"])
            check(_released(state, ecosystem, package, version))
            upgrades.append({"deployment_id": one_id(upgrade["deployment_id"]),
                             "ecosystem": ecosystem, "package": package,
                             "version": version})
        state["plans"][day] = {"day": day, "slots": slots, "upgrades": upgrades}
    check(isinstance(document["yanks"], list))
    for row in document["yanks"]:
        object_of(row)
        strict(row, ("ecosystem", "package", "version", "day"))
        required(row, "ecosystem", "package", "version", "day")
        ecosystem = one_ecosystem(row["ecosystem"])
        package = one_package(row["package"])
        version = one_version(ecosystem, row["version"])
        check(_released(state, ecosystem, package, version))
        key = (ecosystem, package)
        at = rules.order(ecosystem, version)
        check(at not in state["yanked"].setdefault(key, set()))
        state["yanked"][key].add(at)
        state["yanks"].append({"ecosystem": ecosystem, "package": package,
                               "version": state["released"][key][at],
                               "day": one_day(row["day"])})
    check(isinstance(document["freezes"], list))
    for row in document["freezes"]:
        object_of(row)
        strict(row, ("deployment_id", "from", "until", "day"))
        required(row, "deployment_id", "from", "until", "day")
        deployment_id = one_id(row["deployment_id"])
        check(deployment_id in state["deployments"])
        start, until, day = one_day(row["from"]), one_day(row["until"]), one_day(row["day"])
        check(start >= day and until >= start)
        state["freezes"].setdefault(deployment_id, []).append((start, until))
        state["freeze_log"].append({"deployment_id": deployment_id, "from": start,
                                    "until": until, "day": day})
    _load_idem(state, document)
    state["highest"] = one_day(document["highest"])
    state["as_of_floor"] = state["highest"]
    return state


def state_from_stage3(document) -> dict:
    """A stage-3 export as state; validation_failed when foreign (stage 3, Upgrades)."""
    object_of(document)
    check(document.get("schema") == SCHEMA)
    fields = ("format", "schema", "feed_token", "scanner_token", "ops_token", "teams",
              "spent", "deployments", "releases", "advisories", "scans", "exposures",
              "plans", "yanks", "freezes", "idem", "highest")
    strict(document, fields)
    required(document, *fields[2:])
    state = empty_state()
    _load_principals(state, document)
    _load_deployments(state, document)
    check(isinstance(document["releases"], list))
    for row in document["releases"]:
        object_of(row)
        strict(row, ("ecosystem", "package", "version", "requires"))
        required(row, "ecosystem", "package", "version")
        ecosystem = one_ecosystem(row["ecosystem"])
        package = one_package(row["package"])
        version = one_version(ecosystem, row["version"])
        key = (ecosystem, package)
        at = rules.order(ecosystem, version)
        check(at not in state["released"].setdefault(key, {}))
        state["releases"].setdefault(key, []).append(version)
        state["released"][key][at] = version
        state["requires"].setdefault(key, {})[at] = _check_requires(
            row.get("requires", []), ecosystem, package)
    check(isinstance(document["advisories"], list))
    for row in document["advisories"]:
        object_of(row)
        strict(row, ("advisory_id", "ecosystem", "package", "ranges", "severity",
                     "likelihood", "published_day", "exploited_day"))
        required(row, *("advisory_id", "ecosystem", "package", "ranges", "severity",
                       "likelihood", "published_day", "exploited_day"))
        ecosystem = one_ecosystem(row["ecosystem"])
        inner = {name: row[name] for name in ("advisory_id", "package", "ranges",
                                              "severity", "likelihood", "published_day",
                                              "exploited_day")}
        advisory = _advisory_from_row(inner, ecosystem)
        check(advisory["advisory_id"] not in state["advisories"])
        state["advisories"][advisory["advisory_id"]] = advisory
        state["by_package"].setdefault((ecosystem, advisory["package"]), []).append(
            advisory["advisory_id"])
    check(isinstance(document["scans"], list))
    for row in document["scans"]:
        object_of(row)
        strict(row, ("deployment_id", "day", "packages"))
        required(row, "deployment_id", "day", "packages")
        deployment_id = one_id(row["deployment_id"])
        check(deployment_id in state["deployments"])
        day = one_day(row["day"])
        check(isinstance(row["packages"], list))
        packages = {}
        for item in row["packages"]:
            object_of(item)
            strict(item, ("ecosystem", "package", "version"))
            required(item, "ecosystem", "package", "version")
            ecosystem = one_ecosystem(item["ecosystem"])
            package = one_package(item["package"])
            version = one_version(ecosystem, item["version"])
            key = (ecosystem, package)
            check(key not in packages)
            check(_released(state, ecosystem, package, version))
            packages[key] = version
        log = state["scan_log"].setdefault(deployment_id, [])
        check(not log or log[-1][0] <= day)
        log.append((day, packages))
        state["scans"][deployment_id] = {"day": day, "packages": packages}
    check(isinstance(document["exposures"], list))
    for row in document["exposures"]:
        object_of(row)
        strict(row, ("deployment_id", "advisory_id", "ecosystem", "package", "version",
                     "opened_day", "fix_by"))
        required(row, *("deployment_id", "advisory_id", "ecosystem", "package", "version",
                       "opened_day", "fix_by"))
        deployment_id, advisory_id = one_id(row["deployment_id"]), one_id(row["advisory_id"])
        check(deployment_id in state["deployments"] and advisory_id in state["advisories"])
        ecosystem = one_ecosystem(row["ecosystem"])
        package = one_package(row["package"])
        check(state["advisories"][advisory_id]["ecosystem"] == ecosystem
              and state["advisories"][advisory_id]["package"] == package)
        key = (deployment_id, advisory_id)
        check(key not in state["exposures"])
        state["exposures"][key] = {"ecosystem": ecosystem, "package": package,
                                   "version": one_version(ecosystem, row["version"]),
                                   "opened_day": one_day(row["opened_day"]),
                                   "fix_by": one_int(row["fix_by"])}
    check(isinstance(document["plans"], list))
    for row in document["plans"]:
        object_of(row)
        strict(row, ("day", "slots", "upgrades"))
        required(row, "day", "slots", "upgrades")
        day, slots = one_day(row["day"]), one_int(row["slots"])
        check(0 <= slots <= 1000)
        check(day not in state["plans"])
        check(isinstance(row["upgrades"], list))
        upgrades = []
        for upgrade in row["upgrades"]:
            object_of(upgrade)
            strict(upgrade, ("deployment_id", "ecosystem", "package", "version"))
            required(upgrade, "deployment_id", "ecosystem", "package", "version")
            ecosystem = one_ecosystem(upgrade["ecosystem"])
            package = one_package(upgrade["package"])
            version = one_version(ecosystem, upgrade["version"])
            check(upgrade["deployment_id"] in state["deployments"])
            check(_released(state, ecosystem, package, version))
            upgrades.append({"deployment_id": one_id(upgrade["deployment_id"]),
                             "ecosystem": ecosystem, "package": package,
                             "version": version})
        state["plans"][day] = {"day": day, "slots": slots, "upgrades": upgrades}
    check(isinstance(document["yanks"], list))
    for row in document["yanks"]:
        object_of(row)
        strict(row, ("ecosystem", "package", "version", "day"))
        required(row, "ecosystem", "package", "version", "day")
        ecosystem = one_ecosystem(row["ecosystem"])
        package = one_package(row["package"])
        version = one_version(ecosystem, row["version"])
        check(_released(state, ecosystem, package, version))
        key = (ecosystem, package)
        at = rules.order(ecosystem, version)
        check(at not in state["yanked"].setdefault(key, set()))
        state["yanked"][key].add(at)
        state["yanks"].append({"ecosystem": ecosystem, "package": package,
                               "version": state["released"][key][at],
                               "day": one_day(row["day"])})
    check(isinstance(document["freezes"], list))
    for row in document["freezes"]:
        object_of(row)
        strict(row, ("deployment_id", "from", "until", "day"))
        required(row, "deployment_id", "from", "until", "day")
        deployment_id = one_id(row["deployment_id"])
        check(deployment_id in state["deployments"])
        start, until, day = one_day(row["from"]), one_day(row["until"]), one_day(row["day"])
        check(start >= day and until >= start)
        state["freezes"].setdefault(deployment_id, []).append((start, until))
        state["freeze_log"].append({"deployment_id": deployment_id, "from": start,
                                    "until": until, "day": day})
    _load_idem(state, document)
    state["highest"] = one_day(document["highest"])
    state["as_of_floor"] = 0
    return state


def state_from_export(document) -> dict:
    """State from a document a stage 1, stage 2 or stage 3 service produced (§13)."""
    object_of(document)
    if document.get("format") == STAGE1_FORMAT:
        return state_from_stage1(document)
    if document.get("format") == STAGE2_FORMAT:
        return state_from_stage2(document)
    check(document.get("format") == FORMAT)
    return state_from_stage3(document)


def one_id_or_text(value) -> str:
    """A stored text field of an idempotency record."""
    check(isinstance(value, str))
    return value



# --- the service ----------------------------------------------------------------------------

class Service:
    """All state, the journal that makes it durable, and the request handlers."""

    def __init__(self, data_dir: str, policy: str = "greedy"):
        self.lock = threading.RLock()
        self.policy = policy
        os.makedirs(data_dir, exist_ok=True)
        self.path = os.path.join(data_dir, "journal.log")
        self.state = empty_state()
        self.fh = None
        self._rows = None       # the sorted open-exposure rows of `get /exposures`
        self._summary = None     # the answer of `get /summary`
        self._past = {}          # day -> the exposure rows of that day's end
        self._runs = None        # (deployment, package) -> version changes by day
        self._replay()

    # ---- journal --------------------------------------------------------------------------

    def _record(self, record: dict) -> bytes:
        return json.dumps(record, separators=(",", ":"), sort_keys=True).encode("utf-8") + b"\n"

    def _replay(self) -> None:
        """Rebuild state from the journal, dropping a torn last line (§2, §12)."""
        data = b""
        if os.path.exists(self.path):
            with open(self.path, "rb") as handle:
                data = handle.read()
        offset, good = 0, 0
        while offset < len(data):
            end = data.find(b"\n", offset)
            if end < 0:
                break
            line = data[offset:end]
            offset = end + 1
            if not line.strip():
                good = offset
                continue
            try:
                record = json.loads(line)
            except ValueError:
                break
            self.apply(record)
            good = offset
        if good != len(data):
            with open(self.path, "wb") as handle:
                handle.write(data[:good])
                handle.flush()
                os.fsync(handle.fileno())
        self.fh = open(self.path, "ab")

    def close(self) -> None:
        """Close the journal; used when the process stops serving."""
        if self.fh is not None:
            self.fh.close()
            self.fh = None

    def _write(self, record: dict) -> None:
        """Append one record and make it durable before the caller answers (§2)."""
        self.fh.write(self._record(record))
        self.fh.flush()
        os.fsync(self.fh.fileno())

    def _rewrite(self, record: dict) -> None:
        """Replace the journal with one record: a reset or an import subsumes history."""
        self.fh.close()
        with open(self.path, "wb") as handle:
            handle.write(self._record(record))
            handle.flush()
            os.fsync(handle.fileno())
        self.fh = open(self.path, "ab")

    def commit(self, record: dict) -> None:
        """Apply a state change and journal it, journal first when it subsumes history."""
        if record["t"] in ("reset", "import"):
            self.apply(record)
            self._rewrite(record)
        else:
            self._write(record)
            self.apply(record)

    def apply(self, record: dict) -> None:
        """Apply one journal record to the state: the only place state changes."""
        self._rows = None
        self._summary = None
        self._past = {}
        self._runs = None
        kind = record.get("t")
        if kind == "reset":
            self.state = state_from_reset(record["body"])
            return
        if kind == "import":
            self.state = state_from_export(record["doc"])
            return
        state = self.state
        if kind == "release":
            key = (record["ecosystem"], record["package"])
            version = record["version"]
            state["releases"].setdefault(key, []).append(version)
            state["released"].setdefault(key, {})[rules.order(
                record["ecosystem"], version)] = version
            state["requires"].setdefault(key, {})[rules.order(
                record["ecosystem"], version)] = [
                    {"package": one["package"], "range": dict(one["range"])}
                    for one in record.get("requires", [])]
            state["highest"] = max(state["highest"], record["day"])
        elif kind == "advisory":
            advisory = record["advisory"]
            state["advisories"][advisory["advisory_id"]] = advisory
            state["by_package"].setdefault(
                (advisory["ecosystem"], advisory["package"]), []).append(
                    advisory["advisory_id"])
            publish_exposure(state, advisory["advisory_id"], record["day"])
            state["highest"] = max(state["highest"], record["day"])
        elif kind == "exploited":
            state["advisories"][record["advisory_id"]]["exploited_day"] = record["day"]
            state["highest"] = max(state["highest"], record["day"])
        elif kind == "scan":
            state["scans"][record["deployment_id"]] = {
                "day": record["day"],
                "packages": {(ecosystem, package): version
                             for ecosystem, package, version in record["packages"]}}
            state["scan_log"].setdefault(record["deployment_id"], []).append(
                (record["day"], {(ecosystem, package): version
                                 for ecosystem, package, version in record["packages"]}))
            reexpose(state, record["deployment_id"], record["day"])
            state["highest"] = max(state["highest"], record["day"])
        elif kind == "change":
            deployment = state["deployments"][record["deployment_id"]]
            if record["criticality"] is not None:
                deployment["criticality"] = record["criticality"]
            if record["windows"] is not None:
                deployment["windows"] = list(record["windows"])
            deployment["changes"].append([record["day"], deployment["criticality"],
                                          list(deployment["windows"])])
            state["highest"] = max(state["highest"], record["day"])
        elif kind == "token":
            principal, token = record["principal"], record["token"]
            old = principal_token(state, principal)
            if old:
                state["tokens"].pop(old, None)
            state["tokens"][token] = principal
            state["spent"].add(token)
            if principal.startswith("team:"):
                state["teams"][principal[5:]] = token
            else:
                state[principal] = token
            state["highest"] = max(state["highest"], record["day"])
        elif kind == "plan":
            state["plans"][record["day"]] = {"day": record["day"],
                                             "slots": record["slots"],
                                             "upgrades": record["upgrades"]}
            state["highest"] = max(state["highest"], record["day"])
        elif kind == "yank":
            key = (record["ecosystem"], record["package"])
            state["yanked"].setdefault(key, set()).add(rules.order(
                record["ecosystem"], record["version"]))
            state["yanks"].append({"ecosystem": record["ecosystem"],
                                   "package": record["package"],
                                   "version": record["version"], "day": record["day"]})
            state["highest"] = max(state["highest"], record["day"])
        elif kind == "freeze":
            state["freezes"].setdefault(record["deployment_id"], []).append(
                (record["from"], record["until"]))
            state["freeze_log"].append({"deployment_id": record["deployment_id"],
                                        "from": record["from"], "until": record["until"],
                                        "day": record["day"]})
            state["highest"] = max(state["highest"], record["day"])
        elif kind != "idem":
            raise ValueError(f"unknown journal record {kind!r}")
        if record.get("idem"):
            entry = record["idem"]
            state["idem"].setdefault(entry["principal"], {})[entry["key"]] = {
                "path": entry["path"], "raw": entry["raw"], "norm": entry["norm"],
                "status": entry["status"], "response": entry["response"]}

    # ---- routing (§5) ---------------------------------------------------------------------

    ROUTES = (
        ("GET", "/health", "health", None),
        ("POST", "/_test/reset", "reset", None),
        ("GET", "/_test/export", "export", None),
        ("POST", "/_test/import", "import", None),
        ("POST", "/releases", "release", "feed"),
        ("POST", "/advisories", "advisory", "feed"),
        ("POST", "/advisories/{id}/exploited", "exploited", "feed"),
        ("GET", "/advisories/{id}", "get_advisory", "ops"),
        ("POST", "/deployments/{id}/scans", "scan", "scanner"),
        ("GET", "/deployments/{id}", "get_deployment", ("team", "ops")),
        ("POST", "/deployments/{id}/changes", "change", "ops"),
        ("GET", "/exposures", "exposures", ("team", "ops")),
        ("POST", "/plans", "plan", "ops"),
        ("GET", "/summary", "summary", "ops"),
        ("POST", "/tokens", "token", "ops"),
        ("POST", "/yanks", "yank", "feed"),
        ("POST", "/freezes", "freeze", ("team", "ops")),
        ("GET", "/dashboard", "dashboard", None),
    )

    def route(self, method: str, path: str):
        """(handler name, path ids, allowed kinds) for `method path`, or None."""
        pieces = path.strip("/").split("/") if path.strip("/") else []
        for want_method, pattern, name, allowed in self.ROUTES:
            wanted = pattern.strip("/").split("/")
            if want_method != method or len(wanted) != len(pieces):
                continue
            ids = []
            for want, got in zip(wanted, pieces):
                if want == "{id}":
                    ids.append(got)
                elif want != got:
                    break
            else:
                return name, ids, allowed
        return None

    # ---- one request ----------------------------------------------------------------------

    def handle(self, method: str, path: str, query: dict, headers: dict, raw: bytes):
        """(status, payload) for one request; raises ApiError for a refusal."""
        found = self.route(method, path)
        if found is None:
            refuse("not_found")
        name, ids, allowed = found
        with self.lock:
            principal = None
            if allowed is not None:
                token = ""
                header = headers.get("Authorization") or ""
                if header.lower().startswith("bearer "):
                    token = header[7:].strip()
                principal = self.state["tokens"].get(token) if token else None
                if principal is None:
                    refuse("unauthenticated")
                kind = principal.split(":", 1)[0]
                if isinstance(allowed, str):
                    if kind != allowed:
                        refuse("forbidden")
                elif kind not in allowed:
                    refuse("forbidden")
            handler = getattr(self, "h_" + name)
            return handler(path, ids, query, headers, raw, principal)

    # ---- helpers --------------------------------------------------------------------------

    def stale(self, day: int) -> None:
        """409 stale_time when `day` is older than the highest accepted (§3)."""
        if day < self.state["highest"]:
            refuse("stale_time")

    def known_deployment(self, deployment_id: str, principal) -> dict:
        """The deployment record, 404 when unknown and 404 when another team's (§5, §8)."""
        deployment = self.state["deployments"].get(deployment_id)
        if deployment is None:
            refuse("not_found")
        if principal is not None and principal.startswith("team:") and \
                deployment["team_id"] != principal[5:]:
            refuse("not_found")
        return deployment

    def known_advisory(self, advisory_id: str) -> dict:
        """The advisory, 404 when unknown."""
        advisory = self.state["advisories"].get(advisory_id)
        if advisory is None:
            refuse("not_found")
        return advisory

    def past_day(self, query: dict):
        """The `as_of` query parameter: a day from the floor to the highest, or None.

        Anything else is validation_failed (stage 3, Reading the past). Callers check it
        after the filters the stage names before it.
        """
        if "as_of" not in query:
            return None
        text = query["as_of"]
        check(isinstance(text, str) and re.fullmatch(r"[0-9]+", text) is not None)
        day = int(text)
        check(day <= self.state["highest"] and day >= self.state.get("as_of_floor", 0))
        return day

    def past_rows(self, day):
        """The open exposure rows at the end of `day`, or the live rows for today."""
        if day is None or day == self.state["highest"]:
            return exposure_rows(self.state)
        if day not in self._past:
            if self._runs is None:
                self._runs = scan_runs(self.state)
            self._past[day] = past_rows(self.state, day, self._runs)
        return self._past[day]

    # ---- /health and /_test (§2, §4, §13) --------------------------------------------------

    def h_health(self, path, ids, query, headers, raw, principal):
        return 200, {"status": "ok"}

    def h_reset(self, path, ids, query, headers, raw, principal):
        body = validate_reset(parse_json(raw))
        self.commit({"t": "reset", "body": body})
        return 204, None

    def h_export(self, path, ids, query, headers, raw, principal):
        return 200, state_to_export(self.state)

    def h_import(self, path, ids, query, headers, raw, principal):
        document = parse_json(raw)
        state_from_export(document)
        self.commit({"t": "import", "doc": document})
        return 204, None

    # ---- §12 retries -----------------------------------------------------------------------

    def key_of(self, headers: dict) -> str:
        """The request's Idempotency-Key, refused unless it is 1 to 200 characters (§12)."""
        key = headers.get("Idempotency-Key")
        check(isinstance(key, str) and 1 <= len(key) <= 200)
        return key

    def repeat(self, body_path: str, headers: dict, raw: bytes, principal: str):
        """The answer a repeat of this request already got, or None (§12).

        Called after the body is validated, so a used key with an invalid body is the 422 the
        body earns, not a reuse refusal (§4's first-failure order).
        """
        stored = self.state["idem"].get(principal, {}).get(self.key_of(headers))
        if stored is None:
            return None
        if stored["path"] != body_path or not _same_body(stored, raw):
            refuse("idempotency_key_reuse")
        return stored["status"], stored["response"]

    def entry(self, principal: str, headers: dict, status: int, response, raw: bytes,
              body_path: str) -> dict:
        """The idempotency record a completed request leaves behind."""
        return {"principal": principal, "key": headers.get("Idempotency-Key", ""),
                "path": body_path, "raw": _digest(raw), "norm": _norm(raw),
                "status": status, "response": response}

    def refuse_with_entry(self, error: ApiError, principal, headers, raw, body_path) -> None:
        """Journal a refusal so a retry with its key returns the same answer (§12)."""
        if principal is None:
            return
        key = headers.get("Idempotency-Key")
        if not isinstance(key, str) or not 1 <= len(key) <= 200:
            return
        if ("idempotency_key_reuse" == error.code):
            return
        # A key already answers something — for another body, or for this one under a
        # different reading of it. The first response stands; a later refusal never
        # replaces it.
        if key in self.state["idem"].get(principal, {}):
            return
        record = {"t": "idem", "idem": self.entry(
            principal, headers, error.status, {"error": {"code": error.code,
                                                         "message": error.code}}, raw, body_path)}
        record["idem"]["principal"] = principal
        self._write(record)
        self.apply(record)

    def posted(self, validate, run, principal, path, headers, raw):
        """Run a POST behind §4's order: key, body, a repeated key, stale_time, then state."""
        self.key_of(headers)
        try:
            checked = validate(raw)
            answered = self.repeat(path, headers, raw, principal)
            if answered is not None:
                return answered
            status, response, record = run(checked)
        except ApiError as error:
            self.refuse_with_entry(error, principal, headers, raw, path)
            raise
        record["idem"] = self.entry(principal, headers, status, response, raw, path)
        self.commit(record)
        return status, response

    # ---- §6 releases -----------------------------------------------------------------------

    def h_release(self, path, ids, query, headers, raw, principal):
        def validate(raw):
            body = strict(parse_json(raw), ("package", "version", "day", "ecosystem",
                                            "requires"))
            required(body, "package", "version", "day")
            ecosystem = ("plain" if "ecosystem" not in body
                         else one_ecosystem(body["ecosystem"]))
            package = one_package(body["package"])
            requires = _check_requires(body.get("requires", []), ecosystem, package)
            return {"ecosystem": ecosystem, "package": package,
                    "version": one_version(ecosystem, body["version"]),
                    "day": one_day(body["day"]), "requires": requires}

        def run(checked):
            ecosystem, package = checked["ecosystem"], checked["package"]
            version, day = checked["version"], checked["day"]
            self.stale(day)
            key = (ecosystem, package)
            if rules.order(ecosystem, version) in self.state["released"].get(key, {}):
                refuse("already_released")
            response = {"release": {"ecosystem": ecosystem, "package": package,
                                    "version": version, "day": day,
                                    "requires": checked["requires"]}}
            return 201, response, {"t": "release", "ecosystem": ecosystem,
                                   "package": package, "version": version, "day": day,
                                   "requires": checked["requires"]}
        return self.posted(validate, run, principal, path, headers, raw)

    # ---- stage 2, Yanked releases ----------------------------------------------------------

    def h_yank(self, path, ids, query, headers, raw, principal):
        def validate(raw):
            body = strict(parse_json(raw), ("ecosystem", "package", "version", "day"))
            required(body, "package", "version", "day")
            ecosystem = ("plain" if "ecosystem" not in body
                         else one_ecosystem(body["ecosystem"]))
            return {"ecosystem": ecosystem, "package": one_package(body["package"]),
                    "version": one_version(ecosystem, body["version"]),
                    "day": one_day(body["day"])}

        def run(checked):
            ecosystem, package = checked["ecosystem"], checked["package"]
            version, day = checked["version"], checked["day"]
            self.stale(day)
            key = (ecosystem, package)
            at = rules.order(ecosystem, version)
            released = self.state["released"].get(key, {})
            if at not in released:
                refuse("unknown_release")
            if at in self.state["yanked"].get(key, ()):
                refuse("already_yanked")
            named = released[at]
            response = {"yank": {"ecosystem": ecosystem, "package": package,
                                 "version": named, "day": day}}
            return 200, response, {"t": "yank", "ecosystem": ecosystem, "package": package,
                                   "version": named, "day": day}
        return self.posted(validate, run, principal, path, headers, raw)

    # ---- §7 advisories ---------------------------------------------------------------------

    def h_advisory(self, path, ids, query, headers, raw, principal):
        def validate(raw):
            body = strict(parse_json(raw), ("advisory_id", "package", "ranges", "severity",
                                            "likelihood", "day", "ecosystem"))
            required(body, "advisory_id", "package", "ranges", "severity", "likelihood", "day")
            ecosystem = ("plain" if "ecosystem" not in body
                         else one_ecosystem(body["ecosystem"]))
            severity = one_int(body["severity"])
            check(0 <= severity <= 100)
            likelihood = one_int(body["likelihood"])
            check(0 <= likelihood <= 1000)
            return {"advisory_id": one_id(body["advisory_id"]), "ecosystem": ecosystem,
                    "package": one_package(body["package"]),
                    "ranges": _check_ranges(body["ranges"], ecosystem), "severity": severity,
                    "likelihood": likelihood, "day": one_day(body["day"])}

        def run(checked):
            day = checked["day"]
            self.stale(day)
            if checked["advisory_id"] in self.state["advisories"]:
                refuse("already_exists")
            advisory = {name: checked[name] for name in
                        ("advisory_id", "ecosystem", "package", "ranges", "severity",
                         "likelihood")}
            advisory.update({"published_day": day, "exploited_day": None})
            return 201, {"advisory": advisory_view(advisory)}, {
                "t": "advisory", "advisory": advisory, "day": day}
        return self.posted(validate, run, principal, path, headers, raw)

    def h_exploited(self, path, ids, query, headers, raw, principal):
        advisory_id = ids[0]
        advisory = self.known_advisory(advisory_id)

        def validate(raw):
            body = strict(parse_json(raw), ("day",))
            required(body, "day")
            return {"day": one_day(body["day"])}

        def run(checked):
            day = checked["day"]
            self.stale(day)
            if advisory["exploited_day"] is not None:
                refuse("already_exploited")
            return 200, {"advisory": advisory_view({**advisory, "exploited_day": day})}, {
                "t": "exploited", "advisory_id": advisory_id, "day": day}
        return self.posted(validate, run, principal, path, headers, raw)

    def h_get_advisory(self, path, ids, query, headers, raw, principal):
        return 200, {"advisory": advisory_view(self.known_advisory(ids[0]))}

    # ---- §8 deployments --------------------------------------------------------------------

    def h_scan(self, path, ids, query, headers, raw, principal):
        deployment_id = ids[0]
        self.known_deployment(deployment_id, None)

        def validate(raw):
            body = strict(parse_json(raw), ("day", "packages"))
            required(body, "day", "packages")
            check(isinstance(body["packages"], list))
            packages = []
            for item in body["packages"]:
                object_of(item)
                strict(item, ("package", "version", "ecosystem"))
                required(item, "package", "version")
                ecosystem = ("plain" if "ecosystem" not in item
                             else one_ecosystem(item["ecosystem"]))
                packages.append((ecosystem, one_package(item["package"]),
                                 one_version(ecosystem, item["version"])))
            check(len({(ecosystem, package) for ecosystem, package, _ in packages})
                  == len(packages))
            return {"day": one_day(body["day"]), "packages": packages}

        def run(checked):
            day, packages = checked["day"], checked["packages"]
            self.stale(day)
            for ecosystem, package, version in packages:
                if not _released(self.state, ecosystem, package, version):
                    refuse("unknown_release")
            after = deployment_view_of(
                self.state, deployment_id,
                {(ecosystem, package): version
                 for ecosystem, package, version in packages}, day)
            return 200, {"deployment": after}, {
                "t": "scan", "deployment_id": deployment_id, "day": day,
                "packages": [list(one) for one in packages]}
        return self.posted(validate, run, principal, path, headers, raw)

    def h_get_deployment(self, path, ids, query, headers, raw, principal):
        self.known_deployment(ids[0], principal)
        day = self.past_day(query)
        if day is not None:
            return 200, {"deployment": deployment_at(self.state, ids[0], day)}
        return 200, {"deployment": deployment_view(self.state, ids[0])}

    def h_change(self, path, ids, query, headers, raw, principal):
        deployment_id = ids[0]
        self.known_deployment(deployment_id, None)

        def validate(raw):
            body = strict(parse_json(raw), ("day", "criticality", "windows"))
            required(body, "day")
            check("criticality" in body or "windows" in body)
            return {"day": one_day(body["day"]),
                    "criticality": (None if "criticality" not in body
                                    else one_criticality(body["criticality"])),
                    "windows": None if "windows" not in body else one_windows(body["windows"])}

        def run(checked):
            day, criticality, windows = (checked["day"], checked["criticality"],
                                         checked["windows"])
            self.stale(day)
            return 200, {"deployment": _changed_view(self.state, deployment_id,
                                                     criticality, windows)}, {
                "t": "change", "deployment_id": deployment_id, "day": day,
                "criticality": criticality, "windows": windows}
        return self.posted(validate, run, principal, path, headers, raw)

    # ---- stage 2, Freezes ------------------------------------------------------------------

    def h_freeze(self, path, ids, query, headers, raw, principal):
        def validate(raw):
            body = strict(parse_json(raw), ("deployment_id", "from", "until", "day"))
            required(body, "deployment_id", "from", "until", "day")
            start = one_day(body["from"])
            until = one_day(body["until"])
            day = one_day(body["day"])
            check(start >= day and until >= start)
            return {"deployment_id": one_id(body["deployment_id"]), "from": start,
                    "until": until, "day": day}

        def run(checked):
            self.stale(checked["day"])
            self.known_deployment(checked["deployment_id"], principal)
            freeze = {"deployment_id": checked["deployment_id"], "from": checked["from"],
                      "until": checked["until"], "day": checked["day"]}
            return 201, {"freeze": freeze}, {"t": "freeze", **freeze}
        return self.posted(validate, run, principal, path, headers, raw)

    # ---- §9 exposures ----------------------------------------------------------------------

    def h_exposures(self, path, ids, query, headers, raw, principal):
        only = query.get("deployment_id")
        if only is not None:
            if not rules.is_id(only) or only not in self.state["deployments"]:
                refuse("not_found")
            if principal.startswith("team:") and \
                    self.state["deployments"][only]["team_id"] != principal[5:]:
                refuse("not_found")
        ecosystem = query.get("ecosystem")
        if ecosystem is not None and not rules.is_ecosystem(ecosystem):
            refuse("validation_failed")
        limit = 100
        if "limit" in query:
            try:
                limit = int(query["limit"])
            except (TypeError, ValueError):
                refuse("validation_failed")
            check(1 <= limit <= 500)
        after = None
        if "after" in query:
            parts = query["after"].split("/")
            check(len(parts) == 2 and rules.is_id(parts[0]) and rules.is_id(parts[1]))
            after = (parts[0], parts[1])
        day = self.past_day(query)
        if day is None:
            rows = self._rows
            if rows is None:
                rows = self._rows = exposure_rows(self.state)
        else:
            rows = self.past_rows(day)
        if principal.startswith("team:"):
            team_id = principal[5:]
            rows = [row for row in rows
                    if self.state["deployments"][row["deployment_id"]]["team_id"] == team_id]
        if only is not None:
            rows = [row for row in rows if row["deployment_id"] == only]
        if ecosystem is not None:
            rows = [row for row in rows if row["ecosystem"] == ecosystem]
        if after is not None:
            rows = [row for row in rows
                    if (row["deployment_id"], row["advisory_id"]) > after]
        return 200, {"exposures": rows[:limit], "has_more": len(rows) > limit}

    # ---- §10 plans -------------------------------------------------------------------------

    def h_plan(self, path, ids, query, headers, raw, principal):
        def validate(raw):
            body = strict(parse_json(raw), ("day", "slots"))
            required(body, "day", "slots")
            day, slots = one_day(body["day"]), one_int(body["slots"])
            check(0 <= slots <= 1000)
            return {"day": day, "slots": slots}

        def run(checked):
            day, slots = checked["day"], checked["slots"]
            self.stale(day)
            if day in self.state["plans"]:
                refuse("already_planned")
            plan = rules.baseline_upgrades if self.policy == "baseline" \
                else rules.plan_upgrades
            upgrades = plan(self.state, day, slots)
            return 201, {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}, {
                "t": "plan", "day": day, "slots": slots, "upgrades": upgrades}
        return self.posted(validate, run, principal, path, headers, raw)

    # ---- §11 summary -----------------------------------------------------------------------

    def h_summary(self, path, ids, query, headers, raw, principal):
        day = self.past_day(query)
        if day is not None:
            return 200, summary_of(self.state, day, self.past_rows(day))
        if self._summary is None:
            self._summary = summary(self.state)
        return 200, self._summary

    # ---- stage 2, Dashboard ----------------------------------------------------------------

    def h_dashboard(self, path, ids, query, headers, raw, principal):
        """`GET /dashboard`: a page served by this service and loading nothing off-host."""
        return 200, dashboard.page()

    # ---- §5 tokens -------------------------------------------------------------------------

    def h_token(self, path, ids, query, headers, raw, principal):
        def validate(raw):
            body = strict(parse_json(raw), ("role", "team_id", "token", "day"))
            required(body, "token", "day")
            check(("role" in body) != ("team_id" in body))
            role = None
            if "role" in body:
                check(body["role"] in ("feed", "scanner"))
                role = body["role"]
            return {"token": one_token(body["token"]), "day": one_day(body["day"]),
                    "role": role,
                    "team_id": None if "team_id" not in body else one_id(body["team_id"])}

        def run(checked):
            token, day = checked["token"], checked["day"]
            role, team_id = checked["role"], checked["team_id"]
            self.stale(day)
            if team_id is not None and team_id not in self.state["teams"]:
                refuse("not_found")
            if token in self.state["spent"]:
                refuse("token_taken")
            who = role if role is not None else "team:" + team_id
            answer = ({"role": role, "day": day} if role is not None
                      else {"team_id": team_id, "day": day})
            return 200, {"token": answer}, {"t": "token", "principal": who, "token": token,
                                            "day": day}
        return self.posted(validate, run, principal, path, headers, raw)


def _changed_view(state: dict, deployment_id: str, criticality, windows) -> dict:
    """The deployment record a change would leave: the handler's echo before the commit."""
    deployment = state["deployments"][deployment_id]
    view = deployment_view(state, deployment_id)
    view["criticality"] = deployment["criticality"] if criticality is None else criticality
    view["windows"] = list(deployment["windows"] if windows is None else windows)
    return view


def _digest(raw: bytes) -> str:
    """A stable digest of a request body."""
    return hashlib.sha256(raw or b"").hexdigest()


def _norm(raw: bytes):
    """A digest of the body's JSON normalised, or None when it is not JSON."""
    try:
        body = json.loads(raw) if raw else None
    except ValueError:
        return None
    return hashlib.sha256(json.dumps(body, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


def _same_body(stored: dict, raw: bytes) -> bool:
    """Whether `raw` is the body `stored` answered (§12: the same body)."""
    if stored["raw"] == _digest(raw):
        return True
    norm = _norm(raw)
    return norm is not None and stored.get("norm") == norm


# --- HTTP ---------------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    """Routes each request to the service and writes its answer."""

    protocol_version = "HTTP/1.1"
    server_version = "exposure/1"
    sys_version = ""
    service: Service = None  # set in main()/make_server()

    def log_message(self, *args):  # pylint: disable=arguments-differ
        pass

    def do_GET(self):  # pylint: disable=invalid-name
        self.serve("GET")

    def do_POST(self):  # pylint: disable=invalid-name
        self.serve("POST")

    def do_PUT(self):  # pylint: disable=invalid-name
        self.serve("PUT")

    def do_DELETE(self):  # pylint: disable=invalid-name
        self.serve("DELETE")

    def do_PATCH(self):  # pylint: disable=invalid-name
        self.serve("PATCH")

    def serve(self, method: str) -> None:
        """Answer one request."""
        parsed = urlparse(self.path)
        # Blank values are kept: `?after=` names an after that is not two ids, so it is 422
        # rather than an absent filter (§9).
        query = {name: values[0]
                 for name, values in parse_qs(parsed.query, keep_blank_values=True).items()}
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        raw = self.rfile.read(length) if length > 0 else b""
        try:
            status, payload = self.service.handle(method, parsed.path, query,
                                                  dict(self.headers.items()), raw)
        except ApiError as error:
            status, payload = error.status, {"error": {"code": error.code,
                                                       "message": error.code}}
        except Exception:  # pylint: disable=broad-except
            status, payload = 500, {"error": {"code": "internal", "message": "internal"}}
        if payload is None:
            body = b""
            content = None
        elif isinstance(payload, bytes):
            body = payload
            content = "text/html; charset=utf-8"
        else:
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            content = "application/json; charset=utf-8"
        encoded = False
        if len(body) > 4096 and "gzip" in (self.headers.get("Accept-Encoding") or ""):
            body = gzip.compress(body, 6)
            encoded = True
        self.send_response(status)
        if body:
            self.send_header("Content-Type", content)
            if encoded:
                self.send_header("Content-Encoding", "gzip")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)


class Server(ThreadingHTTPServer):
    """A threaded server deep enough for 50 requests in flight (§2)."""

    request_queue_size = 256
    daemon_threads = True
    allow_reuse_address = True


def make_server(port: int, data_dir: str, policy: str = "greedy") -> Server:
    """A server bound to `port` with the service rooted at `data_dir`."""
    service = Service(data_dir, policy)
    handler = type("BoundHandler", (Handler,), {"service": service})
    server = Server(("0.0.0.0", port), handler)
    server.service = service
    return server


def main() -> None:
    """Serve on PORT (default 8080) until killed (§2)."""
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("DATA_DIR", "/app/data")
    server = make_server(port, data_dir, os.environ.get("PLAN_POLICY", "greedy"))
    print(f"exposure stage-1 listening on 0.0.0.0:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()


