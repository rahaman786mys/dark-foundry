"""Checks derived from the stage-1 specification.

Run against a live server: `python -m unittest discover -s tests -v`.
Each name gives the requirement ledger id it covers.
"""
from __future__ import annotations

import json
import os
import socket
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app  # noqa: E402

FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"


def free_port() -> int:
    """A localhost port nothing is using right now."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Live:
    """A server on a free port, restartable against the same data folder."""

    def __init__(self, data_dir: str):
        self.data_dir = data_dir
        self.server = None
        self.port = None
        self.start()

    def start(self) -> None:
        """Bind a fresh port and serve in a daemon thread."""
        self.port = free_port()
        self.server = app.make_server(self.port, self.data_dir)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self) -> None:
        """Stop serving."""
        self.server.shutdown()
        self.server.server_close()
        self.server.service.close()

    def call(self, method, path, body=None, token=None, key=None):
        """(status, payload) of one request."""
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}",
                                         data=data, method=method)
        if data is not None:
            request.add_header("Content-Type", "application/json")
        if token is not None:
            request.add_header("Authorization", f"Bearer {token}")
        if key is not None:
            request.add_header("Idempotency-Key", key)
        try:
            with urllib.request.urlopen(request, timeout=10) as answer:
                payload = answer.read()
                return answer.status, (json.loads(payload) if payload else None)
        except urllib.error.HTTPError as error:
            payload = error.read()
            return error.code, (json.loads(payload) if payload else None)


def fleet() -> dict:
    """A small fleet: `d1` and `d3` belong to `t1`, `d2` to `t2`."""
    return {
        "teams": [{"team_id": "t1", "token": "team-t1"}, {"team_id": "t2", "token": "team-t2"}],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0]},
            {"deployment_id": "d3", "team_id": "t1", "criticality": 1,
             "windows": [0, 1, 2, 3, 4, 5, 6]},
        ],
        "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS,
    }


class SpecTest(unittest.TestCase):
    """Every check starts from a fresh reset of the same small fleet."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.live = Live(cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.live.stop()
        cls.tmp.cleanup()

    def setUp(self):
        status, _ = self.call("POST", "/_test/reset", fleet())
        self.assertEqual(status, 204)
        self.key = 0

    def call(self, method, path, body=None, token=None, key=None):
        return self.live.call(method, path, body, token, key)

    def post(self, path, body, token, key=None):
        """POST with a fresh key unless `key` is given."""
        if key is None:
            self.key += 1
            key = f"k{self.key}"
        return self.call("POST", path, body, token, key)

    def libz(self, day=0):
        """libz 1.0.0/1.1.0/1.2.0 released and A1 published, on `day`."""
        for version in ("1.0.0", "1.1.0", "1.2.0"):
            self.assertEqual(self.post("/releases",
                                       {"package": "libz", "version": version, "day": day},
                                       FEED)[0], 201)
        self.assertEqual(self.post("/advisories", {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 75, "likelihood": 100, "day": day}, FEED)[0], 201)

    def scan(self, deployment_id, packages, day=0):
        """Report a scan as the scanner."""
        return self.post(f"/deployments/{deployment_id}/scans",
                         {"day": day, "packages": [{"package": p, "version": v}
                                                   for p, v in sorted(packages.items())]},
                         SCANNER)

    # R15
    def test_health_needs_no_token(self):
        self.assertEqual(self.call("GET", "/health"), (200, {"status": "ok"}))

    # R19
    def test_tokens_are_required_and_typed(self):
        self.assertEqual(self.call("GET", "/summary")[0], 401)
        self.assertEqual(self.call("GET", "/summary", token="nope")[0], 401)
        self.assertEqual(self.call("GET", "/summary", token=FEED)[0], 403)
        self.assertEqual(self.call("GET", "/summary", token=OPS)[0], 200)
        self.assertEqual(self.call("POST", "/releases",
                                   {"package": "libz", "version": "1.0.0", "day": 0},
                                   SCANNER, "x")[0], 403)

    # R16, R18
    def test_reset_is_strict_and_changes_nothing_when_refused(self):
        body = fleet()
        body["deployments"][0]["team_id"] = "t9"
        status, payload = self.call("POST", "/_test/reset", body)
        self.assertEqual(status, 422)
        self.assertEqual(payload["error"]["code"], "validation_failed")
        self.assertEqual(self.call("GET", "/deployments/d1", token="team-t1")[0], 200)
        broken = fleet()
        broken["extra"] = 1
        self.assertEqual(self.call("POST", "/_test/reset", broken)[0], 422)

    # R12, R16, R23
    def test_release_echoes_and_refuses(self):
        status, payload = self.post("/releases",
                                    {"package": "libz", "version": "1.2.0", "day": 0}, FEED)
        self.assertEqual((status, payload), (201, {"release": {"package": "libz",
                                                               "version": "1.2.0",
                                                               "day": 0}}))
        self.assertEqual(self.post("/releases",
                                   {"package": "libz", "version": "1.2.0", "day": 0},
                                   FEED)[0], 409)
        for bad in ("1.2", "01.2.0", "1.2.0.0", "1.2.-1", " 1.2.0", 3):
            self.assertEqual(self.post("/releases",
                                       {"package": "libz", "version": bad, "day": 0},
                                       FEED)[0], 422, bad)
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "1.0.0",
                                                 "day": 0, "x": 1}, FEED)[0], 422)

    # R13, R24
    def test_advisory_validation_and_echo(self):
        self.libz()
        status, payload = self.call("GET", "/advisories/A1", token=OPS)
        self.assertEqual(status, 200)
        self.assertEqual(payload["advisory"]["published_day"], 0)
        self.assertIsNone(payload["advisory"]["exploited_day"])
        self.assertEqual(self.post("/advisories", {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": None, "fixed": None}],
            "severity": 0, "likelihood": 0, "day": 0}, FEED)[0], 409)
        for bad in ({"severity": 101}, {"likelihood": 1001},
                    {"ranges": []}, {"ranges": [{"introduced": "2.0.0",
                                                 "fixed": "1.0.0"}]},
                    {"ranges": [{"introduced": "1.0.0"}]}):
            body = {"advisory_id": "A2", "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                    "severity": 50, "likelihood": 100, "day": 0, **bad}
            self.assertEqual(self.post("/advisories", body, FEED)[0], 422, bad)

    # R6, R29, R31
    def test_a_scan_opens_an_exposure_with_fix_by_for_severity(self):
        self.libz()
        self.assertEqual(self.scan("d1", {"libz": "1.0.0"})[0], 200)
        rows = self.call("GET", "/exposures", token=OPS)[1]
        self.assertEqual(rows["has_more"], False)
        self.assertEqual(rows["exposures"], [{
            "deployment_id": "d1", "advisory_id": "A1", "package": "libz",
            "version": "1.0.0", "opened_day": 0, "fix_by": 30, "exploited": False,
            "overdue": False}])
        self.assertEqual(self.scan("d1", {"libz": "1.2.0"}, day=1)[0], 200)
        self.assertEqual(self.call("GET", "/exposures", token=OPS)[1]["exposures"], [])
        self.assertEqual(self.scan("d1", {"libz": "1.0.0"}, day=2)[0], 200)
        reopened = self.call("GET", "/exposures", token=OPS)[1]["exposures"][0]
        self.assertEqual(reopened["opened_day"], 2)
        self.assertEqual(reopened["fix_by"], 32)

    # R26, R27: the 200 body of a scan is the record the scan just wrote
    def test_a_scan_answers_with_its_own_result(self):
        self.libz()
        status, payload = self.scan("d1", {"libz": "1.0.0"})
        self.assertEqual(status, 200)
        self.assertEqual(payload["deployment"]["packages"],
                         [{"package": "libz", "version": "1.0.0"}])
        self.assertEqual(payload["deployment"]["last_scan_day"], 0)
        _, payload = self.scan("d1", {}, day=1)
        self.assertEqual((payload["deployment"]["packages"],
                          payload["deployment"]["last_scan_day"]), ([], 1))
        body = {"day": 2, "packages": [{"package": "libz", "version": "1.1.0"}]}
        first = self.post("/deployments/d1/scans", body, SCANNER, key="scan-again")
        self.assertEqual(first[1]["deployment"]["packages"],
                         [{"package": "libz", "version": "1.1.0"}])
        self.assertEqual(first[1]["deployment"]["last_scan_day"], 2)
        self.assertEqual(self.post("/deployments/d1/scans", body, SCANNER, key="scan-again"),
                         first)

    # R6, R9: publication opens, flag does not move fix_by
    def test_publication_opens_and_flag_keeps_fix_by(self):
        for version in ("1.0.0", "1.2.0"):
            self.post("/releases", {"package": "libz", "version": version, "day": 0}, FEED)
        self.scan("d1", {"libz": "1.0.0"})
        self.assertEqual(self.post("/advisories", {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.2.0"}],
            "severity": 95, "likelihood": 100, "day": 5}, FEED)[0], 201)
        row = self.call("GET", "/exposures", token=OPS)[1]["exposures"][0]
        self.assertEqual((row["opened_day"], row["fix_by"]), (5, 12))
        self.assertEqual(self.post("/advisories/A1/exploited", {"day": 6}, FEED)[0], 200)
        self.assertEqual(self.post("/advisories/A1/exploited", {"day": 7}, FEED)[0], 409)
        row = self.call("GET", "/exposures", token=OPS)[1]["exposures"][0]
        self.assertEqual((row["fix_by"], row["exploited"]), (12, True))

    # R7, R33, R34
    def test_a_plan_upgrades_a_windowed_deployment_once(self):
        self.libz()
        self.scan("d1", {"libz": "1.0.0"})
        status, payload = self.post("/plans", {"day": 0, "slots": 3}, OPS)
        self.assertEqual(status, 201)
        self.assertEqual(payload["plan"], {"day": 0, "slots": 3, "upgrades": [
            {"deployment_id": "d1", "package": "libz", "version": "1.2.0"}]})
        self.assertEqual(self.post("/plans", {"day": 0, "slots": 3}, OPS)[0], 409)
        self.assertEqual(self.scan("d1", {"libz": "1.0.0"})[1]["deployment"]["packages"],
                         [{"package": "libz", "version": "1.0.0"}])

    # R7, R8: windows, slots and one per deployment+package
    def test_plan_respects_windows_and_slots(self):
        self.libz()
        self.scan("d2", {"libz": "1.0.0"})          # d2 windows [0]
        status, payload = self.post("/plans", {"day": 1, "slots": 5}, OPS)
        self.assertEqual(status, 201)
        self.assertEqual(payload["plan"]["upgrades"], [])   # day 1: d2 is closed
        self.scan("d2", {"libz": "1.0.0"}, day=7)   # day 7: d2 open again
        status, payload = self.post("/plans", {"day": 7, "slots": 0}, OPS)
        self.assertEqual(payload["plan"]["upgrades"], [])
        self.scan("d3", {"libz": "1.0.0"}, day=8)
        status, payload = self.post("/plans", {"day": 8, "slots": 1}, OPS)
        self.assertEqual(len(payload["plan"]["upgrades"]), 1)
        self.assertEqual(payload["plan"]["upgrades"][0]["deployment_id"], "d3")

    # R32
    def test_exposures_page_order_and_filters(self):
        for version in ("1.0.0", "1.2.0"):
            self.post("/releases", {"package": "libz", "version": version, "day": 0}, FEED)
        for advisory_id in ("A2", "A1"):
            self.post("/advisories", {
                "advisory_id": advisory_id, "package": "libz",
                "ranges": [{"introduced": None, "fixed": "1.2.0"}],
                "severity": 50, "likelihood": 100, "day": 0}, FEED)
        self.scan("d1", {"libz": "1.0.0"})
        self.scan("d2", {"libz": "1.0.0"})
        rows = self.call("GET", "/exposures", token=OPS)[1]["exposures"]
        self.assertEqual([(row["deployment_id"], row["advisory_id"]) for row in rows],
                         [("d1", "A1"), ("d1", "A2"), ("d2", "A1"), ("d2", "A2")])
        page = self.call("GET", "/exposures?limit=2", token=OPS)[1]
        self.assertEqual(len(page["exposures"]), 2)
        self.assertTrue(page["has_more"])
        page = self.call("GET", "/exposures?limit=2&after=d1/A2", token=OPS)[1]
        self.assertEqual([row["deployment_id"] for row in page["exposures"]],
                         ["d2", "d2"])
        self.assertEqual(self.call("GET", "/exposures?limit=0", token=OPS)[0], 422)
        self.assertEqual(self.call("GET", "/exposures?limit=501", token=OPS)[0], 422)
        self.assertEqual(self.call("GET", "/exposures?after=d1", token=OPS)[0], 422)
        self.assertEqual(self.call("GET", "/exposures?deployment_id=nope", token=OPS)[0],
                         404)
        self.assertEqual(len(self.call("GET", "/exposures?deployment_id=d1",
                                       token=OPS)[1]["exposures"]), 2)

    # R21
    def test_a_team_sees_only_its_own_deployments(self):
        self.assertEqual(self.call("GET", "/deployments/d1", token="team-t1")[0], 200)
        self.assertEqual(self.call("GET", "/deployments/d1", token="team-t2")[0], 404)
        self.assertEqual(self.call("GET", "/exposures?deployment_id=d1",
                                   token="team-t2")[0], 404)

    # R28
    def test_a_change_applies_from_its_day(self):
        status, payload = self.post("/deployments/d1/changes",
                                    {"day": 2, "criticality": 5, "windows": [1, 2]}, OPS)
        self.assertEqual(status, 200)
        self.assertEqual(payload["deployment"]["criticality"], 5)
        self.assertEqual(payload["deployment"]["windows"], [1, 2])
        self.assertEqual(self.call("GET", "/deployments/d1",
                                   token="team-t1")[1]["deployment"]["criticality"], 5)
        self.assertEqual(self.post("/deployments/d1/changes", {"day": 3}, OPS)[0], 422)

    # R10
    def test_stale_time_and_highest_day(self):
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "1.0.0",
                                                 "day": 5}, FEED)[0], 201)
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "1.1.0",
                                                 "day": 4}, FEED)[0], 409)
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "1.0.0",
                                                 "day": 4}, FEED)[0], 409)
        self.assertEqual(self.call("GET", "/summary", token=OPS)[1]["day"], 5)

    # R22
    def test_a_new_token_replaces_the_old_one_and_cannot_be_reused(self):
        status, payload = self.post("/tokens", {"role": "feed", "token": "feed-2", "day": 0},
                                    OPS)
        self.assertEqual((status, payload), (200, {"token": {"role": "feed", "day": 0}}))
        self.assertEqual(self.call("GET", "/summary", token=FEED)[0], 401)
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "1.0.0",
                                                 "day": 0}, "feed-2")[0], 201)
        self.assertEqual(self.post("/tokens", {"team_id": "t1", "token": "team-t1", "day": 0},
                                   OPS)[0], 409)
        status, payload = self.post("/tokens", {"team_id": "t1", "token": "team-1b",
                                                "day": 0}, OPS)
        self.assertEqual((status, payload), (200, {"token": {"team_id": "t1", "day": 0}}))
        self.assertEqual(self.call("GET", "/deployments/d1", token="team-t1")[0], 401)
        self.assertEqual(self.call("GET", "/deployments/d1", token="team-1b")[0], 200)
        self.assertEqual(self.post("/tokens", {"team_id": "nope", "token": "x", "day": 0},
                                   OPS)[0], 404)
        self.assertEqual(self.post("/tokens", {"role": "ops", "token": "x", "day": 0},
                                   OPS)[0], 422)
        self.assertEqual(self.post("/tokens", {"role": "feed", "team_id": "t1",
                                               "token": "x", "day": 0}, OPS)[0], 422)

    # R36, R37
    def test_retries_return_the_first_answer_including_refusals(self):
        self.assertEqual(self.call("POST", "/releases",
                                   {"package": "libz", "version": "1.0.0", "day": 0},
                                   FEED)[0], 422)          # no key
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        first = self.post("/releases", body, FEED, key="same")
        self.assertEqual(first, (201, {"release": {"package": "libz", "version": "1.0.0",
                                                   "day": 0}}))
        self.assertEqual(self.post("/releases", body, FEED, key="same"), first)
        self.assertEqual(self.post("/releases", {**body, "version": "1.1.0"}, FEED,
                                   key="same")[0], 409)
        self.assertEqual(self.post("/releases", body, FEED, key="same")[1], first[1])
        refused = self.post("/releases", {"package": "libz", "version": "1.0.0",
                                          "day": 0}, FEED, key="twice")
        self.assertEqual(refused[0], 409)
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "1.0.0",
                                                 "day": 0}, FEED, key="twice"), refused)
        self.assertEqual(self.post("/releases", body, FEED, key="x" * 201)[0], 422)

    # R37: keys belong to the caller, not to its token
    def test_keys_survive_a_new_token_and_stay_with_their_caller(self):
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        first = self.post("/releases", body, FEED, key="carry")
        self.assertEqual(first[0], 201)
        self.assertEqual(self.post("/tokens", {"role": "feed", "token": "feed-new",
                                               "day": 0}, OPS)[0], 200)
        self.assertEqual(self.post("/releases", body, "feed-new", key="carry"), first)
        fresh = self.post("/deployments/d1/scans", {"day": 0, "packages": []},
                          SCANNER, key="carry")
        self.assertEqual(fresh[0], 200)

    # R17 with R16, R36, R37: the body is checked before a repeated key
    def test_an_invalid_body_is_refused_before_a_used_key(self):
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        first = self.post("/releases", body, FEED, key="r1")
        self.assertEqual(first[0], 201)
        missing_field = {"package": "libz", "version": "1.1.0"}           # no day
        self.assertEqual(self.post("/releases", missing_field, FEED, key="r1")[0], 422)
        bad_version = {"package": "libz", "version": "1.1", "day": 0}
        self.assertEqual(self.post("/releases", bad_version, FEED, key="r1")[0], 422)
        unknown_field = {"package": "libz", "version": "1.1.0", "day": 0, "x": 1}
        self.assertEqual(self.post("/releases", unknown_field, FEED, key="r1")[0], 422)
        self.assertEqual(self.post("/releases", {**body, "version": "1.1.0"},
                                   FEED, key="r1")[0], 409)                 # valid, different
        self.assertEqual(self.post("/releases", body, FEED, key="r1"), first)
        # a refusal consumes its key: a valid but different body is then a reuse
        refused = self.post("/releases", {**body, "version": "1.0.0"}, FEED, key="taken")
        self.assertEqual(refused[0], 409)
        self.assertEqual(self.post("/releases", {**body, "version": "1.2.0"},
                                   FEED, key="taken")[0], 409)
        self.assertEqual(self.post("/releases", {**body, "version": "1.0.0"},
                                   FEED, key="taken"), refused)

    # R32: a present but empty `after` is provided and invalid, not absent
    def test_an_empty_after_is_refused(self):
        self.assertEqual(self.call("GET", "/exposures?after=", token=OPS)[0], 422)
        self.assertEqual(self.call("GET", "/exposures?after=d1", token=OPS)[0], 422)
        self.assertEqual(self.call("GET", "/exposures?after=d1/A1", token=OPS)[0], 200)
        self.assertEqual(self.call("GET", "/exposures?after=d1/A1/x", token=OPS)[0], 422)

    # R38, R39: a service that has never been reset can still hand its state over
    def test_export_before_a_reset_can_be_imported(self):
        with tempfile.TemporaryDirectory() as folder:
            fresh = Live(folder)
            try:
                document = fresh.call("GET", "/_test/export")[1]
                self.assertEqual(fresh.call("POST", "/_test/import", document)[0], 204)
                self.assertEqual(fresh.call("GET", "/_test/export")[1], document)
            finally:
                fresh.stop()

    # R34, R35
    def test_summary_weights_exploited_and_overdue(self):
        for version in ("1.0.0", "1.2.0"):
            self.post("/releases", {"package": "libz", "version": version, "day": 0}, FEED)
        self.post("/advisories", {"advisory_id": "A1", "package": "libz",
                                  "ranges": [{"introduced": None, "fixed": "1.2.0"}],
                                  "severity": 90, "likelihood": 100, "day": 0}, FEED)
        self.scan("d1", {"libz": "1.0.0"})
        self.assertEqual(self.call("GET", "/summary", token=OPS)[1],
                         {"day": 0, "open_exposures": 1, "overdue": 0, "exploited_open": 0,
                          "risk": 3 * 90})
        self.post("/advisories/A1/exploited", {"day": 0}, FEED)
        self.assertEqual(self.call("GET", "/summary", token=OPS)[1]["risk"], 3 * 90 * 10)
        self.scan("d1", {"libz": "1.0.0"}, day=8)     # fix_by 7 -> overdue
        summary = self.call("GET", "/summary", token=OPS)[1]
        self.assertEqual((summary["overdue"], summary["risk"]), (1, 3 * 90 * 10 * 5))

    # R38, R39
    def test_export_and_import_round_trip(self):
        self.libz()
        self.scan("d1", {"libz": "1.0.0"})
        self.post("/plans", {"day": 0, "slots": 1}, OPS)
        document = self.call("GET", "/_test/export")[1]
        self.assertEqual(self.call("POST", "/_test/import", {"format": "other"})[0], 422)
        before = self.call("GET", "/exposures", token=OPS)[1]
        self.assertEqual(self.call("POST", "/_test/import", document)[0], 204)
        self.assertEqual(self.call("GET", "/exposures", token=OPS)[1], before)
        self.assertEqual(self.call("GET", "/summary", token=OPS)[1]["day"], 0)
        self.assertEqual(self.post("/plans", {"day": 0, "slots": 1}, OPS)[0], 409)

    # R4, R12
    def test_state_survives_a_hard_restart(self):
        self.libz()
        self.scan("d1", {"libz": "1.0.0"})
        body = {"package": "libq", "version": "2.0.0", "day": 0}
        first = self.post("/releases", body, FEED, key="before-restart")
        self.assertEqual(first[0], 201)
        before = self.call("GET", "/exposures", token=OPS)[1]
        self.live.stop()
        self.live.start()
        self.assertEqual(self.call("GET", "/exposures", token=OPS)[1], before)
        self.assertEqual(self.post("/releases", body, FEED, key="before-restart"), first)
        self.assertEqual(self.call("GET", "/summary", token=OPS)[1]["open_exposures"], 1)

    # R3
    def test_fifty_concurrent_scans_stay_consistent(self):
        self.libz()
        with ThreadPoolExecutor(max_workers=50) as pool:
            statuses = list(pool.map(
                lambda index: self.post(f"/deployments/d{index % 3 + 1}/scans",
                                        {"day": 0, "packages": [
                                            {"package": "libz", "version": "1.0.0"}]},
                                        SCANNER)[0], range(50)))
        self.assertTrue(all(status == 200 for status in statuses), statuses)
        rows = self.call("GET", "/exposures", token=OPS)[1]["exposures"]
        self.assertEqual([row["deployment_id"] for row in rows], ["d1", "d2", "d3"])


if __name__ == "__main__":
    unittest.main()
