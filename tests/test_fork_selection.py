"""Automatic child-file selection. Unit tests with synthetic guest records."""
import base64
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from taintforge_env import fork_observation, fork_selection
from taintforge_env.observations import ObservationBundle
from taintforge_env.repair_files import CATALOG, SuppliedFile
from taintforge_env.repair_planner import RepairPlanner
from taintforge_env.requirement_extractor import RequirementExtractor
from tests import test_fork_file_observation as trace
from tests import test_fork_observation as stdio

DEVICE = "/etc/device.conf"
PARENT = "/etc/parent.conf"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def missing(path, pid):
    native = b'openat(AT_FDCWD, "' + trace.escaped(path.encode()) + b'", O_RDONLY) = -1 ENOENT (No such file or directory)\n'
    guest = f'{pid} openat(AT_FDCWD,"{path}",O_RDONLY) = -1 errno=2 (No such file or directory)\n'.encode()
    return native, guest


class SelectionTests(unittest.TestCase):
    def setUp(self):
        fixture = trace.FileEvidenceTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.t, self.f = fixture, fixture.f
        self.f.context.iteration = SimpleNamespace(index=0)
        self.binding = dict(self.f.binding, iteration_index=0)
        self.case = self.f.case
        del self.case["required_file"]
        self.case["file_candidates"] = {PARENT: sha(b"gray"), DEVICE: sha(b"blue")}
        self.f.stdout.write_bytes(b"")
        self.exit_code(10)

    def exit_code(self, code):
        path = self.f.logs / "phase1/child/events.jsonl"
        events = [json.loads(row) for row in path.read_bytes().splitlines()]
        for event in events:
            if event["event_type"] == "process_exit_requested":
                event["data"]["status"] = code
        path.write_text("".join(json.dumps(row) + "\n" for row in events))

    def observe(self, paths=(DEVICE,), *, parent=PARENT, before=False, terminal=True, guest_only=b""):
        f = self.f
        a, b = missing(parent, 11) if parent else (b"", b"")
        f.parent.write_bytes(a + stdio.native_stderr(b) + f.terminal)
        native = guest = b""
        for path in paths:
            a, b = missing(path, 12)
            native += a
            guest += b
        if before:
            native, guest = native + f.read_call, guest + f.guest_read
        else:
            native, guest = f.read_call + native, f.guest_read + guest
        f.child.write_bytes(native + stdio.native_stderr(guest + guest_only)
                            + (b"+++ exited with 10 +++\n" if terminal else b""))
        return f.verify()

    def authorize(self, family):
        return fork_selection.authorized_file(family, self.case, self.binding)

    def test_selects_by_role_independent_of_path_and_order(self):
        for parent, child in ((PARENT, DEVICE), (DEVICE, PARENT)):
            for reverse in (True, False):
                self.case["file_candidates"] = dict(sorted(self.case["file_candidates"].items(), reverse=reverse))
                family = self.observe([child], parent=parent)
                self.assertEqual(family["status"], "complete", family)
                self.assertEqual(self.authorize(family), {"path": child, "sha256": self.case["file_candidates"][child]})
                self.assertEqual([(o["pid"], o["path"]) for o in family["file_dependencies"]], [(11, parent), (12, child)])
                self.assertFalse(family["goal_reached"])

    def test_no_candidate_for_parent_only_early_shared_or_ambiguous_open(self):
        for kwargs, status in ((dict(paths=[]), "no_eligible_child_open"),
                               (dict(before=True), "no_eligible_child_open"),
                               (dict(parent=DEVICE), "shared_path"),
                               (dict(paths=[DEVICE, PARENT], parent=None), "ambiguous_child_files"),
                               (dict(guest_only=missing("/etc/other", 12)[1]), "outside_catalog")):
            with self.subTest(kwargs=kwargs):
                family = self.observe(**kwargs)
                self.assertEqual(family["file_selection"], status, family)
                self.assertIsNone(self.authorize(family))

    def test_unconfirmed_terminal_different_pid_or_missing_observer(self):
        result = self.observe(terminal=False)
        self.assertEqual(result["status"], "incomplete")
        self.assertIsNone(self.authorize(result))
        for native, guest in ((self.t.native_missing, b""), (b"", self.t.guest_missing),
                              (self.t.native_missing, self.t.guest_missing.replace(b"12 open", b"11 open")),
                              (self.t.native_missing, self.t.guest_missing.replace(b"errno=2", b"errno=13")),
                              (self.t.native_missing, self.t.guest_missing.replace(b"RDONLY", b"WRONLY"))):
            self.f.child.write_bytes(self.f.read_call + native + stdio.native_stderr(self.f.guest_read + guest)
                                     + b"+++ exited with 10 +++\n")
            result = self.f.verify()
            self.assertEqual(result["status"], "incomplete", result)
            self.assertIsNone(self.authorize(result))

    def test_revalidates_serialized_choice(self):
        family = json.loads(json.dumps(self.observe()))
        self.assertIsNotNone(self.authorize(family))
        for field, value in (("input_sha256", "0" * 64), ("attempt_id", "older"),
                             ("session_id", "foreign"), ("status", "incomplete"), ("input_reader", "parent"),
                             ("file_dependencies", []), ("applied_file", self.t.spec)):
            self.assertIsNone(self.authorize(dict(family, **{field: value})), field)
        for key, value in (("role", "parent"), ("pid", 11), ("after_input", False),
                           ("expected_sha256", "a" * 64), ("path", PARENT)):
            bad = dict(family["file_observation"], **{key: value})
            self.assertIsNone(self.authorize(dict(family, file_observation=bad,
                                                   file_dependencies=[family["file_dependencies"][0], bad])))
        self.assertIsNone(fork_selection.authorized_file(family, self.case, dict(self.binding, iteration_index=1)))

    def test_merged_trace_alone_cannot_authorize_in_a_fork_case(self):
        event = dict(event="syscall", execution_context="guest", pid=11, syscall="open",
                     args=f'"{PARENT}", O_RDONLY', path=PARENT, errno="ENOENT")
        for case in (stdio.make_case(), self.case):
            bundle = ObservationBundle(run_dir=self.f.run, runtime_config={"fork_case": case},
                                       syscall_events=(event,))
            requirements = RequirementExtractor().extract(bundle)
            planner = RepairPlanner(supplied_files={PARENT: SuppliedFile(b"gray")})
            plan = planner.plan(requirements, source_requirements="runtime_requirements.json", source_sha256="b" * 64)
            self.assertEqual(len(plan.decisions), 1)
            self.assertFalse(plan.decisions[0].automatic_allowed)

    def test_child_failure_and_clean_parent_exit_required(self):
        family = self.observe()
        for role, changes in (("parent", {"returncode": 1, "exit_code": 1}),
                              ("child", {"returncode": 0, "exit_code": 0}),
                              ("child", {"returncode": -11, "exit_code": None, "signal": 11}),
                              ("child", {"terminal_observed": False})):
            processes = dict(family["processes"])
            processes[role] = dict(processes[role], **changes)
            self.assertIsNone(self.authorize(dict(family, processes=processes)))

    def test_reversed_observer_order_and_foreign_descriptor(self):
        a, b = missing(DEVICE, 12)
        c, d = missing(PARENT, 12)
        self.exit_code(0)
        self.f.stdout.write_bytes(stdio.RESPONSE)
        for raw, guest in ((a + c, d + b),
                           (self.t.native.replace(b"read(5<", b"read(6<"), self.t.guest),
                           (self.t.native.replace(self.t.host, b"/etc/parent.conf"), self.t.guest)):
            self.assertEqual(self.t.observe(raw, guest)["status"], "incomplete")

    def test_digest_eof_and_selection_required_on_retry(self):
        self.exit_code(0)
        self.f.stdout.write_bytes(stdio.RESPONSE)
        for spec, raw, guest, success in (
            (self.t.spec, self.t.native, self.t.guest, True),
            (dict(path=PARENT, sha256=sha(b"gray")), self.t.native, self.t.guest, False),
            (self.t.spec, self.t.native.replace(trace.escaped(b"bl"), trace.escaped(b"xx")), self.t.guest, False),
            (self.t.spec, self.t.native.replace(self.t.read(b"", 1), b""),
             self.t.guest.replace(b"12 read(5,0xa4,1) = 0\n", b""), False)):
            with patch.object(fork_selection, "applied_file", return_value=spec):
                family = self.t.observe(raw, guest)
            self.assertEqual(family["goal_reached"], success, family)
            self.assertEqual(family["repair_verified"], success)
            self.assertIsNone(self.authorize(family))

    def test_catalog_bounds_and_no_candidates_from_external_case(self):
        for candidates in ({}, {"/proc/1/status": b"x"}, {"/etc/../private": b"x"},
                           {DEVICE: b"x" * 4097}, {f"/etc/{i}": b"x" for i in range(17)}):
            with self.assertRaises(ValueError):
                fork_selection.catalog_hashes({path: SuppliedFile(data) for path, data in candidates.items()})
        path = self.f.run / "case.json"
        path.write_text(json.dumps(self.case))
        with self.assertRaises(ValueError):
            fork_observation.read_case(path)
