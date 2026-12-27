import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

from taintforge_env import fork_observation as obs


PROJECT = Path(__file__).resolve().parents[1]
REQUEST = b"PING\n"
RESPONSE = b"PONG\n"


def make_case(data=REQUEST):
    return {"stdin_base64": base64.b64encode(data).decode(),
            "expected_stdout_base64": base64.b64encode(RESPONSE).decode()}


def load(path):
    return json.loads(path.read_text())


def native_stderr(data):
    encoded = "".join(f"\\x{byte:02x}" for byte in data)
    return f'write(2<pipe:[4072]>, "{encoded}", {len(data)}) = {len(data)}\n'.encode()


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.run = Path(temp.name)
        self.logs = self.run / "logs"
        self.cfg = self.run / "config"
        (self.cfg / "analyzer_runtime").mkdir(parents=True)
        (self.logs / "phase1/child").mkdir(parents=True)
        self.case = make_case()
        obs.prepare_stdio(self.run, self.case)
        self.binding = dict(session_id="session", attempt_id="attempt", analysis_instance_id="analysis",
                            attempt_contract_sha256="b" * 64, bundle_sha256="a" * 64)
        self.context = SimpleNamespace(run_dir=self.run, session=SimpleNamespace(session_id="session"),
            attempt_contract=SimpleNamespace(attempt_id="attempt", contract_sha256="b" * 64),
            execution_plan=SimpleNamespace(analyzer_bundle_sha256="a" * 64, target=SimpleNamespace(sha256="e" * 64)))
        (self.cfg / "phase1_binding.json").write_text(json.dumps(self.binding))
        (self.cfg / "analyzer_runtime/bundle.json").write_text(json.dumps({"build_id": "f" * 64, "bundle_sha256": "a" * 64}))
        (self.logs / "fork/namespace").write_text("pid:[23456]\n")
        self.stdout = self.logs / "runtime_stdout.log"
        self.stdout.write_bytes(RESPONSE)
        (self.logs / "qemu_strace.log").write_bytes(b"12 read(0,0x14100,5) = 5\n12 write(1,0x14000,5) = 5\n")
        self.fork = dict(parent_pid=11, child_pid=12, syscall_nr=2, clone_flags=0, fork_trace_seq=8)
        self.events("parent")
        self.events("child")
        self.parent = self.logs / "fork/native.11"
        self.child = self.logs / "fork/native.12"
        self.parent.write_text("+++ exited with 0 +++\n")
        calls = []
        for op, fd, path, data in (("read", 0, self.cfg / "fork.stdin", REQUEST), ("write", 1, self.stdout, RESPONSE)):
            encoded = "".join(f"\\x{n:02x}" for n in data)
            calls.append(f'{op}({fd}<{path}>, "{encoded}", 5) = 5\n')
        self.read_call, self.write_call = [line.encode() for line in calls]
        self.guest_read = b"12 read(0,0x14100,5) = 5\n"
        self.guest_write = b"12 write(1,0x14000,5) = 5\n"
        self.terminal = b"+++ exited with 0 +++\n"
        self.child.write_bytes(self.read_call + self.write_call
                               + native_stderr(self.guest_read + self.guest_write) + self.terminal)

    def events(self, role, *, child_finished=True, identity=None):
        child = role == "child"
        instance = "analysis-child" if child else "analysis"
        file = self.logs / ("phase1/child/events.jsonl" if child else "phase1/events.jsonl")
        event_list = [("analysis_started", {"profile": "linux-i386-one-fork-v1", "build_id": "f" * 64}),
                      ("process_fork_child" if child else "process_fork", self.fork)]
        if not child or child_finished:
            event_list += [("process_exit_requested", {"pid": 12 if child else 11, "status": 0}),
                           ("analysis_finished", {})]
        with file.open("w") as stream:
            for i, (name, data) in enumerate(event_list, 1):
                event = dict(self.binding, schema_version=1, session_id=identity or "session",
                             analysis_instance_id=instance, trace_seq=8 if i == 2 else 8 + i,
                             event_seq=i, event_id=f"{instance}:{i}", event_type=name, data=data)
                print(json.dumps(event), file=stream)

    def verify(self, code=0):
        return obs.collect(self.context, self.case, code)

    def test_child_response_binds_input_executable_and_attempt(self):
        report = self.verify()
        self.assertEqual(report["status"], "complete", report)
        self.assertTrue(report["goal_reached"])
        self.assertEqual((report["input_reader"], report["response_writer"]), ("child", "child"))
        self.assertEqual(report["processes"]["child"]["parent_pid"], report["processes"]["parent"]["pid"])
        self.assertEqual(report["input_sha256"], hashlib.sha256(REQUEST).hexdigest())
        self.assertEqual(report["attempt_contract_sha256"], self.binding["attempt_contract_sha256"])

    def test_parent_success_and_shared_output_do_not_replace_child_terminal(self):
        self.child.write_bytes(self.child.read_bytes().split(b"+++")[0])
        report = self.verify()
        self.assertEqual(report["status"], "incomplete", report)
        self.assertIs(report["processes"]["parent"]["terminal_observed"], True)
        self.assertIs(report["processes"]["child"]["terminal_observed"], False)
        self.assertIs(report["goal_reached"], False)

    def test_missing_parent_terminal_preserves_independent_child_evidence(self):
        self.parent.write_bytes(b"")
        result = self.verify()
        self.assertEqual(result["status"], "incomplete", result)
        self.assertFalse(result["processes"]["parent"]["terminal_observed"])
        self.assertEqual(result["processes"]["child"]["exit_code"], 0)
        self.assertEqual(result["response_writer"], "child")
        self.assertFalse(result["goal_reached"])

    def test_exit_number_needs_guest_corroboration(self):
        self.child.write_bytes(self.child.read_bytes().replace(b"exited with 0", b"exited with 7"))
        self.assertEqual(self.verify()["status"], "incomplete")

    def test_parent_writes_the_same_bytes(self):
        # The two QEMU processes can interleave fragments on their shared stderr pipe.
        (self.logs / "qemu_strace.log").write_bytes(b"11 write(112 read(0,0x14100,5) = 5\n,0x14000,5) = 5\n")
        parent_write = self.guest_write.replace(b"12 write", b"11 write")
        self.child.write_bytes(self.read_call + native_stderr(self.guest_read) + self.terminal)
        self.parent.write_bytes(native_stderr(parent_write[:8]) + self.write_call
                                + native_stderr(parent_write[8:]) + self.terminal)
        result = self.verify()
        self.assertEqual((result["status"], result["response_writer"]), ("complete", "parent"))
        self.assertFalse(result["goal_reached"])

    def test_foreign_and_redirected_observations(self):
        self.events("child", identity="stale")
        self.assertEqual(self.verify()["status"], "incomplete")
        self.events("child")
        self.child.write_bytes(self.child.read_bytes().replace(b"/fork.stdin", b"/elsewhere!"))
        self.assertEqual(self.verify()["status"], "incomplete")

    def test_response_must_follow_consumption_of_the_input(self):
        self.child.write_bytes(self.write_call + self.read_call
                               + native_stderr(self.guest_write + self.guest_read) + self.terminal)
        r = self.verify()
        self.assertEqual((r["status"], r["response_writer"]), ("complete", "child"))
        self.assertFalse(r["goal_reached"])

    def test_foreign_bundle_or_conflicting_fork_cannot_satisfy_the_goal(self):
        self.fork["child_pid"] = 15
        self.events("child")
        self.assertEqual(self.verify()["status"], "incomplete")
        self.fork["child_pid"] = 12
        self.events("child")
        self.context.execution_plan.analyzer_bundle_sha256 = "c" * 64
        self.assertEqual(self.verify()["status"], "incomplete")

    def test_guest_calls_and_kernel_bytes_must_agree(self):
        self.child.write_bytes(self.read_call + self.write_call + native_stderr(self.guest_read) + self.terminal)
        self.assertEqual(self.verify()["status"], "incomplete")

    def test_tracer_deadline_cannot_prove_guest_signal(self):
        self.events("child", child_finished=False)
        self.child.write_text("+++ killed by SIGTERM +++\n")
        self.stdout.write_bytes(b"")
        (self.logs / "qemu_strace.log").write_bytes(b"")
        self.assertEqual(self.verify(124)["status"], "incomplete")

    def test_case_rejects_empty_oversize_malformed_and_linked_data(self):
        path = self.run / "case.json"
        for value in ("", "!", base64.b64encode(bytes(obs.LIMIT + 1)).decode()):
            path.write_text(json.dumps(dict(self.case, stdin_base64=value)))
            with self.assertRaises(ValueError):
                obs.read_case(path)
        path.write_text(json.dumps(self.case))
        self.assertEqual(obs.read_case(path), self.case)
        linked = self.run / "linked"
        linked.symlink_to(path)
        with self.assertRaises(OSError):
            obs.read_case(linked)
