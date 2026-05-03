"""Tests for kernel rootkit detector."""
from __future__ import annotations
import unittest

from src.proc_scanner import ProcScanner, ProcessInfo
from src.syscall_checker import SyscallTableChecker, BASELINE_SYSCALLS
from src.module_scanner import LKMScanner, Module
from src.detector import RootkitDetector


def _make_procs(*entries):
    """Create dict of {pid: ProcessInfo} from (pid, ppid, name) tuples."""
    return {pid: ProcessInfo(pid=pid, ppid=ppid, name=name)
            for pid, ppid, name in entries}


class TestProcScanner(unittest.TestCase):

    def test_clean_procs_no_findings(self):
        procs = _make_procs((1, 0, "init"), (2, 1, "kthreadd"), (3, 2, "bash"))
        findings = ProcScanner().scan(procs)
        types = [f.finding for f in findings]
        self.assertNotIn("HIDDEN_PID_GAP", types)
        self.assertNotIn("ORPHAN_PROCESS", types)

    def test_pid_gap_detected(self):
        procs = _make_procs((1, 0, "init"), (200, 1, "bash"))
        findings = ProcScanner().scan(procs)
        self.assertTrue(any(f.finding == "HIDDEN_PID_GAP" for f in findings))

    def test_orphan_process_detected(self):
        procs = _make_procs((1, 0, "init"), (500, 9999, "suspicious"))
        findings = ProcScanner().scan(procs)
        self.assertTrue(any(f.finding == "ORPHAN_PROCESS" for f in findings))

    def test_suspicious_name_kinsing(self):
        procs = {1: ProcessInfo(1, 0, "kinsing")}
        findings = ProcScanner().scan(procs)
        self.assertTrue(any(f.finding == "SUSPICIOUS_NAME" for f in findings))

    def test_suspicious_path_tmp(self):
        proc = ProcessInfo(pid=100, ppid=1, name="evil", exe="/tmp/evil_bin")
        findings = ProcScanner().scan({1: ProcessInfo(1, 0, "init"), 100: proc})
        self.assertTrue(any(f.finding == "SUSPICIOUS_PATH" for f in findings))

    def test_normal_name_no_finding(self):
        procs = _make_procs((1, 0, "init"), (2, 1, "sshd"))
        findings = ProcScanner().scan(procs)
        self.assertFalse(any(f.finding == "SUSPICIOUS_NAME" for f in findings))


class TestSyscallChecker(unittest.TestCase):

    def test_clean_table_is_clean(self):
        checker = SyscallTableChecker()
        # Use baseline as both expected and actual
        self.assertTrue(checker.is_clean(BASELINE_SYSCALLS, dict(BASELINE_SYSCALLS)))

    def test_hooked_entry_detected(self):
        checker = SyscallTableChecker()
        actual = dict(BASELINE_SYSCALLS)
        actual[0] = "rootkit_read"   # hook sys_read
        findings = checker.check(BASELINE_SYSCALLS, actual)
        self.assertTrue(any(f.syscall_num == 0 for f in findings))
        self.assertTrue(any("hooked" in f.detail.lower() for f in findings))

    def test_missing_entry_detected(self):
        checker = SyscallTableChecker()
        actual = {k: v for k, v in BASELINE_SYSCALLS.items() if k != 59}  # remove execve
        findings = checker.check(BASELINE_SYSCALLS, actual)
        self.assertTrue(any(f.syscall_num == 59 for f in findings))

    def test_extra_entry_detected(self):
        checker = SyscallTableChecker()
        actual = dict(BASELINE_SYSCALLS)
        actual[999] = "backdoor_syscall"
        findings = checker.check(BASELINE_SYSCALLS, actual)
        self.assertTrue(any(f.syscall_num == 999 for f in findings))

    def test_is_clean_returns_false_on_hook(self):
        checker = SyscallTableChecker()
        actual = dict(BASELINE_SYSCALLS)
        actual[1] = "evil_write"
        self.assertFalse(checker.is_clean(BASELINE_SYSCALLS, actual))


class TestLKMScanner(unittest.TestCase):

    def test_clean_modules_no_findings(self):
        good = {"ext4", "xfs", "nfs"}
        scanner = LKMScanner(known_good=good)
        modules = [Module("ext4"), Module("xfs")]
        findings = scanner.scan(modules)
        # Known-good modules should not trigger UNKNOWN_MODULE
        unknown = [f for f in findings if f.finding == "UNKNOWN_MODULE"]
        self.assertEqual(len(unknown), 0)

    def test_known_rootkit_detected(self):
        scanner = LKMScanner(known_good=set())
        findings = scanner.scan([Module("diamorphine")])
        self.assertTrue(any(f.finding == "KNOWN_ROOTKIT_MODULE" for f in findings))

    def test_suspicious_name_hide(self):
        scanner = LKMScanner(known_good=set())
        findings = scanner.scan([Module("hidepids_mod")])
        self.assertTrue(any(f.finding == "SUSPICIOUS_MODULE_NAME" for f in findings))

    def test_unknown_module_flagged(self):
        scanner = LKMScanner(known_good={"ext4"})
        findings = scanner.scan([Module("unknown_mod")])
        self.assertTrue(any(f.finding == "UNKNOWN_MODULE" for f in findings))

    def test_zero_refcount_flagged(self):
        scanner = LKMScanner(known_good=set())
        mod = Module("strange", refcnt=0, state="Live")
        findings = scanner.scan([mod])
        self.assertTrue(any(f.finding == "ZERO_REFCOUNT" for f in findings))


class TestRootkitDetector(unittest.TestCase):

    def test_clean_system_is_clean(self):
        detector = RootkitDetector(
            known_good_modules={"ext4", "nfs"},
            syscall_baseline=BASELINE_SYSCALLS,
        )
        procs = _make_procs((1, 0, "init"), (2, 1, "systemd"))
        report = detector.scan(
            processes=procs,
            syscall_table=dict(BASELINE_SYSCALLS),
            modules=[Module("ext4", refcnt=5), Module("nfs", refcnt=2)],
        )
        self.assertTrue(report.is_clean)

    def test_hooked_syscall_in_report(self):
        detector = RootkitDetector()
        hooked = dict(BASELINE_SYSCALLS)
        hooked[0] = "evil_read"
        report = detector.scan(syscall_table=hooked)
        self.assertGreater(len(report.hook_findings), 0)
        self.assertFalse(report.is_clean)

    def test_suspicious_proc_in_report(self):
        detector = RootkitDetector()
        procs = _make_procs((1, 0, "init"), (200, 9999, "kinsing"))
        report = detector.scan(processes=procs)
        self.assertGreater(len(report.proc_findings), 0)

    def test_report_summary_clean(self):
        detector = RootkitDetector()
        report = detector.scan()
        self.assertIn("No rootkit", report.summary())

    def test_report_summary_with_findings(self):
        detector = RootkitDetector()
        hooked = dict(BASELINE_SYSCALLS)
        hooked[0] = "evil"
        report = detector.scan(syscall_table=hooked)
        self.assertIn("ROOTKIT", report.summary())

    def test_total_count(self):
        detector = RootkitDetector()
        hooked = dict(BASELINE_SYSCALLS)
        hooked[0] = "evil"
        report = detector.scan(syscall_table=hooked)
        self.assertEqual(report.total, len(report.hook_findings))


if __name__ == "__main__":
    unittest.main()
