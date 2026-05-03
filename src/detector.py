"""
RootkitDetector — combines proc scanner, syscall checker, and LKM scanner.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Any, Dict, List

from .proc_scanner import ProcScanner, ProcessInfo, ProcFinding
from .syscall_checker import SyscallTableChecker, HookFinding, BASELINE_SYSCALLS
from .module_scanner import LKMScanner, Module, ModuleFinding


@dataclass
class RootkitReport:
    proc_findings:   List[ProcFinding]   = field(default_factory=list)
    hook_findings:   List[HookFinding]   = field(default_factory=list)
    module_findings: List[ModuleFinding] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.proc_findings) + len(self.hook_findings) + len(self.module_findings)

    @property
    def is_clean(self) -> bool:
        return self.total == 0

    def summary(self) -> str:
        if self.is_clean:
            return "No rootkit indicators found."
        parts = []
        if self.proc_findings:
            parts.append(f"{len(self.proc_findings)} process anomalies")
        if self.hook_findings:
            parts.append(f"{len(self.hook_findings)} syscall hooks")
        if self.module_findings:
            parts.append(f"{len(self.module_findings)} suspicious modules")
        return "ROOTKIT INDICATORS: " + ", ".join(parts)


class RootkitDetector:
    """
    Combined rootkit detection engine.

    Usage::

        detector = RootkitDetector()
        report = detector.scan(
            processes=proc_dict,
            syscall_table=actual_syscalls,
            modules=loaded_modules,
        )
        print(report.summary())
    """

    def __init__(self, known_good_modules=None, syscall_baseline=None) -> None:
        self._proc_scanner = ProcScanner()
        self._syscall_checker = SyscallTableChecker()
        self._lkm_scanner = LKMScanner(known_good=known_good_modules or set())
        self._syscall_baseline = syscall_baseline or BASELINE_SYSCALLS

    def scan(
        self,
        processes:     Dict[int, ProcessInfo] = None,
        syscall_table: Dict[int, str]         = None,
        modules:       List[Module]           = None,
    ) -> RootkitReport:
        report = RootkitReport()

        if processes is not None:
            report.proc_findings = self._proc_scanner.scan(processes)

        if syscall_table is not None:
            report.hook_findings = self._syscall_checker.check(
                self._syscall_baseline, syscall_table
            )

        if modules is not None:
            report.module_findings = self._lkm_scanner.scan(modules)

        return report
