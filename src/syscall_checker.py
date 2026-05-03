"""
Syscall table integrity checker — detects hooked/modified syscall entries.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Dict, List


@dataclass
class HookFinding:
    syscall_num: int
    expected:    str
    actual:      str
    detail:      str


class SyscallTableChecker:
    """
    Compare expected vs actual syscall table to find hooks.

    expected: dict[syscall_number, handler_name]
    actual:   dict[syscall_number, handler_name]
    """

    def check(
        self,
        expected: Dict[int, str],
        actual:   Dict[int, str],
    ) -> List[HookFinding]:
        findings: List[HookFinding] = []

        for num, expected_handler in expected.items():
            actual_handler = actual.get(num)
            if actual_handler is None:
                findings.append(HookFinding(
                    syscall_num=num,
                    expected=expected_handler,
                    actual="(missing)",
                    detail=f"Syscall {num} ({expected_handler}) is missing from table",
                ))
            elif actual_handler != expected_handler:
                findings.append(HookFinding(
                    syscall_num=num,
                    expected=expected_handler,
                    actual=actual_handler,
                    detail=f"Syscall {num} hooked: expected={expected_handler!r} got={actual_handler!r}",
                ))

        # Extra entries not in expected table — possible injected syscalls
        for num in actual:
            if num not in expected:
                findings.append(HookFinding(
                    syscall_num=num,
                    expected="(not in baseline)",
                    actual=actual[num],
                    detail=f"Extra syscall {num} ({actual[num]!r}) not present in baseline",
                ))

        return findings

    def is_clean(self, expected: Dict[int, str], actual: Dict[int, str]) -> bool:
        return len(self.check(expected, actual)) == 0


# Default Linux x86-64 syscall baseline (partial)
BASELINE_SYSCALLS: Dict[int, str] = {
    0:  "sys_read",
    1:  "sys_write",
    2:  "sys_open",
    3:  "sys_close",
    4:  "sys_stat",
    5:  "sys_fstat",
    9:  "sys_mmap",
    10: "sys_mprotect",
    11: "sys_munmap",
    12: "sys_brk",
    39: "sys_getpid",
    57: "sys_fork",
    59: "sys_execve",
    60: "sys_exit",
    62: "sys_kill",
}
