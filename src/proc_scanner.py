"""
Process scanner — detects hidden/suspicious processes by analysing /proc-like data.
Input is a dict of {pid: ProcessInfo} simulating /proc entries.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class ProcessInfo:
    pid:     int
    ppid:    int
    name:    str
    cmdline: str   = ""
    exe:     str   = ""
    uid:     int   = 1000

    def is_root(self) -> bool:
        return self.uid == 0


@dataclass
class ProcFinding:
    pid:     int
    finding: str
    detail:  str


# Paths/names that indicate rootkit behaviour
_SUSPICIOUS_NAMES = {"kinsing", "xmrig", "kthreadd0", "sshd2", "backdoor"}
_SUSPICIOUS_PATHS = {"/tmp/", "/dev/shm/", "/var/tmp/", "/."}


class ProcScanner:
    """
    Detect suspicious processes given a snapshot of running processes.

    Input:  dict[int, ProcessInfo]  — {pid → ProcessInfo}
    Output: list[ProcFinding]
    """

    def scan(self, processes: Dict[int, ProcessInfo]) -> List[ProcFinding]:
        findings: List[ProcFinding] = []
        pids = sorted(processes.keys())

        # 1. Hidden PIDs — gaps in the PID sequence suggest hidden processes
        findings.extend(self._check_pid_gaps(pids))

        # 2. Processes with no valid parent
        findings.extend(self._check_orphan_procs(processes))

        # 3. Suspicious names / paths
        for pid, proc in processes.items():
            findings.extend(self._check_suspicious(proc))

        return findings

    def _check_pid_gaps(self, pids: List[int]) -> List[ProcFinding]:
        """Large gaps between consecutive PIDs may indicate hidden processes."""
        findings = []
        for i in range(1, len(pids)):
            gap = pids[i] - pids[i - 1]
            if gap > 50:  # heuristic threshold
                findings.append(ProcFinding(
                    pid=pids[i - 1],
                    finding="HIDDEN_PID_GAP",
                    detail=f"Gap of {gap} between PIDs {pids[i-1]}..{pids[i]}",
                ))
        return findings

    def _check_orphan_procs(self, processes: Dict[int, ProcessInfo]) -> List[ProcFinding]:
        """Processes whose parent doesn't exist (except PID 1)."""
        pids = set(processes.keys())
        findings = []
        for pid, proc in processes.items():
            if pid == 1:
                continue
            if proc.ppid not in pids and proc.ppid != 0:
                findings.append(ProcFinding(
                    pid=pid,
                    finding="ORPHAN_PROCESS",
                    detail=f"Process {proc.name!r} (PID={pid}) has non-existent parent PPID={proc.ppid}",
                ))
        return findings

    def _check_suspicious(self, proc: ProcessInfo) -> List[ProcFinding]:
        findings = []
        if proc.name.lower() in _SUSPICIOUS_NAMES:
            findings.append(ProcFinding(
                pid=proc.pid,
                finding="SUSPICIOUS_NAME",
                detail=f"Process name {proc.name!r} matches known rootkit/miner name",
            ))
        for sus_path in _SUSPICIOUS_PATHS:
            if proc.exe.startswith(sus_path):
                findings.append(ProcFinding(
                    pid=proc.pid,
                    finding="SUSPICIOUS_PATH",
                    detail=f"Process running from suspicious path: {proc.exe!r}",
                ))
                break
        return findings
