"""
LKM (Loadable Kernel Module) scanner — detects suspicious modules.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import List, Set


@dataclass
class Module:
    name:   str
    size:   int   = 0
    refcnt: int   = 0
    state:  str   = "Live"   # Live | Loading | Unloading


@dataclass
class ModuleFinding:
    module_name: str
    finding:     str
    detail:      str


# Known rootkit module names (partial list)
_KNOWN_ROOTKITS: Set[str] = {
    "rootkit", "azazel", "jynx", "rexob", "phalanx",
    "suterusu", "diamorphine", "reptile", "kovid",
    "bdvl", "kinsing_lkm", "hiding", "hidepid",
}

_SUSPICIOUS_PATTERNS = ["hide", "back", "kit", "stealth", "hook", "inject"]


class LKMScanner:
    """
    Detect suspicious kernel modules by comparing against a known-good baseline.

    Parameters
    ----------
    known_good : set[str]   — module names that are expected/trusted
    """

    def __init__(self, known_good: Set[str] = None) -> None:
        self._known_good = known_good or set()

    def scan(self, loaded_modules: List[Module]) -> List[ModuleFinding]:
        findings: List[ModuleFinding] = []
        for mod in loaded_modules:
            findings.extend(self._check_module(mod))
        return findings

    def _check_module(self, mod: Module) -> List[ModuleFinding]:
        findings = []
        name_lower = mod.name.lower()

        # Known rootkit name exact match
        if name_lower in _KNOWN_ROOTKITS:
            findings.append(ModuleFinding(
                module_name=mod.name,
                finding="KNOWN_ROOTKIT_MODULE",
                detail=f"Module {mod.name!r} matches known rootkit name",
            ))

        # Suspicious pattern in name
        for pattern in _SUSPICIOUS_PATTERNS:
            if pattern in name_lower and mod.name not in self._known_good:
                findings.append(ModuleFinding(
                    module_name=mod.name,
                    finding="SUSPICIOUS_MODULE_NAME",
                    detail=f"Module {mod.name!r} contains suspicious pattern {pattern!r}",
                ))
                break  # one finding per pattern type

        # Module not in known-good list
        if self._known_good and mod.name not in self._known_good:
            findings.append(ModuleFinding(
                module_name=mod.name,
                finding="UNKNOWN_MODULE",
                detail=f"Module {mod.name!r} not in known-good baseline",
            ))

        # Zero refcount on a Live module (may be hidden)
        if mod.state == "Live" and mod.refcnt == 0 and mod.name not in self._known_good:
            findings.append(ModuleFinding(
                module_name=mod.name,
                finding="ZERO_REFCOUNT",
                detail=f"Module {mod.name!r} is Live with 0 references — possible hidden module",
            ))

        return findings
