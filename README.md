# Kernel Rootkit Detector

![Python](https://img.shields.io/badge/python-3.11-blue?logo=python)
![Tests](https://img.shields.io/badge/tests-22%20passed-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)

Pure-Python rootkit detection engine — cross-references process table anomalies, syscall table hooks, and suspicious LKM modules to identify rootkit indicators of compromise.

## Modules

| Module | Description |
|--------|-------------|
| `proc_scanner.py` | Detects hidden PIDs (gaps), orphan processes, suspicious names/paths |
| `syscall_checker.py` | Compares syscall table against baseline — finds hooks and injected syscalls |
| `module_scanner.py` | Identifies rootkit/miner LKMs by name patterns and zero-refcount heuristics |
| `detector.py` | RootkitDetector combining all three scanners into a single report |

## Usage

```python
from src import RootkitDetector, ProcessInfo, Module, BASELINE_SYSCALLS

detector = RootkitDetector(known_good_modules={"ext4", "nfs"})

report = detector.scan(
    processes={1: ProcessInfo(1, 0, "init"), 2: ProcessInfo(2, 1, "sshd")},
    syscall_table={**BASELINE_SYSCALLS, 0: "evil_read"},   # hooked!
    modules=[Module("diamorphine")],                        # known rootkit
)
print(report.summary())
# ROOTKIT INDICATORS: 2 syscall hooks, 1 suspicious modules
```

## Running Tests

```bash
python -m pytest tests/ -q
```

## License

MIT
