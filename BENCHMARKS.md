# Benchmarks

Real, reproducible measurements captured on `driftkit` itself using Python 3.12 on Windows.

## Self-Scan (`python driftkit.py . --no-fail --sarif`)

| Metric | Value |
| :--- | :--- |
| Wall-clock runtime (all 5 scanners + SARIF) | `1.602s` |
| Python source bytes scanned (`.py` files, excluding `__pycache__`) | `147,085 bytes` |
| Total `_audit/*.json` output bytes | `4,026 bytes` |
| Size ratio (source vs. JSON summary) | `36.5x` |
| Findings / false positives | `0 / 0` (`gate=PASS`) |

### Per-File Output Breakdown

| File | Size |
| :--- | :--- |
| `core-index.json` | `1,272 bytes` |
| `sync-index.json` | `1,167 bytes` |
| `guard-index.json` | `737 bytes` |
| `ux-index.json` | `474 bytes` |
| `sec-index.json` | `376 bytes` |
| `guard-index.sarif` | `336 bytes` |

> **Honesty note:** This self-scan runs on a clean, Python-only repo with zero UI files and zero API routes. On a larger full-stack repo with real findings, `_audit/*.json` will be larger and the compression ratio will be lower. Token savings only occur when an AI agent reads the `_audit/` summary instead of re-reading full source files.

## Reproduce Locally

```bash
python driftkit.py . --no-fail --sarif --out-dir _audit
```
