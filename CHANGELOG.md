# Changelog

All notable changes to `driftkit` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-25

### Added
- **PR diff mode (`--base <ref>`)**: Added to `drift-guard` (and forwarded from `driftkit.py`) so CI pull requests scan only files changed between `<ref>...HEAD`.
- **Baseline & SARIF 2.1.0 parity**: Added `--baseline`, `--save-baseline`, `--format json|sarif`, and `--sarif-out` to both `drift-sec` and `drift-ux` (matching `drift-guard`).
- **One-command onboarding (`python driftkit.py init`)**: Creates `.driftkit.json`, adds `_audit/` to `.gitignore`, and optionally installs `.git/hooks/pre-commit` with `--install-hook`.
- **Reusable GitHub Action (`action.yml`)**: Composite action allowing external repos to run `uses: rajamsaddqiue/driftkit@v0.3.0` with JSON/SARIF output.
- **gRPC & tRPC starters in `drift-sync`**: Added `.proto` `service`/`rpc` inventory (`grpc_inventory`) and tRPC procedure definition vs. client call diffing (`trpc_diff`).
- **Expanded test suite**: Grew from 13 to 18 tests covering PR `--base` diffing, `drift-sec`/`drift-ux` baseline & SARIF, `driftkit init`, and gRPC/tRPC starters.

## [0.2.0] - 2026-12-25

### Added
- **Baseline mode in `drift-guard`**: `--save-baseline <path>` and `--baseline <path>` using line-number-independent finding fingerprints so legacy repos can adopt `driftkit` and block only on new regressions.
- **SARIF 2.1.0 output**: `--format sarif` and `--sarif-out <path>` in `preflight_guard.py` for GitHub Code Scanning / PR annotations.
- **Repo config (`.driftkit.json`)**: Auto-loaded (or via `--config <path>`) for `exclude`, `fail_on`, and default `baseline`.
- **GraphQL & native mobile support in `drift-sync`**: Static `type Query` / `type Mutation` schema vs. client operation diffing (`*.graphql`/`*.gql`), plus Kotlin Retrofit (`@GET`/`@POST`/...) and Swift `URL(string: ".../api/...")` detection.
- **Unified runner & packaging**: Added zero-dependency `driftkit.py` runner and `pyproject.toml` (`driftkit` CLI entrypoint).
- **Expanded test suite**: Grew from 7 to 13 tests covering baseline regression blocking, SARIF 2.1.0 schema, `.driftkit.json` config, GraphQL/Kotlin sync, `install.py` full lifecycle (`--check`, stale detection, `--force`, `--uninstall`), and unified runner.
- **Measured benchmark**: Added `BENCHMARKS.md` with reproducible self-scan timing and source-to-JSON size metrics.

## [0.1.0] - 2026-12-25

Initial public release of `driftkit`, a zero-dependency (Python 3.9+ stdlib) set of five AI agent skills paired with static triage scanners that write compact JSON indexes under `_audit/`.

### Added
- Five agent skills: `drift-guard`, `drift-core`, `drift-sync`, `drift-sec`, and `drift-ux`.
- Standalone Python scanners writing versioned JSON summaries:
  - `preflight_guard.py` (stdlib Python AST checks + regex triage + opt-in `--run-analyzers` orchestrator).
  - `discover_core.py` (module, route, stub, empty-catch, and schema/payload discovery).
  - `diff_backend_flutter.py` (REST backend ↔ Flutter and web/RN client parity, plus OpenAPI/Swagger JSON diffing).
  - `scan_security.py` (static security triage with secret/DSN/private-key redaction).
  - `scan_ui.py` (UI hardcodes, placeholders, silent catches, and state-coverage triage).
- Shared contracts (`shared/ai-engineering-laws.md`, `shared/evidence-contract.md`) and optional `shared/hooks/pre-commit.sh`.
- `install.py` with `--target`, `--skill`, `--force`, `--check`, and `--uninstall`.
- Unit test suite (`tests/test_scripts.py`) covering all five scanners.
- GitHub Actions CI workflow (`.github/workflows/ci.yml`) testing Linux & Windows on Python 3.9 and 3.12.
- Sample scanner output in `examples/sample-guard-index.json`.

### Known Limits
- Scanners perform static triage and lead generation — they do not replace dedicated SAST/secret tools (`semgrep`, `gitleaks`), compilers/linters (`ruff`, `mypy`, `tsc`, `eslint`, `phpstan`, `flutter analyze`), or runtime integration tests for authz/IDOR/concurrency.
- `drift-sync` auto-detects REST backend ↔ Flutter and React/Next/Vue/Svelte/Angular/RN clients; GraphQL, tRPC, and native Swift/Kotlin clients are not auto-detected yet.
