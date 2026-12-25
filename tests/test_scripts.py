"""Unit tests for driftkit deterministic scanner scripts."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = {
    "guard": ROOT / "skills" / "drift-guard" / "scripts" / "preflight_guard.py",
    "core": ROOT / "skills" / "drift-core" / "scripts" / "discover_core.py",
    "sync": ROOT / "skills" / "drift-sync" / "scripts" / "diff_backend_flutter.py",
    "sec": ROOT / "skills" / "drift-sec" / "scripts" / "scan_security.py",
    "ux": ROOT / "skills" / "drift-ux" / "scripts" / "scan_ui.py",
}


def run_script(script: Path, repo: Path, out_name: str, expected_rc: tuple[int, ...] = (0,), extra_args: list[str] | None = None) -> tuple[dict, int]:
    out_file = repo / "_audit" / out_name
    cmd = [sys.executable, str(script), str(repo), "--out", str(out_file)]
    if extra_args:
        cmd.extend(extra_args)
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode in expected_rc, f"rc={proc.returncode} stdout={proc.stdout} stderr={proc.stderr}"
    assert out_file.exists(), proc.stdout + proc.stderr
    return json.loads(out_file.read_text(encoding="utf-8")), proc.returncode


class DriftkitScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name)

        # Synthetic backend
        be = self.repo / "backend"
        (be / "routes").mkdir(parents=True)
        (be / "app" / "Models").mkdir(parents=True)
        (be / "app" / "Http" / "Controllers").mkdir(parents=True)
        (self.repo / "addons" / "billing").mkdir(parents=True)
        (self.repo / "README.md").write_text("# Demo Repo\n", encoding="utf-8")
        (be / "composer.json").write_text('{"name": "demo/api"}', encoding="utf-8")
        (be / "routes" / "api.php").write_text(
            "<?php\n"
            "Route::prefix('api')->group(function () {\n"
            "    Route::get('/orders', [OrderController::class, 'index']);\n"
            "    Route::get('/orders', [OrderController::class, 'index']);\n"
            "    Route::post('/orders/{id}/cancel', [OrderController::class, 'cancel']);\n"
            "    Route::get('/admin/stats', [StatsController::class, 'index'])->middleware('role:admin');\n"
            "});\n"
            "Route::get('/health', [HealthController::class, 'index']);\n",
            encoding="utf-8",
        )
        (be / "app" / "Models" / "Order.php").write_text(
            "<?php\nclass Order extends Model {\n"
            "    public function weird() { return Order::withoutGlobalScopes()->first(); }\n"
            "}\n",
            encoding="utf-8",
        )
        # Synthetic fake secret strings constructed via concatenation so this test file stays clean in secret scans.
        self.fake_sk = "sk-" + "1234567890abcdefghijklmnop"
        self.fake_dsn = "postgres://" + "admin:supersecret@db.internal:5432/app"
        self.fake_whsec = "whsec_" + "1234567890abcdefghij"
        self.fake_stripe = "sk_live_" + "1234567890abcdefghij"
        self.fake_fallback = "my_prod_" + "fallback_secret_99"
        self.fake_generic = "my_super_" + "secret_prod_password_123"
        (be / "app" / "Http" / "Controllers" / "OrderController.php").write_text(
            "<?php\n"
            "function cancel($request) {\n"
            "    event(new OrderCancelledEvent($id));\n"
            f"    $apiKey = '{self.fake_sk}'; // driftkit:ignore\n"
            f"    $dsn = '{self.fake_dsn}';\n"
            "    Order::create($request->all());\n"
            "    try { doWork(); } catch (Exception $e) {\n"
            "        // ignore\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        # Commented secret, generic secret, fallback secret, multiline shell=True, and safe subprocess call
        (be / "helper.py").write_text(
            "import json, subprocess\n"
            f"# old key: {self.fake_whsec}\n"
            f"TOKEN = '{self.fake_generic}'\n"
            f"JWT_KEY = env('JWT_KEY') or '{self.fake_fallback}'\n"
            "def run():\n"
            "    subprocess.run(['git', 'status'], check=True)\n"
            "    json.dump({'ok': True}, open('x', 'w'))\n"
            "    try:\n"
            "        do_something()\n"
            "    except Exception:\n"
            "        pass\n",
            encoding="utf-8",
        )
        (be / "cmd_risk.py").write_text(
            "import subprocess\n"
            "def bad(user_cmd):\n"
            "    subprocess.run(\n"
            "        user_cmd,\n"
            "        shell=True,\n"
            "    )\n",
            encoding="utf-8",
        )
        (be / "config.js").write_text(
            f"const key = process.env.JWT_KEY || '{self.fake_fallback}';\n",
            encoding="utf-8",
        )
        (be / ".env").write_text(f"STRIPE_KEY={self.fake_stripe}\n", encoding="utf-8")

        # Synthetic Flutter app
        fl = self.repo / "mobile"
        (fl / "lib" / "screens").mkdir(parents=True)
        (fl / "lib" / "services").mkdir(parents=True)
        (fl / "pubspec.yaml").write_text("name: demo_app\ndependencies:\n  flutter:\n    sdk: flutter\n", encoding="utf-8")
        (fl / "lib" / "services" / "api.dart").write_text(
            "class ApiService {\n"
            "  final base = 'http://insecure.example.org/api';\n"
            "  Future<void> load(dynamic dio, String id) async {\n"
            "    await dio.get('/api/orders');\n"
            "    await dio.delete('/api/orders/$id/cancel');\n"
            "    await dio.get('/api/ghost-endpoint');\n"
            "  }\n"
            "  factory Order.fromJson(Map json) => Order(id: json['order_id']);\n"
            "  // mock data fallback\n"
            "}\n",
            encoding="utf-8",
        )
        (fl / "lib" / "screens" / "orders_screen.dart").write_text(
            "class OrdersScreen {\n"
            "  final c = Color(0xFF123456);\n"
            "  final price = r'\\$99';\n"
            "  final note = 'TODO: wire empty view';\n"
            "  void bad() { try { x(); } catch (e) {\n"
            "  } }\n"
            "}\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_discover_core(self) -> None:
        data, _ = run_script(SCRIPTS["core"], self.repo, "core-index.json")
        self.assertGreaterEqual(data["summary"]["modules_or_addons"], 1)
        self.assertGreaterEqual(data["summary"]["duplicate_route_signatures"], 1)
        self.assertGreaterEqual(data["summary"]["models_or_tables"], 1)
        self.assertGreaterEqual(data["summary"]["orphan_event_candidates"], 1)
        self.assertGreaterEqual(data["summary"]["empty_catch_blocks"], 1)
        self.assertIn("skipped_oversized_files", data["summary"])

    def test_preflight_guard_blocks_and_redacts(self) -> None:
        data, rc = run_script(SCRIPTS["guard"], self.repo, "guard-index.json", expected_rc=(2,))
        self.assertEqual(rc, 2)
        raw_json = json.dumps(data)
        self.assertEqual(data["summary"]["gate"], "BLOCKED")
        # Ensure driftkit:ignore did NOT suppress fake_sk, and generic secret is redacted too.
        self.assertNotIn(self.fake_sk, raw_json)
        self.assertNotIn("supersecret", raw_json)
        self.assertNotIn(self.fake_whsec, raw_json)
        self.assertNotIn(self.fake_stripe, raw_json)
        self.assertNotIn(self.fake_generic, raw_json)
        self.assertIn("<REDACTED>", raw_json)
        rules = data["summary"]["by_rule"]
        self.assertIn("GUARD-SECRET", rules)
        self.assertGreaterEqual(rules.get("GUARD-SILENT-CATCH", 0), 2)
        self.assertIn("GUARD-MASS-ASSIGN", rules)
        # json.dump() in Python must NOT trigger GUARD-DEBUG-PRINT
        self.assertNotIn("GUARD-DEBUG-PRINT", rules)
        # --no-fail exits 0 even when BLOCKED
        _, nf_rc = run_script(SCRIPTS["guard"], self.repo, "guard-nf.json", expected_rc=(0,), extra_args=["--no-fail"])
        self.assertEqual(nf_rc, 0)
        # --run-analyzers populates structured external_analyzers metadata safely
        ra_data, _ = run_script(SCRIPTS["guard"], self.repo, "guard-ra.json", expected_rc=(0,), extra_args=["--no-fail", "--run-analyzers"])
        self.assertIn("external_analyzers", ra_data)
        self.assertEqual(ra_data["summary"]["external_analyzers_run"], len(ra_data["external_analyzers"]))
        for entry in ra_data["external_analyzers"]:
            self.assertIn(entry["status"], {"clean", "findings", "error"})
            self.assertIn("tool", entry)
            self.assertIn("command", entry)

    def test_diff_backend_flutter(self) -> None:
        data, _ = run_script(SCRIPTS["sync"], self.repo, "sync-index.json")
        self.assertEqual(data["summary"]["status"], "OK")
        self.assertEqual(data["summary"]["matched"], 1)
        self.assertEqual(data["summary"]["verb_mismatches"], 1)
        self.assertEqual(data["summary"]["flutter_only"], 1)
        self.assertGreaterEqual(data["summary"]["backend_only"], 1)
        # Ensure /health outside Route::prefix('api') does NOT inherit /api prefix
        health_eps = [e for e in data["diff"]["backend_only"] if e["raw_path"] == "/health"]
        self.assertEqual(len(health_eps), 1)
        self.assertEqual(health_eps[0]["norm_path"], "/health")
        self.assertIn("order_id", data["flutter_fromjson_keys"])
        self.assertGreaterEqual(data["summary"]["flutter_mock_hints"], 1)

        with tempfile.TemporaryDirectory() as empty_dir:
            empty_data, _ = run_script(SCRIPTS["sync"], Path(empty_dir), "empty-sync.json")
            self.assertEqual(empty_data["summary"]["status"], "ROOTS_NOT_FOUND")

    def test_diff_backend_web_client_fetch_verb(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            be = root / "api"
            web = root / "web" / "src"
            (be / "routes").mkdir(parents=True)
            web.mkdir(parents=True)
            (be / "composer.json").write_text('{"name": "demo/api"}', encoding="utf-8")
            (be / "routes" / "api.php").write_text(
                "<?php\nRoute::post('/api/users', [UserController::class, 'store']);\n",
                encoding="utf-8",
            )
            (root / "web" / "package.json").write_text('{"dependencies":{"react":"18.0.0"}}', encoding="utf-8")
            (web / "users.ts").write_text(
                "export const create = () => fetch('/api/users', { method: 'POST' });\n",
                encoding="utf-8",
            )
            data, _ = run_script(SCRIPTS["sync"], root, "web-sync.json")
            self.assertEqual(data["summary"]["status"], "OK")
            self.assertEqual(data["summary"]["matched"], 1)
            self.assertEqual(data["summary"]["verb_mismatches"], 0)

    def test_diff_openapi_schema_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            spec = {
                "openapi": "3.0.3",
                "paths": {
                    "/api/invoices": {
                        "get": {
                            "responses": {
                                "200": {
                                    "content": {
                                        "application/json": {
                                            "schema": {
                                                "type": "object",
                                                "properties": {
                                                    "data": {
                                                        "type": "array",
                                                        "items": {"$ref": "#/components/schemas/Invoice"},
                                                    }
                                                },
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
                "components": {
                    "schemas": {
                        "Invoice": {
                            "type": "object",
                            "properties": {
                                "invoice_id": {"type": "string"},
                                "total_cents": {"type": "integer"},
                            },
                        }
                    }
                },
            }
            (root / "openapi.json").write_text(json.dumps(spec), encoding="utf-8")
            fl = root / "mobile" / "lib"
            fl.mkdir(parents=True)
            (root / "mobile" / "pubspec.yaml").write_text("name: d\ndependencies:\n  flutter:\n    sdk: flutter\n", encoding="utf-8")
            (fl / "invoices.dart").write_text(
                "Future<void> load(dynamic dio) async { await dio.get('/api/invoices'); }\n"
                "class Inv { factory Inv.fromJson(Map json) => Inv(id: json['invoice_id'], bad: json['ghost_field']); }\n",
                encoding="utf-8",
            )
            data, _ = run_script(SCRIPTS["sync"], root, "openapi-sync.json")
            self.assertEqual(data["summary"]["status"], "OK")
            self.assertEqual(data["summary"]["openapi_endpoints_loaded"], 1)
            self.assertEqual(data["summary"]["matched"], 1)
            sd = data["openapi_schema_diff"]
            self.assertIn("invoice_id", sd["matched_keys"])
            self.assertIn("ghost_field", sd["client_only_keys"])
            self.assertIn("total_cents", sd["spec_only_keys"])

    def test_scan_security_redacts_secrets(self) -> None:
        data, _ = run_script(SCRIPTS["sec"], self.repo, "sec-index.json")
        raw_json = json.dumps(data)
        self.assertNotIn(self.fake_sk, raw_json)
        self.assertNotIn("supersecret", raw_json)
        self.assertNotIn(self.fake_whsec, raw_json)
        self.assertNotIn(self.fake_generic, raw_json)
        self.assertNotIn(self.fake_fallback, raw_json)
        self.assertIn("<REDACTED>", raw_json)
        rules = data["summary"]["by_rule"]
        self.assertIn("SEC-SECRET-KEY", rules)
        self.assertIn("SEC-GENERIC-SECRET", rules)
        self.assertIn("SEC-SECRET-FALLBACK", rules)
        # Ensure Python `or` fallback secret in helper.py is explicitly caught (not masked by config.js).
        fallback_files = {f["file"] for f in data["findings"] if f["rule"] == "SEC-SECRET-FALLBACK"}
        self.assertTrue(any(f.endswith("helper.py") for f in fallback_files), f"helper.py missing from {fallback_files}")
        self.assertTrue(any(f.endswith("config.js") for f in fallback_files), f"config.js missing from {fallback_files}")
        self.assertIn("SEC-DB-DSN", rules)
        self.assertIn("SEC-TENANT-BYPASS", rules)
        self.assertIn("SEC-MASS-ASSIGN", rules)
        self.assertIn("SEC-DART-CLEARTEXT", rules)
        # Multi-line shell=True subprocess.run IS caught (constant-list helper.py is NOT)
        cmd_hits = [f for f in data["findings"] if f["rule"] == "SEC-CMD-EXEC"]
        self.assertEqual(len(cmd_hits), 1)
        self.assertTrue(cmd_hits[0]["file"].endswith("cmd_risk.py"))
        self.assertIn("skipped_oversized_files", data["summary"])

    def test_scan_ui(self) -> None:
        data, _ = run_script(SCRIPTS["ux"], self.repo, "ux-index.json")
        counts = data["summary"]["issue_counts"]
        self.assertGreaterEqual(counts.get("dart_hex_color", 0), 1)
        self.assertGreaterEqual(counts.get("hardcoded_currency_amount", 0), 1)
        self.assertGreaterEqual(counts.get("placeholder_or_todo", 0), 1)
        self.assertGreaterEqual(counts.get("silent_catch", 0), 1)
        self.assertEqual(data["summary"]["screens_missing_all_3_states"], 1)
        self.assertIn("skipped_oversized_files", data["summary"])

    def test_guard_baseline_suppresses_known_and_blocks_new(self) -> None:
        baseline_file = self.repo / ".driftkit-baseline.json"
        save_proc = subprocess.run(
            [sys.executable, str(SCRIPTS["guard"]), str(self.repo), "--save-baseline", str(baseline_file)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(save_proc.returncode, 0, save_proc.stdout + save_proc.stderr)
        self.assertTrue(baseline_file.exists())

        data, rc = run_script(
            SCRIPTS["guard"],
            self.repo,
            "guard-baseline.json",
            expected_rc=(0,),
            extra_args=["--baseline", str(baseline_file)],
        )
        self.assertEqual(rc, 0)
        self.assertEqual(data["summary"]["gate"], "PASS")
        self.assertGreater(data["summary"]["baseline_suppressed_count"], 0)
        self.assertEqual(data["summary"]["findings_total"], 0)

        # Introduce a new silent catch; baseline must block only the new finding.
        new_file = self.repo / "backend" / "new_bad.py"
        new_file.write_text("try:\n    work()\nexcept Exception:\n    pass\n", encoding="utf-8")
        data2, rc2 = run_script(
            SCRIPTS["guard"],
            self.repo,
            "guard-baseline-new.json",
            expected_rc=(2,),
            extra_args=["--baseline", str(baseline_file)],
        )
        self.assertEqual(rc2, 2)
        self.assertEqual(data2["summary"]["gate"], "BLOCKED")
        self.assertEqual(data2["summary"]["findings_total"], 1)
        self.assertEqual(data2["findings"][0]["rule"], "GUARD-SILENT-CATCH")

    def test_guard_sarif_output_schema(self) -> None:
        sarif_file = self.repo / "_audit" / "guard.sarif"
        data, rc = run_script(
            SCRIPTS["guard"],
            self.repo,
            "guard-sarif.json",
            expected_rc=(0,),
            extra_args=["--no-fail", "--format", "sarif", "--sarif-out", str(sarif_file)],
        )
        self.assertEqual(rc, 0)
        self.assertEqual(data["version"], "2.1.0")
        self.assertEqual(len(data["runs"]), 1)
        results = data["runs"][0]["results"]
        self.assertGreater(len(results), 0)
        self.assertIn("ruleId", results[0])
        self.assertIn("locations", results[0])
        self.assertTrue(sarif_file.exists())

    def test_guard_config_exclude_and_no_fail(self) -> None:
        (self.repo / ".driftkit.json").write_text(
            json.dumps({"exclude": ["backend"], "fail_on": ["CRITICAL", "HIGH"]}),
            encoding="utf-8",
        )
        data, rc = run_script(
            SCRIPTS["guard"],
            self.repo,
            "guard-cfg.json",
            expected_rc=(0,),
            extra_args=["--no-fail"],
        )
        self.assertEqual(rc, 0)
        files = {f["file"] for f in data["findings"]}
        self.assertFalse(any(f.startswith("backend/") for f in files))

    def test_sync_graphql_and_native_kotlin_swift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r = Path(td)
            (r / "backend").mkdir()
            (r / "backend" / "schema.graphql").write_text(
                "type Query {\n  orders: [String!]!\n  unusedQuery: String\n}\n"
                "type Mutation {\n  createOrder(name: String!): Boolean\n}\n",
                encoding="utf-8",
            )
            (r / "android").mkdir()
            (r / "android" / "build.gradle.kts").write_text("plugins {}\n", encoding="utf-8")
            (r / "android" / "Api.kt").write_text(
                'interface Api { @GET("/api/orders") fun list() }\n',
                encoding="utf-8",
            )
            (r / "android" / "ops.graphql").write_text(
                "query ListOrders { orders }\nquery Ghost { nope }\n",
                encoding="utf-8",
            )
            (r / "backend" / "composer.json").write_text("{}", encoding="utf-8")
            (r / "backend" / "routes.php").write_text(
                "<?php Route::get('/api/orders', [O::class, 'index']);\n",
                encoding="utf-8",
            )
            data, _ = run_script(SCRIPTS["sync"], r, "sync-gql.json", extra_args=["--client", "android"])
            self.assertEqual(data["summary"]["matched"], 1)
            gql = data["graphql_diff"]
            self.assertIsNotNone(gql)
            self.assertIn("query:orders", gql["matched"])
            self.assertIn("query:nope", gql["client_only"])
            self.assertIn("query:unusedQuery", gql["schema_only"])

    def test_installer_lifecycle_check_force_uninstall(self) -> None:
        installer = ROOT / "install.py"
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "skills"
            rc_inst = subprocess.call([sys.executable, str(installer), "--target", str(target)])
            self.assertEqual(rc_inst, 0)
            rc_chk = subprocess.call([sys.executable, str(installer), "--target", str(target), "--check"])
            self.assertEqual(rc_chk, 0)
            # Mutate one installed file; --check must return non-zero.
            (target / "drift-guard" / "SKILL.md").write_text("drifted\n", encoding="utf-8")
            rc_stale = subprocess.call([sys.executable, str(installer), "--target", str(target), "--check"])
            self.assertEqual(rc_stale, 1)
            # --force restores cleanly.
            rc_force = subprocess.call([sys.executable, str(installer), "--target", str(target), "--force"])
            self.assertEqual(rc_force, 0)
            rc_chk2 = subprocess.call([sys.executable, str(installer), "--target", str(target), "--check"])
            self.assertEqual(rc_chk2, 0)
            # --uninstall removes cleanly.
            rc_un = subprocess.call([sys.executable, str(installer), "--target", str(target), "--uninstall"])
            self.assertEqual(rc_un, 0)
            self.assertFalse((target / "drift-guard").exists())

    def test_unified_driftkit_runner(self) -> None:
        runner = ROOT / "driftkit.py"
        proc = subprocess.run(
            [sys.executable, str(runner), str(self.repo), "--only", "guard", "--no-fail", "--sarif"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue((self.repo / "_audit" / "guard-index.json").exists())
        self.assertTrue((self.repo / "_audit" / "guard-index.sarif").exists())

    def test_guard_base_ref_pr_diff_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r = Path(td)
            subprocess.check_call(["git", "init", "-b", "main"], cwd=r, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.check_call(["git", "config", "user.email", "test@example.com"], cwd=r)
            subprocess.check_call(["git", "config", "user.name", "Test"], cwd=r)
            (r / "old_bad.py").write_text("try:\n    x()\nexcept Exception:\n    pass\n", encoding="utf-8")
            subprocess.check_call(["git", "add", "."], cwd=r)
            subprocess.check_call(["git", "commit", "-m", "base"], cwd=r, stdout=subprocess.DEVNULL)
            subprocess.check_call(["git", "checkout", "-b", "pr-branch"], cwd=r, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            (r / "clean.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            subprocess.check_call(["git", "add", "."], cwd=r)
            subprocess.check_call(["git", "commit", "-m", "pr"], cwd=r, stdout=subprocess.DEVNULL)
            data, rc = run_script(SCRIPTS["guard"], r, "guard-base.json", expected_rc=(0,), extra_args=["--base", "main"])
            self.assertEqual(rc, 0)
            self.assertEqual(data["mode"], "git_base:main")
            self.assertEqual(data["summary"]["files_scanned"], 1)
            self.assertEqual(data["summary"]["gate"], "PASS")

    def test_sec_baseline_and_sarif(self) -> None:
        baseline = self.repo / ".sec-baseline.json"
        save_proc = subprocess.run(
            [sys.executable, str(SCRIPTS["sec"]), str(self.repo), "--save-baseline", str(baseline)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(save_proc.returncode, 0, save_proc.stdout + save_proc.stderr)
        sarif_out = self.repo / "_audit" / "sec.sarif"
        data, rc = run_script(
            SCRIPTS["sec"],
            self.repo,
            "sec-base.json",
            expected_rc=(0,),
            extra_args=["--baseline", str(baseline), "--fail-on", "high", "--sarif-out", str(sarif_out)],
        )
        self.assertEqual(rc, 0)
        self.assertGreater(data["summary"]["baseline_suppressed_count"], 0)
        self.assertEqual(data["summary"]["findings_total"], 0)
        sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "driftkit-sec")

    def test_ux_baseline_and_sarif(self) -> None:
        baseline = self.repo / ".ux-baseline.json"
        save_proc = subprocess.run(
            [sys.executable, str(SCRIPTS["ux"]), str(self.repo), "--save-baseline", str(baseline)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(save_proc.returncode, 0, save_proc.stdout + save_proc.stderr)
        sarif_out = self.repo / "_audit" / "ux.sarif"
        data, rc = run_script(
            SCRIPTS["ux"],
            self.repo,
            "ux-base.json",
            expected_rc=(0,),
            extra_args=["--baseline", str(baseline), "--sarif-out", str(sarif_out)],
        )
        self.assertEqual(rc, 0)
        self.assertGreater(data["summary"]["baseline_suppressed_count"], 0)
        sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "driftkit-ux")

    def test_driftkit_init_creates_config_and_gitignore(self) -> None:
        runner = ROOT / "driftkit.py"
        with tempfile.TemporaryDirectory() as td:
            r = Path(td)
            proc = subprocess.run([sys.executable, str(runner), "init", str(r)], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertTrue((r / ".driftkit.json").is_file())
            self.assertIn("_audit/", (r / ".gitignore").read_text(encoding="utf-8"))

    def test_sync_grpc_and_trpc_starters(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r = Path(td)
            (r / "proto").mkdir()
            (r / "proto" / "orders.proto").write_text(
                "syntax = \"proto3\";\nservice OrderService {\n  rpc GetOrder (Req) returns (Res);\n  rpc CancelOrder (Req) returns (Res);\n}\n",
                encoding="utf-8",
            )
            (r / "backend").mkdir()
            (r / "backend" / "package.json").write_text('{"name":"api"}', encoding="utf-8")
            (r / "backend" / "router.ts").write_text(
                "const r = { listOrders: publicProcedure.query(() => []), unusedProc: protectedProcedure.mutation(() => {}) };\n",
                encoding="utf-8",
            )
            (r / "web").mkdir()
            (r / "web" / "page.tsx").write_text(
                "trpc.order.listOrders.useQuery();\ntrpc.order.ghostCall.useMutation();\n",
                encoding="utf-8",
            )
            data, _ = run_script(SCRIPTS["sync"], r, "sync-rpc.json")
            grpc = data["grpc_inventory"]
            self.assertIsNotNone(grpc)
            self.assertEqual(grpc["service_count"], 1)
            self.assertEqual(grpc["rpc_count"], 2)
            trpc = data["trpc_diff"]
            self.assertIsNotNone(trpc)
            self.assertIn("listOrders", trpc["matched"])
            self.assertIn("ghostCall", trpc["client_only"])
            self.assertIn("unusedProc", trpc["server_only"])


if __name__ == "__main__":
    unittest.main()
