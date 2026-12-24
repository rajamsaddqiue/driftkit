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


def run_script(script: Path, repo: Path, out_name: str) -> dict:
    out_file = repo / "_audit" / out_name
    proc = subprocess.run(
        [sys.executable, str(script), str(repo), "--out", str(out_file)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert out_file.exists(), proc.stdout + proc.stderr
    return json.loads(out_file.read_text(encoding="utf-8"))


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
        (be / "app" / "Http" / "Controllers" / "OrderController.php").write_text(
            "<?php\n"
            "function cancel($request) {\n"
            "    event(new OrderCancelledEvent($id));\n"
            "    $apiKey = 'sk-1234567890abcdefghijklmnop';\n"
            "    $dsn = 'postgres://admin:supersecret@db.internal:5432/app';\n"
            "    Order::create($request->all());\n"
            "    try { doWork(); } catch (Exception $e) {}\n"
            "}\n",
            encoding="utf-8",
        )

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
            "}\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_discover_core(self) -> None:
        data = run_script(SCRIPTS["core"], self.repo, "core-index.json")
        self.assertGreaterEqual(data["summary"]["modules_or_addons"], 1)
        self.assertGreaterEqual(data["summary"]["duplicate_route_signatures"], 1)
        self.assertGreaterEqual(data["summary"]["models_or_tables"], 1)
        self.assertGreaterEqual(data["summary"]["orphan_event_candidates"], 1)
        self.assertGreaterEqual(data["summary"]["empty_catch_blocks"], 1)

    def test_preflight_guard_blocks_and_redacts(self) -> None:
        data = run_script(SCRIPTS["guard"], self.repo, "guard-index.json")
        raw_json = json.dumps(data)
        self.assertEqual(data["summary"]["gate"], "BLOCKED")
        self.assertNotIn("sk-1234567890abcdefghijklmnop", raw_json)
        self.assertNotIn("supersecret", raw_json)
        self.assertIn("<REDACTED>", raw_json)
        rules = data["summary"]["by_rule"]
        self.assertIn("GUARD-SECRET", rules)
        self.assertIn("GUARD-SILENT-CATCH", rules)
        self.assertIn("GUARD-MASS-ASSIGN", rules)

    def test_diff_backend_flutter(self) -> None:
        data = run_script(SCRIPTS["sync"], self.repo, "sync-index.json")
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

    def test_scan_security_redacts_secrets(self) -> None:
        data = run_script(SCRIPTS["sec"], self.repo, "sec-index.json")
        raw_json = json.dumps(data)
        self.assertNotIn("sk-1234567890abcdefghijklmnop", raw_json)
        self.assertNotIn("supersecret", raw_json)
        self.assertIn("<REDACTED>", raw_json)
        rules = data["summary"]["by_rule"]
        self.assertIn("SEC-SECRET-KEY", rules)
        self.assertIn("SEC-DB-DSN", rules)
        self.assertIn("SEC-TENANT-BYPASS", rules)
        self.assertIn("SEC-MASS-ASSIGN", rules)
        self.assertIn("SEC-DART-CLEARTEXT", rules)

    def test_scan_ui(self) -> None:
        data = run_script(SCRIPTS["ux"], self.repo, "ux-index.json")
        counts = data["summary"]["issue_counts"]
        self.assertGreaterEqual(counts.get("dart_hex_color", 0), 1)
        self.assertGreaterEqual(counts.get("hardcoded_currency_amount", 0), 1)
        self.assertGreaterEqual(counts.get("placeholder_or_todo", 0), 1)
        self.assertEqual(data["summary"]["screens_missing_all_3_states"], 1)


if __name__ == "__main__":
    unittest.main()
