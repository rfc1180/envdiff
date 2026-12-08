"""Unit tests for envdiff."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from envdiff.cli import main
from envdiff.core import diff_env_maps, is_sensitive, parse_env_text


class TestEnvDiff(unittest.TestCase):
    def test_parse_env_quotes_exports_and_comments(self) -> None:
        text = """
        # Comment line
        export APP_ENV=production
        PORT=8080 # inline comment
        GREETING="hello\\nworld"
        SINGLE='raw # not comment'
        EMPTY=
        """
        parsed = parse_env_text(text)
        self.assertEqual(parsed["APP_ENV"], "production")
        self.assertEqual(parsed["PORT"], "8080")
        self.assertEqual(parsed["GREETING"], "hello\nworld")
        self.assertEqual(parsed["SINGLE"], "raw # not comment")
        self.assertEqual(parsed["EMPTY"], "")

    def test_diff_classifies_missing_extra_changed_and_never_leaks_secrets(self) -> None:
        left = {
            "APP_ENV": "dev",
            "API_KEY": "super-secret-dev-value",
            "ONLY_LEFT": "1",
            "SAME": "yes",
        }
        right = {
            "APP_ENV": "prod",
            "API_KEY": "super-secret-prod-value",
            "ONLY_RIGHT": "2",
            "SAME": "yes",
        }
        report = diff_env_maps(left, right, show_non_secrets=True)
        self.assertEqual([e.key for e in report.missing_in_right], ["ONLY_LEFT"])
        self.assertEqual([e.key for e in report.extra_in_right], ["ONLY_RIGHT"])
        self.assertEqual([e.key for e in report.changed], ["API_KEY", "APP_ENV"])
        self.assertEqual(report.unchanged_count, 1)

        serialized = json.dumps(report.to_dict())
        self.assertNotIn("super-secret-dev-value", serialized)
        self.assertNotIn("super-secret-prod-value", serialized)
        self.assertIn("prod", serialized)

    def test_sensitive_value_heuristic_blocks_innocent_key_names(self) -> None:
        self.assertTrue(is_sensitive("CUSTOM_SETTING", "sk-live1234567890abcdef"))
        self.assertTrue(is_sensitive("ENDPOINT", "postgres://admin:s3cr3t@db.internal:5432/app"))
        self.assertFalse(is_sensitive("LOG_LEVEL", "info"))

    def test_ignore_key_glob(self) -> None:
        left = {"DEBUG": "true", "LOCAL_PORT": "3000", "APP_NAME": "demo"}
        right = {"DEBUG": "false", "LOCAL_HOST": "127.0.0.1", "APP_NAME": "demo"}
        report = diff_env_maps(left, right, ignore_patterns=["LOCAL_*", "DEBUG"])
        self.assertFalse(report.has_differences)
        self.assertEqual(sorted(report.ignored_keys), ["DEBUG", "LOCAL_HOST", "LOCAL_PORT"])

    def test_cli_json_and_strict_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            left_file = Path(tmp) / ".env.dev"
            right_file = Path(tmp) / ".env.prod"
            left_file.write_text("APP_ENV=dev\nJWT_SECRET=devsecret123\n", encoding="utf-8")
            right_file.write_text("APP_ENV=prod\nJWT_SECRET=prodsecret456\n", encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main([str(left_file), str(right_file), "--json", "--strict"])
            self.assertEqual(rc, 1)
            payload = json.loads(buf.getvalue())
            self.assertTrue(payload["has_differences"])
            self.assertEqual(payload["summary"]["changed"], 2)
            self.assertNotIn("devsecret123", buf.getvalue())
            self.assertNotIn("prodsecret456", buf.getvalue())

            # Identical files under --strict return 0
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = main([str(left_file), str(left_file), "--strict"])
            self.assertEqual(rc2, 0)


if __name__ == "__main__":
    unittest.main()
