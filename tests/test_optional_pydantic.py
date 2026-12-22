"""Ensure the documented optional-pydantic mode actually works."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import _support as s
from auth_connect.core.config import normalize_oauth_config
from auth_connect.core.parsers import parse_token_response, parse_user


class ManualValidationFallbackTests(unittest.TestCase):
    def test_fallback_paths_work_without_pydantic(self) -> None:
        with patch("auth_connect.core.validation.HAS_PYDANTIC", False):
            parsed = parse_token_response({
                "access_token": "a",
                "expires_in": 60,
                "refresh_token": "r",
            })
            self.assertEqual(parsed["access_token"], "a")
            self.assertEqual(parsed["expires_in"], 60)
            user = parse_user(
                {"id": 1, "name": "A", "email": "a@example.com", "groups": []},
                "https://auth.example",
            )
            self.assertEqual(user.id, 1)
            config = normalize_oauth_config(s.build_config("https://auth.example"))
            self.assertEqual(config["client"]["id"], 101)


class NoPydanticSubprocessTests(unittest.TestCase):
    def test_full_flow_with_pydantic_import_blocked(self) -> None:
        with tempfile.TemporaryDirectory(prefix="no_pydantic_") as tmp:
            Path(tmp, "sitecustomize.py").write_text(
                "import sys\n"
                "class _BlockPydantic:\n"
                "    def find_spec(self, fullname, path=None, target=None):\n"
                "        if fullname == 'pydantic' or fullname.startswith('pydantic.'):\n"
                "            raise ImportError('pydantic blocked by test')\n"
                "        return None\n"
                "sys.meta_path.insert(0, _BlockPydantic())\n",
                encoding="utf-8",
            )
            script = Path(__file__).resolve().parent / "_no_pydantic_flow.py"
            env = dict(os.environ)
            env["PYTHONPATH"] = tmp
            result = subprocess.run(
                [sys.executable, str(script)],
                cwd=str(s.ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=90,
            )
            self.assertEqual(
                result.returncode,
                0,
                "no-pydantic flow failed:\nSTDOUT:\n%s\nSTDERR:\n%s"
                % (result.stdout, result.stderr),
            )
            payload = json.loads(result.stdout.strip().splitlines()[-1])
            self.assertTrue(payload["ok"])
            self.assertFalse(payload["pydantic_loaded"])


if __name__ == "__main__":
    unittest.main()
