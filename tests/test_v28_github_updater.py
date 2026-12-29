# -*- coding: utf-8 -*-
"""v2.8 GitHub 仓库新版本自动检查单元测试与 HTTP 路由回归。"""
from __future__ import annotations

import io
import json
import os
import shutil
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from privacy_compliance import updater

REPO_ROOT = Path(__file__).resolve().parent.parent


class V28GithubUpdaterTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.mkdtemp(prefix="pc-upd-test-")
        self._old_cache = updater.CACHE_FILE
        updater.CACHE_FILE = os.path.join(self._tmp, "update_cache.json")
        self._old_disable = os.environ.pop("PRIVACY_DISABLE_UPDATE_CHECK", None)

    def tearDown(self):
        updater.CACHE_FILE = self._old_cache
        if self._old_disable is None:
            os.environ.pop("PRIVACY_DISABLE_UPDATE_CHECK", None)
        else:
            os.environ["PRIVACY_DISABLE_UPDATE_CHECK"] = self._old_disable
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _make_fake_root(self, version: str, repo_url: str = "git+https://github.com/qianyu0620/Privacy-Policy-Checker.git") -> str:
        root = os.path.join(self._tmp, "repo")
        os.makedirs(root, exist_ok=True)
        with open(os.path.join(root, "package.json"), "w", encoding="utf-8") as f:
            json.dump({"version": version, "repository": {"type": "git", "url": repo_url}}, f)
        return root

    def test_semver_parse_and_compare_matrix(self):
        self.assertEqual(updater.compare_versions("2.0.4-beta", "2.0.4"), -1)
        self.assertEqual(updater.compare_versions("2.0.4-beta", "2.0.4-beta.1"), -1)
        self.assertEqual(updater.compare_versions("2.0.4-beta.1", "2.0.4-beta.2"), -1)
        self.assertEqual(updater.compare_versions("2.0.4-beta.2", "2.0.4-rc.1"), -1)
        self.assertEqual(updater.compare_versions("2.0.4", "2.0.5"), -1)
        self.assertEqual(updater.compare_versions("v2.0.4", "2.0.4"), 0)
        self.assertEqual(updater.compare_versions("2.9.0", "2.10.0"), -1)
        self.assertEqual(updater.compare_versions("2.1.0", "2.0.9"), 1)
        self.assertEqual(updater.compare_versions("invalid", "2.0.4"), 0)
        self.assertEqual(updater.compare_versions("2.0.4", "2.0.4+build.1"), 0)

    def test_url_allowlist_rejects_non_github_hosts_and_http(self):
        for bad in (
            "http://api.github.com/repos/a/b/releases/latest",
            "https://evil.example/repos/a/b/releases/latest",
            "https://github.com/a/b/releases",
            "file:///etc/passwd",
        ):
            with self.assertRaises(ValueError):
                updater._validate_github_url(bad)  # noqa: SLF001

    def test_release_detection_cache_hit_and_force_refresh(self):
        root = self._make_fake_root("2.0.4-beta")
        fake_rel = {
            "tag_name": "v2.1.0",
            "name": "v2.1.0 Release",
            "body": "新增 Apple 风格 UI\n支持实时草稿恢复",
            "html_url": "https://github.com/qianyu0620/Privacy-Policy-Checker/releases/tag/v2.1.0",
            "published_at": "2026-12-29T00:00:00Z",
        }
        with mock.patch.object(updater, "_http_get_json", return_value=fake_rel) as m_get:
            r1 = updater.check_update(force=False, root=root)
            self.assertTrue(r1["ok"])
            self.assertTrue(r1["checked"])
            self.assertFalse(r1["cached"])
            self.assertTrue(r1["hasUpdate"])
            self.assertEqual(r1["latestVersion"], "2.1.0")
            self.assertIn("新增 Apple 风格 UI", r1["releaseNotes"])
            self.assertEqual(m_get.call_count, 1)

            # Second call hits disk cache
            r2 = updater.check_update(force=False, root=root)
            self.assertTrue(r2["cached"])
            self.assertTrue(r2["hasUpdate"])
            self.assertEqual(m_get.call_count, 1)

            # Upgrade local package.json -> cached entry recomputes hasUpdate=False
            self._make_fake_root("2.1.0")
            r3 = updater.check_update(force=False, root=root)
            self.assertTrue(r3["cached"])
            self.assertFalse(r3["hasUpdate"])

            # force=True bypasses cache
            r4 = updater.check_update(force=True, root=root)
            self.assertFalse(r4["cached"])
            self.assertEqual(m_get.call_count, 2)

    def test_prerelease_and_package_json_fallbacks(self):
        root = self._make_fake_root("2.0.4-beta")

        # Tier 2: releases/latest -> 404, releases?per_page=1 -> prerelease
        def fake_prerelease(url, timeout=6, user_agent=""):
            if url.endswith("/releases/latest"):
                raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO(b""))
            if "releases?per_page=1" in url:
                return [{"tag_name": "v2.0.5-beta", "name": "Beta", "body": "预发布更新", "html_url": "https://github.com/qianyu0620/Privacy-Policy-Checker/releases/tag/v2.0.5-beta"}]
            raise AssertionError(f"unexpected url: {url}")

        with mock.patch.object(updater, "_http_get_json", side_effect=fake_prerelease):
            res = updater.check_update(force=True, root=root)
            self.assertTrue(res["hasUpdate"])
            self.assertEqual(res["latestVersion"], "2.0.5-beta")
            self.assertEqual(res["source"], "prerelease")

        # Tier 3: API 403 rate-limit -> raw package.json
        def fake_ratelimit(url, timeout=6, user_agent=""):
            if "api.github.com" in url:
                raise urllib.error.HTTPError(url, 403, "Rate Limit", {}, io.BytesIO(b""))
            if "raw.githubusercontent.com" in url:
                return {"version": "2.2.0"}
            raise AssertionError(f"unexpected url: {url}")

        with mock.patch.object(updater, "_http_get_json", side_effect=fake_ratelimit):
            res = updater.check_update(force=True, root=root)
            self.assertTrue(res["hasUpdate"])
            self.assertEqual(res["latestVersion"], "2.2.0")
            self.assertEqual(res["source"], "package_json")

    def test_offline_degradation_and_disable_env(self):
        root = self._make_fake_root("2.0.4-beta")
        with mock.patch.object(updater, "_http_get_json", side_effect=urllib.error.URLError("offline")):
            res = updater.check_update(force=True, root=root)
            self.assertTrue(res["ok"])
            self.assertFalse(res["checked"])
            self.assertFalse(res["hasUpdate"])
            self.assertTrue(res["error"])

        os.environ["PRIVACY_DISABLE_UPDATE_CHECK"] = "1"
        with mock.patch.object(updater, "_http_get_json") as m_get:
            res = updater.check_update(force=False, root=root)
            self.assertTrue(res["ok"])
            self.assertTrue(res.get("disabled"))
            self.assertEqual(m_get.call_count, 0)

    def test_webui_server_check_update_endpoint(self):
        import webui.server as S

        httpd = S.ThreadingHTTPServer(("127.0.0.1", 0), S.Handler)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            with open(updater.CACHE_FILE, "w", encoding="utf-8") as f:
                json.dump({
                    "repo": updater.DEFAULT_REPO,
                    "checkedAt": int(time.time()),
                    "latestVersion": "9.9.9",
                    "releaseName": "v9.9.9",
                    "releaseNotes": "测试更新提示",
                    "releaseUrl": "https://github.com/qianyu0620/Privacy-Policy-Checker/releases",
                    "source": "release",
                }, f)
            with mock.patch.dict(os.environ, {"PRIVACY_STATE_DIR": self._tmp}):
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/check-update", timeout=5) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(resp.status, 200)
                    self.assertTrue(data["ok"])
                    self.assertTrue(data["hasUpdate"])
                    self.assertEqual(data["latestVersion"], "9.9.9")
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
