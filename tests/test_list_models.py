"""模型的「拉取可用列表」功能。

为什么要这么多用例：各家 /models 返回的形状五花八门，而这段代码位于
「用户点一下按钮」的路径上——它一旦抛异常或者把列表解析成空，用户看到的
就是「拉不到模型」，会以为是自己的 Key 有问题。所以宁可多测。
"""
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from privacy_compliance.ai import list_models, parse_models_payload


class ParseModelsPayloadTest(unittest.TestCase):
    def test_openai_shape(self):
        self.assertEqual(
            parse_models_payload({"object": "list", "data": [{"id": "gpt-4o"}, {"id": "gpt-4o-mini"}]}),
            ["gpt-4o", "gpt-4o-mini"])

    def test_nested_models_key(self):
        self.assertEqual(parse_models_payload({"data": {"models": ["x", "y"]}}), ["x", "y"])

    def test_bare_list(self):
        self.assertEqual(parse_models_payload(["p", "q"]), ["p", "q"])

    def test_alternate_id_keys(self):
        # 有些网关不用 id，用 model / name / model_name
        self.assertEqual(
            parse_models_payload({"data": [{"model": "a"}, {"name": "b"}, {"model_name": "c"}]}),
            ["a", "b", "c"])

    def test_dedupes_preserving_order(self):
        self.assertEqual(parse_models_payload({"data": [{"id": "a"}, {"id": "b"}, {"id": "a"}]}),
                         ["a", "b"])

    def test_garbage_returns_empty_not_raise(self):
        for bad in ({}, {"weird": 1}, {"data": []}, None, 42, "text", {"data": "notalist"}):
            self.assertEqual(parse_models_payload(bad), [],
                             "解析 %r 应当返回空列表而不是抛异常" % (bad,))

    def test_skips_entries_without_id(self):
        self.assertEqual(
            parse_models_payload({"data": [{"id": "ok"}, {"id": ""}, {}, {"id": 5}, {"id": "ok2"}]}),
            ["ok", "ok2"])


class _Fake(BaseHTTPRequestHandler):
    """一个可编程的假服务商：按 self.server.plan 决定怎么回 /models。"""
    def log_message(self, *a):
        pass

    def do_GET(self):
        plan = self.server.plan
        if not self.path.endswith("/models"):
            self.send_error(404)
            return
        if plan.get("auth_required") and self.headers.get("Authorization") != "Bearer sk-good":
            self._send(401, {"error": {"message": "invalid api key"}})
            return
        if plan.get("status") and plan["status"] != 200:
            self._send(plan["status"], {"error": "nope"})
            return
        self._send(200, plan.get("body", {"data": []}))

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class ListModelsHttpTest(unittest.TestCase):
    def setUp(self):
        self.srv = HTTPServer(("127.0.0.1", 0), _Fake)
        self.srv.plan = {}
        self.url = "http://127.0.0.1:%d" % self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def test_remote_success(self):
        self.srv.plan = {"body": {"data": [{"id": "deepseek-chat"},
                                           {"id": "deepseek-reasoner"}]}}
        got = list_models("sk-x", base_url=self.url, timeout=5)
        self.assertTrue(got["ok"])
        self.assertEqual(got["source"], "remote")
        self.assertEqual(got["models"], ["deepseek-chat", "deepseek-reasoner"])

    def test_401_reports_auth_hint(self):
        self.srv.plan = {"auth_required": True, "body": {"data": [{"id": "a"}]}}
        got = list_models("sk-bad", base_url=self.url, timeout=5)
        self.assertFalse(got["ok"])
        self.assertIn("401", got["error"])
        self.assertIn("Key", got["error"])

    def test_404_reports_missing_endpoint(self):
        self.srv.plan = {"status": 404}
        got = list_models("sk-x", base_url=self.url, timeout=5)
        self.assertFalse(got["ok"])
        self.assertIn("404", got["error"])
        self.assertIn("/models", got["error"])

    def test_empty_payload_is_not_success(self):
        """服务商 200 但列表为空 → 不能算成功，否则界面会显示「已拉取 0 个」。"""
        self.srv.plan = {"body": {"data": []}}
        got = list_models("sk-x", base_url=self.url, timeout=5)
        self.assertFalse(got["ok"])
        self.assertEqual(got["models"], [])

    def test_unreachable_host_returns_error_not_raise(self):
        got = list_models("sk-x", base_url="http://127.0.0.1:1", timeout=2)
        self.assertFalse(got["ok"])
        self.assertTrue(got["error"])
        self.assertEqual(got["models"], [])


class CmdListModelsTest(unittest.TestCase):
    """CLI 层的三层兜底：remote → preset → empty。"""

    def setUp(self):
        import sys
        import os
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "scripts"))
        import privacy_cli
        self.cli = privacy_cli

    def test_unreachable_falls_back_to_preset(self):
        got = self.cli.cmd_list_models(
            {"provider": "deepseek", "baseUrl": "http://127.0.0.1:1", "apiKey": "sk-x"})
        self.assertTrue(got["ok"], "拉取失败也必须返回 ok=True，界面才能照常显示兜底列表")
        self.assertEqual(got["source"], "preset")
        self.assertIn("deepseek-chat", got["models"])
        self.assertTrue(got["note"], "必须告诉用户这是兜底列表而不是真实的")

    def test_custom_provider_without_baseurl_is_empty_not_crash(self):
        got = self.cli.cmd_list_models({"provider": "custom"})
        self.assertTrue(got["ok"])
        self.assertEqual(got["source"], "empty")
        self.assertEqual(got["models"], [])

    def test_note_names_real_cause(self):
        """网络不通不能提示成「服务商没有这个接口」——那是两回事。"""
        got = self.cli.cmd_list_models(
            {"provider": "custom", "baseUrl": "http://127.0.0.1:1", "apiKey": "k"})
        self.assertIn("网络错误", got["note"])
        self.assertNotIn("没有 /models 接口", got["note"])

    def test_remote_merges_preset_models(self):
        """服务商返回的列表要并上预置名，避免用户惯用的模型被漏掉。"""
        srv = HTTPServer(("127.0.0.1", 0), _Fake)
        srv.plan = {"body": {"data": [{"id": "deepseek-chat"}, {"id": "brand-new"}]}}
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            got = self.cli.cmd_list_models({
                "provider": "deepseek",
                "baseUrl": "http://127.0.0.1:%d" % srv.server_address[1],
                "apiKey": "sk-x"})
            self.assertEqual(got["source"], "remote")
            self.assertIn("brand-new", got["models"])
            self.assertIn("deepseek-reasoner", got["models"],
                          "预置里有的 deepseek-reasoner 不该被丢掉")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()


class CacheAndIsolationTest(unittest.TestCase):
    """AI 层的两个稳定性问题：缓存无上限、失败批次跨线程串味。"""

    def setUp(self):
        from privacy_compliance import ai
        self.ai = ai
        ai._CACHE.clear()

    def test_cache_is_bounded(self):
        """常驻进程里缓存必须有上限，否则跑几十份政策就一路涨。"""
        from privacy_compliance import ai
        for i in range(ai._CACHE_MAX + 200):
            ai._cache_put("k%d" % i, {"no": str(i)})
        self.assertLessEqual(len(ai._CACHE), ai._CACHE_MAX,
                             "缓存超过上限，常驻进程会持续吃内存")
        # 最老的被淘汰、最新的还在
        self.assertIsNone(ai._cache_get("k0"), "最旧的条目应被 LRU 淘汰")
        self.assertIsNotNone(ai._cache_get("k%d" % (ai._CACHE_MAX + 199)))

    def test_cache_hit_promotes_entry(self):
        """被命中的条目要移到队尾，否则热数据会被当冷数据淘汰。"""
        from privacy_compliance import ai
        for i in range(ai._CACHE_MAX):
            ai._cache_put("k%d" % i, {"v": i})
        ai._cache_get("k0")              # 碰一下最旧的
        ai._cache_put("newest", {"v": -1})  # 触发一次淘汰
        self.assertIsNotNone(ai._cache_get("k0"),
                             "刚命中过的条目不该被淘汰")
        self.assertIsNone(ai._cache_get("k1"),
                          "没被碰过的次旧条目才该淘汰")

    def test_failed_batches_are_thread_local(self):
        """两个并发分析不能互相看到对方的失败批次。

        本地 Web 版是 ThreadingHTTPServer：A 请求 clear() 会把 B 刚记下的
        失败清掉，B 就会误报「AI 未生效」；反过来也会把真失败吞掉。
        """
        import threading
        import time
        from privacy_compliance import ai
        seen = {}

        def worker(name, failures, delay):
            ai._failed_store().clear()
            ai._failed_store().extend(failures)
            time.sleep(delay)
            seen[name] = ai.last_failed_batches()

        a = threading.Thread(target=worker, args=("A", [], 0.08))
        b = threading.Thread(target=worker, args=("B", ["批2失败"], 0.02))
        a.start()
        b.start()
        a.join()
        b.join()
        self.assertEqual(seen["A"], [], "A 全部成功，却读到了 B 的失败批次")
        self.assertEqual(seen["B"], ["批2失败"])


class ReasoningModelTest(unittest.TestCase):
    """推理模型（deepseek-reasoner / o1 系 / QwQ）拒绝可选参数时的自适应。

    用户明确要求「不只限制用 chat，让我自己选模型」。选到推理模型却因为
    工具硬塞 response_format 而 400，等于这个功能是坏的。
    """

    def _server(self, reject):
        """reject: 会被拒绝的参数名集合。"""
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n) or b"{}")
                bad = next((p for p in reject if p in body), None)
                if bad:
                    out = json.dumps({"error": {"message": "%s is not supported for this model" % bad}}).encode()
                    self.send_response(400)
                else:
                    out = json.dumps({"choices": [{"message": {"content": '{"items":[]}'}}],
                                      "usage": {"total_tokens": 5}}).encode()
                    self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return "http://127.0.0.1:%d" % srv.server_address[1]

    def test_drops_response_format_only(self):
        from privacy_compliance.ai import DeepSeekClient
        url = self._server({"response_format"})
        c = DeepSeekClient("sk-x", base_url=url, model="deepseek-reasoner", timeout=10)
        self.assertEqual(c.chat([{"role": "user", "content": "hi"}]), '{"items":[]}')

    def test_drops_both_then_sends_bare_payload(self):
        """两个参数都被拒时，正确终态是「什么可选参数都不带」。"""
        from privacy_compliance.ai import DeepSeekClient
        url = self._server({"response_format", "temperature"})
        c = DeepSeekClient("sk-x", base_url=url, model="o3", timeout=10)
        self.assertEqual(c.chat([{"role": "user", "content": "hi"}]), '{"items":[]}')

    def test_real_error_is_not_masked(self):
        """模型名写错这类真错误必须原样抛出，不能被摘参数吞成别的样子。"""
        from privacy_compliance.ai import DeepSeekClient, AiError
        url = self._server(set())
        # 换一个只会回真错误的端点
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                out = json.dumps({"error": {"message": "Model Not Exist"}}).encode()
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)
        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        c = DeepSeekClient("sk-x", base_url="http://127.0.0.1:%d" % srv.server_address[1],
                           model="nope", timeout=10)
        with self.assertRaises(AiError) as ctx:
            c.chat([{"role": "user", "content": "hi"}])
        self.assertIn("Model Not Exist", str(ctx.exception))

    def test_regular_model_still_sends_both_params(self):
        """普通 chat 模型不能被降级逻辑误伤——参数照常带上。"""
        from privacy_compliance.ai import DeepSeekClient
        seen = {}

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                seen.update(json.loads(self.rfile.read(n) or b"{}"))
                out = json.dumps({"choices": [{"message": {"content": '{"items":[]}'}}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        c = DeepSeekClient("sk-x", base_url="http://127.0.0.1:%d" % srv.server_address[1],
                           model="deepseek-chat", timeout=10)
        c.chat([{"role": "user", "content": "hi"}], temperature=0.0, json_mode=True)
        self.assertIn("response_format", seen)
        self.assertIn("temperature", seen)
        self.assertEqual(seen["temperature"], 0.0)
