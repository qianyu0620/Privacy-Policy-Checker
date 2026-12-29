#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AI 研判端到端基准测试脚本（支持离线 --mock 与真实 API 双模式）。

用法示例：
  python3 scripts/benchmark_ai.py --mock --simulate-429 --simulate-think
  PRIVACY_BENCH_API_KEY=... python3 scripts/benchmark_ai.py \
      --base-url https://api.deepseek.com --model deepseek-chat --platform weixin
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from privacy_compliance import ai as ai_mod  # noqa: E402
from privacy_compliance import engine as engine_mod  # noqa: E402
from privacy_compliance.policy import Policy, _norm, _split_sections  # noqa: E402

SAMPLE_POLICY = """示例应用隐私政策
发布日期：2026年12月01日
生效日期：2026年12月08日

一、我们如何收集和使用您的个人信息
我们仅在必要范围内收集您的手机号用于登录与安全验证。
我们不会向无关第三方出售您的个人信息。

二、您的权利与联系方式
您可通过应用内设置-隐私中心撤回授权、导出副本或申请注销账号，我们将在15个工作日内完成。
如有疑问请发邮件至 privacy@example.org。

三、未成年人保护
如您不满14周岁，请在监护人同意后使用本服务。
"""


def _make_mock_server(simulate_429: bool, simulate_think: bool):
    state = {"count": 0, "lock": threading.Lock(), "rl_injected": False}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_POST(self):
            try:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}
                if not isinstance(body, dict):
                    raise ValueError("body must be object")
            except Exception:
                err = json.dumps({"error": "invalid json"}).encode("utf-8")
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(err)))
                self.end_headers()
                self.wfile.write(err)
                return
            with state["lock"]:
                state["count"] += 1
                if simulate_429 and not state["rl_injected"]:
                    state["rl_injected"] = True
                    msg = json.dumps({"error": "rate limit"}).encode("utf-8")
                    self.send_response(429)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Retry-After", "0.1")
                    self.send_header("Content-Length", str(len(msg)))
                    self.end_headers()
                    self.wfile.write(msg)
                    return

            user_txt = "\n".join(
                str(m.get("content") or "")
                for m in (body.get("messages") or [])
                if m.get("role") == "user"
            )
            nos = []
            for m in re.finditer(r"【(\d+(?:\.\d+)+)】", user_txt):
                if m.group(1) not in nos:
                    nos.append(m.group(1))
            items = [
                {
                    "no": no,
                    "conclusion": "符合" if idx % 3 == 0 else ("不符合" if idx % 3 == 1 else "待核实"),
                    "reason": "隐私政策相关条款说明已按基准场景完成核验。",
                    "evidence": "我们仅在必要范围内收集您的手机号用于登录与安全验证。",
                    "advice": "无" if idx % 3 == 0 else "建议补充对应说明或实测确认。",
                    "confidence": 0.85,
                }
                for idx, no in enumerate(nos)
            ]
            content = json.dumps({"items": items}, ensure_ascii=False)
            if simulate_think:
                content = '<think>草稿 {"items":[{"no":"trap"}]}</think>\n' + content
            resp = json.dumps({
                "model": body.get("model") or "mock-bench",
                "choices": [{"message": {"content": content}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 300, "completion_tokens": 120, "total_tokens": 420},
            }, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    class _ReuseServer(ThreadingHTTPServer):
        allow_reuse_address = True

    srv = _ReuseServer(("127.0.0.1", 0), Handler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv


def _load_sample_policy(policy_path: str) -> Policy:
    if policy_path:
        from privacy_compliance.policy import load_policy
        return load_policy(policy_path)
    p = Policy(path="", name="benchmark_sample")
    p.full_text = SAMPLE_POLICY
    p.n_chars = len(_norm(SAMPLE_POLICY))
    p.paragraphs = [x.strip() for x in SAMPLE_POLICY.splitlines() if x.strip()]
    p.sections, p.headings = _split_sections(p.paragraphs, False, [])
    return p


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Benchmark privacy_compliance AI adjudication")
    ap.add_argument("--mock", action="store_true", help="使用本地离线 mock LLM 服务")
    ap.add_argument("--simulate-429", action="store_true", help="mock 模式下注入一次 429 Retry-After")
    ap.add_argument("--simulate-think", action="store_true", help="mock 模式下在响应中注入 <think> 块")
    ap.add_argument("--base-url", default="https://api.deepseek.com")
    ap.add_argument("--model", default="")
    ap.add_argument("--api-key", default="")
    ap.add_argument("--platform", default="weixin")
    ap.add_argument("--standard", default="strict")
    ap.add_argument("--policy", default="")
    ap.add_argument("--json", action="store_true", help="仅输出 JSON")
    args = ap.parse_args(argv)

    srv = None
    try:
        if args.mock:
            srv = _make_mock_server(args.simulate_429, args.simulate_think)
            base_url = f"http://127.0.0.1:{srv.server_address[1]}/v1"
            api_key = ""
            model = args.model or "mock-bench"
        else:
            base_url = args.base_url
            api_key = args.api_key or os.getenv("PRIVACY_BENCH_API_KEY") or ""
            model = args.model

        policy = _load_sample_policy(args.policy)
        rules = engine_mod.load_rules(args.platform)
        base_findings = engine_mod.analyze(policy, args.platform, args.standard)

        ai_mod._CACHE.clear()
        t0 = time.monotonic()
        progress_events = []
        findings = ai_mod.adjudicate(
            policy,
            rules,
            base_findings=base_findings,
            api_key=api_key,
            base_url=base_url,
            model=model,
            standard=args.standard,
            progress=lambda d, t, m: progress_events.append((d, t, m)),
        )
        elapsed = round(time.monotonic() - t0, 3)
        usage = ai_mod.last_usage_summary()
        failed = ai_mod.last_failed_batches()
        n_ai = sum(1 for f in findings if ai_mod._is_ai_note(f.note))
        n_fb = sum(1 for f in findings if "ai-fallback" in (f.note or ""))
        counts = {"conform": 0, "nonconform": 0, "pending": 0, "na": 0}
        for f in findings:
            if f.conclusion == "符合":
                counts["conform"] += 1
            elif f.conclusion == "不符合":
                counts["nonconform"] += 1
            elif f.conclusion == "不适用":
                counts["na"] += 1
            else:
                counts["pending"] += 1

        report = {
            "ok": n_ai > 0 and n_fb == 0,
            "mode": "mock" if args.mock else "live",
            "platform": args.platform,
            "model": model or ai_mod.resolve_model(base_url, model),
            "elapsedSec": elapsed,
            "progressEvents": len(progress_events),
            "aiCount": n_ai,
            "fallbackCount": n_fb,
            "failedBatches": failed,
            "requests": usage.get("requests", 0),
            "retries": usage.get("retries", 0),
            "totalTokens": usage.get("total_tokens", 0),
            "promptTokens": usage.get("prompt_tokens", 0),
            "completionTokens": usage.get("completion_tokens", 0),
            "conclusions": counts,
        }
        print(json.dumps(report, ensure_ascii=False, indent=2 if args.json else None))
        return 0 if report["ok"] else 1
    finally:
        if srv is not None:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
