#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""WebUI 回归：把界面能触发的每条请求都打一遍，断言关键契约。

为什么单独写一个：插件的 selftest_ai.py 测的是引擎与 AI 打桩，
测不到 HTTP 层（上传、下载护栏、导出目录绑定、供应商预设完整性）。
这些恰恰是最容易在重构里悄悄坏掉、而用户只看到「导出的文件空白」的部分。

用法：
    python scripts/selftest_web.py            # 用临时端口起服务，测完关掉
"""
import base64
import io
import json
import os
import shutil
import struct
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
if HERE not in sys.path:
    sys.path.insert(0, HERE)

PASS = []
FAIL = []


def check(name, cond, extra=""):
    if cond:
        PASS.append(name)
        print("  [PASS] %s" % name)
    else:
        FAIL.append(name)
        print("  [FAIL] %s %s" % (name, extra))


def post(base, path, payload):
    req = urllib.request.Request(
        base + path,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=180) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(body)
        except Exception:
            return e.code, {"raw": body}


def get(base, path, timeout=60):
    with urllib.request.urlopen(base + path, timeout=timeout) as r:
        return r.status, r.read()


def main():
    import webui.server as S
    from urllib.parse import quote
    from privacy_compliance import projects as PS
    from privacy_compliance import flag as flag_mod

    tmp_root = tempfile.mkdtemp(prefix="pcweb-selftest-")
    out_dir = os.path.join(tmp_root, "out")
    os.makedirs(out_dir, exist_ok=True)
    old_out = S.OUT_DIR
    old_proj_dir = PS.DIR
    old_flag_file = flag_mod.STATE_FILE
    S.OUT_DIR = out_dir
    PS.DIR = os.path.join(tmp_root, "projects")
    flag_mod.STATE_FILE = os.path.join(tmp_root, "beta.json")
    httpd = S.ThreadingHTTPServer(("127.0.0.1", 0), S.Handler)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    time.sleep(0.2)
    base = "http://127.0.0.1:%d" % port
    demo = os.path.join(ROOT, "examples", "demo_policy.txt")
    try:
        return _run_checks(S, PS, flag_mod, base, out_dir, demo, quote)
    finally:
        httpd.shutdown()
        httpd.server_close()
        S.OUT_DIR = old_out
        PS.DIR = old_proj_dir
        flag_mod.STATE_FILE = old_flag_file
        shutil.rmtree(tmp_root, ignore_errors=True)


def _run_checks(S, PS, flag_mod, base, out_dir, demo, quote):

    print("\n[1] 静态与健康检查")
    st, body = get(base, "/")
    check("首页 200", st == 200 and b"<html" in body.lower())
    st, body = get(base, "/static/app.js")
    check("app.js 200", st == 200 and b"function" in body)
    st, body = get(base, "/static/style.css")
    # 断言的是样式契约而不是具体配色：「令牌 + 条目容器 + 结论色」三者缺一
    # 界面就塌（--bad/--warn/--ok 决定 .item 左侧竖条的语义色）。
    check("style.css 200", st == 200 and b"--bad" in body and b".item" in body and b".panel" in body)
    st, body = get(base, "/static/chrome.js")
    check("chrome.js 200", st == 200 and b"pc-theme" in body and b"steps" in body)
    st, raw = get(base, "/api/health")
    health = json.loads(raw.decode())
    check("health ok", health.get("ok") is True)
    provs = health.get("providers") or {}
    check("供应商预设 >= 6 家", len(provs) >= 6, str(len(provs)))
    need = {"deepseek", "custom", "ollama"}
    check("必备预设含 deepseek/custom/ollama", need <= set(provs), str(set(provs)))
    custom = provs.get("custom") or {}
    check("custom 允许空 baseUrl（用户自填）", custom.get("baseUrl") == "")
    for k, v in provs.items():
        if k == "custom":
            continue
        if not (v.get("baseUrl") or "").startswith("http"):
            check("预设 %s 的 baseUrl 合法" % k, False, str(v.get("baseUrl")))
    check("providerNote 字段齐备", all("note" in v for v in provs.values()))

    print("\n[2] 环境自检 /api/probe")
    st, raw = get(base, "/api/probe")
    probe = json.loads(raw.decode())
    check("probe ok", probe.get("ok") is True)
    bad = [c for c in probe.get("checks", []) if not c.get("ok")]
    check("模板与依赖齐全", not bad, str(bad))
    expected_counts = {
        "weixin": 97, "gzghao": 97, "zhifubao": 97,
        "miniapp": 182, "harmony": 182,
        "android": 184, "ios": 184,
    }
    actual_counts = {k: probe["platforms"].get(k, {}).get("rules") for k in expected_counts}
    check("七平台规则数量完整准确", actual_counts == expected_counts, str(actual_counts))

    print("\n[3] 政策上传 /api/upload")
    data = open(demo, "rb").read()
    st, res = post(base, "/api/upload", {
        "fileName": "demo_policy.txt",
        "fileBase64": base64.b64encode(data).decode(),
    })
    pol = res.get("policy") or {}
    check("txt 上传解析", res.get("ok") is True and len(pol.get("sections") or []) > 3,
          str(res)[:200])
    st, res = post(base, "/api/upload", {
        "fileName": "evil.exe", "fileBase64": base64.b64encode(b"MZ").decode()})
    check("非法扩展名被拒 400", st == 400 and "不支持" in (res.get("error") or ""))

    print("\n[4] 分析 /api/analyze（规则引擎，不打 AI）")
    t0 = time.time()
    st, an = post(base, "/api/analyze", {
        "platform": "weixin", "standard": "strict", "useAi": False,
        "productName": "示例银行信用卡服务号",
        "path": demo,
    })
    cost = time.time() - t0
    check("analyze 200", st == 200 and an.get("ok") is True, str(an)[:200])
    check("返回 97 行", len(an.get("rows") or []) == 97)
    check("纯规则耗时 < 5s", cost < 5, "%.2fs" % cost)
    stt = an.get("stats") or {}
    check("统计自洽（各桶之和 = 总数）",
          stt.get("conform", 0) + stt.get("nonconform", 0) + stt.get("pending", 0) +
          stt.get("na", 0) == stt.get("total", -1), str(stt))
    wl = an.get("worklistStats") or {}
    check("产出了待人工清单", wl.get("needed", 0) > 0, str(wl))
    check("待人工清单分了三类活", len(wl.get("byKind") or {}) >= 2, str(wl.get("byKind")))
    rows_by_no = {r["no"]: r for r in an["rows"]}
    check("5.3.1.4/5.3.1.5 对立收口生效",
          sum(1 for r in an["rows"] if r["conclusion"] == "不适用") == 1,
          str([r["no"] for r in an["rows"] if r["conclusion"] == "不适用"]))
    manual = [r for r in an["rows"] if r.get("mode") == "manual"]
    check("默认人工项都标了 manual（39 项指定 + 4 项纯实测 = 43）",
          len(manual) == 43, str(len(manual)))
    kinds = set((an.get("worklistStats") or {}).get("byKind") or {})
    check("默认人工项归入「人工操作」", "人工操作" in kinds, str(kinds))
    check("人工项结论都不是「符合」",
          all(r["conclusion"] != "符合" for r in manual))

    print("\n[5] 宽松口径 /api/analyze")
    st, an_len = post(base, "/api/analyze", {
        "platform": "weixin", "standard": "lenient", "useAi": False,
        "productName": "示例银行信用卡服务号", "path": demo,
    })
    check("lenient 200", st == 200 and an_len.get("standard") == "lenient")
    check("宽松档不符合数不多于严格档",
          (an_len.get("stats") or {}).get("nonconform", 0) <=
          (an.get("stats") or {}).get("nonconform", 0),
          "%s vs %s" % ((an_len.get("stats") or {}).get("nonconform"),
                        (an.get("stats") or {}).get("nonconform")))

    print("\n[6] 导出 /api/export")
    st, ex = post(base, "/api/export", {
        "platform": "weixin", "standard": "strict",
        "productName": "示例银行信用卡服务号",
        "appName": "示例银行信用卡服务号",
        "info": {"name": "示例银行信用卡服务号", "type": "金融营销",
                 "wechat_id": "gh_0000000000",
                 "cert_subject": "示例银行股份有限公司",
                 "account_type": "企业认证"},
        "rows": an["rows"],
    })
    check("export 200", st == 200 and ex.get("ok") is True, str(ex)[:300])
    docx_path = (ex.get("docx") or {}).get("path", "")
    xlsx_path = (ex.get("xlsx") or {}).get("path", "")
    check("docx 落在导出目录内", docx_path.startswith(out_dir), docx_path)
    check("xlsx 落在导出目录内", xlsx_path.startswith(out_dir), xlsx_path)
    check("docx 体积合理（>100KB）", (ex.get("docx") or {}).get("size", 0) > 100000)
    check("文件名带检测对象名称", "示例银行信用卡服务号" in os.path.basename(docx_path))
    with zipfile.ZipFile(docx_path) as z:
        names = z.namelist()
        doc_xml = z.read("word/document.xml").decode("utf-8", "replace")
    check("docx 是合法 zip 且含正文", "word/document.xml" in names and len(doc_xml) > 50000)
    check("正文含 97 项标题之一", "5.1.1.1" in doc_xml or "检测项" in doc_xml)
    check("正文含检测对象名称", "示例银行信用卡服务号" in doc_xml)
    with zipfile.ZipFile(xlsx_path) as z:
        check("xlsx 是合法 zip", "xl/workbook.xml" in z.namelist())

    print("\n[7] 下载 /api/download")
    st, blob = get(base, "/api/download?path=" + quote(docx_path))
    check("docx 下载 200", st == 200)
    check("下载字节数与磁盘一致", len(blob) == os.path.getsize(docx_path),
          "%d vs %d" % (len(blob), os.path.getsize(docx_path)))
    try:
        get(base, "/api/download?path=/etc/passwd")
        check("越界路径被拒", False)
    except urllib.error.HTTPError as e:
        check("越界路径被拒 403", e.code == 403, str(e.code))
    try:
        get(base, "/api/download?path=" + quote(out_dir + "/../../../etc/passwd"))
        check("路径穿越被拒", False)
    except urllib.error.HTTPError as e:
        check("路径穿越被拒 403", e.code == 403, str(e.code))
    # 浏览器/urllib 会先把 .. 规范化掉，所以这里直接把规范化后的裸路径喂进去，
    # 模拟「已经绕过 URL 层、直接请求 /static/server.py」的场景。
    try:
        get(base, "/static/server.py")
        check("静态目录外的文件被拒", False)
    except urllib.error.HTTPError as e:
        check("静态目录外的文件被拒（404/403）", e.code in (403, 404), str(e.code))

    print("\n[8] 模型连通性 /api/test-model（参数校验，不打真网）")
    st, res = post(base, "/api/test-model", {"baseUrl": "", "apiKey": "x", "model": "y"})
    check("空 baseUrl 被拒 400", st == 400 and "baseUrl" in (res.get("error") or ""))
    st, res = post(base, "/api/test-model", {"baseUrl": "https://x.example", "apiKey": "x", "model": ""})
    check("空 model 被拒 400", st == 400 and "模型" in (res.get("error") or ""))

    print("\n[9] AI 降级不谎报（本地模拟 401，不依赖外网）")
    class _Mock401(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass
        def do_POST(self):
            ln = int(self.headers.get("Content-Length") or 0)
            if ln > 0:
                self.rfile.read(ln)
            body = b'{"error":{"message":"invalid api key"}}'
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    mock_srv = ThreadingHTTPServer(("127.0.0.1", 0), _Mock401)
    mock_port = mock_srv.server_address[1]
    threading.Thread(target=mock_srv.serve_forever, daemon=True).start()
    try:
        st, an_ai = post(base, "/api/analyze", {
            "platform": "weixin", "standard": "strict", "useAi": True,
            "apiKey": "sk-invalid-key-for-selftest",
            "baseUrl": "http://127.0.0.1:%d/v1" % mock_port, "model": "deepseek-chat",
            "productName": "示例银行信用卡服务号", "path": demo,
        })
    finally:
        mock_srv.shutdown()
        mock_srv.server_close()
    ai = (an_ai.get("ai") or {})
    if ai.get("used") is False:
        check("AI 全失败时 used=False（不谎报）", True)
        check("降级时仍返回 97 行", len(an_ai.get("rows") or []) == 97)
    else:
        check("AI 全失败时 used=False（不谎报）", False, str(ai)[:200])

    print("\n[10] 项目库：自动保存 / 恢复 / 列表 / 删除 / 越权")
    st, raw = get(base, "/api/projects")
    lst = json.loads(raw.decode())
    check("空项目库返回 ok", lst.get("ok") is True and lst.get("projects") == [])
    st, saved = post(base, "/api/projects/save", {
        "name": "自测项目", "platform": "weixin", "standard": "strict",
        "productName": "示例银行服务号", "policyText": "政策正文" * 50,
        "stats": {"total": 97, "nonconform": 10},
        "overrides": {"5.1.4.2": {"conclusion": "符合"}},
    })
    pid = saved.get("id")
    check("新建项目拿到 id", st == 200 and bool(pid))
    st, saved2 = post(base, "/api/projects/save", {
        "id": pid, "policyText": "改后的正文", "overrides": {"5.2.4.1": {"process": "x"}},
    })
    check("局部更新保留 id", saved2.get("id") == pid)
    st, raw = get(base, "/api/projects/" + pid)
    proj = json.loads(raw.decode()).get("project") or {}
    check("恢复后正文是新的", proj.get("policyText") == "改后的正文")
    check("恢复后覆盖项合并且在", set((proj.get("overrides") or {})) == {"5.2.4.1", "5.1.4.2"})
    check("恢复后元信息未丢", proj.get("productName") == "示例银行服务号")
    st, raw = get(base, "/api/projects")
    lst = json.loads(raw.decode()).get("projects") or []
    check("列表含该项目且带统计", len(lst) == 1 and lst[0].get("stats", {}).get("total") == 97)
    check("列表不回传政策全文（只回字数）", "policyText" not in lst[0])
    try:
        get(base, "/api/projects/" + "z" * 12)
        check("不存在的项目 404", False)
    except urllib.error.HTTPError as e:
        check("不存在的项目 404", e.code == 404, str(e.code))
    st, res = post(base, "/api/projects/%s/delete" % pid, {})
    check("删除项目", res.get("deleted") is True)
    st, raw = get(base, "/api/projects")
    check("删除后列表为空", json.loads(raw.decode()).get("projects") == [])

    print("\n[11] 现场校验指引（onsite）")
    st, an_on = post(base, "/api/analyze", {
        "platform": "weixin", "standard": "strict", "useAi": False,
        "productName": "示例银行服务号", "path": demo,
    })
    rows_on = an_on.get("rows") or []
    check("每行都带 onsite", all(r.get("onsite") for r in rows_on))
    kinds = set()
    for r in rows_on:
        kinds.add((r.get("onsite") or {}).get("kind"))
    check("现场类别覆盖 UI/互证/抓包",
          {"界面操作", "界面+政策互证", "界面+抓包"} <= kinds, str(kinds))
    sample = next((r for r in rows_on if r["no"] == "5.1.4.2"), None)
    check("5.1.4.2 有现场步骤", bool(sample and (sample["onsite"].get("how") or [])))
    wl_on = an_on.get("worklist") or []
    check("待办项带 onsite", all("onsite" in w for w in wl_on))

    # ------------------------------------------------------------------
    # 4) 整改建议 / 截图指引 / SDK 清单 / 服务类型互斥 / 人工与复核分组
    # ------------------------------------------------------------------
    nc = [r for r in rows_on if r["conclusion"] == "不符合"]
    check("不符合项都有整改建议", bool(nc) and all(
        (r.get("advice") or "").strip() not in ("", "无") for r in nc),
        str([r["no"] for r in nc if (r.get("advice") or "").strip() in ("", "无")]))
    check("整改建议是整改动作", all("建议" in r["advice"] or "应" in r["advice"] for r in nc))
    cf = [r for r in rows_on if r["conclusion"] == "符合"]
    check("符合项都带截图指引", bool(cf) and all(r.get("shotHint") for r in cf),
        str([r["no"] for r in cf if not r.get("shotHint")])[:200])
    has_head = [r for r in cf if "部分" in (r.get("shotHint") or "")]
    check("截图指引定位到小标题", len(has_head) >= max(1, len(cf) // 3),
        "%d/%d" % (len(has_head), len(cf)))
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from privacy_compliance import redact
    check("截图指引不含私有专名",
          not any(redact.find_leaks(r.get("shotHint") or "") for r in rows_on))

    # 服务类型互斥：类型栏决定 5.3.1.4 / 5.3.1.5 谁不适用
    def _pair(app_type):
        _st, an = post(base, "/api/analyze", {
            "platform": "weixin", "standard": "strict", "useAi": False,
            "productName": "示例银行服务号", "path": demo, "appType": app_type})
        d = {r["no"]: r["conclusion"] for r in an.get("rows") or []}
        return d.get("5.3.1.4"), d.get("5.3.1.5"), an.get("serviceType")
    a4, a5, svc = _pair("金融营销 / 信用卡服务")
    check("非常见类型：5.3.1.4 不适用", a4 == "不适用", "%s/%s/%s" % (a4, a5, svc))
    check("非常见类型：5.3.1.5 保留", a5 != "不适用", "%s/%s" % (a4, a5))
    b4, b5, svc2 = _pair("手机银行")
    check("常见类型：5.3.1.5 不适用", b5 == "不适用", "%s/%s/%s" % (b4, b5, svc2))
    check("常见类型：5.3.1.4 保留", b4 != "不适用", "%s/%s" % (b4, b5))
    c4, c5, svc3 = _pair("")
    check("类型空缺时按「一项符合另一项不适用」", "不适用" in (c4, c5), "%s/%s/%s" % (c4, c5, svc3))

    # 第三方 SDK 清单
    sdk_text = "1. 极光推送：消息推送\n2. 友盟统计：数据统计\n3. 微信支付：支付"
    _st, an_sdk = post(base, "/api/analyze", {
        "platform": "weixin", "standard": "strict", "useAi": False,
        "productName": "示例银行服务号", "path": demo, "sdkText": sdk_text})
    cmp_ = an_sdk.get("sdk") or {}
    check("SDK 清单被解析", (cmp_.get("total") or 0) == 3, str(cmp_)[:200])
    check("SDK 比对给出未提及清单", isinstance(cmp_.get("missing"), list))
    touched = cmp_.get("touchedNos") or []
    check("SDK 结论写进涉及第三方的项", bool(touched), str(touched))
    hit_row = next((r for r in an_sdk.get("rows") or [] if r["no"] in touched), None)
    check("涉及第三方的行带比对说明",
          bool(hit_row and "SDK 清单比对" in (hit_row.get("process") or "")),
          str(hit_row and hit_row.get("process"))[:160])
    _st, sdk_none = post(base, "/api/analyze", {
        "platform": "weixin", "standard": "strict", "useAi": False,
        "productName": "示例银行服务号", "path": demo})
    check("未给清单时不做 SDK 结论", (sdk_none.get("sdk") is None))

    # 人工 / 复核分组
    wl = an_on.get("worklist") or []
    groups = {w.get("group") for w in wl if w.get("needed")}
    check("待办分成需人工操作与带复核", groups == {"manual", "review"}, str(groups))
    manual_rows = [w for w in wl if w.get("group") == "manual"]
    check("需人工操作里没有已定论的复核项", all(
        (next(r for r in rows_on if r["no"] == w["no"])["conclusion"] == "待核实")
        for w in manual_rows))
    stats_g = (an_on.get("worklistStats") or {}).get("byGroup") or {}
    check("统计给出两组数量", set(stats_g) == {"manual", "review"}, str(stats_g))

    # 投诉通道项：政策写了投诉渠道即视为通过判据（结论仍待复核）
    r842 = next((r for r in rows_on if r["no"] == "5.8.4.2"), None)
    check("5.8.4.2 只要有投诉渠道即不判不符合",
          r842 and r842["conclusion"] in ("符合", "待核实"), str(r842 and r842["conclusion"]))

    # 外网抓取守卫：非 http(s)、本机、内网一律拒绝
    for bad, why in (("ftp://x/y", "只支持"), ("http://127.0.0.1:1/x", "内网"),
                     ("http://localhost/x", "内网")):
        try:
            _st, res = post(base, "/api/fetch-url", {"url": bad})
            check("抓取守卫拦住 %s" % bad, res.get("ok") is False and why in
                  (res.get("error") or ""), str(res)[:140])
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace")
            check("抓取守卫拦住 %s" % bad, why in body, body[:120])

    # 安装包流式通路：帧格式 = 4 字节大端选项长度 + 选项 JSON + 文件字节。
    # 这条通路存在的理由就是「大包不 base64、不落盘」，所以必须用原始字节打，
    # 不能图省事走 post() 的 JSON —— 那样测到的仍是旧通路。
    def stream(body):
        req = urllib.request.Request(
            base + "/api/artifact/parse-stream?name=stream.apk",
            data=body, method="POST",
            headers={"Content-Type": "application/octet-stream"},
        )
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            try:
                return e.code, json.loads(raw)
            except Exception:
                return e.code, {"raw": raw}

    prev_flag = flag_mod.is_enabled().get("enabled")
    flag_mod.set_enabled(True)
    try:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("AndroidManifest.xml", '<manifest package="com.example.stream"/>')
        fake = buf.getvalue()
        opts = json.dumps({"name": "stream.apk", "platform": "android", "useAi": False}).encode("utf-8")
        st, res = stream(struct.pack(">I", len(opts)) + opts + fake)
        check("流式解析回 200 且 ok", st == 200 and res.get("ok") is True, str(res)[:160])
        check("流式解析收到的字节数与上传的一致", res.get("size") == len(fake), str(res.get("size")))

        st, res = stream(struct.pack(">I", 7) + b"{bad}" + fake)
        check("选项区不是 JSON 时回 400 bad-request",
              st == 400 and res.get("code") == "bad-request", str(res)[:160])

        flag_mod.set_enabled(False)
        st, res = stream(struct.pack(">I", len(opts)) + opts + fake)
        check("开关关闭时流式通路回 404 beta-disabled",
              st == 404 and res.get("code") == "beta-disabled", str(res)[:160])
    finally:
        flag_mod.set_enabled(prev_flag)

    print("\n" + "=" * 60)
    print("通过 %d 项，失败 %d 项" % (len(PASS), len(FAIL)))
    if FAIL:
        for f in FAIL:
            print("  失败：" + f)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
