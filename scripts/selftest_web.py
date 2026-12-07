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
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
import zipfile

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

    out_dir = os.path.join("/tmp", "pcweb-selftest-%d" % os.getpid())
    os.makedirs(out_dir, exist_ok=True)
    S.OUT_DIR = out_dir
    httpd = S.ThreadingHTTPServer(("127.0.0.1", 0), S.Handler)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    time.sleep(0.4)
    base = "http://127.0.0.1:%d" % port
    demo = os.path.join(ROOT, "examples", "demo_policy.txt")

    print("\n[1] 静态与健康检查")
    st, body = get(base, "/")
    check("首页 200", st == 200 and b"<html" in body.lower())
    st, body = get(base, "/static/app.js")
    check("app.js 200", st == 200 and b"function" in body)
    st, body = get(base, "/static/style.css")
    check("style.css 200", st == 200 and b"--accent" in body)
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
    check("两平台规则各 97 项",
          probe["platforms"]["weixin"]["rules"] == 97 and
          probe["platforms"]["zhifubao"]["rules"] == 97)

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

    print("\n[9] AI 降级不谎报（假 Key 走真网，允许网络失败）")
    st, an_ai = post(base, "/api/analyze", {
        "platform": "weixin", "standard": "strict", "useAi": True,
        "apiKey": "sk-invalid-key-for-selftest",
        "baseUrl": "https://api.deepseek.com", "model": "deepseek-chat",
        "productName": "示例银行信用卡服务号", "path": demo,
    })
    ai = (an_ai.get("ai") or {})
    if ai.get("used") is False:
        check("AI 全失败时 used=False（不谎报）", True)
        check("降级时仍返回 97 行", len(an_ai.get("rows") or []) == 97)
    else:
        check("AI 全失败时 used=False（不谎报）", False, str(ai)[:200])

    print("\n[10] 项目库：自动保存 / 恢复 / 列表 / 删除 / 越权")
    import tempfile
    from privacy_compliance import projects as PS
    old_dir = PS.DIR
    tmp_home = tempfile.mkdtemp(prefix="pcproj-")
    PS.DIR = os.path.join(tmp_home, "projects")
    try:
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
    finally:
        PS.DIR = old_dir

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

    httpd.shutdown()
    print("\n" + "=" * 60)
    print("通过 %d 项，失败 %d 项" % (len(PASS), len(FAIL)))
    if FAIL:
        for f in FAIL:
            print("  失败：" + f)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
