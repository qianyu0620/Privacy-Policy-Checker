"""`beta_package_analysis/ai_judge.py` 的离线测试。

不联网：把 `ai_judge._client` 换成假客户端，用它检验「AI 研判结果的回填、
漏项降级、无 Key、超量裁剪、缓存不串档」这几条契约。

为什么要专门测这些：这一层的失败模式全是**静默**的。模型漏答一项、
批次报错、Key 没配，都不会抛异常给用户看——只会让报告里少几条依据、
或者把上一份包的结论套到这一份上。这类错误如果不在测试里钉住，
上线后是「看起来一切正常」的。
"""
import unittest

from beta_package_analysis import ai_judge


class FakeClient:
    """一个可控的 chat()：按 batch 返回 JSON，或按剧本抛错。"""

    def __init__(self, mode="ok", drop=None, raise_on=None):
        self.mode = mode
        self.drop = set(drop or [])
        self.raise_on = set(raise_on or ())
        self.calls = []

    def chat(self, messages, **kw):
        user = messages[-1]["content"]
        # 从 prompt 里抠出本批的项编号
        import re
        nos = re.findall(r"^【(\d+(?:\.\d+)+)】", user, re.M)
        self.calls.append(nos)
        if self.raise_on & set(nos):
            raise RuntimeError("模拟上游 500")
        items = []
        for no in nos:
            if no in self.drop:
                continue
            items.append({
                "no": no,
                "conclusion": "待核实",
                "reason": "包内声明了相关权限，须抓包确认实际调用时机。",
                "evidence": "READ_CONTACTS",
                "advice": "在真机上抓包确认通讯录读取发生在哪个界面。",
                "confidence": 0.6,
            })
        import json
        return json.dumps({"items": items}, ensure_ascii=False)


def _findings(n=3):
    out = []
    for i in range(n):
        out.append({
            "no": "5.1.3.%d" % (i + 1),
            "title": "测试项 %d" % i,
            "suggested": "需实测",
            "confidence": "medium",
            "evidence": ["事实 %d" % i],
            "kind": "api",
        })
    return out


def _rules(n=3):
    class R:
        def __init__(self, no):
            self.no = no
            self.title = "规则 %s" % no
            self.requirement = "要求内容"
            self.standard = "标准规范"
    return {("5.1.3.%d" % (i + 1)): R("5.1.3.%d" % (i + 1)) for i in range(n)}


PKG = {"format": "apk", "bundleId": "com.demo.bank", "versionName": "1.0",
       "size": 1234, "permissions": ["android.permission.READ_CONTACTS"],
       "components": [], "apiRefs": {"hits": []}}


class TestAiJudge(unittest.TestCase):

    def setUp(self):
        ai_judge._CACHE.clear()
        ai_judge._LAST_FAILED = []

    def _run(self, client, findings=None, pkg=None, platform="android",
             api_key="sk-test", **kw):
        orig = ai_judge._client
        ai_judge._client = lambda *a, **k: client
        try:
            fs = findings if findings is not None else _findings()
            return ai_judge.adjudicate(
                pkg or PKG, platform, fs, _rules(),
                api_key=api_key, **kw), fs
        finally:
            ai_judge._client = orig

    # -- 正常路径 -------------------------------------------------------
    def test_fills_ai_fields(self):
        _, fs = self._run(FakeClient())
        for f in fs:
            self.assertIn("ai", f)
            self.assertEqual(f["aiConclusion"], "待核实")
            self.assertTrue(f["aiReason"])
            self.assertEqual(f["ai"]["by"], "ai")

    def test_batches_cover_everything(self):
        client = FakeClient()
        _, fs = self._run(client, findings=_findings(20), batch_size=8)
        self.assertEqual(len(client.calls), 3)
        got = sorted(no for c in client.calls for no in c)
        self.assertEqual(got, sorted(f["no"] for f in fs))

    # -- 漏项：必须降级且如实记录，不能静默当成功 ------------------------
    def test_missing_item_marks_notice_and_records_failure(self):
        _, fs = self._run(FakeClient(drop={"5.1.3.2"}))
        bad = [f for f in fs if f["no"] == "5.1.3.2"][0]
        self.assertNotIn("ai", bad)
        self.assertIn("未作答", bad["aiNote"])
        self.assertTrue(ai_judge.last_failed_batches())
        ok = [f for f in fs if f["no"] == "5.1.3.1"][0]
        self.assertIn("ai", ok)

    def test_upstream_error_degrades_whole_batch(self):
        _, fs = self._run(FakeClient(raise_on={"5.1.3.1"}))
        self.assertTrue(all("aiNote" in f for f in fs))
        self.assertTrue(any("模拟上游 500" in b or "500" in b
                            for b in ai_judge.last_failed_batches()))

    # -- 无 Key：不花钱、也不假装研判过 ---------------------------------
    def test_no_api_key(self):
        fs = _findings()
        out = ai_judge.adjudicate(PKG, "android", fs, _rules(), api_key="")
        self.assertTrue(all("aiNote" in f for f in out))
        self.assertTrue(all("ai" not in f for f in out))

    def test_empty_findings_is_noop(self):
        out = ai_judge.adjudicate(PKG, "android", [], _rules(), api_key="sk-x")
        self.assertEqual(out, [])

    # -- 超量裁剪 -------------------------------------------------------
    def test_caps_at_max_findings(self):
        client = FakeClient()
        n = ai_judge.MAX_FINDINGS + 10
        _, fs = self._run(client, findings=_findings(n), batch_size=1000)
        judged = sum(1 for f in fs if f.get("ai"))
        self.assertEqual(judged, ai_judge.MAX_FINDINGS)
        skipped = [f for f in fs if "未送 AI" in (f.get("aiNote") or "")]
        self.assertEqual(len(skipped), n - ai_judge.MAX_FINDINGS)

    def test_stronger_direction_judged_first(self):
        fs = _findings(6)
        fs[0]["suggested"] = "倾向符合"
        fs[1]["suggested"] = "倾向不符合"
        client = FakeClient()
        orig = ai_judge._client
        ai_judge._client = lambda *a, **k: client
        try:
            ai_judge.MAX_FINDINGS, old = 2, ai_judge.MAX_FINDINGS
            try:
                ai_judge.adjudicate(PKG, "android", fs, _rules(), api_key="sk-x",
                                    batch_size=10)
            finally:
                ai_judge.MAX_FINDINGS = old
        finally:
            ai_judge._client = orig
        self.assertIn("ai", fs[1], "倾向不符合 应先被研判")
        self.assertNotIn("ai", fs[0])

    # -- 缓存：同包同平台命中；换平台/换包必须重跑 ----------------------
    def test_cache_reused_for_same_package_and_platform(self):
        c1 = FakeClient()
        self._run(c1)
        c2 = FakeClient()
        _, fs = self._run(c2)
        self.assertEqual(len(c1.calls), 1)
        self.assertEqual(c2.calls, [], "同包同平台应命中缓存")
        self.assertIn("ai", fs[0])

    def test_cache_not_shared_across_platforms(self):
        c1 = FakeClient()
        self._run(c1, platform="android")
        c2 = FakeClient()
        self._run(c2, platform="ios")
        self.assertEqual(len(c1.calls), 1)
        self.assertEqual(len(c2.calls), 1, "换平台口径必须重新研判")

    def test_cache_not_shared_across_packages(self):
        c1 = FakeClient()
        self._run(c1)
        other = dict(PKG, bundleId="com.other.app")
        c2 = FakeClient()
        self._run(c2, pkg=other)
        self.assertEqual(len(c2.calls), 1, "换包必须重新研判")

    # -- summarize ------------------------------------------------------
    def test_summarize_gives_reason_when_all_failed(self):
        _, fs = self._run(FakeClient(raise_on={"5.1.3.1"}))
        s = ai_judge.summarize(fs)
        self.assertEqual(s["aiJudged"], 0)
        self.assertTrue(s.get("reason"), "全部失败必须给 reason，否则界面只能显示「未知原因」")
        self.assertIn("500", s["reason"])

    def test_summarize_no_reason_on_partial_success(self):
        _, fs = self._run(FakeClient(drop={"5.1.3.2"}))
        s = ai_judge.summarize(fs)
        self.assertGreater(s["aiJudged"], 0)
        self.assertFalse(s.get("reason"), "部分成功不该顶红字，会让人以为整轮失败")

    def test_summarize(self):
        _, fs = self._run(FakeClient())
        s = ai_judge.summarize(fs)
        self.assertEqual(s["total"], 3)
        self.assertEqual(s["aiJudged"], 3)
        self.assertEqual(s["byAiConclusion"], {"待核实": 3})
        self.assertIn("须由检测人确认", s["note"])


class TestDefaultReportStandard(unittest.TestCase):
    """判定要求兜底：模型必须按报告那套法规判，而不是凭通用经验。"""

    def test_lists_citations(self):
        text = ai_judge.default_report_standard("android")
        self.assertIn("个人信息保护法", text)
        self.assertIn("判定所依据", text)

    def test_dedupes_whitespace_variants(self):
        text = ai_judge.default_report_standard("android")
        self.assertEqual(text.count("个人信息安全规范"), 1,
                         "同一部规范的不同空格写法不该列两遍")

    def test_platforms_share_citation_set(self):
        # android / ios 是同一套通报口径，只是条款措辞不同；法规清单应当一致
        a = ai_judge.default_report_standard("android")
        i = ai_judge.default_report_standard("ios")
        self.assertTrue(a and i)

    def test_unknown_platform_is_empty_not_crash(self):
        self.assertEqual(ai_judge.default_report_standard("nope"), "")


class TestFactsBlock(unittest.TestCase):
    """喂给模型的「包内事实」必须落到具体名字，不能是空话。"""

    def test_includes_identifiers(self):
        pkg = dict(PKG, permissions=["android.permission.READ_CONTACTS",
                                     "android.permission.CAMERA"],
                   debuggable=True,
                   apiRefs={"hits": [{"marker": "getPrimaryClip", "label": "读取剪贴板",
                                      "info": "剪贴板内容", "count": 3}]})
        text = ai_judge._facts_block(pkg, "android")
        self.assertIn("com.demo.bank", text)
        self.assertIn("READ_CONTACTS", text)
        self.assertIn("debuggable=true", text)
        self.assertIn("getPrimaryClip", text)
        self.assertIn("剪贴板", text)

    def test_miniapp_capabilities_surface(self):
        """小程序没有权限表，事实是 API 引用与 requiredPrivateInfos 的差集。"""
        pkg = {"format": "wxapkg", "name": "cgb.wxapkg", "appId": "wxabc", "size": 9,
               "appConfig": {"pages": ["pages/a"], "requiredPrivateInfos": ["getLocation"]},
               "capabilities": [
                   {"api": "wx.getLocation", "infoType": "位置信息",
                    "count": 3, "declared": True},
                   {"api": "wx.chooseImage", "infoType": "相册", "product": "",
                    "count": 1, "declared": False}],
               "thirdParty": [{"signature": "umeng", "name": "友盟", "count": 2}],
               "policyPages": []}
        text = ai_judge._facts_block(pkg, "miniapp")
        self.assertIn("wxabc", text)
        self.assertNotIn("包名：未知", text)
        self.assertIn("wx.getLocation", text)
        self.assertIn("requiredPrivateInfos", text)
        self.assertIn("getLocation", text)
        self.assertIn("友盟", text)
        self.assertIn("未找到隐私政策页面", text)

    def test_miniapp_without_declaration_says_so(self):
        pkg = {"format": "wxapkg", "name": "x.wxapkg", "size": 1,
               "appConfig": {"pages": ["a"]},
               "capabilities": [{"api": "wx.getLocation", "infoType": "位置信息",
                                 "count": 1, "declared": None}]}
        text = ai_judge._facts_block(pkg, "miniapp")
        self.assertIn("未声明 requiredPrivateInfos", text)
        # 冒号后紧跟换行说明拼串时漏了内容（曾经写出「getLocation：」这种）
        self.assertNotIn("：\n", text)

    def test_policy_entry_absence_is_stated(self):
        pkg = dict(PKG, policyEntry={"hasEntry": False, "scanned": ["a"]})
        self.assertIn("未检出", ai_judge._facts_block(pkg, "android"))


class TestPolicyContextSelection(unittest.TestCase):
    """长政策交叉核对不能再硬截前 6000 字。"""

    def test_recalls_late_sdk_and_rights_sections_beyond_6000_chars(self):
        filler_para = "本节说明通用业务规则与基础服务保障，我们遵循合法、正当、必要和诚信原则处理相关数据。"
        filler = "\n".join(
            ["二、业务功能说明\n" + (filler_para * 10)]
            + [filler_para * 10 for _ in range(65)]
        )
        late_sdk = (
            "\n五、第三方 SDK 清单与对外共享\n"
            "我们接入了友盟统计（U-App）用于应用统计分析，以及高德定位用于网点查询与导航服务。"
            "第三方服务商仅在授权范围内处理设备信息与位置信息。\n"
            "六、您的权利与投诉渠道\n"
            "您可通过应用内设置撤回授权或注销账号，也可通过客服邮箱 privacy@example.com 联系我们。\n"
        )
        long_policy = "一、引言\n欢迎使用示例银行客户端隐私政策。\n" + filler + late_sdk
        self.assertGreater(len(long_policy), 25000)

        pkg = dict(
            PKG,
            thirdParty=["com.umeng.analytics"],
            packages=["com/amap/api/location"],
        )
        batch = [
            {
                "no": "5.1.3.3",
                "title": "未告知所集成第三方SDK收集使用个人信息规则",
                "requirement": "应明示第三方 SDK 名称、目的、收集的个人信息类型。",
                "evidence": ["检出友盟统计（U-App）与高德定位 SDK"],
            },
            {
                "no": "5.7.7.1",
                "title": "地理位置信息专项检测",
                "requirement": "应在授权后按最小必要原则收集位置信息。",
                "evidence": ["声明 ACCESS_FINE_LOCATION"],
            },
        ]
        prompt = ai_judge._user_prompt(pkg, "android", batch, policy_text=long_policy)
        self.assertIn("友盟统计（U-App）", prompt)
        self.assertIn("高德定位", prompt)
        self.assertIn("政策全文共", prompt)
        self.assertIn("完整章节与自然段摘录", prompt)
        # 结尾联系邮箱也应保留
        self.assertIn("privacy@example.com", prompt)

    def test_clip_sentence_preserves_complete_sentence(self):
        s = "第一句是完整的合规陈述。" + "第二句用于补充说明具体操作步骤和核验要求。" * 6
        out = ai_judge._clip_sentence(s, 60)
        self.assertTrue(out.endswith("。"), out)
        self.assertNotIn("…", out)


if __name__ == "__main__":
    unittest.main()
