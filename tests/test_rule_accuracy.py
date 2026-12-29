"""规则准确度回归：以两份已签字的真实报告为基准。

这些用例的存在理由：工具曾经在**用户自己签字的两份报告**上给出与报告
相反的结论，而当时所有单元测试都是绿的——因为它们只验证「引擎能跑」，
不验证「答案对不对」。规则库里一个占位词、一条判不对的 kw_none，
都不会让任何测试变红，只会让报告错。

因此这里把「两份真实政策 → 应当判不符合的检测项」钉成基线。
改规则库时这些用例会失败，提醒你回头看一眼真实报告的结论有没有被改坏。
"""
import os
import unittest

from privacy_compliance import engine
from privacy_compliance.engine import DATA_DIR
from privacy_compliance.policy import load_policy

# 基准政策来自已签字的真实交付报告，属于客户材料，**不进仓库**。
# 本机复现时用环境变量指过去，仓库里不留任何真实路径与机构名：
#   PRIVACY_WX_POLICY=.../某服务号隐私政策.docx
#   PRIVACY_ZFB_POLICY=.../某生活号隐私政策.docx
# 没设变量或文件不存在时，依赖真实样本的用例自动 skip（不是失败）。
WX_POLICY = os.environ.get("PRIVACY_WX_POLICY", "")
ZFB_POLICY = os.environ.get("PRIVACY_ZFB_POLICY", "")


def _has(path):
    return bool(path) and os.path.exists(path)


NEED_WX = unittest.skipUnless(_has(WX_POLICY), "未提供 PRIVACY_WX_POLICY，跳过真实样本回归")
NEED_ZFB = unittest.skipUnless(_has(ZFB_POLICY), "未提供 PRIVACY_ZFB_POLICY，跳过真实样本回归")

# 真实报告里判「不符合」的项，及其判定方式。
# policy = 仅凭政策文本就能定；manual = 报告作者本人实测/抓包后才定的。
WX_REAL = {
    "5.1.2.4": "policy", "5.2.4.1": "policy", "5.2.4.4": "policy",
    "5.2.4.5": "policy",
    "5.2.4.2": "manual", "5.2.4.3": "manual",
}
ZFB_REAL = {
    "5.1.1.3": "policy", "5.1.2.4": "policy", "5.1.3.2": "policy",
    "5.2.4.1": "policy", "5.2.4.4": "policy", "5.2.4.5": "policy",
    "5.2.3.2": "manual", "5.2.4.2": "manual", "5.2.4.3": "manual",
    "5.3.1.7": "manual",
}


def _nonconform(policy_path, platform, standard="strict"):
    policy = load_policy(policy_path)
    return {f.no for f in engine.analyze(policy, platform, standard=standard)
            if f.conclusion == "不符合"}


class RuleAccuracyTest(unittest.TestCase):
    """规则库必须复现真实报告的结论。"""

    def test_no_placeholder_keywords(self):
        """规则里不允许出现「某银行」这类脱敏占位词。

        占位词永远不可能出现在真实政策里，挂着它的 kw_all / kw_any 会让
        该项恒判不符合（或恒判符合），而且不会有任何报错。
        """
        for platform in ("weixin", "gzghao", "zhifubao", "miniapp", "harmony", "android", "ios"):
            for rule in engine.load_rules(platform):
                for chk in rule.checks:
                    for kw in chk.keywords:
                        self.assertNotIn(
                            "某", kw,
                            "规则 %s（%s）的关键词「%s」是报告里的脱敏占位词，"
                            "真实政策永远不会这样写，会导致判定恒错"
                            % (rule.no, platform, kw))
                lenient_block = getattr(rule, "lenient", None) or {}
                for chk in lenient_block.get("checks") or []:
                    for kw in chk.keywords:
                        self.assertNotIn("某", kw, "%s(%s) lenient 关键词含占位词" % (rule.no, platform))

    def test_items_text_has_no_bracket_placeholder(self):
        """条目标题/要求里不允许残留「〈第三方小程序〉」这类脱敏占位符。

        真实产出里写的是「跳转第三方小程序 / H5 / 外链未提示信息共享风险」，
        占位符会原样进报告标题和汇总表 E 列，是会被客户看到的硬伤。
        """
        import json
        import os
        for platform in ("weixin", "zhifubao", "gzghao", "miniapp",
                         "harmony", "app", "android", "ios"):
            path = os.path.join(DATA_DIR, "items_%s.json" % platform)
            if not os.path.exists(path):
                continue
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            items = data if isinstance(data, list) else data["items"]
            for it in items:
                for field in ("title", "requirement"):
                    text = it.get(field) or ""
                    self.assertNotIn(
                        "〈", text,
                        "%s 的 %s.%s 里残留占位符：%s"
                        % (platform, it["no"], field, text[:40]))

    def test_no_placeholder_in_visible_text(self):
        """报告的结论说明与整改建议里不能出现「某银行」这类占位词。

        用户会把这些文字直接贴进交付报告，占位词一旦漏进去就是事故。
        """
        for platform in ("weixin", "gzghao", "zhifubao", "miniapp", "harmony", "android", "ios"):
            for rule in engine.load_rules(platform):
                for field in ("pass_note", "fail_note", "advice", "advice_pass"):
                    text = getattr(rule, field, "") or ""
                    self.assertNotIn(
                        "某银行", text,
                        "%s 的 %s（%s）含脱敏占位词，会原样出现在报告里"
                        % (rule.no, platform, field))
                    self.assertNotIn(
                        "〈", text,
                        "%s 的 %s（%s）含脱敏占位符〈，会原样出现在报告里"
                        % (rule.no, platform, field))
                for t in (rule.topic or []):
                    self.assertNotIn("某银行", t, "%s(%s) topic 含占位词" % (rule.no, platform))
                    self.assertNotIn("〈", t, "%s(%s) topic 含占位符" % (rule.no, platform))
                if platform in ("miniapp", "harmony", "android", "ios"):
                    for field in ("pass_note", "fail_note", "advice"):
                        text = getattr(rule, field, "") or ""
                        for bad in ("支付宝", "生活号", "服务号", "公众号"):
                            self.assertNotIn(bad, text, "%s(%s).%s 泄漏他端术语 %s" % (rule.no, platform, field, bad))
                    for t in (rule.topic or []):
                        for bad in ("支付宝", "生活号", "服务号", "公众号"):
                            self.assertNotIn(bad, t, "%s(%s) topic 泄漏他端术语 %s" % (rule.no, platform, bad))

    @NEED_WX
    def test_weixin_matches_signed_report(self):
        got = _nonconform(WX_POLICY, "weixin")
        want = {no for no, kind in WX_REAL.items() if kind == "policy"}
        self.assertEqual(got, want,
                         "微信侧政策可判定项与真实报告不一致；"
                         "多出来的是误报，缺的是漏报")

    @NEED_ZFB
    def test_zhifubao_matches_signed_report(self):
        got = _nonconform(ZFB_POLICY, "zhifubao")
        want = {no for no, kind in ZFB_REAL.items() if kind == "policy"}
        self.assertEqual(got, want,
                         "支付宝侧政策可判定项与真实报告不一致")

    @unittest.skipUnless(_has(WX_POLICY) and _has(ZFB_POLICY),
                         "未提供真实样本路径，跳过真实样本回归")
    def test_manual_items_stay_pending(self):
        """真实报告靠实测定的项，工具不得擅自下「不符合」的结论。

        工具没见过真机，把这些判成不符合就是在替检测人签字。
        """
        for platform, path, real in (
                ("weixin", WX_POLICY, WX_REAL),
                ("zhifubao", ZFB_POLICY, ZFB_REAL)):
            policy = load_policy(path)
            findings = {f.no: f for f in engine.analyze(policy, platform, "strict")}
            for no, kind in real.items():
                if kind != "manual":
                    continue
                self.assertNotEqual(
                    findings[no].conclusion, "不符合",
                    "%s 的 %s 需要本人实测才能定论，工具不能直接判不符合"
                    % (platform, no))

    def test_cross_border_rule_consistent_across_platforms(self):
        """同一份「只写存境内、从未提出境」的政策，两个平台口径必须一致。

        曾经的 bug：微信侧只要命中「存储于中国境内」就算过，支付宝侧却
        要求明确声明是否出境 —— 同一段文字换个平台结论就反了。
        """
        fake = ("我们所收集的个人信息将存储于中国境内，并依据法律法规保存。"
                "我们采取加密措施保护您的个人信息。")
        from privacy_compliance.policy import Policy as P
        policy = P(name="t", full_text=fake, n_chars=len(fake))
        verdicts = {}
        for platform in ("weixin", "zhifubao"):
            rules = {r.no: r for r in engine.load_rules(platform)}
            verdicts[platform] = engine.eval_rule(
                rules["5.1.2.4"], policy, "strict").conclusion
        self.assertEqual(verdicts["weixin"], verdicts["zhifubao"],
                         "5.1.2.4 在两个平台给出相反结论：%s" % verdicts)
        self.assertEqual(verdicts["weixin"], "不符合",
                         "只说「存储于中国境内」、从未明确声明是否出境，"
                         "按真实报告口径应判不符合")

    def test_cross_border_declared_passes(self):
        """明确声明「不涉及出境」的政策应当通过，不能矫枉过正。"""
        for phrase in ("本服务号不涉及个人信息出境",
                       "我们不会向境外提供您的个人信息",
                       "个人信息出境情形：无"):
            fake = "我们所收集的个人信息将存储于中国境内。" + phrase + "。"
            from privacy_compliance.policy import Policy as P
            policy = P(name="t", full_text=fake, n_chars=len(fake))
            rules = {r.no: r for r in engine.load_rules("weixin")}
            got = engine.eval_rule(rules["5.1.2.4"], policy, "strict").conclusion
            self.assertEqual(got, "符合",
                             "已明确声明「%s」却仍判 %s" % (phrase, got))

    def test_shared_rules_item_not_failed_by_wording_conflict(self):
        """5.1.1.1 问的是「有没有收集使用规则」。

        政策里同时出现「不与第三方共享」与「SDK方使用」属于共享范围的
        表述矛盾，那是另一项的事；不能因此判「根本没有规则」。
        """
        fake = ("我们制定了本隐私政策，说明我们如何收集、使用、存储您的个人信息。"
                "这些SDK可能会收集您的个人信息，收集的信息仅供我行使用，不与第三方共享。"
                "共享方式：SDK本机采集，SDK方使用。")
        from privacy_compliance.policy import Policy as P
        policy = P(name="t", full_text=fake, n_chars=len(fake))
        rules = {r.no: r for r in engine.load_rules("weixin")}
        got = engine.eval_rule(rules["5.1.1.1"], policy, "strict").conclusion
        self.assertEqual(got, "符合",
                         "政策明明有完整的收集使用规则，却因措辞矛盾被判定"
                         "「无收集使用规则」")

    def test_financial_third_party_uses_real_wording(self):
        """5.5.2.5 要能认出真实银行政策的写法。"""
        fake = ("我们可能会使用上述信息向中国人民银行金融信用信息基础数据库"
                "和其他合法设立的征信机构（包括：百行征信有限公司、朴道征信有限公司）"
                "查询您的信用信息。我们会评估该第三方的合法性、正当性、必要性。"
                "公司名称：百行征信有限公司，第三方隐私政策链接：https://example.com。")
        from privacy_compliance.policy import Policy as P
        policy = P(name="t", full_text=fake, n_chars=len(fake))
        rules = {r.no: r for r in engine.load_rules("weixin")}
        got = engine.eval_rule(rules["5.5.2.5"], policy, "strict").conclusion
        self.assertEqual(got, "符合",
                         "政策已披露征信机构名称与数据库，仍被判 %s —— "
                         "检查是否还在用「某银行」这类占位词做判据" % got)


if __name__ == "__main__":
    unittest.main()
