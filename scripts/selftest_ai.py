# -*- coding: utf-8 -*-
"""AI 模块离线自测：不花钱、不联网，把每条路径都打一遍桩。

跑法：
  python3 scripts/selftest_ai.py [政策文件路径]

不传路径时用脚本内置的迷你样例政策（足以跑满 97 项判定流程）。
所有网络调用都被打桩，不花钱、不联网。
"""
import json
import os
import sys
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from privacy_compliance import engine as eng
from privacy_compliance import ai as ai_mod
from privacy_compliance.model import Finding, CONFORM, NONCONFORM, PENDING
from privacy_compliance.policy import load_policy

# 默认用内置迷你样例：自测只关心流程与路径，不依赖任何真实政策文件。
SAMPLE_POLICY = """隐私政策

一、我们如何收集和使用您的个人信息
为了向您提供基本业务功能服务，我们会收集您的手机号、登录账号、头像、昵称、
OpenID、UnionID。在您使用视频激活、网络电话功能时，需获取您的麦克风权限或
更改音频设置权限。您可以随时选择“不再关注”本服务号，或点击菜单
“个人中心”-“卡片管家”-“解除绑定”或发送“解绑”。
我们收集的信息仅供本服务使用，不与第三方共享。

二、我们如何存储和保护您的个人信息
我们所收集的个人信息将存储于中国境内。我们采用符合业界标准的安全防护措施，
包括建立合理的制度规范、安全技术来防止您的个人信息遭到未经授权的访问、
使用、修改、避免数据的损坏或丢失。

三、我们如何对外提供您的个人信息
对外共享个人信息前，我们会告知您共享目的、数据接收方类型及共享的个人信息
类型，并事先获得您的明确同意或取得您的单独授权。接入的第三方可能有自己的
隐私保护政策，请您关注第三方隐私政策。第三方创建的网页或第三方开发的应用程序
可能放置它们自己的 Cookie 或像素标签。

四、您的权利
您可以通过“个人中心”-“资料修改”查询与更正您的个人信息，我们会校验您的身份，
对于您合理的请求，我们原则上不收取费用。您可以要求删除您的个人信息。
如果我们响应您的删除请求，我们将同时通知从我们处获得您个人信息的第三方。

五、如何联系我们
如您对本政策有任何疑问、意见或建议，可通过 24 小时客服热线、在线客服
（进入服务号点击“客服”菜单进入）或投诉邮箱与我们联系。一般情况下，
我们将在十五个工作日内受理并完成处理。您也可以向法院、独立机构、
行业自律协会或政府相关管理机构申诉。
"""

POLICY_ARG = sys.argv[1] if len(sys.argv) > 1 else ""

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(("  ok   " if cond else "  FAIL ") + name + (("  " + detail) if detail and not cond else ""))


def fake_payload(batch):
    """伪造一批模型返回：第 1 条不符合、第 2 条待核实、其余符合。"""
    items = []
    for i, r in enumerate(batch):
        if i == 0:
            items.append({"no": r.no, "conclusion": "不符合",
                          "reason": "未载明关闭个性化推送的具体路径",
                          "evidence": "向您推荐您可能感兴趣的内容",
                          "advice": "应在第四部分补充关闭个性化推送的路径", "confidence": 0.9})
        elif i == 1:
            items.append({"no": r.no, "conclusion": "待核实",
                          "reason": "需在小程序内实际触发定位功能并抓包确认是否后台采集",
                          "evidence": "", "advice": "运行并抓包验证", "confidence": 0.6})
        else:
            items.append({"no": r.no, "conclusion": "符合",
                          "reason": "第二部分已明确说明个人信息的收集范围",
                          "evidence": "我们所收集的个人信息将存储于中国境内",
                          "advice": "无", "confidence": 0.85})
    return json.dumps({"items": items}, ensure_ascii=False)


def main():
    print("[1] 准备数据")
    if POLICY_ARG:
        policy = load_policy(POLICY_ARG)
    else:
        from privacy_compliance.policy import Policy, _split_sections, _norm
        policy = Policy(path="", name="样例隐私政策")
        policy.full_text = SAMPLE_POLICY
        policy.n_chars = len(_norm(SAMPLE_POLICY))
        policy.paragraphs = [x.strip() for x in SAMPLE_POLICY.split("\n") if x.strip()]
        policy.sections, policy.headings = _split_sections(policy.paragraphs, False, [])
        policy.has_heading_styles = False
    rules = eng.load_rules("weixin")
    base = eng.analyze(policy, "weixin")
    check("规则库 97 项", len(rules) == 97, str(len(rules)))
    check("初判 97 项齐全", len(base) == 97, str(len(base)))
    check("初判结论三态合法",
          all(f.conclusion in (CONFORM, NONCONFORM, PENDING) for f in base))
    # 日期项（is_date_rule，当前 1 条：5.1.2.2）由 dates.py 直接读原文判定，
    # note 固定是 policy-dates，既不走 AI 也不进批次。
    from privacy_compliance.dates import is_date_rule
    date_nos = {r.no for r in rules if is_date_rule(r)}
    # 2026-12-07 起用户指定 39 项默认人工（data/rules/manual_items.json），
    # 加上原有的纯实测项共 43 项：AI 与规则引擎都不下结论。
    n_manual = sum(1 for r in rules if getattr(r, "mode", "") == "manual")
    check("人工项 43 项（mode=manual，AI 不碰）", n_manual == 43, str(n_manual))
    check("人工项初判全为待核实",
          all(f.conclusion == PENDING for r, f in zip(rules, base)
              if getattr(r, "mode", "") == "manual"))

    print("[2] 打桩：正常返回")
    calls = {"n": 0}

    def fake_chat(self, messages, temperature=0.0, max_tokens=4096, json_mode=True):
        calls["n"] += 1
        # 从 user prompt 里把本批编号抠出来
        text = messages[-1]["content"]
        nos = []
        for r in rules:
            if ("【%s】" % r.no) in text:
                nos.append(r)
        return fake_payload(nos)

    orig = ai_mod.DeepSeekClient.chat
    ai_mod.DeepSeekClient.chat = fake_chat
    try:
        progress_calls = []
        res = ai_mod.adjudicate(policy, rules, base_findings=base,
                                api_key="sk-test",
                                progress=lambda d, t, s: progress_calls.append((d, t, s)))
        check("返回 97 项", len(res) == 97, str(len(res)))
        check("顺序与 rules 一致", [f.no for f in res] == [r.no for r in rules])
        manual_nos = {r.no for r in rules if getattr(r, "mode", "") == "manual"}
        check("note 标记为 ai（人工项 manual / 日期项 policy-dates）",
              all((f.note == "ai") if f.no not in manual_nos and f.no not in date_nos
                  else (f.note == "manual") if f.no in manual_nos
                  else (f.note == "policy-dates") for f in res),
              str({f.note for f in res}))
        check("结论三态合法",
              all(f.conclusion in (CONFORM, NONCONFORM, PENDING) for f in res))
        check("progress 被调用", len(progress_calls) > 0, str(len(progress_calls)))
        # 与 adjudicate 的筛选口径一致：人工项与日期项都不送 AI
        todo = [r for r in rules if getattr(r, "mode", "") != "manual"
                and not is_date_rule(r)]
        bs = ai_mod.BATCH_SIZE
        want = -(-len(todo) // bs)
        check("批次数 = ceil(%d/%d) = %d（人工项不送 AI）" % (len(todo), bs, want),
              calls["n"] == want, "%d vs %d" % (calls["n"], want))

        # 逐批检查：每批的第 1 条不符合、第 2 条待核实
        by_no = {f.no: f for f in res}
        firsts = [todo[i].no for i in range(0, len(todo), bs)]
        seconds = [todo[i].no for i in range(1, len(todo), bs)]
        check("每批首条 = 不符合",
              all(by_no[n].conclusion == NONCONFORM for n in firsts),
              str([(n, by_no[n].conclusion) for n in firsts[:3]]))
        check("每批次条 = 待核实",
              all(by_no[n].conclusion == PENDING for n in seconds),
              str([(n, by_no[n].conclusion) for n in seconds[:3]]))

        # process 句式
        f0 = by_no[firsts[0]]
        check("不符合 process 以「经核查，隐私政策」开头",
              f0.process.startswith("经核查，隐私政策"), f0.process)
        check("不符合 process 无重复前缀",
              "经核查，隐私政策经核查" not in f0.process, f0.process)
        s0 = by_no[seconds[0]]
        check("待核实 process 以「待人工实测核实：」开头",
              s0.process.startswith("待人工实测核实："), s0.process)
        # 打桩返回「第 3 条起符合」，但人工项不进批次，批次边界会随人工项数量漂移，
        # 所以按结论挑一条 AI 判「符合」的项，而不是写死下标。
        c0 = next(f for f in res if f.conclusion == CONFORM and f.note == "ai")
        check("符合 process 合理", c0.process.startswith("经核查"), c0.process)
        check("符合 advice 为「无」", c0.advice == "无", c0.advice)
        check("不符合 advice 非空", f0.advice and f0.advice != "无", f0.advice)
        check("process 长度受控", all(0 < len(f.process) <= 360 for f in res),
              str(max(len(f.process) for f in res)))

        print("[3] 缓存：再跑一次不应再调用")
        calls["n"] = 0
        res2 = ai_mod.adjudicate(policy, rules, base_findings=base, api_key="sk-test")
        check("第二次全部命中缓存", calls["n"] == 0, str(calls["n"]))
        check("缓存结果一致",
              [f.conclusion for f in res2] == [f.conclusion for f in res])

        print("[4] only_pending 模式")
        ai_mod._CACHE.clear()
        calls["n"] = 0
        # 造一个全是 pending 的场景
        pend_base = [Finding(no=r.no, conclusion=PENDING) for r in rules]
        res3 = ai_mod.adjudicate(policy, rules, base_findings=pend_base,
                                 api_key="sk-test", only_pending=True)
        check("only_pending 仍返回 97 项", len(res3) == 97)
        want3 = -(-len(todo) // bs)
        check("only_pending 全部待判时跑满 %d 批（人工项不送）" % want3,
              calls["n"] == want3, str(calls["n"]))

        print("[5] AI 失败降级")
        ai_mod._CACHE.clear()

        def boom(self, *a, **k):
            raise ai_mod.AiError("HTTP 401：invalid api key")

        ai_mod.DeepSeekClient.chat = boom
        res4 = ai_mod.adjudicate(policy, rules, base_findings=base, api_key="sk-test")
        check("失败仍返回 97 项", len(res4) == 97)
        check("失败沿用初判结论",
              [f.conclusion for f in res4] == [f.conclusion for f in base])
        # note 是 "+" 连接的来源标签（如 policy-ok-need-test+ai-fallback），
        # 所以按分段判定，不能整串包含匹配。
        check("失败 note 含 ai-fallback（人工项/日期项除外）",
              all("ai-fallback" in (f.note or "").split("+") for f in res4
                  if f.no not in manual_nos and f.no not in date_nos),
              str({f.note for f in res4}))

        print("[6] 无初判 + AI 失败")
        res5 = ai_mod.adjudicate(policy, rules, base_findings=None, api_key="sk-test")
        # 日期项有自己的原文判定，不因 AI 失败而变待核实
        check("无初判失败 → 全待核实（日期项除外）",
              all(f.conclusion == PENDING for f in res5 if f.no not in date_nos),
              str([(f.no, f.conclusion) for f in res5 if f.no in date_nos]))
        check("无初判失败 process 有说明（人工项/日期项除外）",
              all("AI 研判不可用" in f.process for f in res5
                  if f.no not in manual_nos and f.no not in date_nos))
        check("人工项 process 指向实测",
              all(("实测" in f.process or "功能测试" in f.process)
                  for f in res5 if f.no in manual_nos),
              str([f.process[:30] for f in res5 if f.no in manual_nos][:2]))

        print("[7] 未提供 API Key")
        try:
            ai_mod.adjudicate(policy, rules, base_findings=base, api_key="")
            check("空 Key 应抛 AiError", False)
        except ai_mod.AiError as exc:
            check("空 Key 抛 AiError", True, str(exc))

        print("[8] JSON 解析容错")
        ai_mod.DeepSeekClient.chat = orig  # 恢复
        cases = [
            ('{"items":[]}', "纯 JSON"),
            ('```json\n{"items":[]}\n```', "markdown 围栏"),
            ('好的，结果如下：\n{"items":[]}\n以上。', "前后带废话"),
            ('\n\n```\n{"items":[]}\n```\n\n', "裸围栏"),
        ]
        for txt, label in cases:
            try:
                d = ai_mod._extract_json(txt)
                check("解析：" + label, d == {"items": []}, str(d))
            except Exception as exc:
                check("解析：" + label, False, str(exc))
        try:
            ai_mod._extract_json("完全没有 json")
            check("非法输入应抛错", False)
        except ai_mod.AiError:
            check("非法输入抛 AiError", True)

        print("[9] 结论归一化")
        check("归一化 中文不符合", ai_mod._normalize_conclusion("不符合") == NONCONFORM)
        check("归一化 英文 fail", ai_mod._normalize_conclusion("fail") == NONCONFORM)
        check("归一化 空值 → 待核实", ai_mod._normalize_conclusion("") == PENDING)
        check("归一化 乱码 → 待核实", ai_mod._normalize_conclusion("???") == PENDING)
        check("归一化 符合", ai_mod._normalize_conclusion("符合") == CONFORM)

        print("[10] 漏答：已答项保留 AI 结论，漏的缩小批次补一次，仍漏才沿用初判")
        ai_mod._CACHE.clear()
        calls10 = {"n": 0}

        def short(self, messages, **k):
            calls10["n"] += 1
            text = messages[-1]["content"]
            nos = [r for r in rules if ("【%s】" % r.no) in text]
            payload = json.loads(fake_payload(nos))
            payload["items"] = payload["items"][:-1]  # 故意漏最后一条
            return json.dumps(payload, ensure_ascii=False)

        ai_mod.DeepSeekClient.chat = short
        res6 = ai_mod.adjudicate(policy, rules, base_findings=base, api_key="sk-test")
        base_by_no = {f.no: f for f in base}
        n_ai = sum(1 for f in res6 if ai_mod._is_ai_note(f.note))
        n_fb = sum(1 for f in res6 if "ai-fallback" in (f.note or ""))
        check("漏项批不炸", len(res6) == 97)
        check("已答项保留 AI 结论（不再整批作废）", n_ai > 0, "n_ai=%d" % n_ai)
        check("补漏后仍漏的项沿用初判",
              n_fb > 0 and all(f.conclusion == base_by_no[f.no].conclusion
                               for f in res6 if "ai-fallback" in (f.note or "")),
              "n_fb=%d" % n_fb)
        check("缩小批次补漏确实发生了", calls10["n"] >= 5, "calls=%d" % calls10["n"])

        print("[13] 截断输出：抢救已写完的条目，不整批作废")
        ai_mod._CACHE.clear()

        def truncated(self, messages, **k):
            text = messages[-1]["content"]
            nos = [r for r in rules if ("【%s】" % r.no) in text]
            full = fake_payload(nos)
            return full[: max(20, len(full) - 40)]  # 最后一条写到一半就断了

        ai_mod.DeepSeekClient.chat = truncated
        res13 = ai_mod.adjudicate(policy, rules, base_findings=base, api_key="sk-test")
        n_ai13 = sum(1 for f in res13 if ai_mod._is_ai_note(f.note))
        check("截断批不炸", len(res13) == 97)
        check("抢救出已写完的条目", n_ai13 > 0, "n_ai=%d" % n_ai13)
        check("截断被如实记账", bool(ai_mod.last_failed_batches()))

        def garbage(self, messages, **k):
            return "对不起，我无法完成。"

        ai_mod.DeepSeekClient.chat = garbage
        ai_mod._CACHE.clear()
        res13b = ai_mod.adjudicate(policy, rules[:4], base_findings=base, api_key="sk-test")
        check("完全无法解析时整批降级且不炸",
              len(res13b) == 4 and any("解析 JSON" in b
                                       for b in ai_mod.last_failed_batches()),
              str(ai_mod.last_failed_batches())[:120])

        print("[14] 安装包事实进提示词与缓存键")
        _p = ai_mod._user_prompt(policy, rules[:2], "", "包内事实：READ_PHONE_STATE、SDK 高德")
        check("提示词含安装包事实段", "安装包静态事实" in _p and "READ_PHONE_STATE" in _p)
        check("提示词声明不得据此判不符合", "不得仅凭包内事实" in _p)
        _k0 = ai_mod._cache_key(policy, rules[0], "deepseek-chat", "strict")
        _k1 = ai_mod._cache_key(policy, rules[0], "deepseek-chat", "strict", "", "包内事实")
        check("缓存键区分安装包事实", _k0 != _k1)
        seen14 = {}

        def record14(self, messages, **k):
            seen14["user"] = messages[-1]["content"]
            nos = [r for r in rules if ("【%s】" % r.no) in messages[-1]["content"]]
            return fake_payload(nos)

        ai_mod.DeepSeekClient.chat = record14
        ai_mod._CACHE.clear()
        ai_mod.adjudicate(policy, rules[:2], base_findings=base, api_key="sk-test",
                          package_brief="包内事实：SDK 高德")
        check("adjudicate 把包内事实传给模型", "SDK 高德" in seen14.get("user", ""))

        print("[11] 判定档位：提示词切换 + 缓存不串档")
        seen = {}

        def record(self, messages, **k):
            seen["system"] = messages[0]["content"]
            nos = [r for r in rules if ("【%s】" % r.no) in messages[-1]["content"]]
            return fake_payload(nos)

        ai_mod.DeepSeekClient.chat = record
        ai_mod._CACHE.clear()
        ai_mod.adjudicate(policy, rules[:3], api_key="sk-test", standard="strict")
        strict_sys = seen.get("system", "")
        ai_mod._CACHE.clear()
        ai_mod.adjudicate(policy, rules[:3], api_key="sk-test", standard="lenient")
        lenient_sys = seen.get("system", "")
        check("strict 用严格提示词", "宁严勿宽" in strict_sys)
        check("lenient 用宽松提示词", "宽松口径" in lenient_sys)
        check("两档提示词不同", strict_sys != lenient_sys)
        # 缓存键必须带档位，否则切档会直接吃到另一档的旧结论
        k_s = ai_mod._cache_key(policy, rules[0], "deepseek-chat", "strict")
        k_l = ai_mod._cache_key(policy, rules[0], "deepseek-chat", "lenient")
        check("缓存键区分档位", k_s != k_l)
        # 档位别名的归一化由下一条用中文「宽松」二字实测（adjudicate 内部归一）。
        ai_mod._CACHE.clear()
        ai_mod.adjudicate(policy, rules[:2], api_key="sk-test", standard="宽松")
        check("传中文「宽松」也走宽松提示词", "宽松口径" in seen.get("system", ""))

        print("[12] 模型列表与推理模型适配")
        import privacy_cli as _cli

        # 前面几节把 chat() 整个打桩替换了；这一节要测 chat() 内部的降级逻辑，
        # 必须先换回真方法，否则调用根本不会走到 _post_chat。
        _stubbed_chat = ai_mod.DeepSeekClient.chat
        ai_mod.DeepSeekClient.chat = orig

        # 拉不到时要有预置兜底，且要如实说明「这是兜底不是真的」
        lm = _cli.cmd_list_models({"provider": "deepseek", "baseUrl": "http://127.0.0.1:1"})
        check("拉取失败仍返回 ok（界面才能显示兜底列表）", lm.get("ok") is True)
        check("拉取失败标记为 preset", lm.get("source") == "preset")
        check("兜底列表非空", bool(lm.get("models")))
        check("兜底时明确告知用户", "拉取失败" in (lm.get("note") or ""))

        # /models 解析要能吃下各家不同形状
        for label, payload, want in (
                ("OpenAI 形状", {"data": [{"id": "a"}, {"id": "b"}]}, ["a", "b"]),
                ("嵌套 models", {"data": {"models": ["x"]}}, ["x"]),
                ("裸数组", ["p", "q"], ["p", "q"]),
                ("异常形状不抛异常", {"weird": 1}, [])):
            check("解析 %s" % label,
                  ai_mod.parse_models_payload(payload) == want)

        # 推理模型：拒绝可选参数时应摘掉重试，而不是让用户换模型
        orig_chat = ai_mod.DeepSeekClient._post_chat
        calls = []

        def strict_post(self, url, payload):
            calls.append(dict(payload))
            if "response_format" in payload:
                raise ai_mod.AiError(
                    'HTTP 400：{"error":{"message":"response_format is not supported"}}')
            return '{"items":[]}'

        ai_mod.DeepSeekClient._post_chat = strict_post
        try:
            client = ai_mod.DeepSeekClient("sk-test", model="deepseek-reasoner")
            client.chat([{"role": "user", "content": "hi"}])
            check("推理模型拒绝 response_format 时自动摘掉重试", len(calls) == 2)
            check("重试后不再带 response_format", "response_format" not in calls[-1])
        except Exception as exc:
            check("推理模型拒绝 response_format 时自动摘掉重试", False, str(exc)[:80])

        # 真错误不能被降级逻辑吞掉
        def bad_model(self, url, payload):
            raise ai_mod.AiError('HTTP 400：{"error":{"message":"Model Not Exist"}}')

        ai_mod.DeepSeekClient._post_chat = bad_model
        try:
            ai_mod.DeepSeekClient("sk-test", model="nope").chat(
                [{"role": "user", "content": "hi"}])
            check("真错误原样抛出", False, "居然没抛")
        except ai_mod.AiError as exc:
            check("真错误原样抛出", "Model Not Exist" in str(exc))
        finally:
            ai_mod.DeepSeekClient._post_chat = orig_chat
            ai_mod.DeepSeekClient.chat = _stubbed_chat

    finally:
        ai_mod.DeepSeekClient.chat = orig

    print("\n[12] 模型解析不再硬绑（留空 → 服务商快速档；陌生网关 → 明确报错）")
    check("显式模型名原样使用",
          ai_mod.resolve_model("https://api.deepseek.com", "my-model") == "my-model")
    check("DeepSeek 留空 → 快速档",
          ai_mod.resolve_model("https://api.deepseek.com", "") == "deepseek-chat")
    check("智谱留空 → 快速档",
          ai_mod.resolve_model("https://open.bigmodel.cn/api/paas/v4", "") == "glm-4-flash")
    check("陌生网关留空 → 空串（不再猜 deepseek-chat）",
          ai_mod.resolve_model("https://x.example/v1", "") == "")
    try:
        ai_mod.DeepSeekClient("sk-test", base_url="https://x.example/v1", model="")
        check("陌生网关 + 空模型 → 明确报错", False, "居然没抛")
    except ai_mod.AiError as exc:
        check("陌生网关 + 空模型 → 明确报错", "手填模型名" in str(exc), str(exc)[:120])

    print("\n[13] 安装包内容匹配 + 政策×包交叉核对（离线，用合成迷你 APK）")
    import base64 as _b64
    import io as _io
    import zipfile as _zip
    from scripts import privacy_cli as _cli

    _buf = _io.BytesIO()
    with _zip.ZipFile(_buf, "w") as _z:
        _z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
        _z.writestr("classes.dex", b"dex\n035\x00")
    _apk_b64 = _b64.b64encode(_buf.getvalue()).decode()

    _r = _cli.cmd_artifact_parse({"dataBase64": _apk_b64, "name": "mini.apk",
                                  "platform": "weixin"})
    check("APK 传公众号口径 → 自动改用 android", _r.get("platform") == "android")
    check("记录自动切换的来源口径",
          (_r.get("platformAutoSwitched") or {}).get("from") == "weixin")
    check("口径一致时不产生切换记录",
          _cli.cmd_artifact_parse({"dataBase64": _apk_b64, "name": "mini.apk",
                                   "platform": "android"}).get("platformAutoSwitched") is None)
    check("未签名包不谎报自签名", (_r.get("signature") or {}).get("selfSigned") is None)

    # 政策以 base64 上传时，包侧 AI 必须真的读到政策（docx/pdf/txt 都走这条）
    _policy_txt = "本政策说明我们如何收集信息，并列明第三方 SDK 清单。"
    _captured = {}

    class _FakeClient:
        def __init__(self, api_key, base_url="", model="", timeout=120):
            self.model = ai_mod.resolve_model(base_url, model)
            self.last_usage = {}
            self.last_finish = "stop"
            self.last_reasoning = ""

        def chat(self, msgs, **kw):
            _captured["user"] = msgs[-1]["content"]
            return json.dumps({"items": []}, ensure_ascii=False)

    _orig_client = ai_mod.DeepSeekClient
    ai_mod.DeepSeekClient = _FakeClient
    try:
        _ai = _cli.cmd_artifact_ai({
            "artifact": _r,
            "platform": "android",
            "policyBase64": _b64.b64encode(_policy_txt.encode("utf-8")).decode(),
            "policyName": "policy.txt",
            "apiKey": "sk-test",
            "baseUrl": "https://api.deepseek.com",
        })
        check("政策走 base64 时进入包侧提示词", _policy_txt in _captured.get("user", ""))
        check("包侧 AI 留空模型 → 服务商快速档",
              (_ai.get("ai") or {}).get("model") == "deepseek-chat",
              str(_ai.get("ai"))[:120])
        check("模型一项都没答时如实 used=False", (_ai.get("ai") or {}).get("used") is False)
    finally:
        ai_mod.DeepSeekClient = _orig_client

    # 旧口径解析的包 + 新口径政策：按当前口径重算静态判定，不能因 Policy 对象崩掉
    _old = dict(_r)
    _old["platform"] = "weixin"
    _an = _cli.cmd_analyze({"text": SAMPLE_POLICY, "platform": "android",
                            "artifact": _old, "useAi": False})
    check("跨口径重算不抛异常", _an.get("ok") is True)
    check("跨口径重算后不再报口径错配",
          (_an.get("package") or {}).get("platformMismatch") is False)
    check("安装包事实不写进项目存档白名单",
          "artifact" not in __import__("privacy_compliance.projects", fromlist=["FIELDS"]).FIELDS)

    print("[14] 政策证据回锚定（不中途截断）")
    from privacy_compliance.policy import Policy, _split_sections, _norm
    long_para = (
        "我们会在您主动开启网点查询、同城优惠推荐、线下商户导航、附近活动提醒等功能时申请您的精确地理位置权限，"
        "并在每次使用前通过系统弹窗明确告知获取目的、使用范围、保存期限及撤回授权的操作路径；"
        "若您拒绝授权，您仍可正常浏览账单、查询积分、办理还款与使用在线客服等基本业务功能，"
        "我们不会因此拒绝提供核心服务或频繁重复弹窗骚扰您，所有位置信息仅用于当前场景的实时查询且不会用于跨平台画像。"
    )
    assert len(long_para) > 180
    long_text = "一、位置信息说明\n" + long_para + "\n二、联系我们\n客服邮箱：privacy@example.com。\n"
    lp = Policy(path="", name="长段证据测试")
    lp.full_text = long_text
    lp.n_chars = len(_norm(long_text))
    lp.paragraphs = [x.strip() for x in long_text.splitlines() if x.strip()]
    lp.sections, lp.headings = _split_sections(lp.paragraphs, False, [])

    ev_full = ai_mod._anchor_evidence(lp, long_para)
    check("超180字完整原文摘录不被截在160字",
          bool(ev_full) and long_para in ev_full[0] and "…" not in ev_full[0],
          str(ev_full)[:120])

    ellipsis_ev = "我们会在您主动开启网点查询、同城优惠推荐…不会用于跨平台画像。"
    ev_anchored = ai_mod._anchor_evidence(lp, ellipsis_ev)
    check("带省略号引用可回锚定到完整自然段",
          bool(ev_anchored) and long_para in ev_anchored[0],
          str(ev_anchored)[:120])

    loc_rule = next(
        (r for r in rules if any(k in "".join(r.topic or []) + (r.title or "") for k in ("位置", "定位"))),
        rules[0],
    )
    ctx_out = ai_mod._policy_context(lp, loc_rule)
    check("规则上下文按完整句/段边界截取",
          "原文1：" in ctx_out and long_para in ctx_out and ctx_out.rstrip().endswith("。"),
          ctx_out[:120])

    print("\n通过 %d 项，失败 %d 项" % (len(PASS), len(FAIL)))
    if FAIL:
        print("失败项：" + "、".join(FAIL))
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        traceback.print_exc()
        sys.exit(2)
