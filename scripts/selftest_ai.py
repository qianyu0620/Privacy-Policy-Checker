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
        check("note 标记为 ai（人工项保持 manual）",
              all((f.note == "ai") if f.no not in manual_nos
                  else (f.note == "manual") for f in res),
              str({f.note for f in res}))
        check("结论三态合法",
              all(f.conclusion in (CONFORM, NONCONFORM, PENDING) for f in res))
        check("progress 被调用", len(progress_calls) > 0, str(len(progress_calls)))
        todo = [r for r in rules if getattr(r, "mode", "") != "manual"]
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
        check("process 长度受控", all(0 < len(f.process) <= 260 for f in res),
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
        check("失败 note 含 ai-fallback（人工项除外）",
              all("ai-fallback" in f.note for f in res4
                  if f.no not in manual_nos),
              str({f.note for f in res4}))

        print("[6] 无初判 + AI 失败")
        res5 = ai_mod.adjudicate(policy, rules, base_findings=None, api_key="sk-test")
        check("无初判失败 → 全待核实",
              all(f.conclusion == PENDING for f in res5))
        check("无初判失败 process 有说明（人工项除外）",
              all("AI 研判不可用" in f.process for f in res5
                  if f.no not in manual_nos))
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

        print("[10] 缺项批整批降级")
        ai_mod._CACHE.clear()

        def short(self, messages, **k):
            text = messages[-1]["content"]
            nos = [r for r in rules if ("【%s】" % r.no) in text]
            payload = json.loads(fake_payload(nos))
            payload["items"] = payload["items"][:-1]  # 故意漏最后一条
            return json.dumps(payload, ensure_ascii=False)

        ai_mod.DeepSeekClient.chat = short
        res6 = ai_mod.adjudicate(policy, rules, base_findings=base, api_key="sk-test")
        check("漏项批降级不炸", len(res6) == 97)
        check("漏项沿用初判",
              [f.conclusion for f in res6] == [f.conclusion for f in base])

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

    finally:
        ai_mod.DeepSeekClient.chat = orig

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
