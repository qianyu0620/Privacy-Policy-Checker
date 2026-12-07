# -*- coding: utf-8 -*-
"""判定逻辑覆盖层（overlay）规范 —— 供规则库编写者与校验器共用。

一个 overlay 文件 data/rules/overlay_<platform>.json 的结构：

{
  "5.1.1.3": {
      "category": "隐私政策文本",        # 三选一：隐私政策文本 / 应用功能设计 / 其他要求
      "source": "政策文本",              # 三选一：政策文本 / 功能实测 / 两者结合
      "mode": "policy",                  # 三选一：policy / hybrid / manual
      "topic": ["未成年人", "儿童", "14周岁"],   # 用于回溯原文的检索词
      "checks": [ {判定单元}, ... ],
      "pass_note": "符合时写入报告「测试过程」",   # 可选
      "fail_note": "不符合时写入报告「测试过程」", # 可选，留空则按 checks 的 hint 自动拼
      "advice": "不符合时写入报告「整改建议」",    # 可选，留空则用通用话术
      "advice_pass": "无"
  },
  ...
}

## mode 语义（关键）

- policy   纯文本判定：checks 全部满足 → 判「符合」；任一不满足 → 判「不符合」。
           适用于「隐私政策是否载明了某项内容」这一类题目。
- hybrid   半文本半实测：checks 不满足 → 直接判「不符合」（政策都没写，肯定不合规）；
           checks 全部满足 → 判「待核实」（政策写了，但还要人工抓包/实测确认落地）。
- manual   纯实测项：一律「待核实」，由人工填写。适用于「应用是否存在某行为」的题目。
           这类题目 checks 可以为空数组。

## checks 判定单元

{ "type": "kw_any", "keywords": [...], "hint": "未找到时的说明" }

type 取值：
- kw_any   keywords 中【任一】出现即算满足。同义写法、异体写法都塞进同一个 kw_any。
- kw_all   keywords 【全部】出现才满足。
- kw_none  keywords 【任一】出现即算不满足（反向条件，用于「政策明确否认」之类）。
- section  keywords 中任一出现在【章节标题】里即算满足。用于要求「独立成章/专节」的题目。
- regex    regex 命中即算满足（少用，尽量用 kw_any）。

## 写作要求

1. keywords 必须大小写、空格不敏感地能命中真实政策文本。引擎会做去空白归一化，
   所以 "Cookie" 与 "cookie" 不等价，需要两种写法都列时用 kw_any 多条。
2. 宁可少判「不符合」也不要误判：拿不准就用 mode=hybrid 或 manual。
3. hint 写成「隐私政策未……」「隐私政策未见……」这种能直接拼进句子的短语，
   引擎会拼成 "经核查，隐私政策" + hints.join("；") + "。"
4. 每个 check 的 hint 只描述【缺什么】。
"""
