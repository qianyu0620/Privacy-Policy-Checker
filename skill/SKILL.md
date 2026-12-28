---
name: privacy-compliance
description: 公众号/生活号/App 隐私合规检测。导入隐私政策文本，按 97/184 项检测清单自动研判「符合/不符合/待核实」，标注哪些项必须本人抓包或实测，导出与标准模板格式一致的 Word 报告和 Excel 汇总表；另可静态解析 APK/IPA/小程序包，列出包内权限、敏感接口与第三方 SDK，并由 AI 给出建议结论。
whenToUse: 用户提到隐私合规检测、隐私政策检测、公众号/生活号/小程序/App 合规报告、97 项或 184 项检测项、抓包实测待办、apk/ipa/wxapkg 包解析与权限调用时机研判，或要求用 privacy_compliance_analyze / privacy_compliance_export / beta_package_analysis_parse 工具、或要打开「隐私合规检测」面板时。
metadata:
  tool: privacy_compliance_analyze
  panel: dsh-privacy-compliance
---

# 公众号/生活号隐私合规检测

把「读隐私政策 → 判 97 项 → 出 Word 报告 + Excel 汇总表」这条链路固化成可复用能力。
抓包和 App/生活号功能测试仍由用户本人完成，本能力只负责**文本分析部分**，并把需要人工实测的项**显式标出来**。

## 什么时候用

- 用户给了一份隐私政策（docx / pdf / txt / md，或直接贴正文），要做合规检测；
- 用户问「哪些还得我自己去测 / 去抓包」；
- 用户要导出检测报告或汇总表；
- 用户提到检测项编号（形如 `5.1.1.1`、`5.2.4.3`）。

## 三个工具

| 工具 | 用途 |
|---|---|
| `privacy_compliance_probe` | 环境自检：模板在不在、Python 库齐不齐、各平台规则库加载了多少项。**每次开工先跑一次**。 |
| `privacy_compliance_analyze` | 核心：传隐私政策（`path` 或 `text`）+ `platform`，返回 97 项逐项结论、统计、待人工清单。 |
| `privacy_compliance_export` | 导出：把 `privacy_compliance_analyze` 返回的 `rows` 原样传回来，生成 docx + xlsx。 |

### platform 怎么选

- `weixin`：微信公众号 / 微信服务号（规则库已完整校准，97 项全可判）
- `zhifubao`：支付宝生活号

### 什么时候开 AI 研判

`useAi: true` + `apiKey` 才走 DeepSeek 语义研判；不传就只有本地关键词规则。
- **纯文本能判的项**（政策里有没有这句话）：本地规则就够，快且免费。
- **要读上下文才能判的项**（表述前后矛盾、告知不完整、概括表述掩盖具体规则）：必须开 AI，否则容易放过。
- AI 失败会自动降级回本地规则，结果里 `ai.reason` 会写原因，不会报错中断。

### 两套判定标准（`standard`）

| 值 | 名称 | 口径 | 微信公众号实测 |
|---|---|---|---|
| `strict`（默认） | 严格 | 正式报告口径：政策没写、写得含糊、前后不一致都算问题 | 10 项不符合 |
| `lenient` | 宽松 | 只报硬伤：这件事**完全没提**，或提了但**自相矛盾**；「提了但不够细」放行 | 8 项不符合 |

- **功能可用性类不降档**：政策打不开、入口位置不固定这类不是文本精度问题，两档都报（`5.1.1.2 / 5.1.4.1 / 5.1.4.3`）。
- **宽松档不是写死结论**：每项另有一组更弱的 `lenient.checks`，仍按当期政策文本重新求值，换一份政策照样能判。
- 宽松档判据用**领域专指短语**（如 `个性化推荐` / `从第三方获取` / `关闭推送`），不用泛词 —— 泛词会误命中「增长营销套件SDK」「安全事件以推送通知告知您」，把完全没提的项误判成提过。
- 用户没说就按 `strict`（正式交付口径）；只有在用户明确说「先看硬伤 / 宽松一点 / 别被边角料淹没」时才切 `lenient`。
- 两档结论都是**要写进报告的**，切档后必须重新分析，不能拿上一档的 `rows` 去导出。
- 导出文件名会自动带 `_宽松口径` 后缀，不会覆盖正式报告。

### 默认人工项与对立项（2026-12-07 定稿）

**默认人工项**：用户指定要本人到号内操作 / 复核历史信息 / 截图 / 抓包的项，规则引擎与 AI 都不下结论，一律「待核实」，归入待人工清单的 `人工操作`（要抓包的为 `抓包验证`）。`process` 以「待人工操作补充」开头，只附一句「政策文本参考」，**不得写成已核查 / 已实测**。

- 号类（服务号 / 公众号 / 生活号）39 项：5.1.1.2、5.1.1.4、5.1.2.8、5.1.4.1、5.1.4.2、5.1.4.3、5.3.2.1、5.2.2.1、5.2.2.2、5.2.3.2、5.2.4.3、5.2.6.1、5.2.7.1、5.2.7.2、5.2.8.1、5.2.8.2、5.3.1.1、5.3.1.7、5.3.1.8、5.3.1.9、5.3.3.1、5.3.4.1、5.4.1.1、5.4.2.1、5.4.2.2、5.4.2.3、5.4.2.4、5.5.3.1、5.7.1.1、5.7.2.1、5.7.3.1、5.7.4.1、5.7.5.1、5.7.6.1、5.8.1.1、5.8.3.1、5.8.4.5、5.8.5.1、5.8.5.2
- 小程序 / 鸿蒙元服务 / APP 32 项：编号不同，按内容对应，映射表在 `dist/dsh-privacy-compliance/data/rules/manual_items.json`；号内专属项不要硬套到 App 类库。
- 改动或重新生成规则库后跑 `python scripts/mark_manual.py` 把标记写回 overlay。

**对立项**：5.3.1.4（属 39 种常见服务类型）与 5.3.1.5（不属常见类型）互斥。先定检测对象的服务类型再收口（`engine.apply_pair_rules(findings, service_type, app_type, rules)`，在 AI 与人工覆盖之后执行）：请求传 `serviceType`（`standard` / `nonstandard` / `auto`）；`auto` 时按「类型」栏文字（`appType`）是否命中常见类型列表（`engine.COMMON_SERVICE_TYPES`：地图导航、即时通信、网络支付、网上购物、手机银行、投资理财…）判断——「信用卡服务」「金融营销」不属于 → 5.3.1.4 不适用、只看 5.3.1.5；「类型」栏也为空才退回旧规则（一项符合 → 另一项不适用）。返回体 `serviceType` 是实际采用的值。

**投诉处理项**（标题含「互联网信息服务投诉平台」的那一项，如号类 5.8.4.2）：判据是政策**提供了投诉渠道**（投诉电话 / 在线投诉入口 / 客服联系方式 / 12321），`mode: hybrid` → 文本齐了给「待核实」并归「带复核」，不再要求写「十五个工作日内受理」。

**需人工操作 ≠ 带复核**（`worklist[].group`）：`manual` = 默认人工项，工具不下结论（`kind` 为 `人工操作` / `抓包验证`）；`review` = 工具已给结论，但要对照实际功能复核后才能写进报告（`kind` 统一叫 `待复核`，要抓包的为 `抓包验证`）。`worklistStats.byGroup` 给两拨的数量，页面两个 tab 分别列。

**规则库会静默判错——改动后必须跑 `tests/test_rule_accuracy.py`**（2026-12-10 补）：这些用例拿两份**已签字的真实报告**当基准，钉住「这两份政策应当判不符合的检测项」。踩过的坑：

- **占位词进了关键词**：规则是从报告里抽的，而报告对银行名做了脱敏，于是 `5.5.2.5` 的 `kw_all` 变成 `["征信机构","某银行"]`、`5.5.3.6` 是 `"某银行批准"`、`5.7.6.1` 是 `"某银行账户信息"`。真实政策写的是「我行」/具体银行名，占位词永不命中 → `5.5.2.5` 在**任何**银行政策上恒判不符合，纯误报。已统一换成真实政策里必然出现的表述（`金融信用信息基础数据库` / `具备相应资质` / `银行账户信息`）。`test_no_placeholder_keywords` + `test_no_placeholder_in_visible_text` 两个用例守着，**alteration 时连 `pass_note`/`advice` 一起查**——`5.6.2.4` 的 advice 里就漏过「某银行卡」，还会原样印进报告。
- **判据挂错项**：`5.1.1.1`（问「有没有收集使用规则」）曾挂 `kw_none ["SDK方使用"]`，把「政策同时写了『不与第三方共享』和『SDK方使用』」判成「根本没有规则」。表述矛盾是共享告知那一项的事，不该拿掉整项的结论。
- **同一事实两平台不同结论**：`5.1.2.4` 微信侧只要命中「存储于中国境内」就算过、只在提到「数据出境/跨境传输」时才不过；支付宝侧却要求明确声明是否出境。同一段文字换个平台口径结论就反了。已把微信侧对齐支付宝侧：必须正面表态（涉及则说明类型，不涉及则明确声明），并补 `lenient`（通篇一个字没提出境才算硬伤）。**真实微信报告判的是「不符合」，理由正是「未明确声明不涉及出境」**。
- 教训：这些错都**不会让任何单元测试变红**（单元测试只验证引擎能跑），只会让报告错。改规则库后必须跑准确度用例。

**不符合项的整改建议不能是「无」**：规则库 advice 优先；没有就由 `enrich.ensure_advice` 按该项未命中的判据生成「应 / 建议在隐私政策中补充完善：A；B。」（分析时与导出前各补一次，导出前那次兜住用户手工改空的）。

**符合项的截图指引**：每行带 `shotHint`（`enrich.screenshot_hint`），按证据原文回定位到政策小标题：「截图位置：隐私政策「十、如何联系我们」部分，原文「…」（连同该段小标题一起截图）。」定位不到时给出该去政策里检索的关键词。

**第三方 SDK 清单**：请求带 `sdkText`（每行一个，`名称：用途` 或表格行均可），可先用 `POST /fetch-url`（命令 `fetch_url`，只放行公网 http/https）把清单网页抓成文本再贴进来。清单会（1）作为上下文交给模型（`adjudicate(..., sdk_brief=)`，清单内容进缓存键）；（2）规则层逐个核对政策有没有提到（`sdk.compare`），涉及第三方 / SDK 的检测项在 `process` 末尾追加「【SDK 清单比对】提供 N 个，提及 M 个，未提及 K 个（…）」，核心 SDK 清单项在清单里的 SDK 全部未出现且原判符合时降为「待核实」（note 加 `+sdk`）。返回体 `sdk` 含 `missing` 列表。

**结论四态**：`符合 / 不符合 / 待核实 / 不适用`。「不适用」不计入符合/不符合统计，导出标题写「（不适用）」。

## 典型调用

```
1. privacy_compliance_probe            → 确认模板与规则库就绪
2. privacy_compliance_analyze          → path=<政策 docx>, platform="weixin", standard="strict", useAi=true, apiKey=<用户给的>
3. 读返回的 worklist           → needed=true 的项就是"必须你本人抓包/实测"的清单
4. beta_package_analysis_parse → path=<apk>, platform="android", policy=<政策正文>, useAi=true, apiKey=<同一个>
5. privacy_compliance_export           → 把 rows 原样回传，productName 必填
```

第 4 步是可选的，只在用户给了安装包时做。它不产出结论，只产出「去哪儿测、测什么」以及 AI 的建议结论；两边的编号能对上（都用同一套规则号），可以互相印证：政策说没收集、包里却有调用点，就是 5.8.5.1（隐瞒收集功能）的强证据。

`privacy_compliance_analyze` 的关键返回字段：

- `standard`：本次用的判定档位
- `stats`：`total / conform / nonconform / pending / issue / suggest / by_category`
- `rows[]`：每项 `no / title / category / priority / standardLevel / mode / conclusion / process / advice / evidence / auto / note / shotHint`；`lenientDiffers=true` 表示该项有独立宽松判据（严格档下可能判不符合，宽松档放行）
- `worklist[]` + `worklistStats`：**这是给用户看的待办**。`needed=true` 的项附 `kind`（`人工操作` / `抓包验证` / `待复核`）、`group`（`manual` 需人工操作 / `review` 带复核）与 `hint`（具体要做什么）
- `ai`：`{used, reason, aiCount, fallbackCount}`，AI 没生效时看这里
- `sdk`：提供了清单时的比对结果；`serviceType`：对立项实际采用的服务类型

### Beta 包解析（APK / IPA / 小程序）

政策分析只覆盖 97 项里"政策文本"的那一半。另一半——「应用实际申明了什么权限、代码里有没有调用敏感接口、第三方 SDK 把哪些字段带去了哪」——只能从安装包里读。`beta_package_analysis_parse` 做的就是这件事，但它的产出**永远不是结论**：

- 静态解析只能证明「包里具备这个能力」，证明不了「运行时真的采集了、采集了什么、传给了谁」。所以 judge 层给出的 `suggested` 只有 `倾向不符合 / 需实测 / 倾向符合`，`conclusion` 恒为待核实。
- 每一项都带 `evidence`（具体权限名、类名、配置项）与 `ask`（**还要去测什么**）。`ask` 是给检测人的，不是给报告读者的。
- `judgeStats.byKind` 按证据来源分组（permission / manifest / sdk / api / usage / capability / policy），看分布就知道这份包能支撑多少项。

开关在设置里（`beta_package_analysis_config`），关着时工具直接返回 `beta-disabled` 而不是假装没数据。之所以默认关：解析 80MB 的 dex 要几秒，且会读用户给的任意文件。

**让 AI 研判包内事实（`useAi: true`）**

`beta_package_analysis/ai_judge.py` 把「规则号 → 证据」摊成 prompt，让模型给出建议结论。这一层的关键约束都在 `SYSTEM_PROMPT` 里，改动前先读：

- **只有事实本身即构成违规形态才判不符合**（debuggable 发布、明文传输、用途说明纯套话、政策说不收集而包里有明确调用点）。
- 凡涉及「实际采集行为」一律待核实，并在 `advice` 里写清还缺什么、怎么测——这段会进报告的「测试过程」。
- 明确写了「不要为了凑结论而判不符合」。不写这句，模型会把每一项都判成不符合，报告就没法用了。

参数：`useAi` + `apiKey`（必填）、`baseUrl` / `model`、`reportStandard`（报告判定要求摘录）、`standard`。

**模型不限于 DeepSeek chat**：`baseUrl` 可填任意 OpenAI 兼容网关（Kimi/通义/智谱/硅基流动/本地 Ollama），`model` 填对应模型名。要查某服务商当前有哪些模型可用，调 `privacy_compliance_list_models`（provider / baseUrl / apiKey）——它问服务商的 `/models` 接口，拉不到就返回预置列表（`source` 字段说明来源：`remote` / `preset` / `empty`），任何情况下都不报错中断。面板上对应「拉取模型列表」按钮。

**推理模型自动适配**：`deepseek-reasoner`、`o1/o3`、`QwQ` 这类模型不接受 `response_format` / `temperature`，传了会 400。`DeepSeekClient.chat` 会识别「某参数不被支持」的报错并摘掉该参数重试，最终以「两个可选参数都不带」的形态发包；模型名写错这类真错误原样抛出，不会被降级逻辑吞掉。`reportStandard` 不传时用 `ai_judge.default_report_standard(platform)`：从规则库 184 条的 `standard` 字段抽出被引用的法规清单，让模型按报告实际那套法规判，而不是凭通用经验。

返回的 `ai` 字段：
```
{ used, total, aiJudged, aiNotJudged, byAiConclusion, failedBatches, note }
```
`failedBatches` 非空说明有批次没拿到结论（Key 无效、网络、模型漏答）。**这时不能说"AI 研判完成"**——`aiJudged` 才是真实数量。对应每个 finding 上的 `ai` / `aiNote` 二者必有其一：有结论的进 `ai`，没结论的进 `aiNote` 并写明原因。

成本与裁剪：只研判方向最强的前 60 项（`倾向不符合` > `需实测` > `倾向符合`），其余标 `aiNote`。缓存键 = 包指纹（包名+版本+大小）× 平台口径 × 模型 × 档位 × 判定要求哈希——换平台或换包必须重跑，否则会把 Android 结论套到 iOS 报告上。

**包内事实 ≠ 报告结论。** 面板里 AI 建议单独渲染成一块（`.beta-ai`）并标「AI 建议」+ 置信度，与静态证据视觉上分开；概览行固定写「建议结论须本人确认后写入报告」。

### 政策 + 安装包一起分析（推荐流程）

先解析安装包（Beta 包解析 → 解析），再点「开始检测」，两条通路会互相看见：

- **包侧 AI 拿政策原文**：`cmd_artifact_parse` 接收 `policy` / `policyBase64` + `policyName`，`_artifact_ai` 把政策正文以 `policy_text` 传给 `ai_judge.adjudicate`，模型才能做「政策说不收集、包里却有调用点」这类交叉核对。面板导入 txt/md 时会直接写进 `state.policy.text`；docx/pdf 走 `policyBase64` 在后端解出（`_policy_text_from_upload`，临时文件用完即删）。
- **政策侧 AI 拿包内事实**：`cmd_analyze` 接收 `artifact`（`beta_package_analysis_parse` 的返回体），把 `ai_judge._facts_block` + 前 60 条包侧初判拼成 `package_brief` 传进 `privacy_compliance.ai.adjudicate`；缓存键含 `package_brief` 哈希，换包必须重跑。
- **证据挂到行上，结论不动**：`artifact.platform == platform` 时按编号把 `pkg = {suggested, confidence, evidence, ai, aiReason, aiNote}` 挂到 `rows[].pkg`，返回体 `package = {name, format, platform, bundleId, versionName, nFindings, rowLinked, platformMismatch}`。口径不一致（包按 android 解析、政策按 weixin 研判）时 `platformMismatch: true` 且**不按编号硬拼**，否则会把别的规则库的证据挂到错的检测项上。
- 装配异常只写 `package.error` 并打印 `[analyze] 安装包事实装配失败：…`，政策研判照常完成。

面板上：解析成功后结果区会写明「已与隐私政策交叉核对」/「未提供隐私政策」/「政策解析失败」；检测结果每项头部带「有包内证据」标签，展开后是「安装包静态证据（初判：…）」。

### AI 批次失败的处理语义（别改回整批降级）

模型一批 16 项、每项要写理由，很容易撞上 `max_tokens` 上限或空回复。**整批降级会把已经答对的项一起丢掉**——用户看到的就是「AI 研判用不了」。现在的处理（`privacy_compliance/ai.py` 与 `beta_package_analysis/ai_judge.py` 同构）：

1. 输出被截断（`finish_reason == "length"`）→ `chat()` 把 `max_tokens` 翻倍重试一次（上限 `MAX_TOKENS_CAP = 16384`），仍不够就交给批次层。
2. JSON 解析失败 → `_salvage_items` 从残缺文本里抢救已经写完的条目（逐个 `raw_decode`，取 `no` + `conclusion`/`reason`/`advice` 齐全者），抢救到就不算失败。
3. 漏答/截断剩下的编号 → 批次层把批次缩到 `batch_size // 4` 再补一次，仍缺才沿用规则引擎结论（`note` 带 `ai-fallback`）。
4. `last_failed_batches()` 如实记账；前端据此显示「以下批次未取得 AI 结论：…」，`ai.aiCount` 只数真正拿到 AI 结论的项。

`tests/test_combined_flow.py`（6 项）锁住「包内事实不改结论 / 口径不一致不硬拼 / 装配失败不炸 / 包侧拿到政策正文 / 政策临时文件用完即删」。

## 铁律

1. **不要把 `待核实` 说成 `符合`。** 待核实的含义是「光看政策文本判不了，必须实测」，这是**结论**，不是失败。
2. **不要替用户编造测试过程。** `process` 字段只能写政策文本里能读出来的东西；要实测的项必须留「待人工实测核实」并说明测什么。
3. **导出时 rows 必须原样回传。** 用户可能在 Web 面板里改过某些项（`auto=false`），那些改动必须保留。
4. **数字要自洽。** 概述里的「共发现 N 个问题点」由工具重算，不要手工改；真实历史报告里就出现过手写数字与实际条数不符的事故。
5. **平台口径别串。** 汇总表 D 列（问题类型）微信版写「隐私政策文本」（无"问题"后缀）、支付宝版写「隐私政策文本问题」。
   E 列（检测项）**两版都是「编号紧接标题、中间不留空格」**，如 `5.1.2.4未声明个人信息出境情况`。
   早期版本微信版只写编号，与两份已签字产出都不符（微信真实表 6 行全无空格；支付宝 10 行里 4 无 6 有，是作者手打抖动），已统一。
   别被支付宝那 6 行带空格骗了，也不是「编号 标题」。

6. **改规则 JSON 不用重启进程。** `engine.load_rules()` 会比对 `items_<平台>.json` 与 `overlay_<平台>.json` 的
   `(path, st_mtime_ns, st_size)` 指纹（`_RULES_STAMP`），变了就重建缓存。**但改了 `.py` 必须重启**
   `webui/server.py`，Python 不会热重载模块。改完跑 `python -m unittest tests.test_rule_accuracy`（10 项，含一条
   断言 8 个平台的条目标题/要求里不许残留 `〈` 占位符——占位符会原样进报告标题和汇总表 E 列，是客户可见的硬伤）。

## Web 面板

侧边栏「隐私合规检测」（order 50）打开工作台，一个页面走完：填 API Key → 导入政策 → 看结果 → 逐项复核 → 导出。面板与工具共用同一套后端（`/api/dsh-privacy-compliance/*`）。页面顶部有「← 返回对话」按钮（走 `layout.selectPanel(null)`），点侧栏其它图标也可以切走。

**面板不是第二套界面。** 它嵌的是本地 Web UI 的 `webui/static/index.html`：Host 侧按 `/ui/`、`/ui/app.js`、`/ui/style.css` 把静态文件发出去，并往 `index.html` 的 `</head>` 里注入 `window.__PC_API_BASE__ = "/api/dsh-privacy-compliance"`（前端 `API` 常量读它，本地版则退回 `/api`）。所以：

- 改界面只改 `webui/static/`，面板与本地版同时生效；`client.js` 只剩 iframe 宿主、路由、三个工具注册和下载桥，**不要再往 client.js 里写业务 UI**。
- 新增后端能力：先加 `scripts/privacy_cli.py` 的命令，再让 `webui/server.py` 与插件 `index.js` 各自转发（一份业务实现，两处路由）。
- 命令内部失败要用 `_err(msg)` 返回 dict；`_fail()` 会 `sys.exit`，让调用方拿到 int 报 `AttributeError`。
- Electron 里 `<a download>` 走应用协议会被拦成 0 字节文件：面板内点击下载要先 `parent.postMessage({type:"pc-download", url, name})`，宿主 `client.js` 的 `saveFromIframe` 再 `fetch → blob → URL.createObjectURL → dshDesktop.fileActions.save`。
- 自动保存在 `webui/static/app.js` 的 `flushSave` / `scheduleSave`，判据是「有政策正文 / 有文件名 / 有结果」——只填项目名不会落盘（故意如此）。

## 面板布局契约（踩过的坑，勿重犯）

`main` 插槽的宿主元素是 `.centerCol`：`display:flex; flex-direction:column; overflow:hidden`，但**没有 `position` 属性**。所以面板根节点**绝不能**写 `position:absolute; inset:0` —— 浏览器会一路向上找到 `.JmCSvq_frame`（`position:relative`，即包含侧边栏的整个三栏框架）作为定位基准，面板就会盖住左侧图标列表，用户点不回对话面板。

正确写法照官方面板（agents 的 `.page`）：

```css
.mypanel-root {
  flex: 1 1 auto; min-height: 0; height: 100%; box-sizing: border-box;
  overflow: auto;
}
```

## 大安装包上传：走流式通路（踩过的坑，勿重犯）

面板里上传安装包走 `POST /api/dsh-privacy-compliance/artifact/parse-stream`，**帧格式 = 4 字节大端选项长度 + 选项 JSON + 文件原始字节**。不 base64、不落盘，直接交给 `scripts/privacy_cli.py` 的 `cmd_artifact_parse(req, raw=...)`（它的约定就是「不落临时文件」——安装包可能含未公开的业务包名）。

- **为什么要单独开一条**：通用路由的请求体上限是 `BODY_LIMIT = 24MB`，而 169.5MB 的银行 APK base64 后约 226MB。原先后端超限直接 `req.destroy()`，浏览器只能看到 `Failed to fetch`，面板里没有任何可读原因。
- **超限必须「先读完再回错」**：`readBody(req, cap)` 超限后清空缓存、继续把请求体读空，再 reject 一个带 `statusCode = 413` 的错误（`guard` 据此回状态码）。请求体没读完就断开，客户端只会得到网络错误。
- 旧的 JSON 通路 `/artifact/parse`（`path` 或 `dataBase64`）仍保留，上限 `ARTIFACT_JSON_LIMIT = 300MB`；原文件上限 `ARTIFACT_MAX_BYTES = 200MB`，与前端 `BETA_MAX` 一致。
- **转发前先 `req.pause()`**：读完帧头后要先暂停再摘掉 `data` 监听，然后才 `req.pipe(child.stdin)`。流在 flowing 模式下没有消费者时，读到的块会被直接丢弃——实测因此丢了整整一个 64KiB 块（`size` 报 177641070 而非 177706606），证据随之少一条。`runBetaStream` 会按声明的 `Content-Length` 记账，不一致时回 `code: "truncated"`，不拿残包去解析。
- **验收基线**：同一个包走流式通路与本机 `path` 通路，结果必须逐项一致（实测一份 169.5MB 的银行 APK：177,706,606 字节，33 条证据，byKind = policy 1 / sdk 8 / api 12 / permission 10 / permission-unused 1 / manifest 1）。

## 现场校验指引（onsite）

每一条检测结论都对着一件事：**你要去哪个界面点、看什么、截什么图**。这块由 `privacy_compliance/onsite.py` 提供，`analyze` 出的每一行 `row` 和每一条 `worklist` 都带 `onsite`：

```
{ "kind": "界面操作" | "界面+政策互证" | "界面+抓包",
  "where": "去哪儿（结构位置，不含任何机构菜单文案）",
  "how":   ["按顺序怎么走"], "look": ["看到什么算符合/不符合"],
  "shot":  "该截哪张图", "format": "路径/写法提示（可选）" }
```

- 显式配置 45 项，其余按章节兜底；`source=功能实测` 或 `mode=manual` 且属 5.2/5.3/5.5/5.7 的项自动升级为「界面+抓包」。
- 生成报告时，项的「测试过程」优先用 `onsite.how` 的组合句式，再看 `data/learned/process_phrases.json` 里同项同结论的历史写法（`learned.phrases_for(no, conclusion)`）。
- `kind` 只是**提醒**，不是替你下结论；结论仍以实测为准。

## 两套判定标准之外：进度与项目

- 面板输入即自动保存（800ms 防抖 + 关闭页面前 `sendBeacon` 兜底），落盘在 `~/.privacy-compliance/projects/<id>.json`（原子写，`os.replace`）。
- 「项目栏」抽屉列出历史项目：平台、标准、字数、覆盖项数、统计、最近更新时间，可一键打开继续。
- 项目文件只存 `policyText / overrides / info / stats / exported`，**不存 API Key**（`FIELDS` 白名单）。

## 脱敏（学习与导出都要守）

`privacy_compliance/redact.py` 是唯一出口：机构名、域名、号码、证件、地址，以及**界面专名**（`〈菜单名〉` / `〈页面名〉` / `〈第三方小程序〉`）全部占位化。

- 落盘前必须 `assert_clean(payload, where)`；命中即中止，宁可不产出。
- 词表顺序：先正则、后词表、最后专名占位 —— 顺序反了会留 `xxx@客户域名` 这类半残留。
- 引号里的通用词（「双清单」「投诉」等）有白名单 `_QUOTE_OK`，别把术语也抹了。

## 学习管线（从历史报告学写法）

```bash
python3 scripts/learn_from_reports.py --src "<报告目录>" [--dry]
```

按「编号 × 结论」聚合「测试过程」句式（数字→`N`、路径→`…（路径略）`），增量合并保留 top4，写入 `data/learned/process_phrases.json`。只学句式，不学事实；落盘前过 `redact`。

## 项目位置

- 唯一主仓库（发布源）：`Privacy-Policy-Checker`（`git` 仓库在这层，remote = github.com/qianyu0620/Privacy-Policy-Checker）；工作区根路径因机器而异，用 `$WORKSPACE/Privacy-Policy-Checker` 指代
- DSH 插件（运行时垫片）：`$WORKSPACE/dsh-privacy-compliance`，profile 用 `link:` 指过来；通过 `python3 scripts/sync_runtime.py` 将共享代码/资源相对软链回主仓库，并仅复制 4 个身份绑定文件盖章为 `dsh-privacy-compliance`
- 本地版导出的目录：`~/.privacy-compliance/out`（插件与本地版共用同一个）
- 项目存档（自动保存）：`~/.privacy-compliance/projects.json`
- 客户实体词典：`data/redact_private.json`（**不进仓库**，`.gitignore` 已排除）

**两份副本的「身份」必须各自同名（踩过的坑，2026-12-14）**：一份副本里有四处身份字符串，必须完全一致 —— `package.json` 的 `name`、`cordis.patch.yml` 的行 `id`/`name`、`client.js` 里 `window.__ModuleLoader__.load({ id })` 的 id、`index.js` 的 `const PLUGIN_NAME`。两层用的名字不同：

| 副本 | 身份 | 原因 |
| --- | --- | --- |
| dist（发布源） | `privacy-policy-checker` | 与 `community-entry.json` 的 id、tarball 名一致 |
| 运行时（profile `link:`） | `dsh-privacy-compliance` | profile 的 `bundles` 和 `link:` 依赖都用后者 |

**为什么必须同名**：DSH 的 client-modules 用「Loader 行名」去找包清单 —— `locatePkgJson(loaderName)` → `nearestPackage(moduleUrl, expectedPackageName)` **只接受 `name === 行名` 的 package.json**；对不上就 `resolveMeta` 返回 `null`，**整个客户端行不合成**。而行 id 又等于包名（`graphRow(packageName, …)`），所以 `client.js` 的模块 id 也必须等于包名。

**症状极隐蔽**：Host 半照常工作（`/api/dsh-privacy-compliance/health` 200、三个 tool 都在），只是侧栏没有入口、main 槽没有页面，**日志里一行报错都没有**（浏览器端最多在 module system 的 last import failure / 设置→插件列表里留痕）。2026-12-14 就是运行时 package.json 被同步成 dist 版本（`privacy-policy-checker`）导致面板消失的。修完必须 `set_plugin` 关一次再开才重新合成客户端行。

**同步流程**（rsync 排除两份身份文件，同步完用脚本盖章 + 校验）：

```bash
rsync -a --delete --exclude .git --exclude out \
  --exclude 'data/redact_private.json' \
  --exclude package.json --exclude cordis.patch.yml ./ dsh-privacy-compliance/
# 盖章：把运行时的四处身份统一成 dsh-privacy-compliance（client.js / index.js 会被 rsync 带成 dist 的发布名）
python3 dsh-privacy-compliance/scripts/stamp_identity.py dsh-privacy-compliance dsh-privacy-compliance
# 只校验不写文件（不给名字只要求四处同名）
python3 dsh-privacy-compliance/scripts/stamp_identity.py dsh-privacy-compliance --check dsh-privacy-compliance
```

反向同步（运行时 → dist）后盖回发布名：`python3 dist/dsh-privacy-compliance/scripts/stamp_identity.py dist/dsh-privacy-compliance privacy-policy-checker`。发布前自查：`python3 dist/dsh-privacy-compliance/scripts/stamp_identity.py dist/dsh-privacy-compliance --check`。

> `API_PREFIX`（`/api/dsh-privacy-compliance`）和 client.js 的 `API` 常量**不**属于身份，两层保持一致即可，不要跟着改。

**发布前必须过门：`python3 scripts/check_release.py --dir dist/dsh-privacy-compliance`**（2026-12-14 加，源之一是真踩到坑）。一条命令做三件事：① 上面的四处身份同名；② `npm pack` 文件清单里不能有 `data/redact_private.json`、`data/learned/`、`out/`；③ 把 tarball 真解包后对**发布物**再扫敏感串。注意工作树的 `scan_sensitive.py` 会豁免私有词表、跳过 `out/`，所以工作树 PASS **不代表** tarball 干净。 门只对着**发布源**跑；运行时那份（$WORKSPACE/dsh-privacy-compliance）有本机路径和旧版 CSS 类名前缀，拿去跑门会固定红，那是预期：它不是拿来发布的。门会一直记着那天的两条教训：

- `package.json` 的 `files` 数组一旦写整目录 `"data/"`，`.gitignore` 与 `.npmignore` 对 `npm pack` **都不生效**（实测：npm 11，白名单优先），本机客户词表和学习库会被原样打进 tarball 发到 GitHub Release。所以 `files` 里的 data 必须**逐项列举**（`data/rules/`、`data/artifact/`、`data/items_*.json`、`data/meta.json`、`data/redact_private.example.json`），不许退回 `"data/"`。
- `data/learned/`、`data/redact_private.json` 在代码里都是**可选加载**（缺文件回落 `{}`），不发布它们不会破坏运行时；本机仍然照常学习落盘。

- 规则库：`data/rules/overlay_<platform>.json`（97 项，`weixin` / `zhifubao` 各一份）
- 报告模板：`templates/report_template.docx`；汇总表模板：`templates/summary_template.xlsx`
- 两个模板都可用环境变量 `PRIVACY_TEMPLATE_DOCX` / `PRIVACY_TEMPLATE_XLSX` 换成自备模板

导出时是对模板副本做**文本外科手术**（改封面、概述计数与条目、基本信息表、汇总表、逐项结论与测试过程），不重建文档 —— 97 项的要求/标准规范文本量巨大且已定稿，重建必然漂移。

概述区的三类问题罗列条目（隐私政策文本 / 应用功能设计 / 其他要求）用**正文样式**（`正文（首行缩进2字符）`，styleId 245）+ `numId=16` 符号列表，**不能用 Heading 5** —— 用标题会让这些罗列项进 Word 导航窗格和自动目录，把检测概述撑成一棵标题树。注意：用户的历史交付报告里那里确实是 Heading 5，那是旧模板的问题，已确认按正文输出（2026-11-04 用户明确要求「改成正文，不要用标题，之前是我的模板有问题」）。详情区那 97 项的 Heading 3/4/5 层级仍然保留、也必须保留。

目录（`w:sdt` 里的 TOC 域）是**缓存结果**：模板缓存写着「2.1 应用基本信息」，而正文标题是「2.1 服务号基本信息」。导出器 `_build_toc` 会把缓存行改成平台实际标题，并在 `settings.xml` 插入 `<w:updateFields w:val="true"/>`（必须排在 `footnotePr`/`compat`/`rsids` 之前，插错位置 Word 会判文档损坏），让 Word 打开时重新计算页码。

## 安装包 × 隐私政策一起分析（顺序无关）

- **内容匹配决定口径**：`privacy_cli.cmd_artifact_parse` 现在按包格式自动选平台，走
  `_guess_platform(result)`（apk→android、ipa→ios、wxapkg→miniapp）。请求里的
  `platform` 与包格式冲突时（拿 APK 却传 weixin），返回体带 `detectedPlatform`、
  `platformAutoSwitched: {from, to}`、`platformWarning`，并已按包格式口径完成判定。
  前端 `betaParse()` 收到后会把「检测口径」下拉一起切过去（下拉确实有该选项才切），
  用户随后仍可手动改回。工具/命令行不给平台时推断口径，行为兼容，只是多了 detected 字段。
- **交叉核对的顺序无关**：包侧 AI 的政策来源依次是——显式 `policy_text` 参数 →
  `req["policy"]` → 解析时留在结果里的 `policyForAi`。docx/pdf/txt/md 上传的政
  策用 `policyBase64 + policyName` 由 `_policy_text_from_upload()` 解成正文（临时
  文件用完即删）。**之前 `cmd_artifact_parse` 只看 `req["policy"]`，界面导 docx 时
  该字段为空，于是「已交叉核对」是假的**——这正是「给了政策又给了包，AI 却像没看见
  政策」的根因。
- **补跑包侧 AI**：`scripts/privacy_cli.py:cmd_artifact_ai(req)` 接受解析结果
  (`artifact`) + 政策，不必重新上传安装包。路由两条：本地 `webui/server.py` 的
  `/api/artifact/ai`、DSH 插件的 `POST /api/dsh-privacy-compliance/artifact/ai`
  （同样的 Beta 开关准入；payload 带整个 artifact，所以用 `ARTIFACT_JSON_LIMIT`，
  超时 600s）。前端「开始检测」时若 `state.artifact` 存在、开了 AI、`crossChecked`
  仍为 false，会先补跑一次再做政策侧分析；补跑失败不阻断政策侧检测。
- **安装包事实不进项目存档**（`projects.FIELDS` 里刻意没有 `artifact`）：解析承诺
  不落盘。换项目/新建项目时必须用 `resetArtifactUi()` 把包证据和结果区一起清掉，
  否则上一个项目的证据会悄悄混进当前项目。载入存档后界面会明确提示「本项目未关联
  安装包，需要交叉核对时请重新解析」。
- **口径错配时的证据关联**：`cmd_analyze` 收到 `artifact`，若包的平台口径与本次不同
  但格式相容（`judge.platform_mismatch` 返回空），会按当前口径重算一次静态判定
  （`judge.evaluate(artifact, platform, policy=<纯文本>)`）再逐行挂证据；格式不相容
  则只给整体事实，`package.platformMismatch = True`、不硬拼编号。注意
  `judge.evaluate` 的 `policy` 必须是**纯文本**——`cmd_analyze` 里的 `policy` 是
  `Policy` 对象，要传 `policy.full_text`（传对象会让整段装配失败，只剩一行日志）。

## 签名与自签名（APK / IPA）

- `beta_package_analysis/signing.py`：证书解析失败**不再把 `sigValid` 写成 False** ——
  恒为 `sigValid: null` + `error`（本工具不验签，PKCS#7 验签链交给 apksigner/codesign，
  package-encrypted 包在 `error` 里明说无法读取）。新增 `selfSigned` / `expired` /
  `summary`。自签名判定严格：APK 只认 RSA/PKCS#7 的**签发主体 = 主体**；`schemes`
  为空（v1-only / META-INF 为空）仍从 META-INF 抓证书。IPA 在 `ipa_signing.py`
  同名字段；Info.plist 或 embedded.mobileprovision 缺失是「读取失败」而不是「未签名」。
- 展示：2.1「签名信息」栏旁的 `<em id="i_signature_note">` 放 `summary`（例如
  「自签名证书 · RSA 1024 位 · 有效期 2012-07-20 至 2037-07-14 · 签名方案 v2/v1」），
  报告模板那一格仍只填证书主题，格式不动；包侧 AI 的事实块也带上这段。

## 模型不硬绑 + AI 输出预算

- `privacy_compliance/ai.py:resolve_model(base_url, model)`：显式模型名原样用；留空则
  按 baseUrl 取 `providers.py` 里该服务商的 `default`（DeepSeek→deepseek-chat、
  智谱→glm-4-flash、通义→qwen-turbo…）；**认不出服务商返回空串，不再猜
  deepseek-chat**——把 DeepSeek 的模型名发给陌生网关只会换来 model not found。
  `DeepSeekClient` 在模型仍为空时抛「该接口地址没有预置默认模型，请手填模型名」。
- `ai.adjudicate` / `ai_judge.adjudicate` 都在算缓存键之前 resolve 一次模型名，
  否则空串进键、换个默认模型又吃到旧结论。前端切服务商不再无条件灌 `models[0]`
  （用户手填且该服务商也提供的模型保留）；「测试连通」成功后自动拉一次模型列表供挑选。
  「判定标准」默认改回**严格档**（新建项目、载入旧档无 standard 字段时同样）。
- `ai_judge.adjudicate(max_findings=None)`：默认值现读 `MAX_FINDINGS`，写成默认参数
  `= MAX_FINDINGS` 会把定义时的值钉死（测试改常量不生效，已踩过）。
- 输出预算：一批 16 项、每项理由/证据/建议，`max_tokens=8192`；`chat()` 在
  `finish_reason=length` 或正文为空时翻倍重试一次（上限 `MAX_TOKENS_CAP`），推理模型
  正文全被思考占用时明确提示换非推理档。`_judge_batch` 先 `_extract_json`、失败再
  `_salvage_items` 抢救已写完的条目，漏答项缩小批次重试一次，仍拿不到才降级；
  `_artifact_ai` 任何失败都如实写 `used:false + reason`，不谎报 AI 已生效。

> **同步 `skill/SKILL.md` 到 dist 的坑（2026-12-14 踩过）**：运行时那份的「项目位置」
> 写的是本机家目录下的绝对路径，直接 `cp` 到 dist 会让发布门第 3 步「解包后扫敏感串」
> 失败（扫描器把家目录路径当敏感串）。同步后必须把这两行换回
> `$WORKSPACE/dist/dsh-privacy-compliance` 与 `$WORKSPACE/dsh-privacy-compliance`
> （其余内容两边一致），再跑 `check_release.py`。新增段落里也不要写本机绝对路径。
