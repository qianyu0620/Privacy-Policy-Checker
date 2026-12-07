---
name: privacy-compliance
description: 公众号/生活号隐私合规检测。导入隐私政策文本，按 97 项检测清单自动研判「符合/不符合/待核实」，标注哪些项必须本人抓包或实测，导出与标准模板格式一致的 Word 报告和 Excel 汇总表。
whenToUse: 用户提到隐私合规检测、隐私政策检测、公众号/生活号/小程序合规报告、97 项检测项、抓包实测待办，或要求用 privacy_compliance_analyze / privacy_compliance_export 工具、或要打开「隐私合规检测」面板时。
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

**不符合项的整改建议不能是「无」**：规则库 advice 优先；没有就由 `enrich.ensure_advice` 按该项未命中的判据生成「应 / 建议在隐私政策中补充完善：A；B。」（分析时与导出前各补一次，导出前那次兜住用户手工改空的）。

**符合项的截图指引**：每行带 `shotHint`（`enrich.screenshot_hint`），按证据原文回定位到政策小标题：「截图位置：隐私政策「十、如何联系我们」部分，原文「…」（连同该段小标题一起截图）。」定位不到时给出该去政策里检索的关键词。

**第三方 SDK 清单**：请求带 `sdkText`（每行一个，`名称：用途` 或表格行均可），可先用 `POST /fetch-url`（命令 `fetch_url`，只放行公网 http/https）把清单网页抓成文本再贴进来。清单会（1）作为上下文交给模型（`adjudicate(..., sdk_brief=)`，清单内容进缓存键）；（2）规则层逐个核对政策有没有提到（`sdk.compare`），涉及第三方 / SDK 的检测项在 `process` 末尾追加「【SDK 清单比对】提供 N 个，提及 M 个，未提及 K 个（…）」，核心 SDK 清单项在清单里的 SDK 全部未出现且原判符合时降为「待核实」（note 加 `+sdk`）。返回体 `sdk` 含 `missing` 列表。

**结论四态**：`符合 / 不符合 / 待核实 / 不适用`。「不适用」不计入符合/不符合统计，导出标题写「（不适用）」。

## 典型调用

```
1. privacy_compliance_probe            → 确认模板与规则库就绪
2. privacy_compliance_analyze          → path=<政策 docx>, platform="weixin", standard="strict", useAi=true, apiKey=<用户给的>
3. 读返回的 worklist           → needed=true 的项就是"必须你本人抓包/实测"的清单
4. privacy_compliance_export           → 把 rows 原样回传，productName 必填
```

`privacy_compliance_analyze` 的关键返回字段：

- `standard`：本次用的判定档位
- `stats`：`total / conform / nonconform / pending / issue / suggest / by_category`
- `rows[]`：每项 `no / title / category / priority / standardLevel / mode / conclusion / process / advice / evidence / auto / note / shotHint`；`lenientDiffers=true` 表示该项有独立宽松判据（严格档下可能判不符合，宽松档放行）
- `worklist[]` + `worklistStats`：**这是给用户看的待办**。`needed=true` 的项附 `kind`（`人工操作` / `抓包验证` / `待复核`）、`group`（`manual` 需人工操作 / `review` 带复核）与 `hint`（具体要做什么）
- `ai`：`{used, reason, aiCount, fallbackCount}`，AI 没生效时看这里
- `sdk`：提供了清单时的比对结果；`serviceType`：对立项实际采用的服务类型

## 铁律

1. **不要把 `待核实` 说成 `符合`。** 待核实的含义是「光看政策文本判不了，必须实测」，这是**结论**，不是失败。
2. **不要替用户编造测试过程。** `process` 字段只能写政策文本里能读出来的东西；要实测的项必须留「待人工实测核实」并说明测什么。
3. **导出时 rows 必须原样回传。** 用户可能在 Web 面板里改过某些项（`auto=false`），那些改动必须保留。
4. **数字要自洽。** 概述里的「共发现 N 个问题点」由工具重算，不要手工改；真实历史报告里就出现过手写数字与实际条数不符的事故。
5. **平台口径别串。** 微信版汇总表 D 列写「隐私政策文本」（无"问题"后缀）、E 列只写编号；支付宝版 D 列写「隐私政策文本问题」、E 列写「编号 标题」。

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
- 词表顺序：先正则、后词表、最后专名占位 —— 顺序反了会留 `xxx@example` 这类半残留。
- 引号里的通用词（「双清单」「投诉」等）有白名单 `_QUOTE_OK`，别把术语也抹了。

## 学习管线（从历史报告学写法）

```bash
python3 scripts/learn_from_reports.py --src "<报告目录>" [--dry]
```

按「编号 × 结论」聚合「测试过程」句式（数字→`N`、路径→`…（路径略）`），增量合并保留 top4，写入 `data/learned/process_phrases.json`。只学句式，不学事实；落盘前过 `redact`。

## 项目位置

- 仓库（发布源）：`/Users/<local-user>/Documents/deepseek-harness/default-workspace/dist/dsh-privacy-compliance`（`git` 仓库在这层，remote = github.com/qianyu0620/Privacy-Policy-Checker）
- DSH 插件（运行时）：`/Users/<local-user>/Documents/deepseek-harness/default-workspace/dsh-privacy-compliance`，profile 用 `link:` 指过来
- 本地版导出的目录：`~/.privacy-compliance/out`（插件与本地版共用同一个）
- 项目存档（自动保存）：`~/.privacy-compliance/projects.json`
- 客户实体词典：`data/redact_private.json`（**不进仓库**，`.gitignore` 已排除）

**同步两份副本的雷区**：`rsync` 时排除 `package.json` 与 `cordis.patch.yml` —— 两层的包名不同（dist 是 `privacy-policy-checker`，运行时必须是 `dsh-privacy-compliance`，因为 profile 的 `bundles` 和 `link:` 依赖都用后者）。被覆盖后插件会整条不激活，`set_plugin` 报 `{"code":"unaddressable"}`：

```bash
rsync -a --delete --exclude .git --exclude out \
  --exclude 'data/redact_private.json' \
  --exclude package.json --exclude cordis.patch.yml ./ dsh-privacy-compliance/
```
- 规则库：`data/rules/overlay_<platform>.json`（97 项，`weixin` / `zhifubao` 各一份）
- 报告模板：`templates/report_template.docx`；汇总表模板：`templates/summary_template.xlsx`
- 规则库：`data/rules/overlay_<platform>.json`（97 项，`weixin` / `zhifubao` 各一份）
- 报告模板：`templates/report_template.docx`
- 汇总表模板：`templates/summary_template.xlsx`
- 两个模板都可用环境变量 `PRIVACY_TEMPLATE_DOCX` / `PRIVACY_TEMPLATE_XLSX` 换成自备模板

导出时是对模板副本做**文本外科手术**（改封面、概述计数与条目、基本信息表、汇总表、逐项结论与测试过程），不重建文档 —— 97 项的要求/标准规范文本量巨大且已定稿，重建必然漂移。

概述区的三类问题罗列条目（隐私政策文本 / 应用功能设计 / 其他要求）用**正文样式**（`正文（首行缩进2字符）`，styleId 245）+ `numId=16` 符号列表，**不能用 Heading 5** —— 用标题会让这些罗列项进 Word 导航窗格和自动目录，把检测概述撑成一棵标题树。注意：用户的历史交付报告里那里确实是 Heading 5，那是旧模板的问题，已确认按正文输出（2026-11-04 用户明确要求「改成正文，不要用标题，之前是我的模板有问题」）。详情区那 97 项的 Heading 3/4/5 层级仍然保留、也必须保留。

目录（`w:sdt` 里的 TOC 域）是**缓存结果**：模板缓存写着「2.1 应用基本信息」，而正文标题是「2.1 服务号基本信息」。导出器 `_build_toc` 会把缓存行改成平台实际标题，并在 `settings.xml` 插入 `<w:updateFields w:val="true"/>`（必须排在 `footnotePr`/`compat`/`rsids` 之前，插错位置 Word 会判文档损坏），让 Word 打开时重新计算页码。
