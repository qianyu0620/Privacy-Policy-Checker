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

### 人工实测项与对立项（2026-11-19 定稿）

**21 项只做人工实测**（overlay 里 `mode: "manual"`）：规则引擎与 AI 都不下结论，一律输出「待核实」，等用户亲自看功能、截图后改结论：

- 5.1.3.5、5.2.4.2、5.2.6.2、5.2.7.2、5.2.8.1、5.2.8.2、5.3.1.7、5.3.2.1、5.3.3.1、5.3.4.1、5.4.1.1、5.4.1.2、5.4.2.2、5.4.2.3、5.8.5.2
- 5.7 整节：5.7.1.1、5.7.2.1、5.7.3.1、5.7.4.1、5.7.5.1、5.7.6.1

其中 5.2.7.2 / 5.2.8.1 / 5.2.8.2 / 5.3.3.1 在待办清单标为「抓包验证」。

**对立项**：5.3.1.4（属常见服务类型）与 5.3.1.5（不属常见类型）二选一。一项判「符合」→ 另一项自动收口为「不适用」（`engine.apply_pair_rules`，在 AI 与人工覆盖之后执行；两项都符合时以 5.3.1.4 为准）。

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
- `rows[]`：每项 `no / title / category / priority / standardLevel / mode / conclusion / process / advice / evidence / auto / note`；`lenientDiffers=true` 表示该项有独立宽松判据（严格档下可能判不符合，宽松档放行）
- `worklist[]` + `worklistStats`：**这是给用户看的待办**。`needed=true` 的项附 `kind`（`功能测试` / `抓包验证` / `人工复核` / `结论确认`）与 `hint`（具体要做什么）
- `ai`：`{used, reason, aiCount, fallbackCount}`，AI 没生效时看这里

## 铁律

1. **不要把 `待核实` 说成 `符合`。** 待核实的含义是「光看政策文本判不了，必须实测」，这是**结论**，不是失败。
2. **不要替用户编造测试过程。** `process` 字段只能写政策文本里能读出来的东西；要实测的项必须留「待人工实测核实」并说明测什么。
3. **导出时 rows 必须原样回传。** 用户可能在 Web 面板里改过某些项（`auto=false`），那些改动必须保留。
4. **数字要自洽。** 概述里的「共发现 N 个问题点」由工具重算，不要手工改；真实历史报告里就出现过手写数字与实际条数不符的事故。
5. **平台口径别串。** 微信版汇总表 D 列写「隐私政策文本」（无"问题"后缀）、E 列只写编号；支付宝版 D 列写「隐私政策文本问题」、E 列写「编号 标题」。

## Web 面板

侧边栏「隐私合规检测」（order 50）打开工作台，一个页面走完：填 API Key → 导入政策 → 看结果 → 逐项复核 → 导出。面板与工具共用同一套后端（`/api/dsh-privacy-compliance/*`）。页面顶部有「← 返回对话」按钮（走 `layout.selectPanel(null)`），点侧栏其它图标也可以切走。

## 面板布局契约（踩过的坑，勿重犯）

`main` 插槽的宿主元素是 `.centerCol`：`display:flex; flex-direction:column; overflow:hidden`，但**没有 `position` 属性**。所以面板根节点**绝不能**写 `position:absolute; inset:0` —— 浏览器会一路向上找到 `.JmCSvq_frame`（`position:relative`，即包含侧边栏的整个三栏框架）作为定位基准，面板就会盖住左侧图标列表，用户点不回对话面板。

正确写法照官方面板（agents 的 `.page`）：

```css
.mypanel-root {
  flex: 1 1 auto; min-height: 0; height: 100%; box-sizing: border-box;
  overflow: auto;
}
```

## 项目位置

- 工具链根目录：插件包同级的 `privacy-compliance-tool/`（面板里「项目目录」指向它）
- 规则库：`data/rules/overlay_<platform>.json`（97 项，`weixin` / `zhifubao` 各一份）
- 报告模板：`templates/report_template.docx`
- 汇总表模板：`templates/summary_template.xlsx`
- 两个模板都可用环境变量 `PRIVACY_TEMPLATE_DOCX` / `PRIVACY_TEMPLATE_XLSX` 换成自备模板

导出时是对模板副本做**文本外科手术**（改封面、概述计数与条目、基本信息表、汇总表、逐项结论与测试过程），不重建文档 —— 97 项的要求/标准规范文本量巨大且已定稿，重建必然漂移。

概述区的三类问题罗列条目（隐私政策文本 / 应用功能设计 / 其他要求）用**正文样式**（`正文（首行缩进2字符）`，styleId 245）+ `numId=16` 符号列表，**不能用 Heading 5** —— 用标题会让这些罗列项进 Word 导航窗格和自动目录，把检测概述撑成一棵标题树。注意：用户的历史交付报告里那里确实是 Heading 5，那是旧模板的问题，已确认按正文输出（2026-11-04 用户明确要求「改成正文，不要用标题，之前是我的模板有问题」）。详情区那 97 项的 Heading 3/4/5 层级仍然保留、也必须保留。

目录（`w:sdt` 里的 TOC 域）是**缓存结果**：模板缓存写着「2.1 应用基本信息」，而正文标题是「2.1 服务号基本信息」。导出器 `_build_toc` 会把缓存行改成平台实际标题，并在 `settings.xml` 插入 `<w:updateFields w:val="true"/>`（必须排在 `footnotePr`/`compat`/`rsids` 之前，插错位置 Word 会判文档损坏），让 Word 打开时重新计算页码。


## 本地版（不用 DSH 也能跑）

同一套后端还有一个独立的本地 Web UI，给不装 DSH 的人用：

```bash
python launcher.py          # 自动装依赖、起 127.0.0.1:8765、开浏览器
python launcher.py --check  # 只自检
```

模型接入不限于 DeepSeek：面板里可选预设（DeepSeek / OpenAI / Kimi / 通义 / 智谱 /
硅基流动 / 本地 Ollama），也可以填任意 OpenAI 兼容的 baseUrl + API Key + 模型名，
点「测试连通」会真发一句给模型并回显错误原文（401 / model not found 一眼可见）。

独立版的关键约束（与插件版一致，改代码时别破坏）：

- 服务只绑 `127.0.0.1`；`/api/export` 强制写 `OUT_DIR`（拒绝前端指定任意路径）；
  `/api/download` 与 `/static/*` 都要 realpath 前缀校验（403/404）。
- 政策原文与检测结果**不写 localStorage**，只有模型连接信息持久化。
- AI 是否生效的判据是 `privacy_compliance.ai._is_ai_note(note)`，
  **不能用「note 里没有 ai-fallback」反推** —— 21 项人工项的 note 是 `manual`，
  那样算永远 > 0，假 Key 也会谎报成功。
- 回归：`scripts/selftest_web.py`（42 项，含上传/导出/下载护栏/降级不谎报）
  与 `scripts/selftest_ai.py`（48 项）都必须全过。
