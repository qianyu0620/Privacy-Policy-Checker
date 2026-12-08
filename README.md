# 公众号 / 生活号 隐私合规检测工具

**当前版本：v1.7.0**（2026-12-07）　![version](https://img.shields.io/badge/version-1.6.1-blue) ![platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey) ![python](https://img.shields.io/badge/python-3.8%2B-3776ab)

版本历史见文末 [版本记录](#版本记录)。升级：`git pull` 后重启 `python launcher.py`；插件版 `dsh plugin update`。

导入一份隐私政策（微信服务号 / 公众号 / 支付宝生活号 / 小程序 / 鸿蒙元服务 / APP），自动对**该口径的完整检测清单**（号类 97 项，小程序·鸿蒙 182 项，APP 184 项）逐项给出「符合 / 不符合 / 待核实」，
把**必须人工抓包或实测**的项目单独列出来，最后导出与标准模板格式一致的
**Word 检测报告** 和 **Excel 检测结果汇总表**。

抓包和 App/公众号功能测试仍然由人来做 —— 这个工具只负责**文本分析部分**，
并且明确告诉你哪些项它判不了、需要你亲自去测。

**三种用法，选一个即可：**

| 用法 | 适合谁 | 怎么起 |
|---|---|---|
| **本地 Web UI**（推荐，Windows / macOS / Linux 通用） | 只想干活，不装 DeepSeek Harness | 解压后 `python launcher.py`，浏览器自动打开 |
| DeepSeek Harness 插件 | 已经在用 DSH，想直接在侧边栏用、让模型帮你跑 | `dsh plugin add <本仓库地址>` |
| 命令行 | 要接进自己的流水线 / 批处理 | `python scripts/privacy_cli.py analyze < req.json` |

---

## 效果预览

| 报告概述 | 逐项详情 |
| --- | --- |
| ![报告概述](assets/screenshot-02-report-overview.png) | ![逐项详情](assets/screenshot-03-report-detail.png) |

![汇总表](assets/screenshot-04-summary-table.png)

> 以上截图由仓库内置的**虚构演示政策**（`examples/demo_policy.txt`）生成，主体、地址、号码均为编造。

---

## 它解决什么问题

写一份 97 项、八个章节、上百张表格的合规检测报告，真正花时间的不是判断，
而是**把同样的模板抄一遍**：每项的要求/分类/标准规范文本几乎固定，却要手工誊写；
概述里的问题条目、2.1 基本信息表、检测结果汇总表、逐项结论与整改建议，
每一处都要和正文保持一致；一旦漏改一个数字，报告就自相矛盾。

实测过：历史交付报告里出现过「概述写共发现 9 个问题点，正文实际列了 10 条、
汇总表也是 10 行」的手写事故。工具化以后这类错误不会再发生 —— 所有数字都由
同一份结论重算。

---

## 用法一：本地 Web UI（无需 DSH）

第一次运行只需要 Python 3.8+，依赖会自动装：

```bash
git clone https://github.com/qianyu0620/Privacy-Policy-Checker.git
cd Privacy-Policy-Checker

python launcher.py            # macOS / Linux 也可 ./start.sh
                             # Windows 双击 start.bat
```

浏览器会自动打开 `http://127.0.0.1:8765`。启动器会先自检：

```
  隐私合规检测工作台 · 本地版
  ────────────────────────────────────────────────────
  地址     http://127.0.0.1:8765/
  导出目录 ~/.privacy-compliance/out
  只监听 127.0.0.1：政策原文与检测结果不会离开这台机器
```

常用参数：

```bash
python launcher.py --check                 # 只做环境自检，不起服务
python launcher.py --port 9000             # 换端口
python launcher.py --out ~/Desktop/reports # 换导出目录
python launcher.py --no-browser            # 不自动开浏览器
```

### 客户实体词典不随仓库分发

脱敏用的真实机构名、域名、热线、模板提供方名称放在本机的 `data/redact_private.json`（已被 `.gitignore` 忽略），仓库里只有虚构示例 `data/redact_private.example.json`。首次使用：复制示例并填入你自己的词条，键为 `orgs` / `extra_names` / `domains` / `phones` / `forbidden` / `template_org_tokens`。没有这个文件时只靠通用正则（邮箱、域名、号码、证件、地址、机构后缀）兜底。

### 默认人工项（2026-12-07 定稿）

以下检测项要本人在对应号 / 应用里操作、复核历史信息、截图或抓包才能定论，工具**不下结论**：一律输出「待核实」并进入待人工清单，只在 `process` 里附一句「政策文本参考」。清单在 `data/rules/manual_items.json`，由 `scripts/mark_manual.py` 写入各平台 overlay（`mode: "manual"`，要抓包的加 `capture: true`）；规则库重新生成后重跑一次该脚本。

- 微信服务号 / 微信公众号 / 支付宝生活号 **39 项**：5.1.1.2、5.1.1.4、5.1.2.8、5.1.4.1、5.1.4.2、5.1.4.3、5.3.2.1、5.2.2.1、5.2.2.2、5.2.3.2、5.2.4.3、5.2.6.1、5.2.7.1、5.2.7.2、5.2.8.1、5.2.8.2、5.3.1.1、5.3.1.7、5.3.1.8、5.3.1.9、5.3.3.1、5.3.4.1、5.4.1.1、5.4.2.1、5.4.2.2、5.4.2.3、5.4.2.4、5.5.3.1、5.7.1.1、5.7.2.1、5.7.3.1、5.7.4.1、5.7.5.1、5.7.6.1、5.8.1.1、5.8.3.1、5.8.4.5、5.8.5.1、5.8.5.2
- 小程序 / 鸿蒙元服务 / APP **32 项**（编号不同、内容一致才对应，映射见同一文件；号内专属的 10 项——运营主体一致性、模板消息骚扰、强制关注、微信授权范围、金融营销违禁词等——App 类库里没有同内容项，不硬套）
- 还要**抓包**的：号类 5.3.2.1、5.2.8.1、5.3.1.1、5.3.3.1、5.7.6.1、5.8.3.1；App 类 5.3.2.1、5.2.9.1、5.3.1.3、5.3.3.2、5.3.3.3、5.7.13.1、5.8.6.1

待办清单里这些项的 `kind` 为 `人工操作`（要抓包的是 `抓包验证`）。原有的纯实测项（5.1.3.5、5.2.4.2、5.2.6.2、5.4.1.2）同样归入 `人工操作`。

### 需人工操作 / 带复核（两拨分开）

待办分两组，页面各一个标签：

- **需人工操作**：上面的默认人工项，工具不下结论，必须本人到号内操作、抓包、截图后补。
- **带复核**：工具已给出结论（不符合，或政策文本已齐的混合项），`kind` 统一为 `待复核`，要对照实际功能确认后才能写进报告。

### 对立项按服务类型判定

「标准服务类型必要性」与「非标准服务类型必要性」互斥。表单里选**服务类型**（或留「自动」按「类型」栏文字判断）：属于《常见类型移动互联网应用程序必要个人信息范围规定》的 39 类（地图导航、即时通信、网络支付、网上购物、手机银行、投资理财……）→ 只判标准服务类型那一项；其余（如金融营销、信用卡服务）→ 只判非标准那一项。另一项写「不适用」。

### 整改建议与截图指引

- **不符合项的整改建议不会是「无」**：规则库自带建议优先；没有时按该项未满足的判据生成「应在隐私政策中补充完善：载明……；说明……。」，导出前再兜底补一次。
- **符合项带截图指引**：结果里每条符合项下方给出「截图位置：隐私政策「某小标题」部分，原文「……」」，照着截即可。

### 第三方 SDK 清单

把检测对象实际接入的第三方 SDK 清单贴进「第三方 SDK 清单」框（每行一个，`名称：用途` 或表格行都行），或填清单网址点「抓取清单」。工具会：

1. 把清单作为上下文交给模型，涉及第三方共享、SDK、委托处理的检测项按清单核对政策是否逐项披露；
2. 逐个核对隐私政策有没有提到清单里的 SDK，在相关检测项的测试过程后追加「【SDK 清单比对】提供 N 个，提及 M 个，未提及 K 个（……）」；核心的 SDK 清单项若清单里的 SDK 在政策中一个都没出现，结论降为「待核实」并提示复核。

网址抓取只放行公网 http/https，本机与内网地址一律拒绝。

### 模型接入：不止 DeepSeek

「模型接入」区可以选服务商预设，也可以**直接填任何 OpenAI 兼容接口**：

| 预设 | baseUrl | 说明 |
|---|---|---|
| DeepSeek | `https://api.deepseek.com` | 默认，国内直连最稳 |
| Kimi（月之暗面） | `https://api.moonshot.cn/v1` | 长上下文版本适合整段政策 |
| 通义千问（百炼） | `https://dashscope.aliyuncs.com/compatible-mode/v1` | OpenAI 兼容模式 |
| 智谱 GLM | `https://open.bigmodel.cn/api/paas/v4` | `glm-4-flash` 便宜 |
| OpenAI | `https://api.openai.com/v1` | 需要海外网络 |
| 硅基流动 | `https://api.siliconflow.cn/v1` | 聚合平台，模型名带前缀 |
| 本地 Ollama | `http://127.0.0.1:11434/v1` | 政策不出内网 |
| 自定义 | 自己填 | 任何 OpenAI 兼容网关 |

三个字段随便改：**baseUrl / API Key / 模型名**。填完点「测试连通」，
会真的发一句话给模型并把回复显示出来——参数不对立刻能看到 `HTTP 401`、
`404 model not found` 这类具体原因，而不是等分析跑完才发现。

- API Key 只存在浏览器 localStorage，不上传、不落盘到仓库。
- 不填 Key 也能用：本地关键词规则引擎，97 项照样判，快、免费、离线。

### 数据不出本机

- 服务只绑定 `127.0.0.1`，局域网里的其他人访问不到。
- 政策原文与检测结果**不写 localStorage**，落盘在 `~/.privacy-compliance/projects/`。
- 导出文件写到 `~/.privacy-compliance/out/`，下载接口只允许读该目录内的文件。

### 进度自动保存与项目栏

输入即存：改政策正文、改元信息、改平台或判定标准、逐项复核，都会在 800ms 后自动落盘；直接关掉标签页也有 `sendBeacon` 兜底，下次打开「**项目栏**」抽屉就能接着做。

- 每次检测是一个项目文件：`~/.privacy-compliance/projects/<id>.json`（原子写，不会留半截）。
- 存政策原文、元信息、判定标准、你手改的结论与建议、导出记录；**不存 API Key**。
- 分析结果本身不落盘，打开项目时按政策重算一遍——文件只有几百 KB，且永远和规则库最新版一致。
- 项目栏显示平台、口径、政策字数、手改条数、97 项统计与最近更新时间，一键打开或删除。

---

## 用法二：DeepSeek Harness 插件

### 1. Web 面板（推荐）

在 DeepSeek Harness 侧边栏点「**隐私合规检测**」，一个页面走完：

```
填 DeepSeek API Key（可选）→ 导入隐私政策 → 自动研判 → 逐项复核 → 导出
```

- **接口配置**：服务商 / baseUrl / 模型 / API Key 都可改，带「测试连通」；不填 Key 就只用本地关键词规则（快、免费、离线）。
- **导入政策**：支持 `.docx / .pdf / .txt / .md`，也可以直接粘贴正文；输入即自动保存（右上角显示「已保存 时间」）。
- **检测结果**：统计卡 + 待人工清单置顶 + 按章节分组；每一项可展开看
  「检测要求 / 分类 / 检测标准规范 / 需要你做的事 / 政策原文依据」，
  并可直接改结论、测试过程、整改建议（改动会带进导出）。
- **导出**：生成 Word 报告和 Excel 汇总表，页面内直接下载到系统「下载」目录。

> **面板与本地版是同一套界面，不是两套实现。**
> 面板里嵌的是本地 Web UI 的 `webui/static/index.html`（Host 侧把它按 `/ui/` 路由发出去，
> 并把 `/api` 前缀注入成 `/api/dsh-privacy-compliance`）。因此改界面只需改 `webui/static/`，
> 两边同时生效；插件那层只剩路由、工具注册和下载桥。
> 下载在 Electron 里走 `dshDesktop.fileActions.save`（iframe 内先 `postMessage` 给宿主），
> 避免 `<a download>` 被应用协议拦成 0 字节文件。

### 2. Agent 工具（装上 DSH 插件后可用）

装上插件后，模型会获得三个工具，可以直接对话驱动：

| 工具 | 用途 |
|---|---|
| `privacy_compliance_probe` | 环境自检：模板在不在、依赖库齐不齐、规则库加载了多少项 |
| `privacy_compliance_analyze` | 传 `path`（政策文件）或 `text`（正文）+ `platform`（weixin/gzghao/zhifubao/miniapp/harmony/app），返回逐项结论、统计、待人工清单 |
| `privacy_compliance_export` | 把 `analyze` 返回的 `rows` 原样回传，生成 docx + xlsx |

配套 skill 在 `skill/SKILL.md`，装到 `~/.dsh/skills/privacy-compliance/SKILL.md` 即可。

### 3. 命令行

```bash
# 环境自检
python3 scripts/privacy_cli.py probe

# 分析（JSON 从 stdin 进，结果 JSON 从 stdout 出）
echo '{"path":"隐私政策.docx","platform":"weixin","standard":"strict"}' \
  | python3 scripts/privacy_cli.py analyze > result.json

# 导出：把 analyze 返回的 rows 原样回传
python3 scripts/privacy_cli.py export < export_request.json
```

---

## 平台口径

两个平台的规则库、模板结构、汇总表列值都不同，工具已内置：

| | `weixin`（微信公众号 / 服务号） | `zhifubao`（支付宝生活号） |
|---|---|---|
| 概述条目后缀 | `；服务号` | `；生活号` |
| 2.1 基本信息表 | 6 行（含微信号、原始ID） | 4 行 |
| 汇总表 D 列问题类型 | `隐私政策文本` | `隐私政策文本问题` |
| 汇总表 E 列检测项 | 只写编号 | `编号 标题` |
| 法规清单 | 25 条 | 27 条（换掉 2 条微信平台规范，补 4 条支付宝平台规范） |

---

## 两套判定标准

分析前可选，`standard` 参数：

| 值 | 口径 | 微信公众号实测 | 支付宝生活号实测 |
|---|---|---|---|
| `strict`（默认） | **正式报告口径**：政策没写、写得含糊、前后不一致，都算问题 | 10 项不符合 | 10 项不符合 |
| `lenient` | **只报硬伤**：这件事完全没提，或者提了但自相矛盾；「提了但不够细」放行 | 8 项不符合 | 7 项不符合 |

宽松档不是写死结论 —— 每项另有一组更弱的判据，仍按当期政策原文重新求值，
换一份政策照样能判。判据只用**领域专指短语**（如 `个性化推荐` / `从第三方获取`），
不用泛词：实测泛词会误命中「增长营销套件SDK」「安全事件以推送通知告知您」，
把「完全没提」的项误判成「提过」。

宽松档的导出文件名会自动带 `_宽松口径` 后缀，不会覆盖正式报告。

---

## 两层判定

1. **本地规则引擎**（`privacy_compliance/engine.py` + `data/rules/overlay_*.json`）
   每项配一组关键词/正则/章节检查，纯离线、毫秒级。规则库按平台各一份，97 项全覆盖。

2. **AI 语义研判**（`privacy_compliance/ai.py`，可选，需 DeepSeek API Key）
   把检测要求、标准规范和相关政策原文片段一起给模型，让它判断「表述是否前后矛盾」
   「概括表述是否掩盖了具体规则」这类关键词判不了的项。
   两档各用一套提示词（严格档要求表述完整准确，宽松档只报硬伤）。
   失败自动降级回本地规则，并在结果里写清原因 —— **不会假装 AI 生效了**。

**待核实 ≠ 符合。** 待核实的含义是「光看政策文本判不了，必须实测」，
这是结论，不是失败。需要人工的项会带 `kind`（`人工操作` / `功能测试` / `抓包验证` / `人工复核` / `结论确认`）
和具体动作提示。

---

## 安装

### 依赖（本地版与插件版共用）

```bash
pip install -r requirements.txt      # python-docx / openpyxl / lxml
```

`launcher.py` 会自动检测并安装这三个；只有想手动控制环境时才需要自己跑。
PDF 输入需要 `pypdf`（`pip install pypdf`）或 `pdftotext`（poppler），二者有一个即可。
不装也能用，只是不能导入 PDF。

Windows 上如果 `python` 指向 Microsoft Store 的占位程序，
用 `py -3 launcher.py` 或装完 Python 后勾选「Add Python to PATH」。

### 插件（Web 面板）

整个仓库就是一个 DeepSeek Harness bundle —— 仓库根的 `package.json` 声明
`dsh.bundle.patch` 指向同目录的 `cordis.patch.yml`，插件代码（`index.js` / `client.js` / `icon.svg` / `locale/`）
就在仓库根，后端（`privacy_compliance/` `data/` `scripts/` `templates/`）与它平级，跟着包一起走。

```bash
# 从 GitHub 直接装
dsh plugin --profile web add https://github.com/qianyu0620/Privacy-Policy-Checker
```

或者在 DSH 的「插件」面板里把那个 git 地址填进安装框。

开发期也可以按本地路径装：`plugin_manager` 的 `install_bundle`，
target 填仓库根目录的绝对路径。

Python 解释器会自动探测（`PRIVACY_PYTHON` / `DSH_PYTHON` / `/usr/bin/python3` / `brew` 路径）。
面板「高级设置」里能手填后端目录与解释器，也可以设环境变量 `PRIVACY_ROOT` 指向别处的后端。

### skill

```bash
mkdir -p ~/.dsh/skills/privacy-compliance
cp skill/SKILL.md ~/.dsh/skills/privacy-compliance/SKILL.md
```

---

## 自检

```bash
# AI 模块离线自测（打桩，不联网不花钱）
python3 scripts/selftest_ai.py        # 48 项：判定、档位、缓存、降级

# 本地 Web UI 端到端自测（起临时端口，测完自动关）
python3 scripts/selftest_web.py       # 42 项：上传/分析/导出/下载护栏/AI 不谎报

# 环境自检
python3 launcher.py --check

# 规则库结构与判定自检
python3 scripts/validate_rules.py --platform weixin 隐私政策.docx
python3 scripts/validate_rules.py --platform zhifubao 隐私政策.docx \
  --expect 5.1.1.3,5.1.2.4,5.1.3.2,5.2.3.2,5.2.4.1,5.2.4.2,5.2.4.3,5.2.4.4,5.2.4.5,5.3.1.7
```

---

## 目录结构

```
Privacy-Policy-Checker/
├── launcher.py             本地版启动器：查依赖、选端口、开浏览器
├── requirements.txt
├── start.sh / start.bat    一键启动（macOS·Linux / Windows）
├── webui/                  本地 Web UI（零框架，纯标准库服务）
│   ├── server.py           127.0.0.1 上的 HTTP 服务与 API
│   └── static/             index.html / app.js / style.css
├── privacy_compliance/                    核心库
│   ├── model.py            Rule / Check / Finding 数据结构与常量
│   ├── policy.py           政策解析（docx/pdf/txt/md）与检索
│   ├── engine.py           规则引擎：analyze / eval_rule / stats
│   ├── ai.py               DeepSeek 语义研判（两档提示词、批处理、缓存、降级）
│   ├── assist.py           待人工清单：哪些项必须本人测/抓包
│   ├── docx_writer.py      Word 报告导出（对模板副本做文本外科手术）
│   └── xlsx_writer.py      Excel 汇总表导出
├── data/
│   ├── items_weixin.json   97 项检测清单（编号/标题/要求/分类/标准规范）
│   ├── items_zhifubao.json
│   ├── meta.json           章节分组与数量（4/25、9/21、……）
│   └── rules/
│       ├── SCHEMA.md       规则库字段说明
│       ├── overlay_weixin.json    97 项判定规则（微信）
│       └── overlay_zhifubao.json  97 项判定规则（支付宝）
├── scripts/
│   ├── privacy_cli.py      JSON stdin/stdout 入口（analyze/export/probe/policy）
│   ├── selftest_ai.py      AI 模块离线自测（48 项）
│   ├── selftest_web.py     Web UI 端到端自测（42 项）
│   ├── validate_rules.py   规则库自检
│   └── extract_*.py        从模板/参考报告抽取清单的辅助脚本
├── templates/
│   ├── report_template.docx      Word 报告模板
│   └── summary_template.xlsx     Excel 汇总表模板
├── examples/
│   └── demo_policy.txt      虚构的演示用隐私政策（跑通全流程 / 生成截图）
├── assets/                  商店卡片图标与截图
│   ├── icon-180.png
│   └── screenshot-*.png
├── screenshots.json         市场截图声明（与 package.json 同级）
├── index.js                 DeepSeek Harness 插件（Host 半：路由 + 3 个工具）
├── client.js                DeepSeek Harness 插件（Client 半：Web 面板）
├── cordis.patch.yml
├── icon.svg
└── skill/SKILL.md          Agent skill
```

---

### 现场校验指引

每个检测项除了「符合/不符合」，还带一份 `onsite` 指引：**去哪儿点、怎么走、看什么、截什么图**。类别分三种——`界面操作`、`界面+政策互证`、`界面+抓包`。指引只描述结构位置（如「会话页底部自定义菜单」），不含任何机构界面文案；具体菜单名要你自己对着真实界面填。

### 从历史报告学写法

```bash
python3 scripts/learn_from_reports.py --src "<你的报告目录>"
```

按「检测编号 × 结论」聚合历史报告里「测试过程」的句式（数字压成 `N`、路径压成 `…（路径略）`），增量写入 `data/learned/process_phrases.json`。只学句式、不学事实，全流程过脱敏层。

### 脱敏

`privacy_compliance/redact.py` 把机构名、域名、号码、证件、地址、以及界面专名统一换成占位符（`某银行`、`〈域名〉`、`〈菜单名〉`、`〈第三方小程序〉`）。学习库落盘前必须通过 `assert_clean()` 守门，命中即中止——宁可不产出，也不留下可识别内容。

## 设计说明

**导出为什么是对模板副本做「文本外科手术」，而不是从零生成？**

97 项的「检测要求 / 检测标准规范」文本量巨大且已经定稿，从零重建必然漂移。
所以导出器复制模板，然后按 body 元素精确定位，只改这几处：封面标题、
概述计数与问题条目、2.1 基本信息表、检测结果汇总表、逐项结论与优先级、
每项的测试过程与整改建议，以及目录缓存行。其余一律原样保留。

几个踩过的坑，改代码时注意：

- 概述区的三类问题罗列条目用**正文样式**（`正文（首行缩进2字符）`，styleId 245）+ `numId=16`，
  **不能用 Heading 5** —— 用标题会让罗列项进 Word 导航窗格和自动目录。
  详情区那 97 项的 Heading 3/4/5 层级仍然保留。
- 目录（`w:sdt` 里的 TOC 域）是**缓存结果**，和正文标题可能不一致。导出器会改缓存行，
  并在 `settings.xml` 插入 `<w:updateFields w:val="true"/>`，让 Word 打开时重算页码。
  这个元素**必须**排在 `footnotePr` / `compat` / `rsids` 之前，插错位置 Word 会判文档损坏。
- 模板里 Heading 5 的 run 切分极不均匀（1~13 个 run，编号有时被切成三段），
  所以改标题不能按固定 run 下标，必须整段重写。
- 表格单元格里的不间断空格 `\xa0` 不要清洗，模板原本就有。
- openpyxl 的 `RowDimension.customHeight` 是只读派生属性，赋值会抛 `AttributeError`；
  想交给 Excel 自适应行高就直接 `ws.row_dimensions.pop(r, None)`。

---

## 已知边界

- 两套规则库是**针对特定行业政策文本校准**的，换别的行业/公司需要重新校准关键词
  （用 `scripts/validate_rules.py` 跑一遍，看哪些项判错，再调 `overlay_*.json`）。
- AI 研判需要用户自备 DeepSeek API Key，工具不内置也不代理。
- 97 项里有相当一部分本质是**功能实测项**（政策打不开、入口位置、权限弹窗时机、
  第三方 SDK 是否真的在采集），这些无论规则库多完善都只能给出「待核实」，
  必须由人抓包或操作确认 —— 这是设计上的诚实，不是缺陷。

---

## 版本记录

| 版本 | 日期 | 主要变化 |
|---|---|---|
| **v1.7.0** | 2026-12-08 | 检测项支持粘贴/上传截图；最终导出前逐项复核并自动补齐两句整改建议；复核与导出状态防串；大图自动压缩与项目图片配额校验。 |
| **v1.6.0** | 2026-12-07 | 界面按「工作底稿」重做：白/米白纸面、楷体小标题、中文序号分步、hairline 分栏（无卡片阴影）；结果页结论做成一条比例带 + 衬线大号数字，条目按结论前缀色块；唯一的强色是印章与「不符合」；页脚署名 by 槿鸢-qianyu0620 |
| v1.5.1 | 2026-12-07 | 界面全面改版：米白纸质底 + 纯白卡片 + 宋体标题 + 金棕点缀；表单改两列布局，报告 2.1 表信息与第三方 SDK 清单收进可折叠区；统计卡、结论色条、标签与抽屉统一视觉；标题栏显示版本号 |
| v1.5.0 | 2026-12-07 | 不符合项整改建议不再有空值（按未满足的判据现场生成，导出前再兜底）；符合项返回「截图位置」（回定位到政策小标题与原文）；支持粘贴或抓取**第三方 SDK 清单**并逐个核对政策是否提及；5.3.1.4 / 5.3.1.5 按**服务类型**判定，另一项「不适用」；待办拆成「需人工操作」与「带复核」两组；投诉处理项改为提供投诉渠道即可；规则库的通过与未通过说明改为按判据现场生成，去掉照搬自单份报告的描述句 |
| v1.4.0 | 2026-12-07 | DSH 面板直接嵌入本地 Web UI（不再维护第二套界面）；Host 端补齐 project / upload / test-model / fetch-url 等接口；面板内下载走 `postMessage` 桥，避免 0 字节文件 |
| v1.3.0 | 2026-12-07 | 接入六平台（服务号 / 公众号 / 生活号 / 小程序 / 鸿蒙元服务 / APP）与对应脱敏模板；39 项检测项默认归入人工操作，App 类按内容对应 32 项 |
| v1.2.0 | 2026-12-03 | 独立本地 Web UI（`launcher.py` + `webui/`）与 DSH 插件共用同一套 Python 后端；两套判定口径（严格 / 宽松）；项目与进度自动保存；模型可接自建 baseUrl |
| v1.1.x | 2026-11 | 从历史报告学写法（190 个编号的过程语句、OCR 截图证据）；现场校验指引 |
| v1.0.0 | 2026-11-19 | 首版：号类 97 项规则库、模板对齐导出（Word + Excel）、AI 研判与降级 |

## 隐私政策与第三方服务声明

本程序的完整隐私政策与第三方服务清单见 [`PRIVACY.md`](PRIVACY.md)。这里保留面向使用者的摘要：

- 默认规则检测在本机完成，不内置遥测、广告 SDK、用户画像或后台统计。
- 本程序只处理用户主动导入/粘贴的政策、检测对象信息、人工填写的测试过程与整改建议，以及主动添加的 PNG/JPEG 证据图片。
- 项目进度保存在本机 `~/.privacy-compliance/projects/`，导出文件保存在 `~/.privacy-compliance/out/`；项目存档不保存 API Key，但浏览器本地存储会记住模型设置及密钥。
- 点击检测时，若 AI 选项已勾选且模型接口可用，政策正文和第三方 SDK 清单才发送到所选模型服务；证据图片不会发送给模型。
- 用户主动点击「抓取清单」时，程序才访问用户提供的公网 HTTP/HTTPS 清单网址；不会默认访问第三方网址。
- 外部模型服务、GitHub 和用户提供的 SDK 清单网址属于第三方服务，其数据处理规则分别以对应服务商的政策和条款为准。
- 图片随项目自动保存在本地，确认导出时嵌入 Word，程序会校验 PNG/JPEG 格式、单张 512 KiB、每字段 4 张和项目总解码大小 3 MiB。

本地文档与图片组件包括 python-docx、openpyxl、lxml，以及选装的 pypdf、Pillow；各组件保留自己的许可证。

完整说明、处理目的、发送内容、用户权利和变更记录请阅读 [`PRIVACY.md`](PRIVACY.md)。
