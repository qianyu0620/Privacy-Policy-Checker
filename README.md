# 隐私合规检测工作台

> 公众号、服务号、支付宝生活号、小程序、鸿蒙元服务与 APP 的隐私政策文本检测、现场复核与模板化报告导出。

[![Version](https://img.shields.io/badge/version-2.7.1-0071e3.svg)](https://github.com/qianyu0620/Privacy-Policy-Checker/releases)
[![Python](https://img.shields.io/badge/python-3.8%2B-3776ab.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-6b7280.svg)](LICENSE)

## 这是什么

把一份隐私政策导入工作台，工具按对应平台的检测清单逐项分析，输出：

- **符合 / 不符合 / 待核实 / 不适用** 四态结论与 7 平台规则口径（97 / 182 / 184 项）；
- 政策原文证据、完整自然段或所属章节，以及政策内含 **SDK / 应用链接主动核验**；
- 每个需要人工操作的检测项：操作入口、步骤、判定要点和留证位置；
- 测试过程、整改建议的手工编辑及 PNG/JPEG 截图粘贴/上传；
- **Apple HIG 浅色/深色双主题**、**输入内容与选项实时本地保存/刷新自动恢复**、**GitHub 新版本自动检查提醒**；
- **深度静态安装包解析**（可选 Beta：APK / IPA / 鸿蒙 HAP / WXAPKG，四通道静态破壳穿透、600 MiB 零拷贝流式内存、国内主流 SDK 合规门禁、调用链回溯与 Word/Excel 静态附录）；
- 与现有模板结构对齐的 Word 报告和 Excel 汇总表。

抓包、页面操作、权限弹窗、历史信息和真实功能验证仍由检测人员完成。工具不会把“待核实”伪装成“符合”。

## 核心交互与快捷体验

- **实时本地保存与自动恢复**：填写项目信息、报告 2.1 表元信息、SDK 清单、小程序 AppID、政策正文以及切换平台/口径/模型/开关选项时，自动按 `150~200ms` 防抖实时缓存至浏览器 `localStorage`（不含 API Key）；页面刷新或误关浏览器重开后自动恢复（若关联服务端项目则优先加载完整磁盘项目并叠加本地较新的未保存草稿）。点击「新建项目」会干净清空本地草稿并重置默认口径，不会误复活旧数据。
- **高效研判交互**：顶部 7 格 KPI 指标卡支持一键点击筛选并与分段 Tab 双向联动高亮；政策输入区实时显示字数并支持一键清空；搜索框支持一键清除；检测项列表支持「展开全部 / 收起全部」（大列表按前 30 项保护性能）；右下角提供悬浮返回顶部按钮；分析与包解析均支持 NDJSON 实时进度条与中途取消。
- **快捷键**：`⌘K` / `Ctrl+K`（有结果时聚焦搜索框，否则打开项目库）、`⌘Enter` / `Ctrl+Enter`（开始检测）、`Esc`（在搜索框有内容时清空搜索，否则关闭项目库抽屉）。
- **项目库按天归类与批量管理**：项目库抽屉按日历日期倒序分大类（`今天` / `昨天` / `YYYY-MM-DD · 周X`），带吸顶毛玻璃日期头、数量徽章与折叠/展开；存在自定义分组时顶部自动出现胶囊筛选（`全部` / `未分组` / 自定义分组）。支持开启「多选」模式、按天/全局全选（含半选状态）、**批量删除**与**批量移动到…**（改日期大类、一键「今天」、恢复「原日期」或新建/清除分组标签，移动不篡改原时间戳）。
- **GitHub 新版本自动提醒**：启动时异步只读检查 `api.github.com` / `raw.githubusercontent.com`（结果本地缓存 6 小时，离线/限流平滑降级，不发送任何用户数据）；检测到新版本时在顶部标题旁显示胶囊标签与横幅摘要，支持「忽略此版本」与页脚手动「检查更新」。如需禁用自动检查，可设置环境变量 `PRIVACY_DISABLE_UPDATE_CHECK=1`。

## 界面预览

**① 工作台首页（Apple HIG 浅色主题）**：毛玻璃顶栏与步骤导航、大圆角卡片、胶囊拨动开关，支持实时字数统计、本地自动保存状态与拖拽上传。

![工作台首页](assets/screenshot-01-workbench-home.png)

**② 检测结论**：顶部 7 格 KPI 指标卡可直接点击筛选，分段控制器切换状态；展开检测项即可查看政策原文依据、判定标准并直接编辑结论与建议。

![检测结论](assets/screenshot-02-workbench-results.png)

**③ 需人工操作清单**：把必须亲手抓包或实测的项单独筛出，每项均给出操作入口、操作步骤、判定要点和留证位置。

![需人工操作](assets/screenshot-03-workbench-manual.png)

**④ 导出报告**：支持两步确认（先复核补全整改建议，再导出 Word 与 Excel），页脚内置手动「检查更新」入口。

![导出报告](assets/screenshot-04-workbench-export.png)

**⑤ 产物**：Word 报告封面与 Excel 汇总表。

| Word 报告封面 | Excel 汇总表 |
|:---:|:---:|
| ![Word 报告封面](assets/screenshot-05-report-cover.png) | ![Excel 汇总表](assets/screenshot-06-summary-table.png) |

**⑦ 安装包深度静态解析（Beta）**：支持 APK / IPA / 鸿蒙 HAP / WXAPKG（最高 600 MiB 零拷贝流式内存），概览呈现本地化应用名、跨端架构、静态破壳穿透摘要、SDK 合规门禁与网络安全配置风险，并逐项挂接调用链静态证据。

![APK 解析辅助验证](assets/screenshot-07-apk-artifact.png)

**⑧ 深色模式、GitHub 更新提醒与项目库**：完整 True Black 深色主题，顶部版本胶囊与新版本提示横幅支持暂关/忽略，右侧毛玻璃项目库抽屉支持随时切换与新建项目。

![深色模式与更新提醒](assets/screenshot-08-dark-mode-and-update.png)

所有截图均由仓库内置虚构示例政策（`examples/demo_policy.txt`）与合成演示安装包（`com.example.demoapp`）及本地模拟版本缓存生成，不包含任何客户名称、真实政策正文、真实 SDK 私有链接或账号信息。

## 快速开始

### 本地 Web 工作台

```bash
git clone https://github.com/qianyu0620/Privacy-Policy-Checker.git
cd Privacy-Policy-Checker
./start.sh        # macOS / Linux（Finder 中也可直接双击「启动工作台.command」）
# Windows 请双击 start.bat
# 或直接运行：python launcher.py
```

打开 `http://127.0.0.1:8765`。启动器会检查 `python-docx`、`openpyxl` 与 `lxml`，并把服务限制在本机回环地址。

```bash
python launcher.py --check              # 只检查环境
python launcher.py --port 9000          # 自定义端口
python launcher.py --out ~/Desktop/out  # 自定义导出目录
python launcher.py --no-browser         # 不自动打开浏览器
```

手动安装依赖：

```bash
pip install -r requirements.txt
# 可选：PDF 导入
pip install pypdf
```

### DeepSeek Harness 插件

在 DSH 插件面板安装本仓库，或使用：

```bash
dsh plugin --profile web add https://github.com/qianyu0620/Privacy-Policy-Checker
```

插件侧边栏的「隐私合规检测」与本地版共用同一个 `webui/static/` 页面和 Python 后端，不维护两套业务界面。

### 命令行

```bash
# 自检
python scripts/privacy_cli.py probe

# 分析：请求 JSON 从 stdin 进入
printf '%s' '{"path":"隐私政策.docx","platform":"weixin","standard":"strict"}' \
  | python scripts/privacy_cli.py analyze > result.json

# 导出：将 analyze 返回的 rows 原样放回请求
python scripts/privacy_cli.py export < export_request.json
```

## 工作流程

```text
导入政策 → 选择平台与口径 → 文本规则分析 → 可选 AI 语义研判
     ↓
逐项查看原文依据与现场操作 → 补结论/测试过程/整改建议/截图
     ↓
最终确认：重新检查所有“不符合”是否有整改建议
     ↓
导出 Word + Excel
```

### 两套判定口径

| 参数 | 含义 |
|---|---|
| `strict` | 正式交付口径：未披露、表述含糊、前后不一致都可能判为问题 |
| `lenient` | 硬伤筛选口径：重点报告完全未提及或自相矛盾；功能可用性仍须实测 |

最终确认阶段会重新扫描所有“不符合”项。若整改建议为空、为“无”或占位文本，系统按**检测要求 + 当前测试过程**生成两句话：第一句说明应补齐的要求，第二句说明整改后如何复核和留证。已有人工建议不会被覆盖。

### 图片证据

在「测试过程」或「整改建议」文本框中直接粘贴截图，或选择 PNG/JPEG 文件：

- 每个字段最多 4 张；
- 单张解码后不超过 512 KiB；
- 单个项目图片总量不超过 3 MiB；
- 导出 Word 时只插入所属检测项的对应字段；
- 图片不会发送给 AI 模型；
- 项目保存和导出前都会校验真实图片格式与大小。

### 现场复核

每个检测项展开后展示本项要求、操作入口、操作步骤、判定要点、留证位置和政策原文依据。需要抓包或页面操作的项保持“待核实”，并进入对应筛选标签；工具只生成待办，不替代实测。

## 原理

### 1. 规则引擎先做确定性判断

`privacy_compliance/engine.py` 读取平台规则覆盖文件，根据关键词、正则、章节、正反条件和服务类型互斥项生成基础 Finding。每项规则包含检测要求、分类、标准规范、证据检索词和整改建议模板。

规则判定不依赖网络，适合快速初筛；政策证据通过 `Policy.evidence()` 回定位到**完整匹配段落**，章节较短时保留完整章节，不再用固定字符数从句子中间截断。

### 2. AI 只补充语义判断

启用 API Key 后，`privacy_compliance/ai.py` 将检测要求、标准规范、基础结论和相关政策片段批量交给所选的 OpenAI-compatible 接口，用于判断前后矛盾、概括表述掩盖具体规则等语义问题。

- AI 证据会重新锚定回原政策；
- AI 调用失败自动回退规则结果；
- 返回 `ai.used=false` 时不会谎报“AI 已生效”；
- API Key 不写入项目 JSON，也不进入仓库。

### 3. 人工复核与导出保持同一份数据

页面修改的结论、过程、建议和图片都进入对应行的 override。导出前服务端再次校验图片、补齐整改建议，并用同一组 Findings 同时生成 Word 和 Excel，避免概述数字、汇总表和正文条数不一致。

Word 导出器复制模板后只修改封面、概述、基本信息、汇总表和逐项结果，检测要求与标准规范原文保持模板版本；Excel 直接复制汇总模板并写入结果行。

## 支持平台

| 参数 | 平台 | 规则规模 |
|---|---|---:|
| `weixin` / `gzghao` | 微信服务号 / 微信公众号 | 97 |
| `zhifubao` | 支付宝生活号 | 97 |
| `miniapp` | 微信小程序 | 182 |
| `harmony` | 鸿蒙元服务 | 182 |
| `android` | Android 应用 | 184 |
| `ios` | iOS 应用 | 184 |

## 数据与隐私

- 默认规则分析在本机完成，不内置遥测、广告或统计 SDK。
- 项目保存在 `~/.privacy-compliance/projects/`，导出文件保存在 `~/.privacy-compliance/out/`。
- 项目保存政策正文、人工修改和图片，但不保存 API Key。
- 只有启用 AI 并点击检测时，政策正文和第三方 SDK 清单才会发送到所选模型服务。
- 图片不会发送给模型，只在本地项目和导出的 Word 中保存。
- 第三方模型服务、GitHub 和用户主动提供的 SDK 清单网址按各自服务条款处理。

完整说明见 [`PRIVACY.md`](PRIVACY.md)。

## 项目结构

```text
launcher.py                  本地启动器
webui/                       本地 Web UI 与 API
  server.py
  static/index.html
  static/app.js
  static/style.css
privacy_compliance/          规则、政策解析、AI、导出与图片校验
data/rules/                  各平台规则覆盖
scripts/privacy_cli.py       JSON 命令行入口
scripts/selftest_*.py        离线与端到端回归测试
templates/                   Word / Excel 模板
examples/                    虚构演示政策
assets/                      GitHub 预览图片
index.js / client.js         DSH 插件路由与宿主
skill/SKILL.md               隐私合规检测 skill
```

## 开发与验证

```bash
python launcher.py --check
python scripts/selftest_ai.py
python scripts/selftest_evidence.py
python scripts/selftest_web.py
python -m compileall privacy_compliance scripts
```

规则库重新生成或修改后，运行相应平台的 `validate_rules.py`，并重新检查人工项标记。真实政策、客户名称、号码和域名不应提交到仓库；脱敏词典 `data/redact_private.json` 已被 `.gitignore` 排除。

## 二次开发说明

本项目欢迎在遵守仓库许可和第三方许可的前提下进行二次开发。建议按以下边界操作：

1. **先读代码，再改规则**：核心流程是 `policy → engine → Finding → review → export`。新增平台时，先复制对应平台的规则覆盖文件，再用正例、反例和人工项回归，不要直接把另一平台的编号硬套过来。
2. **保持前后端同源**：本地版和 DeepSeek Harness 面板共用 `webui/static/` 与 Python 后端；修改界面后同时运行 `selftest_web.py`，不要只改插件宿主层。
3. **导出要使用同一份结论**：不要在 Word、Excel、概述和统计表里分别计算数字；应让所有输出都来自同一组 Findings，并保留“不适用”和“待核实”的语义。
4. **不得删除人工复核边界**：抓包、页面操作、权限弹窗和真实功能验证必须由检测人员完成，二开版本仍应明确显示待办和证据来源。
5. **提交前脱敏**：不要把客户名称、真实政策、号码、域名、截图、API Key 或内部模板提交到公开仓库。公开示例只能使用虚构数据。

### 学习库只在本地生成

`data/learned/` 里的句式库是从**真实交付报告**里提炼出来的，属于客户材料派生物，已在 `.gitignore` 排除，**不随仓库分发**。缺这份数据不影响功能：`learned.load()` 读不到就返回空表，测试过程退回内置的现场句式模板。

想在自己的机器上复现句式学习：

```bash
# 只从你有权的报告里学；落盘前会过 redact.scrub + assert_clean，脏数据直接中止
python3 scripts/learn_from_reports.py --src "<你的报告目录>" --dry   # 先看会学到什么
python3 scripts/learn_from_reports.py --src "<你的报告目录>"
```

同理，`data/redact_private.json`（真实机构名/域名/热线词典）也不进仓库，只在本机存在。

提交前自查：

```bash
python3 scripts/scan_sensitive.py    # 退出码 0 才算干净
```

### 关于引用、署名和授权

- **源代码**按仓库根目录 [`LICENSE`](LICENSE) 执行；当前许可证为 MIT。对 MIT 覆盖的代码进行修改、分发或集成时，应保留原版权和许可声明。
- 规则库、报告模板、示例截图、图标、文案、脱敏词典、客户材料和第三方依赖不一定都属于同一许可证；使用前请查看文件旁的说明、模板来源和第三方许可证。缺少明确授权的内容，不应复制到其他项目或用于对外宣传。
- 使用本项目的作者姓名、账号、品牌标识、项目截图、客户案例、检测报告、政策原文或任何可识别的内部材料进行发布、演示、营销、商业合作或对外署名时，请**先联系作者取得书面授权**。授权只针对明确写明的范围、平台、期限和用途，不因公开仓库或代码许可自动产生。
- 二次开发请在 README、发布页或软件关于页面中清楚标注：基于本项目的版本、改动范围、维护者和上游链接；不得让用户误以为二开版本由原作者维护、审计、背书或交付。
- 若发现仓库中存在应移除的个人信息、客户材料、误用的名称或未经授权的内容，请通过 GitHub Issue 或仓库主页列出的联系方式联系作者，不要继续扩散相关文件。

以上说明用于明确开源代码、原创内容、客户材料、第三方内容和作者署名之间的边界；具体权利义务以 [`LICENSE`](LICENSE)、第三方许可证、模板授权和双方书面协议为准。

## 开源说明

这是一个面向隐私合规检测工作流的开源项目。开放的是可复用的程序代码和在仓库中明确标注为可分发的示例；开放仓库**不等于**授权使用客户报告、真实政策、内部检测结果、作者身份、品牌和商业交付物。

欢迎提交 Bug、规则改进和界面改进。提交内容前请确认你拥有相应权利，并不要上传真实客户数据、个人信息、密钥或内部文件。提交到仓库的内容可能按项目许可证公开，若贡献包含独立版权或特殊许可，请在 Pull Request 中明确说明。

## v2.0.1-beta：政策与安装包联合分析

v2.0.1-beta 在不改变旧版分析/导出结论的前提下，完善可选的 APK / IPA / WXAPKG 包解析与证据链：

- **政策 × 安装包联合分析，先后顺序不限**：包侧 AI 接收隐私政策原文；政策侧 AI 接收包内静态事实。已有解析结果但未提供政策时，「开始检测」会先补跑包侧 AI；证据可挂到对应检测行，但不覆盖原有结论。格式相容的不同口径会重算映射，不相容时不硬拼编号。
- **按包格式匹配检测口径**：APK→Android、IPA→iOS、WXAPKG→微信小程序；面板自动同步「检测口径」，仍允许手动调整。
- **签名与自签名信息**：APK/IPA 的证书主体、有效期、签发者与自签名摘要写入 2.1「签名信息」旁；本工具不验签，`signature.sigValid` 恒为 `null`。
- **模型按服务商取快速档**：不再对陌生 OpenAI-compatible 网关硬填 `deepseek-chat`；切换服务商保留用户手填模型，测试连通后可拉取模型清单。
- **AI 批次容错**：输出达到 token 上限时提高预算重试；从残缺 JSON 抢救完整条目，漏答项缩小批次补跑，仍失败的项如实显示规则降级，不丢同批已有结论。
- 通过 `BETA_PACKAGE_ANALYSIS_ENABLED=true` 或本机 Beta 开关显式开启；默认关闭时返回 `beta-disabled`，不加载解析 worker 或知识库。
- 解析仅读取 ZIP/头部/字符串元数据，不执行 DEX 或 JavaScript，不联网；输入与解压大小、目录项、路径穿越均有限额。
- **报告 2.1 表后四格自动取值**：包名（APK `manifest/@package`、IPA `CFBundleIdentifier`）、软件大小（原文件字节换算，APK/IPA 均写 `95.6MB`）、软件版本（APK `versionName`、IPA `3.2.0（10）` 短版本+构建号）、签名信息（APK 取证书主题 `CN=…, OU=…, …, C=China`；IPA 取描述文件里开发者证书，口径为 DER 顺序、逗号不留空格 `C=China,…,CN=lsy`）。解析完在面板里自动填入，已手填的格子不会被覆盖。
- 签名信息的取法：APK 优先读 APK Signing Block（v2/v3/v3.1），退回 `META-INF/*.RSA|DSA|EC` 的 PKCS#7（v1）；两种方案签同一张证书时按 SHA-256 去重但把两个方案名都记下。IPA 读 `Payload/<App>.app/embedded.mobileprovision` 里的 `DeveloperCertificates`。
- **不验签**：`signature.sigValid` 恒为 `null`。证书内容可以伪造，是否有效请用 `apksigner verify` / `codesign` 判定，本工具不冒充它们。
- 无描述文件的 App Store 包读不到证书 → 该格留空并在 `signature.error` 说明原因，不编造。
- DSH 路由：`POST /api/dsh-privacy-compliance/artifact/parse`（JSON/path）、`artifact/parse-stream`（大包流式上传）与 `artifact/ai`（补跑包侧 AI）；仅在 Beta 开启时通过准入检查。
- Agent 工具：`beta_package_analysis_parse`（同一开关控制）。
- 分析请求可在 beta 开启后带 `evidenceChain: true`，结果行新增只读 `evidence_chain`，不会改写 `conclusion/verdict/process`；抓包和实机功能验证仍由检测人员完成。
- SQLite 异步 JobStore 与 worker API 位于 `beta_package_analysis/`，默认不创建数据库；用于后续异步任务接入。

### v2.0.1-beta 验证

```bash
python3 -m unittest tests.beta.test_async_jobs
BETA_PACKAGE_ANALYSIS_ENABLED=true python3 -m beta_package_analysis.worker
```

## 版本记录

| 版本 | 主要修改 |
|---|---|
| **v2.7.1** | **项目库按天分大类、多选与批量删除/移动**：`projects.py` 新增 `groupDate`（`YYYY-MM-DD` 严格校验）与 `folder`（最长 40 字）白名单字段，局部自动保存保留归类信息，`list_projects` 默认上限提至 `200`；新增 `POST /api/projects/batch-delete` 与 `POST /api/projects/batch-move`（先校验后原子写入，移动不篡改 `createdAt`/`updatedAt`）；项目库抽屉按日期倒序折叠分组、支持分组胶囊筛选、多选模式、按天/全局全选（含半选 `indeterminate`）、批量删除与内联「移动到…」（改日期、一键今天/原日期、预设/新建/清除分组标签），`Esc` 优先关闭移动面板。 |
| **v2.7.0** | **Apple HIG 工作台重做、实时本地防丢失与 GitHub 自动更新**：按 Apple HIG（macOS Sequoia / apple.com）重做浅色/深色双主题（毛玻璃顶栏/抽屉、大圆角卡片、胶囊开关、分段控制器），新增实时字数/一键清空、KPI 卡片点击筛选、搜索清除、展开/收起全部、悬浮返回顶部与 `⌘K`/`⌘Enter`/`Esc` 快捷键；新增表单与选项实时本地草稿保存及刷新/重开自动恢复（`pc-workspace-draft-v1`，兼容容量超限回退，`新建项目` 干净清空不复活）；新增 `privacy_compliance/updater.py` 与 `/api/check-update` 自动检测 GitHub 新版本（SemVer 2.0 对比、6 小时本地缓存、忽略此版本与手动检查，离线平滑降级，支持 `PRIVACY_DISABLE_UPDATE_CHECK=1` 禁用）。 |
| **v2.6.0** | **性能与流式内存优化**：`dex_graph.py` 新增关注字段/字符串预索引、`uint16 memoryview` 零分配字节码扫描、内联 ULEB128 与 `O(1)` 合规门禁查表（超大 22~33 DEX APK 端到端提速约 1.19×~1.29×，结果 100% 零差异）；`api.py` 新增 `_MemViewReader` 配合 `server.py` `readinto` 预分配与 `release_raw` 释放，消除 450~600 MiB 上传双倍内存峰值；WebUI `paintBetaResult` 补齐本地化应用名、包体积、跨端架构、静态破壳穿透、SDK 合规门禁与网络安全配置展示。 |
| **v2.5.x** | **四通道静态破壳穿透与超大包适配**：新增 `beta_package_analysis/pierce.py`（ARSC 字符串与 `@0x` 引用解析、Manifest `<meta-data>` SDK 还原、伪装/嵌套 DEX 与加固 SO JNI 切片提取）；全链路支持 600 MiB 超大安装包与磁盘流式读取；扩充 SDK 指纹至 191 个、权限映射 119 项；修复 ARSC `headerSize=284` / `FLAG_WEAK` / `FLAG_COMPACT`、端点清洗、模板 URL 过滤、同名重载调用链去重、`V1MMWX` 解密与 Fat Mach-O 大小端兼容等多轮审计缺陷。 |
| **v2.4.x** | 单次 ZIP 解压流式多路复用与 C 层紧凑多模式扫描加速；支持 `network_security_config.xml` 明文流量与用户证书信任解析、Flutter 快照与插件通道识别；抑制 `dex_graph` 误报并强化真实加固包 Manifest SDK 还原。 |
| **v2.3.0** | 新增 HarmonyOS NEXT `.hap` / `.hsp` 只读解析（Stage/FA 模型、敏感权限与 `reason` 核查、`.abc` 敏感 Kit API）；补强摇一摇传感器、隐蔽绕过对抗规则与六大国内 SDK 合规前置门禁。 |
| **v2.2.0** | 扩展国内主流 SDK（高德/百度/腾讯定位、OAID/风控、统计/崩溃/推送/广告、三大运营商一键登录等）深度 API 提取、合规前置门禁检查与业务功能画像。 |
| **v2.1.0** | 深度静态分析与报告附录闭环：新增 `dex_graph.py` 1~2 层敏感调用链回溯、自启动/关联启动线索提取、网络端点提取与导出 Word/Excel 静态核查附录。 |
| **v2.0.4-beta** | 阶段 2（P1）AI 研判稳定性与实时流式进度升级：`DeepSeekClient` 新增 `429`/`5xx`/瞬时网络异常指数退避与 `Retry-After` 自适应限速、`<think>` 思考块剥离、推理模型 `max_completion_tokens` 与并发上限适配、Token 与耗时统计；打通 `privacy_cli.py`、`webui/server.py` 与 `index.js` 的 NDJSON 实时进度流及中途取消（含断连终止子进程）；前端新增分析/包解析实时进度条与取消按钮、修复跨项目防抖存档竞态；新增 `scripts/benchmark_ai.py` 基准脚本。 |
| **v2.0.3-beta** | 新增政策内含 SDK/应用链接主动核验：解析 docx 超链接（含表格单元格）与 PDF 链接注解；`fetch.py` 增加每跳重定向公网校验与 gzip/deflate/gb18030 解码；新增 `privacy_compliance/links.py` 并发探测可达性、区分 401/403/429 与 JS 空壳页（不误判死链）、提取对端隐私政策/SDK 清单摘要并比对上下文高敏类别披露线索；接入政策侧/包侧 AI 研判、`/api/probe-links` 与结果页链接核验面板。 |
| **v2.0.2-beta** | 修复包侧 AI 交叉核对 6,000 字硬截断盲区（改为按本批检测项动态召回完整章节与自然段）；修复政策侧 AI 原文摘录与过程说明中途断句；补齐 `package.json` 打包白名单（纳入 `beta_package_analysis/` 与 `PRIVACY.md`）、DSH 面板 `/ui/chrome.js` 路由及版本号单源读取；新增 `scripts/sync_runtime.py` 单源化软链垫片与 macOS 双击 `启动工作台.command`；重截并替换 Android 184 项口径的 APK 预览图。 |
| **v2.0.1-beta** | 政策与安装包可双向交叉核对；包格式自动匹配口径；签名与自签名信息进入信息清单；模型不再硬绑 DeepSeek；修复大安装包流式上传丢块、AI 截断/空回导致整批降级、跨口径证据装配和项目间包证据残留等问题；补齐发布身份与私有数据泄漏校验。 |
| **v1.8.0** | 模型不再限定 DeepSeek chat：可一键拉取服务商当前可用模型列表（拉不到退回预置），面板与 `privacy_compliance_list_models` 工具同源；推理模型（deepseek-reasoner / o1 / QwQ）自动摘掉不被支持的 `response_format` / `temperature` 重试；AI 缓存改有上限 LRU、失败批次改线程隔离，修掉常驻进程内存增长与并发分析互相串味。 |
| **v1.7.0** | 增加测试过程/整改建议的截图粘贴与上传；导出前自动复核“不符合”项并补齐两句话整改建议；逐项展示现场操作；政策证据改为完整自然段或完整章节。 |
| **v1.6.0** | 重做工作台视觉与结果页布局；统一工作底稿风格、结论标识、统计区和项目抽屉。 |
| **v1.5.1** | 优化表单与结果页交互；补充模型配置、项目资料和第三方 SDK 清单的折叠区域。 |
| **v1.5.0** | 为不符合项增加整改建议兜底；为符合项增加截图指引；加入 SDK 清单比对；完善服务类型互斥判定和人工/复核分组。 |
| **v1.4.0** | DSH 面板与本地 Web UI 统一；补齐项目、上传、模型测试、清单抓取和安全下载接口。 |
| **v1.3.0** | 扩展到微信服务号、公众号、支付宝生活号、小程序、鸿蒙元服务和 APP 六种平台口径。 |
| **v1.2.0** | 建立本地 Web 工作台；加入严格/宽松两套判定标准、项目自动保存和 OpenAI-compatible 模型接入。 |
| **v1.1.x** | 加入历史报告句式学习、现场校验指引和脱敏处理。 |
| **v1.0.0** | 首版 97 项号类规则、模板对齐的 Word/Excel 导出、AI 研判与规则引擎降级。 |

## 许可证与说明

本项目面向内部合规检测工作流。规则库针对既定检测模板校准；更换行业、平台或模板时，应先用示例政策和真实反例重新验证。详见 [`PRIVACY.md`](PRIVACY.md)。
