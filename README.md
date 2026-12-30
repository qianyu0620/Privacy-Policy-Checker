<div align="center">

<img src="assets/icon-180.png" width="88" height="88" alt="隐私合规检测工作台" />

# 隐私合规检测工作台

**面向公众号、服务号、支付宝生活号、小程序、鸿蒙元服务与 APP 的隐私政策检测、现场复核与模板化报告工作台。**

<p>
  <a href="https://github.com/qianyu0620/Privacy-Policy-Checker/releases/latest">
    <img src="https://img.shields.io/badge/version-2.9.0-0071e3?style=flat-square" alt="Version" />
  </a>
  <img src="https://img.shields.io/badge/python-3.8%2B-3776ab?style=flat-square&logo=python&logoColor=white" alt="Python 3.8+" />
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-555?style=flat-square" alt="Platform" />
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/license-MITNC--1.0-34c759?style=flat-square" alt="License MITNC-1.0" />
  </a>
  <a href="https://github.com/qianyu0620/Privacy-Policy-Checker/stargazers">
    <img src="https://img.shields.io/github/stars/qianyu0620/Privacy-Policy-Checker?style=flat-square&color=f59e0b" alt="GitHub Stars" />
  </a>
</p>

<p>
  <a href="#-快速开始">⚡ 快速开始</a> ·
  <a href="#-windows-用户操作指南">🪟 Windows 指南</a> ·
  <a href="#-界面与交互效果预览">🎨 界面预览</a> ·
  <a href="#-核心特性">✨ 核心特性</a> ·
  <a href="#-交互与快捷键">⌨️ 快捷键</a> ·
  <a href="#-工作原理与架构">🧠 工作原理</a> ·
  <a href="#-版本记录">📋 版本记录</a>
</p>

<img src="assets/screenshot-01-workbench-home.png" alt="隐私合规检测工作台首页（Apple HIG 浅色主题）" width="96%" />

</div>

> [!IMPORTANT]
> **人工复核边界声明**：抓包、页面操作、权限弹窗、历史信息和真实功能验证仍由检测人员完成。本工具只做规则初筛、语义辅助、证据定位与待办指引，**绝不会把“待核实”伪装成“符合”**。

---

## ✨ 核心特性

| 维度 | 核心能力 |
|---|---|
| 🎯 **多平台规则引擎** | 覆盖 **7 大平台口径**（微信服务号/公众号、支付宝生活号 97 项，小程序/鸿蒙元服务 182 项，Android/iOS 应用 184 项），内置**严格 / 宽松**双标准与完整自然段原文证据定位 |
| 🤖 **AI 语义研判 + 外链核验** | 可选接入任意 OpenAI-compatible 接口（支持推理模型、`429`/`5xx` 退避重试、NDJSON 实时进度与中途取消），支持主动探测政策内含 **SDK / 应用链接** 可达性与对端隐私政策摘要 |
| 🎨 **Apple 简约美学与防丢失** | v2.8.0 焕新 macOS Sequoia 盾牌图标、单行分段胶囊导航、一体化政策文档画布、拖拽安装包区与展开项**一键四态结论分段切换**（原位更新不跳动）；支持**浅色 / True Black 深色**双主题，输入与选项按 `150~200ms` 实时本地缓存防丢失（不含 API Key） |
| 🗂️ **项目库按天归类与批量管理** | 按日历日期倒序分大类（`今天` / `昨天` / `YYYY-MM-DD · 周X`）并支持折叠；自定义分组胶囊筛选；**多选模式**支持按天/全局全选（含半选状态）、**批量删除**与**批量移动**（改日期/新建或清除分组） |
| 🧩 **自定义模板与自定义基座** | 在「模板与规则库」中新建/复制/编辑自定义模板（支持新建自定义基座如车载/IoT/快应用，自定义报告 2.1 清单行与版式），上传替换 `.docx` / `.xlsx` 模板（支持 `{{placeholder}}` 占位符与结构自适应克隆），可视化增删改排检测项、导入 `.docx`/`.xlsx`/`.json` 规则项，全部原子保存在本机 `~/.privacy-compliance/templates/` |
| 📦 **极速静态包解析与调用取证（Beta）** | 可选解析 APK / IPA / 鸿蒙 `.hap`·`.hsp`·`.app` / 微信小程序 `.wxapkg`（含 `V1MMWX` 离线解密、多分包/目录/`.zip` 合并与插件包识别），最高 **600 MiB 零拷贝流式内存**；C 层预筛与索引二分加速；覆盖鸿蒙 **Restool 5.x/6.x 资源解码**、`<hap sign block>` 签名/Provisioning Profile、双分隔符 `.abc` 符号表与模糊权限理由识别，以及 iOS **`*.lproj` 本地化**、`Entitlements`、`PlugIns/*.appex`、细粒度 ATS 与 **`Required Reason API` / `PrivacyInfo.xcprivacy` 缺口核查**；内置 **202 项 SDK 指纹**与小程序 6 类行为风险，双向佐证隐私政策 |
| 📝 **现场复核与模板化导出** | 逐项给出操作入口、步骤、判定要点与留证位置；支持文本框直接粘贴 PNG/JPEG 证据截图；导出前两步补全整改建议，输出同源对齐的 **Word 报告 + Excel 汇总表** |
| 🔄 **GitHub 新版本自动提醒** | 启动时异步只读检测 Releases（本地缓存 6 小时，离线/限流平滑降级，零数据上传），支持「忽略此版本」、页脚手动检查与环境变量 `PRIVACY_DISABLE_UPDATE_CHECK=1` 禁用 |
| 🔒 **本机优先与零遥测** | 默认服务仅监听 `127.0.0.1` 回环地址，无广告、无统计、无遥测 SDK；项目进度与报告全部保存在本机 `~/.privacy-compliance/`，API Key 不写入项目文件 |

---

## 🎨 界面与交互效果预览

<table>
  <tr>
    <th width="50%">工作台首页（Apple 简约浅色 · v2.8.0）</th>
    <th width="50%">深色模式 · 更新提醒 · 按天分组项目库（v2.8.0）</th>
  </tr>
  <tr>
    <td><img src="assets/screenshot-01-workbench-home.png" alt="工作台首页（浅色）" width="100%" /></td>
    <td><img src="assets/screenshot-08-dark-mode-and-update.png" alt="深色模式、更新提醒与按天分组项目库" width="100%" /></td>
  </tr>
  <tr>
    <td><sub>新版盾牌图标、单行分段胶囊步骤条、一体化政策文档画布、实时字数统计与拖拽上传。</sub></td>
    <td><sub>True Black 深色主题、顶部新版本提醒横幅、按天折叠分组、分组筛选芯片与多选批量栏。</sub></td>
  </tr>
</table>

<table>
  <tr>
    <th width="50%">检测结论、KPI 联动与一键结论切换</th>
    <th width="50%">需人工操作清单与现场指引</th>
  </tr>
  <tr>
    <td><img src="assets/screenshot-02-workbench-results.png" alt="检测结论" width="100%" /></td>
    <td><img src="assets/screenshot-03-workbench-manual.png" alt="需人工操作清单" width="100%" /></td>
  </tr>
  <tr>
    <td><sub>顶部 7 格 KPI 指标卡支持一键点击筛选并与分段控制器双向联动；展开卡片提供四态分段胶囊原位切换并同步「已改 / 带复核」徽章。</sub></td>
    <td><sub>单独筛出必须亲手抓包或实测的检测项，每项均给出操作入口、步骤、判定要点与留证位置。</sub></td>
  </tr>
</table>

<details open>
<summary><strong>📄 导出工作流与成品报告预览（点击折叠）</strong></summary>

<br />

<img src="assets/screenshot-04-workbench-export.png" alt="导出报告两步确认" width="90%" />

<table>
  <tr>
    <th width="50%">Word 报告封面</th>
    <th width="50%">Excel 汇总表</th>
  </tr>
  <tr>
    <td><img src="assets/screenshot-05-report-cover.png" alt="Word 报告封面" width="100%" /></td>
    <td><img src="assets/screenshot-06-summary-table.png" alt="Excel 汇总表" width="100%" /></td>
  </tr>
</table>

</details>

<details>
<summary><strong>📦 安装包深度静态解析（Beta）预览（点击展开）</strong></summary>

<br />

<img src="assets/screenshot-07-apk-artifact.png" alt="APK 深度静态解析" width="92%" />

<sub>支持 APK / IPA / 鸿蒙 `.hap`·`.hsp` / 微信小程序 `.wxapkg`（含 `V1MMWX` 离线解密、多分包/目录/`.zip` 合并），概览展示包名/AppID、跨端架构、四通道静态破壳穿透、SDK 合规门禁与生命周期调用阶段证据（如 `onResume` 剪贴板读取、`ContentProvider` 同意前调用），并自动与隐私政策交叉比对。</sub>

</details>

> <sub>所有截图均由仓库内置虚构示例政策（`examples/demo_policy.txt`）、合成演示安装包（`com.example.demoapp`）及本地模拟版本缓存生成，不包含任何客户名称、真实政策正文、真实 SDK 私有链接或账号信息。</sub>

---

## ⚡ 快速开始

<details open>
<summary id="-windows-用户操作指南"><strong>🪟 Windows 用户操作指南（零命令行基础也能用）</strong></summary>

#### 第 1 步：安装 Python 3.8 或更高版本
前往 [Python 官网](https://www.python.org/downloads/windows/) 下载安装程序。  
> [!WARNING]
> 安装界面最底部**务必勾选 `Add python.exe to PATH`**（否则双击启动脚本会找不到 Python）。  
> 安装完成后，按 <kbd>Win</kbd> + <kbd>R</kbd> 输入 `cmd` 回车，执行 `python --version` 能看到 `Python 3.8+` 即成功。

#### 第 2 步：下载本项目（无需安装 Git）
- **方式 A（推荐 · 直接下载压缩包）**：前往 [Releases 页面](https://github.com/qianyu0620/Privacy-Policy-Checker/releases/latest) → 下载 **`Source code (zip)`** → 解压到路径简洁的目录（如 `D:\Privacy-Policy-Checker`）。
- **方式 B（使用 Git 克隆）**：
  ```powershell
  git clone https://github.com/qianyu0620/Privacy-Policy-Checker.git
  cd Privacy-Policy-Checker
  ```

#### 第 3 步：一键启动工作台
直接**双击根目录的 `start.bat`**（或在终端运行 `py -3 launcher.py` / `python launcher.py`）。

- 首次运行会自动检测并安装 `python-docx`、`openpyxl`、`lxml`；
- 服务就绪后自动在默认浏览器打开 `http://127.0.0.1:8765/`；
- 如需自定义端口或导出目录：
  ```bat
  py -3 launcher.py --port 9000 --out D:\Reports
  py -3 launcher.py --check
  ```

#### Windows 常见问题速查

| 现象 / 问题 | 解决办法 |
|---|---|
| 提示 **「Windows 已保护你的电脑」**（SmartScreen） | 点击 **「更多信息」→「仍要运行」**（开源本地脚本无商业数字签名属正常现象） |
| 弹出 **Windows Defender 防火墙**提示 | 选择允许「专用网络」即可；程序**仅监听 `127.0.0.1` 本机回环**，不会对外暴露端口 |
| 国内首次安装依赖很慢或失败 | 在项目目录打开终端执行清华源安装：<br />`pip install -i https://pypi.tuna.tsinghua.edu.cn/simple -r requirements.txt`<br />如需导入 PDF，再执行：`pip install -i https://pypi.tuna.tsinghua.edu.cn/simple pypdf` |
| 提示找不到 `python` 或跳出 Microsoft Store | 回到第 1 步重装 Python 并勾选 **`Add python.exe to PATH`**，或用 `py -3 launcher.py` 启动 |
| **项目和报告保存在哪里？重启电脑会丢吗？** | 不会丢失。项目库：`C:\Users\<用户名>\.privacy-compliance\projects\`<br />导出报告：`C:\Users\<用户名>\.privacy-compliance\out\` |
| 如何停止后台服务？ | 直接关闭启动时打开的黑色命令行窗口，或在窗口内按 <kbd>Ctrl</kbd> + <kbd>C</kbd> |

</details>

<details open>
<summary><strong>🍎 macOS / 🐧 Linux 操作指南</strong></summary>

```bash
git clone https://github.com/qianyu0620/Privacy-Policy-Checker.git
cd Privacy-Policy-Checker
./start.sh        # macOS Finder 中也可直接双击「启动工作台.command」
```

打开 `http://127.0.0.1:8765`。启动器自动检查 `python-docx`、`openpyxl`、`lxml` 并限制监听本机回环地址。若服务已在运行，再次执行会自动直接打开浏览器，避免重复拉起进程。

常用启动参数：

```bash
python3 launcher.py --check              # 只检查依赖、规则库与模板
python3 launcher.py --port 9000          # 自定义监听端口
python3 launcher.py --out ~/Desktop/out  # 自定义导出目录
python3 launcher.py --no-browser         # 不自动打开浏览器
```

手动安装依赖：

```bash
pip install -r requirements.txt
pip install pypdf   # 可选：PDF 导入
```

</details>

<details>
<summary><strong>🧩 DeepSeek Harness 插件版安装</strong></summary>

```bash
dsh plugin --profile web add https://github.com/qianyu0620/Privacy-Policy-Checker
```

插件侧边栏的「隐私合规检测」与本地版共用同一个 `webui/static/` 前端和 Python 后端，不维护两套业务界面。

</details>

<details>
<summary><strong>⌨️ 命令行模式（CLI / 自动化脚本）</strong></summary>

```bash
# 自检
python scripts/privacy_cli.py probe

# 分析：请求 JSON 从 stdin 进入
printf '%s' '{"path":"隐私政策.docx","platform":"weixin","standard":"strict"}' \
  | python scripts/privacy_cli.py analyze > result.json

# 导出：将 analyze 返回的 rows 原样放回请求
python scripts/privacy_cli.py export < export_request.json
```

</details>

---

## ⌨️ 交互与快捷键

| 快捷键 | 功能说明 |
|---|---|
| <kbd>⌘</kbd> / <kbd>Ctrl</kbd> + <kbd>K</kbd> | 已有检测结果时聚焦搜索框；否则打开「项目库」抽屉 |
| <kbd>⌘</kbd> / <kbd>Ctrl</kbd> + <kbd>Enter</kbd> | 立即开始检测 |
| <kbd>Esc</kbd> | 搜索框有内容时清空搜索；项目库内打开移动面板时优先关闭面板，再按关闭抽屉 |

- **实时本地防丢失**：填写项目信息、报告 2.1 元信息、SDK 清单、小程序 AppID、政策正文以及切换平台/口径/模型/开关时，实时按 `150~200ms` 防抖写入浏览器 `localStorage`（**绝不含 API Key**），误刷新或关掉重开自动恢复；有实质内容后同步原子落盘到 `~/.privacy-compliance/projects/`。点击「新建项目」会干净清空草稿并重置默认口径。
- **项目库按天归类与批量管理**：项目库抽屉按日历日期倒序分大类（`今天` / `昨天` / `YYYY-MM-DD · 周X`），支持折叠与自定义分组胶囊筛选；开启「多选」后支持**按天全选**（含半选 `indeterminate`）、**全局全选**、**批量删除**以及**批量移动到…**（可改日期大类、一键「今天」、恢复「原日期」、新建或清除分组标签，移动不篡改原有 `createdAt` / `updatedAt`）。
- **两套判定口径**：
  - `strict`（正式交付口径）：未披露、表述含糊、前后不一致均可能判为问题；
  - `lenient`（硬伤筛选口径）：重点报告完全未提及或自相矛盾，功能可用性仍须实测。
- **截图证据规范**：在「测试过程」或「整改建议」框内直接粘贴截图或选择 PNG/JPEG——每字段最多 `4` 张、单张解码不超过 `512 KiB`、单项目总量不超过 `3 MiB`；**图片不会发送给 AI 模型**。
- **GitHub 更新提醒**：默认缓存检查结果 6 小时，避免触发 GitHub 匿名 API 限流（每小时 60 次）；点击页脚「检查更新」可强制实时拉取，或设置环境变量 `PRIVACY_DISABLE_UPDATE_CHECK=1` 禁用自动检查。

---

## 🧠 工作原理与架构

```mermaid
flowchart LR
    A["导入隐私政策\n(DOCX / PDF / TXT / 粘贴)"] --> B["规则引擎初筛\nengine.py"]
    P["可选：安装包\n(APK / IPA / HAP / WXAPKG)"] -.-> S["静态解析与破壳穿透\nbeta_package_analysis"]
    B --> C{"启用 AI？"}
    C -- "是" --> D["语义研判 + 外链主动核验\nai.py · links.py"]
    S -. "交叉静态证据" .-> D
    C -- "否" --> E["待核实与现场清单"]
    D --> E
    E --> F["人工复核 · 编辑建议 · 粘贴截图"]
    F --> G["两步确认：补全不符合项整改建议"]
    G --> H["模板对齐 Word + Excel\n（可选附带静态核查附录）"]
```

1. **规则引擎先做确定性判断**：`privacy_compliance/engine.py` 根据关键词、正则、章节、正反条件与服务类型互斥项生成基础 Finding；政策证据通过 `Policy.evidence()` 回定位到**完整匹配段落**或完整章节，不再截断句子。
2. **AI 只补充语义判断**：启用 API Key 后，`privacy_compliance/ai.py` 批量研判前后矛盾与概括掩盖；AI 证据会重新锚定回原政策，调用失败自动回退规则结果，`ai.used=false` 时绝不谎报。
3. **人工复核与导出保持同一份数据**：所有修改与图片进入 row override，导出前重新校验图片与整改建议，用同一组 Findings 同时生成 Word 与 Excel，确保概述、汇总表与正文数字完全一致。

### 支持平台规模

| 参数 | 平台 | 规则数量 |
|---|---|---:|
| `weixin` / `gzghao` | 微信服务号 / 微信公众号 | 97 |
| `zhifubao` | 支付宝生活号 | 97 |
| `miniapp` | 微信小程序 | 182 |
| `harmony` | 鸿蒙元服务 | 182 |
| `android` | Android 应用 | 184 |
| `ios` | iOS 应用 | 184 |

---

## 🔧 进阶与开发文档

<details>
<summary><strong>📦 Beta：政策与安装包联合分析（APK / IPA / HAP / WXAPKG）</strong></summary>

<br />

在保持旧版分析/导出结论不变的前提下，提供可选的深度只读静态包解析与证据链：

- **政策 × 安装包双向交叉核对**：先导入政策或先解析包均可；包侧 AI 接收隐私政策原文，政策侧 AI 接收包内静态事实，证据挂接到对应检测行但不覆盖原有结论。
- **按包格式自动匹配口径**：APK→Android、IPA→iOS、HAP→鸿蒙元服务、WXAPKG→微信小程序。
- **多格式与小程序深度支持**：支持 APK / IPA / 鸿蒙 `.hap`·`.hsp` / 微信小程序 `.wxapkg`（支持多选主包+分包合并、包目录与 `.zip` 自动选最新版本，支持传入小程序 AppID `wx…` 对 PC 微信 `V1MMWX` 加密包离线解密及插件/小游戏角色识别）。
- **调用阶段与行为风险交叉佐证**：提取 Android 生命周期阶段（同意前 `ContentProvider` / `Application.onCreate` / 首屏 / `onResume` / 后台服务与广播）及传感器/定位参数；解析鸿蒙 `$string:` 权限理由并核查模糊理由（`5.1.3.6`）与未用权限（`5.4.1.2`）；检测小程序启动/首屏未门禁调用、定时器轮询、强制 `openSetting`、敏感明文缓存、代码跳转小程序与模糊授权用途 6 类风险，并与政策原文自动交叉比对。
- **报告 2.1 表四格自动取值**：包名（`manifest/@package`、`CFBundleIdentifier`）、软件大小、软件版本、签名信息（APK v2/v3/v3.1 Signing Block 或 v1 PKCS#7；IPA `embedded.mobileprovision` 开发者证书）。**本工具不验签**，`signature.sigValid` 恒为 `null`，有效性与篡改判定请使用 `apksigner verify` / `codesign`。
- **开启与安全边界**：通过 `BETA_PACKAGE_ANALYSIS_ENABLED=true` 或面板 Beta 开关显式开启，默认关闭返回 `beta-disabled`；仅在内存中读取 ZIP/头部/元数据，不执行 DEX 或 JavaScript，不联网；支持最高 600 MiB 流式上传与解析。
- **DSH 路由与工具**：`POST /api/dsh-privacy-compliance/artifact/parse`、`artifact/parse-stream`、`artifact/ai`，Agent 工具 `beta_package_analysis_parse`。
- **离线验证**：
  ```bash
  python3 -m unittest tests.beta.test_async_jobs
  BETA_PACKAGE_ANALYSIS_ENABLED=true python3 -m beta_package_analysis.worker
  ```

</details>

<details>
<summary><strong>🗂️ 项目结构与自检测试</strong></summary>

<br />

```text
start.bat / start.sh         Windows / macOS / Linux 一键启动脚本
启动工作台.command             macOS Finder 双击启动入口
launcher.py                  跨平台启动器（依赖检测、选端口、开浏览器）
webui/                       本地 Web UI 与 HTTP API（server.py + static/）
privacy_compliance/          规则引擎、政策解析、AI、外链核验、导出、项目库、更新检查
beta_package_analysis/       可选深度静态包解析（APK / IPA / HAP / WXAPKG）
data/rules/                  7 平台规则覆盖定义
scripts/privacy_cli.py       JSON 命令行入口
scripts/selftest_*.py        离线与端到端回归测试
tests/                       单元测试与前端 VM 回归测试
templates/                   Word / Excel 导出模板
examples/                    虚构演示政策
assets/                      README 截图与图标
index.js / client.js         DSH 插件路由与宿主
skill/SKILL.md               隐私合规检测 skill
```

常用验证命令：

```bash
python launcher.py --check
python scripts/selftest_ai.py
python scripts/selftest_evidence.py
python scripts/selftest_web.py
python scripts/scan_sensitive.py      # 敏感信息扫描（退出码 0 才算干净）
python -m compileall privacy_compliance scripts
```

</details>

<details>
<summary><strong>🛠️ 二次开发与本地句式学习说明</strong></summary>

<br />

1. **先读代码，再改规则**：核心流程是 `policy → engine → Finding → review → export`。新增平台时先复制对应规则覆盖文件，再用正反例和人工项回归。
2. **保持前后端同源**：本地版与 DSH 面板共用 `webui/static/` 与 Python 后端；修改界面后同步运行 `selftest_web.py`。
3. **导出使用同一份结论**：让 Word、Excel、概述和统计表全部来自同一组 Findings，保留“不适用”和“待核实”语义。
4. **不得删除人工复核边界**：抓包、页面操作、权限弹窗与实测功能仍须由检测人员完成。
5. **提交前脱敏**：不要提交客户名称、真实政策、号码、域名、截图、API Key 或内部模板；公开示例仅用虚构数据。

`data/learned/` 句式库由真实交付报告提炼，已在 `.gitignore` 排除且不随仓库分发。缺这份数据不影响功能（自动退回内置现场句式模板）。如需在本机复现：

```bash
python3 scripts/learn_from_reports.py --src "<你的报告目录>" --dry
python3 scripts/learn_from_reports.py --src "<你的报告目录>"
```

同理，`data/redact_private.json`（私有词典）也不进仓库。

</details>

---

## 📋 版本记录

| 版本 | 主要更新 |
|---|---|
| **v2.9.0** | **自定义模板与自定义基座工作台 + 鸿蒙/iOS 真实语料深度补强**：<br>• **自定义模板与自定义基座工作台**：新增 `privacy_compliance/custom_templates.py` 与 Apple 风格分栏「模板与规则库」（`#tplModal` / `#tplItemOverlay` / `#tplBaseOverlay`），支持新建/管理自定义基座（`base_*`，可配置 2.1 清单行与 3.2 政策区及版式）与自定义模板（`ctpl_*`）、上传替换/下载/重置 Word/Excel 模板、多格式导入（`.docx`/`.xlsx`/`.json`）与可视化增删改排检测项/自动判据；`ReportBuilder` 支持 `{{placeholder}}` 占位符与结构自适应克隆，增删改序后无损导出。<br>• **鸿蒙 HAP 与 iOS IPA 真实语料深度补强（40 款真实应用实测）**：HAP 新增双分隔符 `.abc` 符号表（75 项）、`<hap sign block>` PKCS#7 与 Provisioning Profile、Restool 5.x/6.x 确定性资源解码与模糊权限理由识别、`.app` 多 HAP 包与 Flutter-OHOS 支持；IPA 新增 15 项隐私用途键、`*.lproj/InfoPlist.strings` 本地化、`LSApplicationQueriesSchemes`、`UIBackgroundModes`、细粒度 ATS、`PlugIns/*.appex`、Mach-O Entitlements 及 `Required Reason API` 与 `PrivacyInfo.xcprivacy` 缺口核查；SDK 指纹库扩充至 202 项，补齐全合成回归测试集。 |
| **v2.8.0** | **解析极速加速、深度调用取证、全量审计修复与 Apple 简约 UI 焕新**：<br>• **Apple 简约美学重做**：全新 macOS Sequoia 盾牌图标与桌面 `.icns`、单行分段胶囊步骤条、一体化 `.doc-canvas` 文档画布（含 `.docx`/`.pdf` 预解析字数与一键清空）、拖拽式 `.pkg-dropzone`；检测项展开卡片新增**四态一键分段结论按钮**，原位切换并同步更新「已改」/「带复核」徽章与顶部统计，编辑不失焦不跳动。<br>• **解析极速优化**：`dex_graph.py` 引入 `uint32` 字符串偏移二分查找、类优先 `method_ids` 过滤、按需激活特殊方法及 DEX 字符串区精确边界切片；Mach-O 改用 C 层 `strtab` 直扫；`wxapkg.py` 增加标签字节预筛与批量 `policy_scan`；`judge.py` 预索引 SDK 指纹匹配（实测 9 个真机大型 APK 共 1.92 GiB 耗时 `46.96s`，40 个小程序目录 115 个包 `24.44s`）。<br>• **深度调用阶段与小程序增强**：修复 PC 微信 `V1MMWX` 离线解密（`1023B` AES + 尾字节 PKCS#7），支持多分包/目录/`.zip` 合并、插件包识别与 6 类小程序行为风险检测；新增 Android 调用生命周期阶段与传感器/定位参数、鸿蒙 `$string:` 权限理由解析与模糊理由/未用权限核查，强化原生/小程序 × 隐私政策双向交叉佐证。<br>• **全量审计与安全加固**：修复 `<provider>` `readPermission`/`writePermission` 误报、iOS 内嵌框架掩盖主包门禁缺失、`Policy.evidence()` 目录遮蔽、7 平台 `pass_note` 文本错位与中阿数字/SDK 品牌同义词匹配；`fetch.py` 增加连接时公网 IP 绑定防 DNS 重绑定；Office 导出改为原子写入、超长文件名截断及 `\t`/`|` 公式注入防护；DSH Agent 工具 `beta_package_analysis_parse` 补齐 `harmony` 支持。 |
| **v2.7.1** | **项目库按天分大类、多选与批量删除/移动**：`projects.py` 新增 `groupDate`（`YYYY-MM-DD` 严格校验）与 `folder`（最长 40 字）白名单字段，局部自动保存保留归类信息，`list_projects` 默认上限提至 `200`；新增 `POST /api/projects/batch-delete` 与 `POST /api/projects/batch-move`（先校验后原子写入，移动不篡改 `createdAt`/`updatedAt`）；项目库抽屉按日期倒序折叠分组、支持分组胶囊筛选、多选模式、按天/全局全选（含半选 `indeterminate`）、批量删除与内联「移动到…」（改日期、一键今天/原日期、预设/新建/清除分组标签），`Esc` 优先关闭移动面板。 |
| **v2.7.0** | **Apple HIG 工作台重做、实时本地防丢失与 GitHub 自动更新**：按 Apple HIG 重做浅色/深色双主题（毛玻璃顶栏/抽屉、大圆角卡片、胶囊开关、分段控制器），新增实时字数/一键清空、KPI 卡片点击筛选、搜索清除、展开/收起全部、悬浮返回顶部与 `⌘K`/`⌘Enter`/`Esc` 快捷键；新增表单与选项实时本地草稿保存及刷新/重开自动恢复（`pc-workspace-draft-v1`）；新增 `privacy_compliance/updater.py` 与 `/api/check-update` 自动检测 GitHub 新版本（SemVer 2.0 对比、6 小时缓存、忽略此版本与手动检查，支持 `PRIVACY_DISABLE_UPDATE_CHECK=1` 禁用）。 |
| **v2.6.0** | **性能与流式内存优化**：`dex_graph.py` 新增关注字段/字符串预索引、`uint16 memoryview` 零分配字节码扫描、内联 ULEB128 与 `O(1)` 合规门禁查表（超大 22~33 DEX APK 提速约 1.19×~1.29×，结果零差异）；`_MemViewReader` 配合 `readinto` 预分配消除 450~600 MiB 上传双倍内存峰值；WebUI 补齐本地化应用名、包体积、跨端架构、静态破壳穿透、SDK 合规门禁与网络安全配置展示。 |
| **v2.5.x** | **四通道静态破壳穿透与超大包适配**：新增 `beta_package_analysis/pierce.py`（ARSC 字符串与 `@0x` 引用解析、Manifest `<meta-data>` SDK 还原、伪装/嵌套 DEX 与加固 SO JNI 切片提取）；全链路支持 600 MiB 超大安装包与磁盘流式读取；扩充 SDK 指纹至 191 个、权限映射 119 项。 |
| **v2.4.x** | 单次 ZIP 解压流式多路复用与 C 层紧凑多模式扫描加速；支持 `network_security_config.xml` 明文流量与用户证书信任解析、Flutter 快照与插件通道识别；抑制 `dex_graph` 误报并强化真实加固包 Manifest SDK 还原。 |

<details>
<summary><strong>查看更早版本记录（v2.3.0 ~ v1.0.0）</strong></summary>

<br />

| 版本 | 主要修改 |
|---|---|
| **v2.3.0** | 新增 HarmonyOS NEXT `.hap` / `.hsp` 只读解析（Stage/FA 模型、敏感权限与 `reason` 核查、`.abc` 敏感 Kit API）；补强摇一摇传感器、隐蔽绕过对抗规则与六大国内 SDK 合规前置门禁。 |
| **v2.2.0** | 扩展国内主流 SDK（高德/百度/腾讯定位、OAID/风控、统计/崩溃/推送/广告、三大运营商一键登录等）深度 API 提取、合规前置门禁检查与业务功能画像。 |
| **v2.1.0** | 深度静态分析与报告附录闭环：新增 `dex_graph.py` 1~2 层敏感调用链回溯、自启动/关联启动线索提取、网络端点提取与导出 Word/Excel 静态核查附录。 |
| **v2.0.4-beta** | AI 研判稳定性与实时流式进度升级：`429`/`5xx` 指数退避与 `Retry-After` 自适应限速、`<think>` 思考块剥离、推理模型适配；打通 NDJSON 实时进度流及中途取消、修复跨项目防抖存档竞态；新增 `scripts/benchmark_ai.py`。 |
| **v2.0.3-beta** | 新增政策内含 SDK/应用链接主动核验：解析 docx 超链接与 PDF 链接注解；`fetch.py` 增加每跳重定向公网校验与 gzip/deflate/gb18030 解码；新增 `privacy_compliance/links.py` 并发探测可达性并比对高敏类别披露线索。 |
| **v2.0.2-beta** | 修复包侧 AI 交叉核对 6,000 字截断盲区；修复政策侧 AI 原文摘录断句；补齐打包白名单与版本号单源读取；新增 `scripts/sync_runtime.py` 与 macOS 双击 `启动工作台.command`。 |
| **v2.0.1-beta** | 政策与安装包双向交叉核对；包格式自动匹配口径；签名与自签名信息进入信息清单；修复大包流式上传丢块与 AI 截断整批降级；补齐发布身份与私有数据泄漏校验。 |
| **v1.8.0** | 支持一键拉取服务商可用模型列表；推理模型自动摘除不支持的参数重试；AI 缓存改有上限 LRU 与线程隔离。 |
| **v1.7.0** | 增加测试过程/整改建议截图粘贴与上传；导出前自动补齐两句话整改建议；政策证据改为完整自然段或完整章节。 |
| **v1.6.0** | 重做工作台视觉与结果页布局；统一工作底稿风格、结论标识、统计区和项目抽屉。 |
| **v1.5.1** | 优化表单与结果页交互；补充模型配置、项目资料和第三方 SDK 清单的折叠区域。 |
| **v1.5.0** | 为不符合项增加整改建议兜底；符合项增加截图指引；加入 SDK 清单比对与服务类型互斥判定。 |
| **v1.4.0** | DSH 面板与本地 Web UI 统一；补齐项目、上传、模型测试、清单抓取和安全下载接口。 |
| **v1.3.0** | 扩展到微信服务号、公众号、支付宝生活号、小程序、鸿蒙元服务和 APP 六种平台口径。 |
| **v1.2.0** | 建立本地 Web 工作台；加入严格/宽松两套判定标准、项目自动保存和 OpenAI-compatible 模型接入。 |
| **v1.1.x** | 加入历史报告句式学习、现场校验指引和脱敏处理。 |
| **v1.0.0** | 首版 97 项号类规则、模板对齐的 Word/Excel 导出、AI 研判与规则引擎降级。 |

</details>

---

## 🔒 数据与隐私

- 默认规则分析在本机完成，不内置遥测、广告或统计 SDK。
- 项目保存在 `~/.privacy-compliance/projects/`，自定义模板与自定义基座保存在 `~/.privacy-compliance/templates/`，导出文件保存在 `~/.privacy-compliance/out/`。
- 项目保存政策正文、人工修改和图片，但不保存 API Key。
- 只有启用 AI 并点击检测时，政策正文和第三方 SDK 清单才会发送到所选模型服务；图片不会发送给模型。
- 第三方模型服务、GitHub 和用户主动提供的 SDK 清单网址按各自服务条款处理。

完整说明见 [`PRIVACY.md`](PRIVACY.md)。

## 📜 关于引用、署名、开源与授权

### 关于引用、署名和授权

- **源代码**按仓库根目录 [`LICENSE`](LICENSE) 执行；当前许可证为 **MITNC-1.0（MIT + NO CLAUDE License，`LicenseRef-MITNC-1.0`）**。对本许可证覆盖的代码进行修改、分发或集成时，应完整保留原版权声明、许可全文及第 2 节排除条款。
- 规则库、报告模板、示例截图、图标、文案、脱敏词典、客户材料和第三方依赖不一定都属于同一许可证；使用前请查看文件旁的说明、模板来源和第三方许可证。缺少明确授权的内容，不应复制到其他项目或用于对外宣传。
- 使用本项目的作者姓名、账号、品牌标识、项目截图、客户案例、检测报告、政策原文或任何可识别的内部材料进行发布、演示、营销、商业合作或对外署名时，请**先联系作者取得书面授权**。授权只针对明确写明的范围、平台、期限和用途，不因公开仓库或代码许可自动产生。
- 二次开发请在 README、发布页或软件关于页面中清楚标注：基于本项目的版本、改动范围、维护者和上游链接；不得让用户误以为二开版本由原作者维护、审计、背书或交付。
- 若发现仓库中存在应移除的个人信息、客户材料、误用的名称或未经授权的内容，请通过 GitHub Issue 或仓库主页列出的联系方式联系作者，不要继续扩散相关文件。

以上说明用于明确开源代码、原创内容、客户材料、第三方内容和作者署名之间的边界；具体权利义务以 [`LICENSE`](LICENSE)、第三方许可证、模板授权和双方书面协议为准。

### 开源说明

这是一个面向隐私合规检测工作流的开源项目。开放的是可复用的程序代码和在仓库中明确标注为可分发的示例；开放仓库**不等于**授权使用客户报告、真实政策、内部检测结果、作者身份、品牌和商业交付物。

欢迎提交 Bug、规则改进和界面改进。提交内容前请确认你拥有相应权利，并不要上传真实客户数据、个人信息、密钥或内部文件。提交到仓库的内容可能按项目许可证公开，若贡献包含独立版权或特殊许可，请在 Pull Request 中明确说明。

### 许可证与说明

本项目面向内部合规检测工作流。规则库针对既定检测模板校准；更换行业、平台或模板时，应先用示例政策和真实反例重新验证。详见 [`PRIVACY.md`](PRIVACY.md)。

<div align="center">

<sub>觉得有帮助的话，欢迎点个 ⭐ Star 支持一下！</sub>

</div>
