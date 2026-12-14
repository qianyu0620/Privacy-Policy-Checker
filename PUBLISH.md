# 发布指引

本文件按 **awesome-dsh-plugin**（`https://github.com/awesome-dsh-plugin/awesome-dsh-plugin`）的贡献指南整理，
那是 DSH 插件的公开收录列表，合并后插件会出现在 DSH 社区与 dsh-market 商店里。

> 收录与安装是两件事：**推 GitHub 就能装**，**提 PR 才会被搜到**。

---

## 0. 先把仓库准备好

| 事项 | 要求 | 怎么查 |
| --- | --- | --- |
| 根目录有 `package.json` 且声明 `dsh.bundle` | 必须 | 本仓库已满足：`dsh.bundle.patch = "./cordis.patch.yml"`，同目录有 `cordis.patch.yml` |
| 仓库有真实可运行代码 | 必须 | `privacy_compliance/` + `index.js` + `client.js` |
| 仓库创建满 **1 天** | CI 自动查 | 建仓当天提会被挡，**隔天再提**即可；不用推空提交重试 |
| 仓库加 `dsh-plugin` topic | 必须 | GitHub 仓库右侧 Topics 里加 |
| 描述属实 | 评审会拿源码核对 | 描述里出现的数字、命令、API 名必须真的存在 |

---

## 0-b. 本地版：不用 DSH 也能跑

仓库根有 `launcher.py`，任何人都能直接用：

```sh
python launcher.py        # 或者 ./start.sh / 双击 start.bat
```

自动装依赖、起本地服务、开浏览器。这一条与插件无关，
即使 DSH 侧审核没过，本地版照样能用、照样能给别人用。

---

## 1. 元数据（已经填好，无需再改）

`package.json` 的 `homepage` / `repository` / `bugs`、`awesome-entry.yml` 的
`url` / `name` / `icon`、`community-entry.json` 的 `repo`，都已经是
`qianyu0620/Privacy-Policy-Checker`。**不需要再跑 `prepare_publish.py`。**

改名的场景才用它：

```sh
python3 scripts/prepare_publish.py --owner <新账号> --repo <新仓库名>
```

---

## 2. 提交并推送

```sh
git add -A
git commit -m "feat: privacy compliance workbench plugin"
git remote add origin https://github.com/qianyu0620/Privacy-Policy-Checker.git
git push -u origin main
```

推完确认三件事：

```sh
# 1. 根 package.json 里有 dsh.bundle
curl -s https://raw.githubusercontent.com/qianyu0620/Privacy-Policy-Checker/main/package.json | grep -A2 '"bundle"'

# 2. 图标是 GitHub 托管的位图，且能直接访问
curl -sI https://raw.githubusercontent.com/qianyu0620/Privacy-Policy-Checker/main/assets/icon-180.png | head -1

# 3. 截图文件都在（相对路径以 screenshots.json 所在目录为基准）
```

安装命令（别人用）：

```sh
dsh plugin --profile web add https://github.com/qianyu0620/Privacy-Policy-Checker
```

---

## 3. 向 awesome-dsh-plugin 投稿（一个文件就是全部投稿）

1. Fork `awesome-dsh-plugin/awesome-dsh-plugin`
2. 在你的 fork 里新建分支，例如 `git checkout -b add/privacy-policy-checker`
3. 新建**一个**文件：`data/plugins/qianyu0620__Privacy-Policy-Checker.yml`
   （文件名规则是 `<owner>__<repo>.yml`；内容直接抄本仓库的 `awesome-entry.yml`）
4. 提交并向 `main` 提 PR

```sh
git clone https://github.com/qianyu0620/awesome-dsh-plugin.git
cd awesome-dsh-plugin
git checkout -b add/privacy-policy-checker
mkdir -p data/plugins
cp awesome-entry.yml data/plugins/qianyu0620__Privacy-Policy-Checker.yml
git add data/plugins/qianyu0620__Privacy-Policy-Checker.yml
git commit -m "feat(plugins): add qianyu0620/Privacy-Policy-Checker"
git push -u origin add/privacy-policy-checker
```

再去 GitHub 上提 PR（base 分支 = `main`）。

### 硬性规则（违反会被 CI 挡下）

- **只加一个文件**。两个 README 由脚本生成，**不要手工编辑**。
- **一个 PR 最多 3 条**。
- `url` 必须与仓库地址完全一致。
- `description` 里**含 `: `（冒号+空格）必须加引号**，否则 YAML 会解析成嵌套键。
  本仓库的 `awesome-entry.yml` 已经把 `en` / `zh` 都加了引号。
- 分类取值必须是：`agi` `ui` `usage` `theme` `model` `identity` `session` `memory`
  `tools` `wsl` `browser` `vision` `voice` `docs` `skill` `workflow` `git` `notify`
  `dev` `security` `remote` `market` `fun`。本插件填 `security`。
- `icon` 必须是 **GitHub 托管的位图**（png/jpg/jpeg/webp）。SVG 与第三方图床会被拒。
- 截图声明在本仓库的 `screenshots.json`（与 `package.json` 同级），1-8 张，相对路径不能跳出插件目录。

### CI 会依次检查

1. 条目数（≤3）
2. `dsh.bundle`（从根 `package.json` 或 `packages/`·`plugins/`·`apps/` 子包读取）
3. 仓库年龄（≥1 天）
4. `awesome-lint` 与站点构建（双语一致性、分隔符、日期、截图）

CI 通过只是**前置条件**，维护者还会人工读仓库源码，核对描述里的每一条声明。

### 评审会挑刺的地方

- 描述是否兑现（写了几个工具/几个数字就必须真的有几个）
- 分类是否合理（选不准维护者会直接改，不会打回）
- 是不是真代码、是不是纯聚合包（只装别人的插件、自己没行为的**不单列**）
- 依赖是否指向原作者仓库
- 是否与已有条目重复

被要求修改时：把改动推到**同一个分支**，再留**一条**评论说明改了什么。
维护者会给 PR 打 `held: author` 标签表示"等你改"，标签不会自动摘，改好推送即可。

---

## 4.（可选）发 npm 包 / 挂 GitHub Release 预编译包

不发 npm 也能收录，只是商店里没有下载量。

**发 npm**（可跳过 `allowBuilds` 构建授权）：

```sh
npm publish
```

已发布包的 `repository` 必须指回收录的那个仓库（本仓库模板已指好，`prepare_publish.py` 会填账号）。

**不打算发 npm**：把 `npm pack` 产出的 tarball 挂到 GitHub Release，然后在条目里加 `tarball:` 字段：

```yaml
tarball: https://github.com/qianyu0620/Privacy-Policy-Checker/releases/latest/download/privacy-policy-checker.tgz
```

> `latest/download/` 会照字面取文件名。**文件名别带版本号**，否则下个版本发出来那天这个链接就 404 了。
> 想带版本号就钉死 tag：`releases/download/v1.2.0/privacy-policy-checker-1.2.0.tgz`。

---

## 5.（可选）另一套收录：dsh-community-plugins

这是**创意工坊商店**的索引源，和 awesome list 是两套体系，互不影响。

1. 往 `dsh-community-plugins` 仓库的 `community.json` 追加一条
   （本仓库的 `community-entry.json` 就是填好的内容，字段规则见该仓 `scripts/community-index.cjs`：
   `id`/`name`/`nameEn`/`author`/`repo` 必填；`repo` 必须是 `https://` 且只含 `A-Za-z0-9._~/-`）
2. `pnpm community:check` + `node --test scripts/community-index.test.mjs`
3. `node scripts/market-build` 重新生成 `market/dist` 并一起提交（`market:check` 校验一致，不跑 CI 会挂）
4. 提 PR，base 用 `dev` 分支，Conventional Commits，**代码/注释/文档/commit 里都不要用 emoji**

---

## 6. 本地自检

```sh
# 发布门：一条命令覆盖下面三类检查，先跑它，红了就别发
python3 scripts/check_release.py

# 插件脚本能跑
python3 scripts/privacy_cli.py probe <<< '{"platform":"weixin"}'

# 用自带的演示政策跑一遍完整流程（演示政策是虚构的，不含任何真实主体信息）
python3 scripts/privacy_cli.py analyze <<< '{"platform":"weixin","path":"examples/demo_policy.txt"}'

# AI 模块离线自测
python3 scripts/selftest_ai.py

# 规则库结构校验
python3 scripts/validate_rules.py --platform weixin

# npm 包内容预览
npm pack --dry-run
```

`check_release.py` 特别针对三种**工作树扫不出来**的事故：

1. **插件身份不一致**：`package.json` 的 `name`、`cordis.patch.yml` 行 id/name、
   `client.js` 的模块 id、`index.js` 的 `PLUGIN_NAME` 四处必须同名。DSH 的
   client-modules 用行名去找包清单，对不上就整个客户端面板**静默消失**
   （Host 半 health/tools 照常），打包安装后才暴露。用
   `python3 scripts/stamp_identity.py . <名字>` 一键改齐。
2. **私有数据被打包**：`files` 数组一旦直接写 `"data/"`，目录里的 `.gitignore`
   与 `.npmignore` 对 `npm pack` **都不生效**（本仓库实测），本机客户词表
   `data/redact_private.json` 和学习库 `data/learned/` 会被原样发出去。
   所以现在 `files` 里的 `data/` 是逐项列举的，别再退回整目录写法。
3. **发布物与工作树不一样**：工作树的扫描器豁免了私有词表、跳过 `out/`，
   所以工作树 PASS 不代表 tarball 干净。`check_release.py` 会真的
   `npm pack` 到临时目录、解包、对**解出来的发布物**再扫一遍敏感串。

> 演示政策刻意省略了几处常见缺失（撤回同意途径、访客浏览、埋点用途、第三方统计工具公示），
> 这样工具能报出典型问题；跑出来是 6 项不符合 + 3 项待核实，属于预期结果。

---

## 7. 提交前自查清单

- [ ] 根 `package.json` 声明了 `dsh.bundle`，同目录有 `cordis.patch.yml`
- [ ] `dsh.engines.dsh` 已声明（`>=0.2.1-rc.3`）
- [ ] `peerDependencies` 声明了 `@deepseek-ai/dsh`，范围带显式预发布分支
- [ ] 仓库根有 `package.json`（不是 `plugin/` 子目录），后端目录与它平级
- [ ] 没有 `private: true`
- [ ] `python3 scripts/check_release.py` 全绿（身份一致 + tarball 无私有数据 + 发布物扫描 0 命中）
- [ ] 四处身份同名：`package.json name` = `cordis.patch.yml` 行 id/name = `client.js` 模块 id = `index.js PLUGIN_NAME`
- [ ] `files` 覆盖 `index.js`/`client.js`/`privacy_compliance/`/`scripts/`/`templates/`/`examples/`/`assets/`
- [ ] `data/` 在 `files` 里是**逐项列举**，不含 `data/redact_private.json` 与 `data/learned/`
- [ ] `assets/icon-180.png` 是位图且可访问
- [ ] `screenshots.json` 里的相对路径都存在
- [ ] 模板里的 `docProps` 与 `xl/workbook.xml` 已清掉本机路径与公司信息
- [ ] 仓库已加 `dsh-plugin` topic
- [ ] 仓库已创建满 1 天
