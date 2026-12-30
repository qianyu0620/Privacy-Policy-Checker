# -*- coding: utf-8 -*-
"""汇总表 xlsx 导出器：复制模板 → 填 10 行数据 → 与模板格式完全一致。

模板：<包内>/templates/summary_template.xlsx
格式：单 sheet 'Sheet1'；A1:K1 合并标题（宋体 36）；第 2 行 11 列表头；数据从第 3 行起。
列：序号|检测对象|应用类型|问题类型|检测项|检测要求|检测标准规范|检测结果|整改优先级|问题描述|整改建议
只录「不符合」项。
"""
import copy
import os
import shutil
from typing import Dict, List

from openpyxl import load_workbook
from openpyxl.styles import Alignment, Font
from openpyxl.utils import get_column_letter

from .model import NONCONFORM, PRIO_ISSUE, PRIO_SUGGEST
from .docx_writer import TEMPLATE_XLSX, _apply_profile_overrides, _xml_safe, get_profile, template_paths

HEADERS = ["序号", "检测对象", "应用类型", "问题类型", "检测项", "检测要求",
           "检测标准规范", "检测结果", "整改优先级", "问题描述", "整改建议"]

# APP 类模板（小程序/鸿蒙/Android/iOS）比号类模板多两列「系统」「版本」。
# 所以不能按位置写死 11 个值 —— 必须按表头名映射，否则第 9 列之后整体左移，
# 「整改优先级」的值会落进「系统」列，「问题描述」落进「版本」列。
HEADER_VALUE_KEYS = {
    "序号": "_index",
    "编号": "_no",
    "检测编号": "_no",
    "检测对象": "_product",
    "应用类型": "_app_type",
    "问题类型": "_problem_type",
    "分类": "_classification",
    "检测项": "_item",
    "检测项名称": "_title",
    "检测内容": "_title",
    "标题": "_title",
    "检测要求": "_requirement",
    "要求": "_requirement",
    "检测标准规范": "_standard",
    "标准规范": "_standard",
    "法规依据": "_standard",
    "检测结果": "_result",
    "结论": "_result",
    "系统": "_system",
    "版本": "_version",
    "整改优先级": "_priority",
    "优先级": "_priority",
    "问题描述": "_process",
    "测试过程": "_process",
    "检测过程": "_process",
    "整改建议": "_advice",
    "建议": "_advice",
}

# 按表头名映射列宽，兼容 11 列号类模板与 13 列 APP 类模板
HEADER_COL_WIDTHS = {
    "序号": 12.3,
    "编号": 12.3,
    "检测编号": 12.3,
    "检测对象": 17.6,
    "应用类型": 14.3,
    "问题类型": 18.6,
    "分类": 16.0,
    "检测项": 27.4,
    "检测项名称": 27.4,
    "检测内容": 27.4,
    "标题": 27.4,
    "检测要求": 45.2,
    "要求": 45.2,
    "检测标准规范": 43.0,
    "标准规范": 43.0,
    "法规依据": 43.0,
    "检测结果": 17.0,
    "结论": 14.0,
    "系统": 13.0,
    "版本": 13.0,
    "整改优先级": 20.6,
    "优先级": 14.0,
    "问题描述": 64.1,
    "测试过程": 64.1,
    "检测过程": 64.1,
    "整改建议": 65.2,
    "建议": 65.2,
}


def _guard_formula_cell(cell, val):
    if isinstance(val, str) and val.lstrip(" \t\r\n").startswith(("=", "+", "-", "@", "|")):
        cell.data_type = "s"
        cell.quotePrefix = True


class XlsxBuilder:
    def __init__(self, platform: str = "weixin", template: str = None, *,
                 profile_overrides: Dict = None):
        self.platform = platform
        self.profile = _apply_profile_overrides(get_profile(platform), profile_overrides)
        # 平台专属汇总表模板优先（公众号/生活号 vs APP/小程序 表头不同）
        self.template = template or template_paths(platform)[1]
        if not os.path.exists(self.template):
            raise FileNotFoundError("找不到汇总表模板：" + self.template)

    @staticmethod
    def _read_headers(ws) -> List[str]:
        """读第 2 行表头。空单元格跳过，返回与列号对齐的 (列号, 表头名) 列表。"""
        out = []
        for c in range(1, ws.max_column + 1):
            v = ws.cell(row=2, column=c).value
            if v is None:
                continue
            out.append((c, str(v).strip()))
        return out

    def build(self, out_path: str, findings, rules_by_no: Dict,
              product_name: str, app_name: str = None, info: Dict = None,
              artifact: Dict = None) -> str:
        import tempfile
        out_dir = os.path.dirname(os.path.abspath(out_path))
        os.makedirs(out_dir, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".ppc_xlsx_", suffix=".xlsx", dir=out_dir)
        os.close(fd)
        try:
            shutil.copyfile(self.template, tmp_path)
            wb = load_workbook(tmp_path)
            ws = wb["Sheet1"] if "Sheet1" in wb.sheetnames else wb.active

            p = self.profile
            info = info or {}
            # 标题
            title_val = _xml_safe("%s检测结果汇总表" % product_name, allow_newline=False)
            ws["A1"] = title_val
            _guard_formula_cell(ws["A1"], title_val)

            # 采集不符合项
            rows = []
            for f in findings:
                if f.conclusion != NONCONFORM:
                    continue
                rule = rules_by_no[f.no]
                rows.append((rule, f))
            # 排序：按编号自然序（兼容字母数字自定义编号）
            rows.sort(key=lambda x: [
                (0, int(seg)) if seg.isdigit() else (1, seg)
                for seg in (x[0].no or "").split(".")
            ])

            headers = self._read_headers(ws)
            if not headers:
                headers = [(i + 1, h) for i, h in enumerate(HEADERS)]
                for c, h in headers:
                    ws.cell(row=2, column=c, value=h)
            # 模板里没见过的表头不写（宁可留空，也不要写错列）。
            width = max([c for c, _ in headers], default=len(HEADERS))

            # 保存第 3 行模板边框，并清掉多余占位数据行
            proto_borders = {
                c: copy.copy(ws.cell(row=3, column=c).border)
                for c in range(1, width + 1)
            }
            for r in range(3, ws.max_row + 1):
                for c in range(1, width + 1):
                    ws.cell(row=r, column=c).value = None
            keep_end = 2 + len(rows)
            if ws.max_row > keep_end:
                ws.delete_rows(keep_end + 1, ws.max_row - keep_end)

            data_font = Font(name="宋体", size=12)
            align = Alignment(horizontal="center", vertical="center", wrap_text=True)

            for i, (rule, f) in enumerate(rows):
                r = 3 + i
                problem_type = rule.category + p["xlsx_problem_type_suffix"]
                # E 列「检测项」= 编号紧接标题，中间**不留空格**。
                # 依据是两份已签字的真实产出：微信版 6 行全部是「5.1.2.4未声明个人信息出境情况」，
                # 支付宝版 10 行里 4 行无空格、6 行有空格 —— 那是作者手打的抖动，
                # 不是规范。统一取无空格，两版口径一致。
                item = "%s%s" % (rule.no, rule.title)
                values = {
                    "_index": i + 1,
                    "_no": rule.no,
                    # B 列「检测对象」写用户填的检测对象名称；C 列「应用类型」由平台档案决定。
                    # 参考产出里 B 列写的是用户填的检测对象名称，不是应用类型，
                    # 所以这里不能用 app_name。
                    "_product": product_name,
                    "_app_type": p["app_type"],
                    "_problem_type": problem_type,
                    "_classification": rule.classification,
                    "_item": item,
                    "_title": rule.title,
                    "_requirement": rule.requirement,
                    "_standard": rule.standard,
                    "_result": NONCONFORM,
                    # 「系统」列：Android / iOS / 微信小程序 等，直接取应用类型
                    "_system": p.get("xlsx_system") or p["app_type"],
                    "_version": info.get("version") or "",
                    "_priority": rule.priority,
                    "_process": f.process or "",
                    "_advice": f.advice or "",
                }
                for c, name in headers:
                    key = HEADER_VALUE_KEYS.get(name)
                    if key is None:
                        continue
                    val = values.get(key, "")
                    if isinstance(val, str):
                        val = _xml_safe(val, allow_newline=True)
                    cell = ws.cell(row=r, column=c, value=val)
                    _guard_formula_cell(cell, val)
                    cell.font = data_font
                    cell.alignment = align
                    if proto_borders.get(c) is not None:
                        cell.border = copy.copy(proto_borders[c])

            # 按表头名同步列宽，避免 APP 13 列模板第 9 列之后错位窄列
            for c, name in headers:
                col_w = HEADER_COL_WIDTHS.get(name)
                if col_w:
                    ws.column_dimensions[get_column_letter(c)].width = col_w

            # 行高：清除全部数据行及遗留模板行自定义行高，交给 Excel 自适应。
            for rk in [k for k in list(ws.row_dimensions) if isinstance(k, int) and k >= 3]:
                ws.row_dimensions.pop(rk, None)

            # 重置模板遗留的选中区到 A1
            try:
                for sv in ws.views.sheetView:
                    for sel in sv.selection:
                        sel.activeCell = "A1"
                        sel.sqref = "A1"
            except Exception:
                pass

            if isinstance(artifact, dict) and artifact:
                self._build_package_appendix_sheet(wb, artifact)

            wb.save(tmp_path)
            os.replace(tmp_path, out_path)
            tmp_path = ""
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
        return out_path

    def _build_package_appendix_sheet(self, wb, artifact: Dict) -> None:
        ws2 = wb.create_sheet(title="代码侧静态证据附录")
        headers = ["类别", "关联规则号", "名称/调用链/端点", "静态方向", "证据详情与核查建议"]
        header_font = Font(name="宋体", size=11, bold=True)
        data_font = Font(name="宋体", size=10)
        align = Alignment(horizontal="left", vertical="center", wrap_text=True)
        for c, h in enumerate(headers, 1):
            cell = ws2.cell(row=1, column=c, value=h)
            cell.font = header_font
            cell.alignment = align

        def _append(row_vals):
            r = ws2.max_row + 1
            for c, val in enumerate(row_vals, 1):
                safe = _xml_safe(str(val or ""), allow_newline=True)
                cell = ws2.cell(row=r, column=c, value=safe)
                _guard_formula_cell(cell, safe)
                cell.font = data_font
                cell.alignment = align

        def _as_list(v):
            return v if isinstance(v, list) else []

        for pf in _as_list(artifact.get("findings"))[:120]:
            if not isinstance(pf, dict):
                continue
            evs = "；".join(str(e) for e in _as_list(pf.get("evidence"))[:3] if e)
            detail = (evs + ("｜核查：" + str(pf.get("ask") or "") if pf.get("ask") else ""))[:800]
            _append(["复核线索", pf.get("no") or "", pf.get("title") or "", pf.get("suggested") or "需实测", detail])

        dg = artifact.get("dexGraph") if isinstance(artifact.get("dexGraph"), dict) else {}
        for ch in (_as_list(dg.get("callChains")) + _as_list(artifact.get("callChains")))[:60]:
            if not isinstance(ch, dict):
                continue
            _append([
                "敏感调用链",
                "、".join(str(r) for r in _as_list(ch.get("rules")) if r),
                ch.get("chain") or "",
                ch.get("suggested") or "需实测",
                f"归属：{ch.get('owner') or 'app'}｜{ch.get('label') or ''}（{ch.get('info') or ''}）",
            ])

        ast = artifact.get("autoStart") if isinstance(artifact.get("autoStart"), dict) else {}
        if ast.get("hasSignals"):
            parts = []
            perms = [str(p).rsplit(".", 1)[-1] for p in _as_list(ast.get("permissions"))[:6] if p]
            if perms:
                parts.append("权限:" + "、".join(perms))
            comps = [str(c.get("name") or "") for c in _as_list(ast.get("components"))[:5] if isinstance(c, dict) and c.get("name")]
            if comps:
                parts.append("组件:" + "、".join(comps))
            scheds = [str(s.get("api") or s.get("target") or "") for s in _as_list(ast.get("schedulingCalls"))[:5] if isinstance(s, dict) and (s.get("api") or s.get("target"))]
            if scheds:
                parts.append("调度:" + "、".join(scheds))
            _append(["自启动/调度", "5.4.6.1、5.3.3.2", "Manifest/DEX", "需实测", "；".join(parts)])

        mc = artifact.get("macho") if isinstance(artifact.get("macho"), dict) else {}
        for sym in _as_list(mc.get("sensitiveSymbols"))[:60]:
            if not isinstance(sym, dict):
                continue
            _append([
                "Mach-O符号",
                "、".join(str(r) for r in _as_list(sym.get("rules")) if r),
                sym.get("symbol") or "",
                sym.get("suggested") or "需实测",
                f"{sym.get('binary') or 'main'}/{sym.get('source') or ''}｜{sym.get('label') or ''}",
            ])

        pcfg = artifact.get("privacyConfig") if isinstance(artifact.get("privacyConfig"), dict) else {}
        if pcfg:
            upc = pcfg.get("usePrivacyCheck")
            _append([
                "小程序隐私配置",
                "5.2.1.7",
                "app-config/WXML",
                "倾向不符合" if upc is False else "需实测",
                (
                    f"__usePrivacyCheck__={'未配置' if upc is None else str(upc).lower()}，"
                    f"agreePrivacyAuthorization={'有' if pcfg.get('hasAgreeButton') else '无'}，"
                    f"privacy.json={'有' if pcfg.get('hasPrivacyJson') else '无'}"
                ),
            ])

        eps = artifact.get("endpoints") if isinstance(artifact.get("endpoints"), dict) else {}
        for u in _as_list(eps.get("httpUrls"))[:40]:
            if not isinstance(u, str) or not u:
                continue
            _append(["明文HTTP", "5.8.6.1", u, "倾向不符合", "请抓包确认是否实际传输个人信息或凭证"])
        for d in _as_list(eps.get("domains"))[:50]:
            if not isinstance(d, str) or not d:
                continue
            _append(["网络域名", "5.1.3.3", d, "需实测", "核对是否属自有域或已在隐私政策披露"])

        for ft in _as_list(artifact.get("features"))[:25]:
            if not isinstance(ft, dict):
                continue
            nm = str(ft.get("name") or ft.get("id") or "")
            if ft.get("hasShakeSignal"):
                nm += "（疑似摇一摇广告）"
            _append([
                "业务功能画像",
                "、".join(str(x) for x in _as_list(ft.get("rules")) if x),
                nm,
                "需实测",
                str(ft.get("summary") or "")[:600],
            ])

        packer = artifact.get("packer") if isinstance(artifact.get("packer"), dict) else {}
        if packer.get("packed"):
            _append([
                "加固壳盲区",
                "5.8.4.4、5.2.1.4",
                "、".join(str(x) for x in _as_list(packer.get("packers"))[:4] if x),
                "需实测",
                str(packer.get("warning") or "")[:600],
            ])
        if _as_list(packer.get("frameworks")):
            cp = "、".join(str(x) for x in _as_list(packer.get("crossPlatformApis"))[:6] if x)
            _append([
                "跨端框架",
                "5.1.3.1",
                "、".join(str(x) for x in _as_list(packer.get("frameworks"))[:6] if x),
                "需实测",
                ("敏感通道：" + cp) if cp else "检测到跨端运行容器",
            ])

        pierce = artifact.get("pierce") if isinstance(artifact.get("pierce"), dict) else {}
        p_parts = []
        if isinstance(pierce.get("realApplication"), str) and pierce.get("realApplication"):
            p_parts.append(f"原始Application：{pierce['realApplication']}")
        p_sdks = [str(x) for x in _as_list(pierce.get("sdkIds"))[:10] if x]
        if p_sdks:
            p_parts.append("破壳还原SDK：" + "、".join(p_sdks))
        p_hdex = [str(x) for x in _as_list(pierce.get("hiddenDex"))[:6] if x]
        if p_hdex:
            p_parts.append("伪装/嵌套DEX：" + "、".join(p_hdex))
        try:
            nd_cnt = int(pierce.get("nativeDomainsCount") or 0)
        except (TypeError, ValueError):
            nd_cnt = 0
        if nd_cnt > 0:
            p_parts.append(f"原生SO域名：{nd_cnt}个")
        if p_parts:
            _append([
                "静态破壳线索",
                "5.1.3.3、5.8.4.4",
                "静态多通道破壳",
                "需实测",
                "；".join(p_parts)[:600],
            ])

        gates = [
            g for g in (_as_list(dg.get("sdkComplianceGates")) + _as_list(mc.get("sdkComplianceGates")))
            if isinstance(g, dict)
        ]
        for g in gates[:20]:
            _append([
                "SDK合规门禁",
                "、".join(str(x) for x in _as_list(g.get("rules")) if x),
                str(g.get("sdkName") or g.get("sdkId") or ""),
                str(g.get("suggested") or "需实测"),
                str(g.get("detail") or "")[:600],
            ])
        for er in _as_list(dg.get("earlyInitRisks"))[:20]:
            if not isinstance(er, dict):
                continue
            _append([
                "启动期敏感调用",
                "、".join(str(x) for x in _as_list(er.get("rules")) if x),
                str(er.get("entry") or ""),
                str(er.get("suggested") or "需实测"),
                str(er.get("detail") or er.get("chain") or "")[:600],
            ])

        for col, w in (("A", 16), ("B", 16), ("C", 44), ("D", 14), ("E", 64)):
            ws2.column_dimensions[col].width = w
