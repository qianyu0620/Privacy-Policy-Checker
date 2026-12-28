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
from .docx_writer import TEMPLATE_XLSX, _xml_safe, get_profile, template_paths

HEADERS = ["序号", "检测对象", "应用类型", "问题类型", "检测项", "检测要求",
           "检测标准规范", "检测结果", "整改优先级", "问题描述", "整改建议"]

# APP 类模板（小程序/鸿蒙/Android/iOS）比号类模板多两列「系统」「版本」。
# 所以不能按位置写死 11 个值 —— 必须按表头名映射，否则第 9 列之后整体左移，
# 「整改优先级」的值会落进「系统」列，「问题描述」落进「版本」列。
HEADER_VALUE_KEYS = {
    "序号": "_index",
    "检测对象": "_product",
    "应用类型": "_app_type",
    "问题类型": "_problem_type",
    "检测项": "_item",
    "检测要求": "_requirement",
    "检测标准规范": "_standard",
    "检测结果": "_result",
    "系统": "_system",
    "版本": "_version",
    "整改优先级": "_priority",
    "问题描述": "_process",
    "整改建议": "_advice",
}

# 模板里实测的列宽，用于新增行时保持一致
COL_WIDTHS = [12.3240740740741, 17.5648148148148, 14.3425925925926, 18.5833333333333,
              27.4444444444444, 45.2222222222222, 43.0, 16.962962962963,
              20.6018518518519, 64.1111111111111, 65.2222222222222]


class XlsxBuilder:
    def __init__(self, platform: str = "weixin", template: str = None):
        self.platform = platform
        self.profile = get_profile(platform)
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
              product_name: str, app_name: str = None, info: Dict = None) -> str:
        shutil.copyfile(self.template, out_path)
        wb = load_workbook(out_path)
        ws = wb["Sheet1"]

        p = self.profile
        info = info or {}
        # 标题
        title_val = _xml_safe("%s检测结果汇总表" % product_name, allow_newline=False)
        ws["A1"] = title_val
        if title_val.startswith("="):
            ws["A1"].data_type = "s"

        # 采集不符合项
        rows = []
        for f in findings:
            if f.conclusion != NONCONFORM:
                continue
            rule = rules_by_no[f.no]
            rows.append((rule, f))
        # 排序：按编号自然序
        rows.sort(key=lambda x: [int(p) for p in x[0].no.split(".") if x[0].no and p.isdigit()])

        headers = self._read_headers(ws)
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
                # B 列「检测对象」写用户填的检测对象名称；C 列「应用类型」由平台档案决定。
                # 参考产出里 B 列写的是用户填的检测对象名称，不是应用类型，
                # 所以这里不能用 app_name。
                "_product": product_name,
                "_app_type": p["app_type"],
                "_problem_type": problem_type,
                "_item": item,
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
                if isinstance(val, str) and val.startswith("="):
                    cell.data_type = "s"
                cell.font = data_font
                cell.alignment = align
                if proto_borders.get(c) is not None:
                    cell.border = copy.copy(proto_borders[c])

        # 行高：不写死。模板占位行是 100，但参考产出里数据行是 116~212 ——
        # 那是 Excel 按内容自动适配出来的高度。写死 100 会把长单元格裁掉，
        # 所以这里清掉数据行的自定义行高，交给 Excel 按内容自适应。
        # 注意 openpyxl 的 customHeight 是只读派生属性，删掉 RowDimension 条目即可。
        for i in range(len(rows)):
            r = 3 + i
            ws.row_dimensions.pop(r, None)

        wb.save(out_path)
        return out_path
