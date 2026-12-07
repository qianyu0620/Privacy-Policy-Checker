# -*- coding: utf-8 -*-
"""汇总表 xlsx 导出器：复制模板 → 填 10 行数据 → 与模板格式完全一致。

模板：<包内>/templates/summary_template.xlsx
格式：单 sheet 'Sheet1'；A1:K1 合并标题（宋体 36）；第 2 行 11 列表头；数据从第 3 行起。
列：序号|检测对象|应用类型|问题类型|检测项|检测要求|检测标准规范|检测结果|整改优先级|问题描述|整改建议
只录「不符合」项。
"""
import os
import shutil
from typing import Dict, List

from openpyxl import load_workbook
from openpyxl.styles import Alignment, Font
from openpyxl.utils import get_column_letter

from .model import NONCONFORM, PRIO_ISSUE, PRIO_SUGGEST
from .docx_writer import TEMPLATE_XLSX, get_profile, template_paths

HEADERS = ["序号", "检测对象", "应用类型", "问题类型", "检测项", "检测要求",
           "检测标准规范", "检测结果", "整改优先级", "问题描述", "整改建议"]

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

    def build(self, out_path: str, findings, rules_by_no: Dict,
              product_name: str, app_name: str = None) -> str:
        shutil.copyfile(self.template, out_path)
        wb = load_workbook(out_path)
        ws = wb["Sheet1"]

        p = self.profile
        # 标题
        ws["A1"] = "%s检测结果汇总表" % product_name

        # 采集不符合项
        rows = []
        for f in findings:
            if f.conclusion != NONCONFORM:
                continue
            rule = rules_by_no[f.no]
            rows.append((rule, f))
        # 排序：按编号自然序
        rows.sort(key=lambda x: [int(p) for p in x[0].no.split(".") if p.isdigit()])

        # 清掉模板占位数据行（第 3 行起）
        last_row = ws.max_row
        for r in range(3, last_row + 1):
            for c in range(1, len(HEADERS) + 1):
                ws.cell(row=r, column=c).value = None

        data_font = Font(name="宋体", size=12)
        align = Alignment(horizontal="center", vertical="center", wrap_text=True)

        for i, (rule, f) in enumerate(rows):
            r = 3 + i
            problem_type = rule.category + p["xlsx_problem_type_suffix"]
            if p["xlsx_item_col"] == "no_title":
                item = "%s %s" % (rule.no, rule.title)
            else:
                item = rule.no
            values = [
                i + 1,
                # B 列「检测对象」写用户填的检测对象名称；C 列「应用类型」由平台档案决定。
                # 参考产出里 B 列写的是用户填的检测对象名称，不是应用类型，
                # 所以这里不能用 app_name。
                product_name,
                p["app_type"],
                problem_type,
                item,
                rule.requirement,
                rule.standard,
                NONCONFORM,
                rule.priority,
                f.process or "",
                f.advice or "",
            ]
            for c, v in enumerate(values, start=1):
                cell = ws.cell(row=r, column=c, value=v)
                cell.font = data_font
                cell.alignment = align

        # 行高：不写死。模板占位行是 100，但参考产出里数据行是 116~212 ——
        # 那是 Excel 按内容自动适配出来的高度。写死 100 会把长单元格裁掉，
        # 所以这里清掉数据行的自定义行高，交给 Excel 按内容自适应。
        # 注意 openpyxl 的 customHeight 是只读派生属性，删掉 RowDimension 条目即可。
        for i in range(len(rows)):
            r = 3 + i
            ws.row_dimensions.pop(r, None)

        wb.save(out_path)
        return out_path
