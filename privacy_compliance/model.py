# -*- coding: utf-8 -*-
"""数据模型：检测项规则、政策证据、判定结果、项目。"""
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Optional, Any

# 三条分类线，与报告「检测结果汇总」表及概述分类段一一对应
CAT_POLICY = "隐私政策文本"      # 隐私政策文本问题
CAT_APP = "应用功能设计"          # 应用功能设计问题
CAT_OTHER = "其他要求"            # 其他要求问题

CATEGORIES = [CAT_POLICY, CAT_APP, CAT_OTHER]

CONFORM = "符合"
NONCONFORM = "不符合"
PENDING = "待核实"
# 互斥分支项的终态：对立项里另一分支已判符合，本项不再适用
# （如 5.3.1.4 常见服务类型 vs 5.3.1.5 非常见类型，二选一）
NA = "不适用"

PRIO_ISSUE = "问题项"
PRIO_SUGGEST = "建议项"

# 判定标准的松紧档
#   strict  —— 默认档。要求政策表述完整、准确、前后一致，缺一环即判不符合。
#              这是正式交付的报告口径（与已交付的两份真实报告逐项一致）。
#   lenient —— 宽松档。只追问「政策有没有把这件事说出来」：提了、且没有自相矛盾，
#              就不再因为"说得不够细 / 位置不对 / 不够显著"判不符合；
#              完全没提、或前后矛盾的，照样判不符合。
#              用途：先摸清一份政策的硬伤，不被边角瑕疵淹没。
STANDARD_STRICT = "strict"
STANDARD_LENIENT = "lenient"
STANDARDS = [STANDARD_STRICT, STANDARD_LENIENT]
STANDARD_DEFAULT = STANDARD_STRICT

# 结论来源
SRC_POLICY = "政策文本"    # 工具可自动判定
SRC_APP = "功能实测"       # 必须人工抓包/测试
SRC_BOTH = "两者结合"


@dataclass
class Check:
    """一条文本判定单元。

    type 取值：
      kw_any       命中 keywords 中任一关键词即视为「体现」该项要求
      kw_all       必须全部命中才视为「体现」
      kw_none      命中即视为「未体现」（反向标记，如明确否认）
      section      政策中必须存在覆盖主题的独立章节标题
      regex        正则命中
    """
    type: str
    keywords: List[str] = field(default_factory=list)
    regex: str = ""
    weight: float = 1.0
    hint: str = ""          # 命中/未命中时给人看的说明


@dataclass
class Rule:
    no: str
    title: str
    section: str
    group: str
    requirement: str
    classification: str
    standard: str
    priority: str                 # 问题项 / 建议项
    category: str                 # CAT_POLICY / CAT_APP / CAT_OTHER
    source: str                   # SRC_POLICY / SRC_APP / SRC_BOTH
    checks: List[Check] = field(default_factory=list)
    topic: List[str] = field(default_factory=list)      # 用于检索证据段落
    pass_note: str = ""           # 符合时的默认说明
    fail_note: str = ""           # 不符合时的默认说明
    advice: str = ""              # 建议项/问题项的整改建议模板
    advice_pass: str = "无"

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        return d


@dataclass
class Finding:
    """对一个检测项的评定结果。"""
    no: str
    conclusion: str = PENDING          # 符合 / 不符合 / 待核实
    process: str = ""                  # 写入报告「测试过程」单元格
    advice: str = "无"                 # 写入报告「整改建议」单元格
    evidence: List[str] = field(default_factory=list)   # 政策原文摘录
    auto: bool = True                  # 是否由工具自动给出
    note: str = ""
    processImages: List[str] = field(default_factory=list)
    adviceImages: List[str] = field(default_factory=list)

    def to_dict(self):
        return asdict(self)
