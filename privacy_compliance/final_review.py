"""最终复核使用当前编辑的记录，不读取历史案例或外部模型。"""
import re
from .model import NONCONFORM


def _missing(value):
    s = re.sub(r'[\s。.!！：:]+$', '', str(value or '').strip()).casefold()
    return not s or s in {'无','暂无','暂无建议','无建议','无整改建议','暂无整改建议','待补充','待填写','不适用','n/a','na','null','none'} or bool(re.fullmatch(r'[/／—–_\-…]+', s))


def _excerpt(text, issue=False):
    parts = [s.strip(' ：:；;，,') for s in re.split(r'[。！？!?；;\n]+', text or '') if s.strip()]
    if issue:
        parts = [s for s in parts if any(k in s for k in ('未','无','没有','不能','失效','失败','空白','缺','不一致','不可','无法','错误'))] or parts
    return re.sub(r'\s+', ' ', parts[0])[:120].rstrip('，,') if parts else ''


def review(rows, rules):
    """Return patches only; don't overwrite operator advice or change conclusions."""
    generated = {}
    total = 0
    for row in rows:
        if row.get('conclusion') != NONCONFORM:
            continue
        total += 1
        if not _missing(row.get('advice')):
            continue
        rule = rules.get(row.get('no'))
        if not rule:
            raise ValueError('无法匹配检测项要求：' + str(row.get('no')))
        requirement = _excerpt(rule.requirement) or rule.title
        observation = _excerpt(row.get('process'), issue=True)
        # Do not turn negative requirements into positive instructions, nor
        # imply any verification has already taken place.
        first = '请按本项要求落实以下内容：%s。' % requirement
        if observation and not _missing(observation):
            second = '整改后请针对记录中的「%s」重新核对，并留存可验证的前后对照证据。' % observation
        else:
            second = '请先补录实际发现的差异，再按上述要求复核并留存证据。'
        generated[rule.no] = first + second
    return generated, total
