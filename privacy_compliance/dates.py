"""从政策原文提取与本版本直接关联的日期，分别报告两个字段的证据。"""
import re
from datetime import date

from .model import CONFORM, NONCONFORM, PENDING, Finding

TITLE = '未声明隐私政策时效'
NAMES = ('发布或更新日期', '生效日期')
_ACTION = (r'(?:发布[/／、或]更新|更新|发布|修订|修订发布|修改)', r'(?:生效|施行|实施)')
_DATE = r'\d{4}(?:年\d{1,2}月\d{1,2}日?|[-./]\d{1,2}[-./]\d{1,2})(?!\d)'
_SUBJECT = r'(?:(?:本|该)?(?:隐私政策|隐私协议|隐私声明|隐私保护政策|政策|版本)|本版)'
_PREFIX = rf'(?:{_SUBJECT}){{0,2}}(?:的)?(?:最近一次|最近|最后一次|最后|最新|首次|正式|已)?'
_PATTERNS = []
for _action in _ACTION:
    _PATTERNS.append(re.compile(
        rf'{_PREFIX}(?:{_action})(?:的)?(?:日期|时间|日)?(?:为|是|于)?[:：]?(?P<after>{_DATE})'
        rf'|{_PREFIX}(?:将)?(?:自|于|从)?(?P<before>{_DATE})(?:起)?(?:正式)?{_action}'))
_LABEL = [re.compile(rf'{_PREFIX}{action}(?:日期|时间|日|于|[:：])') for action in _ACTION]
# 保留原文片段。允许标签后换行再写日期，但不跨段把其他句子的日期借过来。
_SPLIT = re.compile(r'[。；;，,、【】|｜]|\n(?![ \t\u3000]*[0-9０-９]{4})')
_WIDE = str.maketrans('０１２３４５６７８９．－／', '0123456789.-/')


def is_date_rule(rule):
    return rule.title == TITLE


def _parse_date(value):
    try:
        return date(*(int(part) for part in re.findall(r'\d+', value)))
    except ValueError:
        return None


def date_finding(rule, text, standard):
    hits = [[], []]
    uncertain = [[], []]
    unattributed = []
    for raw in _SPLIT.split(text):
        compact = re.sub(r'[\s\u200b\ufeff]+', '', raw.translate(_WIDE)).strip('：:')
        if not compact:
            continue
        # 只认独立日期栏或以政策为主语的陈述。订单、SDK、法规等的日期不属于本政策。
        for i, pattern in enumerate(_PATTERNS):
            for m in pattern.finditer(compact):
                if m.start():
                    # 同一行可以并列两个日期栏（中间只有空白）。
                    if not any(p.fullmatch(compact[:m.start()]) for p in _PATTERNS):
                        continue
                # 网页抓取常携带 CMS 的「发布时间」，没有政策主语时不能归给政策。
                if m.group().startswith('发布时间'):
                    uncertain[i].append(raw.strip()[:180])
                    continue
                day = _parse_date(m.group('after') or m.group('before'))
                if day and not re.match(r'(?:前|后|之前|之后|以前|以后|届满)', compact[m.end():]):
                    hits[i].append((day, raw.strip()[:180]))
                else:
                    uncertain[i].append(raw.strip()[:180])
            if _LABEL[i].match(compact) and not pattern.match(compact):
                uncertain[i].append(raw.strip()[:180])
        if (re.fullmatch(r'(?:日期[:：]?)?' + _DATE, compact)
                or re.fullmatch(r'(?:日期[:：]?)?' + _DATE, re.sub(r'\s+', '', raw.split('\n')[-1].translate(_WIDE)))
                and not any(p.match(compact) for p in _PATTERNS)):
            unattributed.append(raw.strip()[:180])

    clear = [bool(values) and len({d for d, _ in values}) == 1 for values in hits]
    ambiguous = [bool(uncertain[i] or (hits[i] and not clear[i])) for i in range(2)]
    description = []
    evidence = []
    for i, name in enumerate(NAMES):
        evidence.extend(ev for _, ev in hits[i][:2])
        evidence.extend(uncertain[i][:1])
        if clear[i]:
            description.append(f'已载明{name}（{hits[i][0][0].isoformat()}）')
        elif ambiguous[i]:
            description.append(f'{name}的标注不明确，需复核原文')
        else:
            description.append(f'未检出明确的{name}')
    if unattributed and not all(clear):
        evidence.extend(unattributed[:1])
        description.append('另见未标明用途的日期，需核对归属')
    if any(ambiguous) or (unattributed and not all(clear)):
        conclusion = PENDING
    elif all(clear) or (standard == 'lenient' and any(clear)):
        conclusion = CONFORM
    else:
        conclusion = NONCONFORM
    advice = ('无' if conclusion == CONFORM else '请核对原文中的日期及其归属。' if conclusion == PENDING
              else '建议在隐私政策中明确标注' + '、'.join(n for n, ok in zip(NAMES, clear) if not ok) + '。')
    return Finding(no=rule.no, conclusion=conclusion, process='；'.join(description) + '。',
                   advice=advice, evidence=list(dict.fromkeys(evidence)), auto=True, note='policy-dates')
