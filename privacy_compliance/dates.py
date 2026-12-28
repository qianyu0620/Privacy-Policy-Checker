"""从政策原文提取与本版本直接关联的日期，分别报告两个字段的证据。"""
import re
from datetime import date

from .model import CONFORM, NONCONFORM, PENDING, Finding

TITLE = '未声明隐私政策时效'
NAMES = ('发布或更新日期', '生效日期')
_ACTION = (r'(?:发布[/／、或]更新|修订发布|修改|更新|发布|修订)', r'(?:生效|施行|实施)')
_DATE = r'\d{4}(?:年\d{1,2}月\d{1,2}日?|[-./]\d{1,2}[-./]\d{1,2})(?!\d)'
_SUBJECT = r'(?:(?:本|该)?(?:隐私政策|隐私协议|隐私声明|隐私保护政策|政策|版本)|本版)'
_PREFIX = rf'(?:并|且|同时|以及)?(?:{_SUBJECT}){{0,2}}(?:的)?(?:最近一次|最近|最后一次|最后|最新|首次|正式|已)?'
_PATTERNS = []
for _action in _ACTION:
    _PATTERNS.append(re.compile(
        rf'{_PREFIX}(?:{_action})(?:的)?(?:日期|时间|日)?(?:为|是|于)?[:：]?(?P<after>{_DATE})'
        rf'|{_PREFIX}(?:将)?(?:自|于|从)?(?P<before>{_DATE})(?:起)?(?:正式)?{_action}(?!日期|时间)'))
_BOTH_PATTERN = re.compile(
    rf'{_PREFIX}(?:将)?(?:自|于|从)?(?P<both>{_DATE})(?:起)?(?:正式)?'
    rf'(?:发布|更新|修订|修改)(?:之日|当日|当天)?(?:起)?(?:并|即|且|立即|正式)*(?:生效|施行|实施)')
_REL_EFFECTIVE_RE = re.compile(
    r'(?:^|[。；;，,\n])\s*(?:并|且)?(?:(?:本|该)?(?:隐私政策|隐私协议|隐私声明|隐私保护政策|政策|版本)|本版)?'
    r'(?:自|于|从)(?:本?(?:隐私)?(?:政策|协议|声明|版本))?(?:发布|更新|修订|公布)(?:之日|当日|当天)(?:起)?'
    r'(?:正式|立即|即)?(?:生效|施行|实施)')
_LABEL = [re.compile(rf'{_PREFIX}{action}(?:日期|时间|日|于|[:：])') for action in _ACTION]
# 保留原文片段。允许标签后换行再写日期，但若上一行已含年份则按独立行切分；
# 同时在「【标签】」前切开（不切开】与日期），并在同行并列日期字段的空格处切分。
_SPLIT = re.compile(r'[。；;，,、|｜]|(?<!^)(?=【)')
_SAME_LINE_DATE_SEP = re.compile(
    r'([0-9０-９]{4}(?:年[0-9０-９]{1,2}月[0-9０-９]{1,2}日?|[-./／－][0-9０-９]{1,2}[-./／－][0-9０-９]{1,2}))[ \t\u3000]+(?=\S)'
)
_WIDE = str.maketrans('０１２３４５６７８９．－／', '0123456789.-/')


def _split_clauses(text):
    out = []
    for chunk in _SPLIT.split(text):
        lines = chunk.split('\n')
        buf = ''
        for ln in lines:
            if not buf:
                buf = ln
                continue
            has_year_before = bool(re.search(r'[0-9０-９]{4}', buf))
            starts_with_year = bool(re.match(r'^[ \t\u3000]*[0-9０-９]{4}', ln))
            if starts_with_year and not has_year_before:
                buf = buf + '\n' + ln
            else:
                out.append(buf)
                buf = ln
        if buf:
            out.append(buf)
    # 拆分同一行中以空白分隔的并列日期字段（如「隐私政策更新日期：2026年12月01日 生效日期：2026年12月08日」）
    final = []
    for seg in out:
        pos = 0
        for m in _SAME_LINE_DATE_SEP.finditer(seg):
            end_date = m.end(1)
            part = seg[pos:end_date]
            if part:
                final.append(part)
            pos = m.end()
        tail = seg[pos:]
        if tail:
            final.append(tail)
    return final


def is_date_rule(rule):
    return rule.title == TITLE


def _parse_date(value):
    parts = [int(part) for part in re.findall(r'\d+', value or '')]
    if len(parts) != 3:
        return None
    try:
        return date(*parts)
    except ValueError:
        return None


def date_finding(rule, text, standard):
    hits = [[], []]
    uncertain = [[], []]
    unattributed = []
    for raw in _split_clauses(text):
        compact = re.sub(r'[\s\u200b\ufeff【】\[\]]+', '', raw.translate(_WIDE)).strip('：:')
        if not compact:
            continue
        m_both = _BOTH_PATTERN.fullmatch(compact)
        if m_both:
            day = _parse_date(m_both.group('both'))
            if day:
                ev = raw.strip()[:180]
                hits[0].append((day, ev))
                hits[1].append((day, ev))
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

    # 如「本政策自发布之日起生效，发布日期：2026-12-01」
    if (not hits[1] and not uncertain[1]
            and bool(hits[0]) and len({d for d, _ in hits[0]}) == 1):
        m_rel = _REL_EFFECTIVE_RE.search(text)
        if m_rel:
            rel_ev = m_rel.group(0).lstrip('。；;，,\n ').strip()[:180]
            if rel_ev:
                hits[1].append((hits[0][0][0], rel_ev))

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
