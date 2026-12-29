# -*- coding: utf-8 -*-
"""AI 语义研判：用 DeepSeek 的 OpenAI 兼容接口逐项判断隐私政策是否满足检测要求。

为什么需要它
------------
关键词规则引擎（privacy_compliance/engine.py）只能回答「政策里有没有出现这个词」，
判得出「未提及定向推送」，判不出「提了但说得不完整」「提了但自相矛盾」。
真实报告里最费时间的正是后者——需要读懂整段话再下结论。
所以这里把每条检测要求连同**政策里最相关的原文片段**一起送给大模型，
让它按合规审查的思路给出 符合 / 不符合 / 待核实 三态结论和一句可入报告的理由。

三条硬约束（对应报告里实际会遇到的情况）
----------------------------------------
1. **能判的只有文本**。功能行为（是否频繁弹窗、是否后台采集）和网络行为
   （SDK 实际传了什么）模型看不到，必须让用户实测/抓包。这类项强制返回
   「待核实」并写清「要测什么、要抓什么」，绝不臆造「符合」。
2. **报告要能直接引用**。返回的 reason 组织成陈述句，拼上固定前缀即成为
   「测试过程」单元格的正文，不需要人工再改一遍语序。
3. **AI 挂掉不能毁掉整次分析**。任何网络/鉴权/解析失败都降级为规则引擎的
   初判结果，并在 note 里标记 ai-fallback，用户能一眼看出哪些没走 AI。

只用标准库 urllib，不引入 requests / openai SDK——这个工具要能在 DSH 自带的
Python 运行时里原地跑起来，不让用户装依赖。
"""
import email.utils
import hashlib
import http.client
import json
import math
import random
import re
import socket
import ssl
import sys
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone
import urllib.error
import urllib.request
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait as futures_wait
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from .dates import date_finding, is_date_rule
from .model import (Check, Finding, Rule, CONFORM, NONCONFORM, PENDING,
                    PRIO_ISSUE, PRIO_SUGGEST)
from .providers import (
    is_keyless_base_url,
    normalize_base_url,
    provider_for_base_url,
    sanitize_api_key,
    validate_http_base_url,
)

DEFAULT_BASE_URL = "https://api.deepseek.com"
DEFAULT_MODEL = "deepseek-chat"


def resolve_model(base_url: str = "", model: str = "") -> str:
    """模型名留空时，按接口地址取该服务商的快速档默认模型。

    不把任何模型名硬绑给某个功能：填了什么就用什么；没填才退回服务商预设的
    `default`（providers.py）。

    认不出服务商时返回空串，**不再猜 deepseek-chat**——把 DeepSeek 的模型名
    发给一个陌生网关，只会得到一句「model not found」，用户无从判断是模型名
    错了还是 Key 不对。宁可让调用方明确报「请手填模型名」。
    """
    name = (model or "").strip()
    if name:
        return name
    try:
        from .providers import default_model_for
        return default_model_for(normalize_base_url(base_url)) or ""
    except Exception:
        return ""

# 每批送几条检测项。8 条 ≈ 输入 3~5 千 token，输出 1 千以内：
# 再大容易出现模型把相邻项的理由串味，再小则调用次数和费用都不划算。
# 批次大小与并发数直接决定端到端耗时：97 项里有 76 项要送 AI，
# 8/4 会拆成 10 批、跑 3 轮；16/8 只要 5 批、1 轮。实测单批提示 ≈9K token、
# 输出 ≈1.5K~3K token，输出预算给 8192（_judge_batch），留足截断余量。
BATCH_SIZE = 16

# 只做文本判断时给模型的措辞。功能类/抓包类的判据在这里显式划清边界。
SYSTEM_PROMPT = """你是一名个人信息保护合规检测工程师，正在对一份隐私政策做文本合规审查。

你会收到若干条「检测项」，每条包含：编号、标题、检测要求、检测标准规范、整改优先级，
以及我从这份隐私政策里检索到的**相关政策原文片段**。

请对每一条独立判断，结论只能是以下三者之一：

1. 「符合」——政策原文**明确、完整**地载明了该检测要求的内容。原文必须能直接支撑结论，
   不能靠推测、不能靠"行业惯例通常如此"。若只是沾边、只提了半句、或说的和要求的不是
   一回事，就不能判符合。

2. 「不符合」——政策原文**缺失**该要求的内容，或所载明的内容与该要求**相矛盾/不完整**。
   例如要求"应说明关闭个性化推送的方式"，原文只写了"我们会向您推荐可能感兴趣的内容"
   而没有任何关闭途径，则判不符合。

3. 「待核实」——该检测项的成立**取决于实际功能行为或网络行为**，仅凭文本无法判定。
   例如"是否频繁弹窗索要授权""拒绝后是否仍后台采集""SDK 实际向哪些地址传输了什么"
   "消息推送一天发几条""客诉电话能否接通"。这类一律判待核实，并在理由里写清
   **具体要测什么功能、抓什么包**，不要因为文本里写了就当符合。

判断纪律：
- 宁严勿宽。证据不足就是不符合或待核实，不要为了凑"符合"而牵强解读。
- 证据必须落在政策原文上。回复里的 evidence 要摘录原文，不要自己重写。
- reason 写成一句通顺的**陈述句**，说清"政策里写了什么/没写什么"，20~120 字。
  不要出现"我认为""根据以上分析""综上所述"这类废话。
- advice 只对「不符合」和「待核实」填写，是要写进整改建议栏的可执行动作，
  例如"应在隐私政策第四部分补充说明关闭个性化推送的具体路径"；「符合」填"无"。
- confidence 是 0~1 的小数，表示你对该结论的把握。证据弱就给低分。"""

# 宽松档的判定纪律。宽松档不是"放宽到什么都算符合"——只有两种情形才算「不符合」：
# 这件事政策里**完全没提**，或者提了但**前后自相矛盾**。「提了但不够细/不够精确」放行。
# 之所以必须另写一段而不是改几个字：模型被要求"宁严勿宽"时会本能地挑刺，
# 宽松档下必须显式告诉它"挑刺不算问题"，否则两档的 AI 结果几乎没有差别。
LENIENT_PROMPT = """你是一名个人信息保护合规检测工程师，正在用**宽松口径**对一份隐私政策做文本合规审查。

本次口径与严格口径的唯一区别：只把下面两种情形判为「不符合」——
1. 该检测要求指向的事情，政策通篇**完全没提**（一个字都没有）；
2. 政策提了，但所载内容与该要求**相互矛盾**，或前后不一致（例如一边声明"不与第三方共享"，
   一边在 SDK 清单里写明"SDK 方使用"）。

除此之外，「提了但不够详细」「有说明但未逐项列明」「未单列专门章节」一律判「符合」，
不要因为表述不够精确而挑刺——这是宽松口径存在的意义。
其余规则（三态定义、待核实边界、evidence 必须摘原文、reason 20~120 字陈述句、
advice 只对不符合/待核实填写、confidence 给分）与严格口径完全相同。"""


class AiError(Exception):
    """AI 调用失败（网络 / 鉴权 / 返回不可解析）。调用方负责降级。"""


class AiCancelledError(AiError):
    """用户主动取消 AI 研判或外链核验。"""


_REASONING_MODEL_RE = re.compile(
    r"(?:reasoner|(?<![a-z0-9])r1(?![a-z0-9])|(?<![a-z0-9])qwq(?![a-z0-9])"
    r"|(?<![a-z0-9])o[134](?:-[a-z0-9]+)*(?![a-z0-9])|thinking)",
    re.I,
)
_THINK_BLOCK_RE = re.compile(r"<think(?:ing)?\b[^>]*>.*?</think(?:ing)?>", re.I | re.S)
_THINK_OPEN_RE = re.compile(r"<think(?:ing)?\b[^>]*>", re.I)
_THINK_CLOSE_RE = re.compile(r"</think(?:ing)?>", re.I)


def is_reasoning_model(model: str) -> bool:
    """识别常见推理模型（deepseek-reasoner / R1 / QwQ / o1 / o3 / o4 / thinking）。"""
    return bool(_REASONING_MODEL_RE.search((model or "").strip()))


def _strip_think_blocks(text: str) -> Tuple[str, bool]:
    """剥离模型正文中的 <think>/<thinking> 思考块（含 vLLM 孤立 </think> 与未闭合 <think>），
    同时对合法顶层 JSON 做快路径保护，避免误伤证据字符串里的字面量标签。"""
    raw = (text or "").strip()
    if not raw:
        return "", False
    if raw.startswith("{") and raw.endswith("}"):
        try:
            if isinstance(json.loads(raw), dict):
                return raw, False
        except Exception:
            pass
    had_think = False
    cleaned, n_sub = _THINK_BLOCK_RE.subn("", text)
    if n_sub:
        had_think = True
    if not cleaned.lstrip().startswith("{"):
        closes = list(_THINK_CLOSE_RE.finditer(cleaned))
        if closes:
            cleaned = cleaned[closes[-1].end():]
            had_think = True
    if not cleaned.lstrip().startswith("{"):
        m = _THINK_OPEN_RE.search(cleaned)
        if m:
            first_brace = cleaned.find("{")
            if first_brace < 0 or m.start() < first_brace:
                cleaned = cleaned[:m.start()]
                had_think = True
    return cleaned.strip(), had_think


# ---------------------------------------------------------------------------
# 客户端
# ---------------------------------------------------------------------------

class DeepSeekClient:
    """极简 OpenAI 兼容客户端。只实现这一个用例需要的部分。"""

    def __init__(self, api_key: str, base_url: str = DEFAULT_BASE_URL,
                 model: str = "", timeout: int = 120,
                 max_retries: int = 3,
                 cancel_event: Optional[threading.Event] = None):
        raw_url = normalize_base_url(base_url) or DEFAULT_BASE_URL
        try:
            self.base_url = validate_http_base_url(raw_url)
        except ValueError as exc:
            raise AiError(str(exc)) from exc
        try:
            self.api_key = sanitize_api_key(api_key)
        except ValueError as exc:
            raise AiError(str(exc)) from exc
        if not self.api_key and not is_keyless_base_url(self.base_url):
            raise AiError("未提供 API Key")
        self.model = resolve_model(self.base_url, model)
        if not self.model:
            raise AiError("该接口地址没有预置默认模型，请在「AI 语义研判」里手填模型名"
                          "（或先点「拉取列表」选一个）")
        self.timeout = timeout
        self.max_retries = max(0, int(max_retries))
        self.cancel_event = cancel_event
        self._local = threading.local()
        self._usage_lock = threading.Lock()
        self._cooldown_until = 0.0
        self.total_usage = {
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "requests": 0,
            "retries": 0,
        }
        self.last_usage = {}
        self.last_finish = ""
        self.last_reasoning = False

    def _tl(self) -> threading.local:
        tl = getattr(self, "_local", None)
        if tl is None:
            tl = threading.local()
            self._local = tl
        return tl

    @property
    def last_finish(self) -> str:
        return getattr(self._tl(), "last_finish", "")

    @last_finish.setter
    def last_finish(self, val: str) -> None:
        self._tl().last_finish = val

    @property
    def last_reasoning(self) -> bool:
        return bool(getattr(self._tl(), "last_reasoning", False))

    @last_reasoning.setter
    def last_reasoning(self, val: bool) -> None:
        self._tl().last_reasoning = bool(val)

    @property
    def last_usage(self) -> Dict:
        u = getattr(self._tl(), "last_usage", None)
        return u if isinstance(u, dict) else {}

    @last_usage.setter
    def last_usage(self, val: Dict) -> None:
        self._tl().last_usage = val if isinstance(val, dict) else {}

    def _check_cancel(self) -> None:
        if self.cancel_event is not None and self.cancel_event.is_set():
            raise AiCancelledError("已取消 AI 研判")

    def _sleep_cancelable(self, seconds: float) -> None:
        delay = max(0.0, float(seconds))
        if self.cancel_event is not None:
            if self.cancel_event.wait(delay):
                raise AiCancelledError("已取消 AI 研判")
        elif delay > 0:
            time.sleep(delay)

    def usage_summary(self) -> Dict:
        with self._usage_lock:
            return dict(self.total_usage)

    # 推理模型（deepseek-reasoner、o1/o3 系、QwQ 等）常用「不支持某参数」直接 400。
    # 这些参数只是锦上添花（response_format 降低加废话的概率、temperature 求稳定），
    # 缺了照样能判，所以被拒就摘掉重试，而不是让用户换模型。
    _DROPPABLE = ("response_format", "temperature")

    # 输出额度翻倍的上限。截断时翻倍重试一次就够——再大既贵，
    # 也说明问题不在额度（多半是模型自己在推理里绕圈），该让批次层拆小。
    MAX_TOKENS_CAP = 16384

    def chat(self, messages: List[Dict], temperature: float = 0.0,
             max_tokens: int = 4096, json_mode: bool = True) -> str:
        """一次对话补全，返回 message.content 文本。

        对推理模型自适应：上游若因某个可选参数报 400，摘掉该参数重试，
        最多降级两轮（response_format → temperature），仍失败才抛出；
        若上游要求使用 max_completion_tokens 代替 max_tokens，自动切换重试。

        输出被截断（finish_reason=length）或正文为空时，把 max_tokens 翻倍
        再试一次；仍不行就把**半截内容原样返回**，由批次层从半截 JSON 里
        捞回已经写完的条目——整批丢掉是实测中最贵的失败方式（用户遇到的是
        8 条里 7 条都写完了，只因最后一条被截断而全部作废）。
        """
        url = self.base_url + "/chat/completions"
        droppable = list(self._DROPPABLE)
        token_key = "max_tokens"
        last_error = None
        budget = max(256, int(max_tokens or 4096))
        ceiling = self.MAX_TOKENS_CAP
        if is_reasoning_model(self.model):
            min_reasoning_budget = 12288 if json_mode else 2048
            budget = min(max(budget, min_reasoning_budget), ceiling)
        retried = False
        best_partial = ""
        _RANGE_MARKERS = (
            "less than", "maximum", "at most", "range", "exceed", "<=", "[1,",
            "too large", "上限", "不能超过", "greater than max",
        )
        while True:
            self._check_cancel()
            self.last_finish = ""
            self.last_reasoning = False
            payload = {
                "model": self.model,
                "messages": messages,
                token_key: budget,
                "stream": False,
            }
            if "temperature" in droppable:
                payload["temperature"] = temperature
            if json_mode and "response_format" in droppable:
                payload["response_format"] = {"type": "json_object"}
            try:
                content = self._post_chat(url, payload)
            except AiCancelledError:
                raise
            except AiError as exc:
                err_s = str(exc)
                err_low = err_s.lower()
                is_range_err = token_key in err_low and any(k in err_low for k in _RANGE_MARKERS)
                if is_range_err:
                    if best_partial:
                        return best_partial
                    if budget > 2048:
                        old_budget = budget
                        m_cap = re.search(
                            r"(?:less than or equal to|at most|<=|不能超过|不超过|max(?:imum)?\s*(?:is|of|:)?)\s*(\d{3,6})",
                            err_low,
                        )
                        budget = max(2048, budget // 2)
                        if m_cap:
                            parsed_cap = max(2048, int(m_cap.group(1)))
                            ceiling = min(ceiling, parsed_cap)
                            budget = min(budget, ceiling)
                        else:
                            ceiling = min(ceiling, budget)
                        if budget < old_budget:
                            last_error = exc
                            continue
                if (token_key == "max_tokens" and "max_tokens" in err_low
                        and ("max_completion_tokens" in err_low
                             or (self._rejected_param(err_s, ["max_tokens"]) == "max_tokens"
                                 and not is_range_err))):
                    token_key = "max_completion_tokens"
                    last_error = exc
                    continue
                hit = self._rejected_param(err_s, droppable)
                if not hit:
                    if best_partial:
                        return best_partial
                    raise
                droppable.remove(hit)
                last_error = exc
                continue
            except Exception:
                if best_partial:
                    return best_partial
                raise

            content = content or ""
            truncated = self.last_finish == "length"
            empty = not content.strip()
            if truncated and content.strip():
                best_partial = content
            if (truncated or empty) and not retried and budget < ceiling:
                retried = True
                budget = min(budget * 2, ceiling)
                continue
            if empty:
                if best_partial:
                    return best_partial
                if self.last_reasoning:
                    raise AiError(
                        "模型返回空内容：这是推理模型，输出额度被思考过程占用，"
                        "正文为空（已把 max_tokens 提到 %d 仍无正文）。"
                        "请在「AI 语义研判」里换用该服务商的非推理/对话档模型"
                        "（各家的快速档一般都是对话模型），不要把额度耗在思考上。"
                        % budget)
                raise AiError("模型返回空内容（已把 max_tokens 提到 %d）" % budget)
            return content
        # 不可达；保持静态分析器满意
        raise last_error or AiError("请求失败")

    def _rejected_param(self, message: str, active: List[str]) -> Optional[str]:
        """从上游报错里认出「哪个可选参数不被支持」。

        只在**明确指向参数**时才摘：报错里出现参数名，且带有
        unsupported / not supported / 不支持 / unrecognized / unexpected 之类的字样。
        其他 400（比如上下文超长、模型名写错）必须原样抛出，
        否则会一路摘参数把错误掩埋成「模型没回 JSON」。
        """
        low = message.lower()
        if not any(k in low for k in ("unsupported", "not support", "does not support",
                                      "不支持", "unrecognized", "unexpected",
                                      "invalid parameter", "unrecognized request argument")):
            return None
        for name in active:
            if name in low:
                return name
        return None

    _RETRYABLE_STATUS = frozenset({408, 409, 425, 429, 500, 502, 503, 504, 520, 522, 524})

    @staticmethod
    def _parse_retry_after(headers, attempt: int) -> float:
        raw_ra = None
        if headers is not None:
            try:
                raw_ra = headers.get("Retry-After")
            except Exception:
                raw_ra = None
        if raw_ra is not None:
            s_ra = str(raw_ra).strip()
            try:
                val = float(s_ra)
                if math.isfinite(val):
                    return max(0.1, min(15.0, val))
            except Exception:
                try:
                    dt = email.utils.parsedate_to_datetime(s_ra)
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    delta = (dt - datetime.now(timezone.utc)).total_seconds()
                    if math.isfinite(delta):
                        return max(0.1, min(15.0, delta))
                except Exception:
                    pass
        return min(12.0, 0.8 * (2 ** attempt) + random.uniform(0.05, 0.35))

    @staticmethod
    def _is_retryable_network_error(exc: Exception) -> bool:
        if isinstance(exc, (TimeoutError, socket.timeout, http.client.IncompleteRead,
                            http.client.RemoteDisconnected, ConnectionResetError,
                            ConnectionAbortedError, BrokenPipeError)):
            return True
        if isinstance(exc, ssl.SSLError):
            msg = str(exc).lower()
            return isinstance(exc, ssl.SSLEOFError) or ("timed out" in msg) or ("eof" in msg)
        if isinstance(exc, urllib.error.URLError):
            reason = exc.reason
            if isinstance(reason, (ConnectionAbortedError, BrokenPipeError)):
                return True
            if isinstance(reason, ssl.SSLError):
                msg = str(reason).lower()
                return isinstance(reason, ssl.SSLEOFError) or ("timed out" in msg) or ("eof" in msg)
            if isinstance(reason, (ConnectionRefusedError, socket.gaierror)):
                return False
            rs = str(reason or "")
            if any(k in rs for k in ("Connection refused", "nodename nor servname", "Name or service not known")):
                return False
            return True
        return False

    def _post_chat(self, url: str, payload: Dict) -> str:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self.api_key:
            headers["Authorization"] = "Bearer " + self.api_key
        raw = ""
        for attempt in range(self.max_retries + 1):
            self._check_cancel()
            with self._usage_lock:
                wait = self._cooldown_until - time.monotonic()
            if wait > 0:
                self._sleep_cancelable(wait)
            req = urllib.request.Request(url, data=body, method="POST", headers=headers)
            with self._usage_lock:
                self.total_usage["requests"] += 1
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    raw = resp.read().decode("utf-8", "replace")
                break
            except urllib.error.HTTPError as exc:
                detail = ""
                try:
                    detail = exc.read().decode("utf-8", "replace")
                except Exception:
                    pass
                code = exc.code
                hdrs = exc.headers
                try:
                    exc.close()
                except Exception:
                    pass
                if code in self._RETRYABLE_STATUS and attempt < self.max_retries:
                    delay = self._parse_retry_after(hdrs, attempt)
                    with self._usage_lock:
                        self.total_usage["retries"] += 1
                        if code == 429:
                            self._cooldown_until = max(
                                self._cooldown_until, time.monotonic() + min(delay, 5.0)
                            )
                    self._sleep_cancelable(delay)
                    continue
                raise AiError("HTTP %s：%s" % (code, (detail or str(exc))[:500]))
            except Exception as exc:
                if isinstance(exc, AiCancelledError):
                    raise
                if self._is_retryable_network_error(exc) and attempt < self.max_retries:
                    delay = min(8.0, 0.6 * (2 ** attempt) + random.uniform(0.05, 0.25))
                    with self._usage_lock:
                        self.total_usage["retries"] += 1
                    self._sleep_cancelable(delay)
                    continue
                if isinstance(exc, urllib.error.URLError):
                    raise AiError("网络错误：%s" % (str(exc.reason)[:300],))
                raise AiError("请求失败：%s" % (str(exc)[:300],))

        try:
            data = json.loads(raw)
        except Exception:
            raise AiError("响应不是合法 JSON：%s" % raw[:500])

        if isinstance(data, dict) and data.get("error"):
            raise AiError("上游返回错误：%s" % str(data["error"])[:500])
        try:
            choice = data["choices"][0]
            message = choice.get("message") or {}
        except Exception:
            raise AiError("响应缺少 choices[0].message：%s" % raw[:500])

        # 收尾原因与推理内容要留给批次层判断：finish_reason=length 表示正文被
        # max_tokens 截断（多半是半截 JSON），reasoning_content 有值而 content
        # 为空则是推理模型把额度花在思考上——两者的正确补救完全不同。
        self.last_finish = str(choice.get("finish_reason") or "")
        raw_content = message.get("content")
        had_think_list = False
        if isinstance(raw_content, list):
            txt_parts = []
            for blk in raw_content:
                if isinstance(blk, str):
                    txt_parts.append(blk)
                elif isinstance(blk, dict):
                    btype = str(blk.get("type") or "").lower()
                    if btype in ("thinking", "reasoning"):
                        had_think_list = True
                        continue
                    t = blk.get("text")
                    if isinstance(t, str):
                        txt_parts.append(t)
            raw_content = "".join(txt_parts)
        elif raw_content is None:
            raw_content = ""
        elif not isinstance(raw_content, str):
            raw_content = str(raw_content)
        cleaned_content, had_think = _strip_think_blocks(raw_content)
        self.last_reasoning = bool(message.get("reasoning_content")
                                   or message.get("reasoning")
                                   or had_think
                                   or had_think_list)

        usage = data.get("usage") or {}
        self.last_usage = usage
        if isinstance(usage, dict):
            with self._usage_lock:
                self.total_usage["prompt_tokens"] += int(usage.get("prompt_tokens") or 0)
                self.total_usage["completion_tokens"] += int(usage.get("completion_tokens") or 0)
                tt = int(usage.get("total_tokens") or 0)
                if not tt:
                    tt = int(usage.get("prompt_tokens") or 0) + int(usage.get("completion_tokens") or 0)
                self.total_usage["total_tokens"] += tt
        return cleaned_content


# ---------------------------------------------------------------------------
# 检索政策原文
# ---------------------------------------------------------------------------

def _topic_terms(rule: Rule) -> List[str]:
    """该项要拿去政策里检索的词。规则库的 topic 优先，标题里的实词兜底。"""
    terms: List[str] = []
    for t in getattr(rule, "topic", []) or []:
        if t and t not in terms:
            terms.append(t)
    # 从标题里抠一些两字以上的实词补充（标题如"未提供退出或关闭个性化推送/定向营销的选项"）
    for part in re.split(r"[、，,。的及与和/／\s（）()]+", rule.title or ""):
        part = part.strip()
        if len(part) >= 3 and part not in terms and len(terms) < 14:
            terms.append(part)
    return terms[:14]


def _policy_context(policy, rule: Rule, max_snips: int = 5) -> str:
    """取该项最相关的完整自然段/完整句子原文片段，避免中途断句。

    命中太少时退化为「章节标题 + 句边界截断的全文开头」，保证模型至少看到政策框架。
    """
    terms = _topic_terms(rule)
    snips: List[str] = []
    seen = set()
    for t in terms:
        for s in policy.evidence([t], max_items=2, max_chars=900, prefer_section=True):
            block = s.strip()
            if len(block) > 900:
                # 单段超长时按完整句切分，只取命中关键词的完整句子
                sents = [x.strip() for x in re.split(r"(?<=[。；！？\n])", block) if x.strip()]
                picked = [x for x in sents if t in x]
                acc = ""
                for x in (picked or sents):
                    if acc and len(acc) + len(x) > 600:
                        break
                    acc += x
                block = acc.strip() or _clip_sentence(block, 600)
            key = block[:60]
            if block and key not in seen:
                seen.add(key)
                snips.append(block)
            if len(snips) >= max_snips:
                break
        if len(snips) >= max_snips:
            break

    heads = [h for h in policy.headings if any(t[:2] in h for t in terms)][:5]
    if not heads:
        heads = policy.headings[:5]

    lines = []
    if heads:
        lines.append("政策章节结构：" + "；".join(heads))
    if snips:
        for i, s in enumerate(snips, 1):
            lines.append("原文%d：%s" % (i, s))
    else:
        # 一条都没命中：给模型看政策开头，让它自己判断"是不是压根没写"
        lines.append("（未检索到与本题直接相关的段落，以下为政策开头供参考）")
        lines.append(_clip_sentence(policy.full_text, 2500))
    return "\n".join(lines)


def _item_block(rule: Rule, ctx: str) -> str:
    return (
        "【%s】\n"
        "标题：%s\n"
        "检测要求：%s\n"
        "检测标准规范：%s\n"
        "整改优先级：%s\n"
        "%s\n"
    ) % (
        rule.no, rule.title, (rule.requirement or "")[:400],
        (rule.standard or "")[:400], rule.priority, ctx,
    )


# ---------------------------------------------------------------------------
# 提示词
# ---------------------------------------------------------------------------

def _rule_needs_links(rule: Rule) -> bool:
    """判断单条检测项是否与 SDK/第三方/外链/访问/传输加密相关。"""
    try:
        from . import sdk as sdk_mod
        from .links import _is_policy_access_rule
    except Exception:
        sdk_mod = None
        _is_policy_access_rule = None
    if _is_policy_access_rule is not None and _is_policy_access_rule(rule):
        return True
    if sdk_mod is not None and sdk_mod.is_sdk_rule(rule):
        return True
    blob = (getattr(rule, "title", "") or "") + " " + (getattr(rule, "requirement", "") or "")
    return any(k in blob for k in ("链接", "HTTPS", "明文", "加密传输", "无法访问"))


def _batch_needs_links(batch: List[Rule]) -> bool:
    """仅对与 SDK/第三方/外链/访问/传输加密相关的批次注入链接核验简报。"""
    return any(_rule_needs_links(r) for r in batch)


def _user_prompt(policy, batch: List[Rule], sdk_brief: str = "",
                 package_brief: str = "", links_brief: str = "") -> str:
    head = (
        "本次审查的隐私政策：《%s》。请对下面 %d 条检测项逐一给出结论。\n\n"
        % ((policy.name if policy is not None else "") or "隐私政策", len(batch))
    )
    if sdk_brief:
        head += (
            sdk_brief + "\n"
            "以上清单由检测对象的运营方提供，视为已接入的第三方 SDK 事实。"
            "涉及第三方共享、SDK、委托处理的检测项，请核对隐私政策是否逐项披露了"
            "这些 SDK 及其收集的个人信息、目的；政策未提及清单中的 SDK 时，"
            "在 reason 里指名是哪些 SDK。\n\n"
        )
    if package_brief:
        head += (
            "【安装包静态事实（工具从安装包里提取，未经运行验证）】\n"
            + package_brief + "\n"
            "这些事实只能证明「包里具备该能力」，证明不了「运行时真这么干」。"
            "请把它当作与政策原文交叉核对的线索：政策声称不收集/不共享某类信息，"
            "而包内存在对应权限、敏感接口或 SDK 时，在 reason 里点名并把结论判为"
            "「待核实」，写清要抓什么包验证；不得仅凭包内事实直接判「不符合」。\n\n"
        )
    if links_brief and _batch_needs_links(batch):
        head += (
            links_brief + "\n"
            "【链接核验使用纪律】\n"
            "1. HTTP 404/域名无法解析/连接失败等明确失效链接，可作为政策内链接不可访问或告知不完整的证据；\n"
            "2. HTTP 401/403/429 访问受限及「需JS渲染」的页面，不得视为死链，若影响判定请判「待核实」并提示人工用浏览器复核；\n"
            "3. 若可正常访问的独立第三方 SDK 清单页完整披露了 SDK 名称/用途/收集信息，可视作已披露依据；若对端 SDK 政策提及采集了某类高敏信息而主政策对应上下文未见披露，请在 reason 里点名并判「待核实」，提示核对全文及抓包验证。\n\n"
        )
    body = "\n".join(_item_block(r, _policy_context(policy, r)) for r in batch)
    tail = (
        "\n\n请只返回一个 JSON 对象，格式严格如下（不要加解释文字、不要用 markdown 代码块）：\n"
        '{"items":[{"no":"检测项编号","conclusion":"符合|不符合|待核实",'
        '"reason":"一句陈述句理由，20~120字","evidence":"支撑结论的政策原文原句摘录（保持句子完整，勿用省略号截断），没有就留空",'
        '"advice":"不符合/待核实时的整改或实测建议；符合填无","confidence":0.8}]}\n'
        "items 必须覆盖上面的全部 %d 条，编号不能改、不能漏。" % len(batch)
    )
    return head + body + tail


# ---------------------------------------------------------------------------
# 解析模型输出
# ---------------------------------------------------------------------------

_FENCE = re.compile(r"```(?:json)?\s*(.*?)```", re.S)


def _extract_json(text: str) -> Dict:
    """从模型输出里抠出 JSON。

    json_mode 已经要求纯 JSON，但仍会遇到 <think> 思考块、```json 围栏或前后带一句客套话，
    所以先剥思考块，再剥围栏，最后取第一个 { 到最后一个 }。
    """
    text, _ = _strip_think_blocks((text or "").strip())
    if not text:
        raise AiError("模型返回空内容")
    try:
        return json.loads(text)
    except Exception:
        pass
    m = _FENCE.search(text)
    if m:
        try:
            return json.loads(m.group(1).strip())
        except Exception:
            pass
    lo, hi = text.find("{"), text.rfind("}")
    if lo >= 0 and hi > lo:
        try:
            return json.loads(text[lo:hi + 1])
        except Exception:
            pass
    raise AiError("无法从模型输出解析 JSON：%s" % text[:400])


_VALID = {CONFORM, NONCONFORM, PENDING}

_RE_CONCL_PENDING = re.compile(
    r"(?<![a-z])(?:pending|pend|unknown|uncertain|unsure|undetermined"
    r"|verify|needs?[-\s_]?verif\w*|cannot|can't|not\s+sure)(?![a-z])"
)
_RE_CONCL_NO_ISSUE = re.compile(
    r"(?<![a-z])no\s+(?:issue|issues|violation|violations|problem|problems)(?![a-z])"
)
_RE_CONCL_NONCONFORM = re.compile(
    r"(?<![a-z])(?:non[-\s_]?compliant|non[-\s_]?conform\w*|incompliant"
    r"|fail(?:ed|ure)?|no|false|violation)(?![a-z])"
)
_RE_CONCL_CONFORM = re.compile(
    r"(?<![a-z])(?:compliant|conform\w*|pass(?:ed)?|yes|true|ok)(?![a-z])"
)


def _normalize_conclusion(v) -> str:
    s = str(v or "").strip()
    if s in _VALID:
        return s
    low = s.lower()
    # 1) 不确定/待核实优先级最高，避免 "待核实（需实测是否符合）" 或 "unknown" 被误判
    if (any(k in s for k in ("待核实", "需实测", "待确认", "待人工",
                             "无法确定", "无法核实", "无法判定", "无法判断", "不确定"))
            or _RE_CONCL_PENDING.search(low)):
        return PENDING
    # 2) 英文双重否定如 "no violation" / "no issues" 属符合
    if _RE_CONCL_NO_ISSUE.search(low):
        return CONFORM
    # 3) 不符合（英文使用词边界，避免误匹配 unknown / cannot / not）
    if (any(k in s for k in ("不符合", "不合规", "未满足", "违规", "不通过"))
            or _RE_CONCL_NONCONFORM.search(low)):
        return NONCONFORM
    # 4) 符合
    if (any(k in s for k in ("符合", "合规", "满足", "通过"))
            or _RE_CONCL_CONFORM.search(low)):
        return CONFORM
    return PENDING


def _process_text(conclusion: str, reason: str) -> str:
    """把模型给的理由组织成报告「测试过程」里的一句话。

    真实报告的句式是"经核查，隐私政策……"。模型偶尔已经自带这个开头，
    这里避免叠成"经核查，隐私政策经核查，……"。
    """
    reason = re.sub(r"\s+", " ", (reason or "").strip())
    reason = reason.rstrip("。") + "。" if reason else ""
    if not reason:
        reason = "未获取到有效说明。"

    if conclusion == CONFORM:
        if reason.startswith("经核查"):
            return reason
        for pfx in ("隐私政策", "政策", "该政策"):
            if reason.startswith(pfx):
                return "经核查，" + reason
        return "经核查，隐私政策" + reason
    if conclusion == NONCONFORM:
        if reason.startswith("经核查"):
            return reason
        for pfx in ("隐私政策", "政策", "该政策"):
            if reason.startswith(pfx):
                return "经核查，" + reason
        return "经核查，隐私政策" + reason
    # 待核实
    if reason.startswith("待人工实测核实"):
        return reason
    return "待人工实测核实：" + reason


def _clip(s: str, n: int) -> str:
    s = (s or "").strip()
    return s if len(s) <= n else s[:n - 1] + "…"


def _clip_sentence(s: str, n: int) -> str:
    """按句末/子句边界安全截断，绝不从句子中间硬切断。"""
    s = (s or "").strip()
    if len(s) <= n:
        return s
    lo = max(n // 2, n - 120)
    win = s[:n]
    for sep_group in (("。", "；", "！", "？", "\n"), ("，", "、", "：", ";", ",")):
        idx = max((win.rfind(ch, lo) for ch in sep_group), default=-1)
        if idx >= lo:
            cut = s[:idx + 1].strip()
            if sep_group[0] == "。":
                return cut
            return cut.rstrip("，、：;,") + "…"
    return s[:n - 1].rstrip() + "…"


def _anchor_evidence(policy, raw_ev: str) -> List[str]:
    """将模型返回的原文摘录回锚定到政策原文中的完整自然段或章节。

    若无法在原文中找到匹配片段，返回空列表，交由调用方回退到规则引擎已核实的
    evidence，绝不把未经原文验证的概括句塞进报告引用栏。
    """
    cleaned = (raw_ev or "").strip().strip("“”\"'‘’ ")
    if not cleaned:
        return []
    ev = policy.evidence([cleaned], max_items=1)
    if ev:
        return ev
    # 1) 按句界 / 省略号 / 换行拆片
    parts = [p.strip("“”\"'‘’ ") for p in re.split(r"(?:…|\.{3,}|\n|[。；！？])", cleaned)]
    parts = sorted({p for p in parts if len(p) >= 8}, key=len, reverse=True)
    for seg in parts:
        ev = policy.evidence([seg], max_items=1) or policy.evidence([seg[:40]], max_items=1)
        if ev:
            return ev
    # 2) 二次拆片：处理模型提前闭合括号或轻微改写子句的情形
    subparts = [p.strip("“”\"'‘’ ") for p in re.split(r"[，,、：:（）()《》]+", cleaned)]
    subparts = sorted({p for p in subparts if len(p) >= 6}, key=len, reverse=True)
    for seg in subparts:
        ev = policy.evidence([seg], max_items=1)
        if ev:
            return ev
    return []


# ---------------------------------------------------------------------------
# 批次研判
# ---------------------------------------------------------------------------

def _salvage_items(text: str) -> List[Dict]:
    """从半截 JSON 里捞出已经写完的 items 条目。

    输出被 max_tokens 截断时整段 JSON 不合法，但前面若干条通常已经完整写完。
    整批报废是实测中最贵的失败方式（用户遇到的是 8 条里 7 条都写完了，
    只因最后一条被截断而全部作废）。这里按括号配对扫描 items 数组，
    把每个闭合的 {...} 单独 json.loads，写了一半的那个自然被丢掉。
    """
    text, _ = _strip_think_blocks(text or "")
    m = re.search(r'"items"\s*:\s*\[', text)
    if not m:
        return []
    start = m.end() - 1
    out: List[Dict] = []
    depth = 0
    arr_depth = 1
    in_str = False
    esc = False
    obj_start = -1
    for i in range(start + 1, len(text)):
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            if depth == 0:
                obj_start = i
            depth += 1
        elif ch == "}":
            if depth > 0:
                depth -= 1
                if depth == 0 and obj_start >= 0:
                    try:
                        obj = json.loads(text[obj_start:i + 1])
                    except Exception:
                        obj = None
                    if isinstance(obj, dict):
                        out.append(obj)
                    obj_start = -1
        elif ch == "[" and depth == 0:
            arr_depth += 1
        elif ch == "]" and depth == 0:
            arr_depth -= 1
            if arr_depth <= 0:
                break
    return out


def _judge_batch(client: DeepSeekClient, policy, batch: List[Rule],
                 standard: str = "strict", sdk_brief: str = "",
                 package_brief: str = "", links_brief: str = ""):
    """研判一批，返回 (已判定的 {no: item}, 漏答的编号列表)。

    不再因为漏答或截断整批抛错：半截 JSON 先抢救已写完的条目，漏的那几项由
    adjudicate 缩小批次再试一次，仍不行才降级回规则引擎初判。
    """
    system = LENIENT_PROMPT if standard == "lenient" else SYSTEM_PROMPT
    msgs = [
        {"role": "system", "content": system},
        {"role": "user", "content": _user_prompt(policy, batch, sdk_brief,
                                                 package_brief, links_brief)},
    ]
    # 输出预算给到 8192：一批 16 项、每项理由/建议/证据加起来轻松超过 4096，
    # 截断后只能靠半截 JSON 抢救，最后几项必然漏答（实测表现为「批次未取得
    # AI 结论」）。客户端在 finish_reason=length 时还会再翻倍重试一次。
    raw = client.chat(msgs, max_tokens=8192)
    items = None
    try:
        data = _extract_json(raw)
        got = data.get("items")
        if isinstance(got, list):
            items = got
    except AiError:
        items = None
    if items is None:
        items = _salvage_items(raw)
        if not items:
            raise AiError("无法从模型输出解析 JSON，且没有可抢救的完整条目：%s"
                          % (raw or "")[:200])

    wanted = {r.no for r in batch}
    out: Dict[str, Dict] = {}
    for it in items:
        if not isinstance(it, dict):
            continue
        no = str(it.get("no") or "").strip()
        if no not in wanted:
            continue
        conclusion = _normalize_conclusion(it.get("conclusion"))
        reason = str(it.get("reason") or "").strip()
        advice = str(it.get("advice") or "").strip()
        evidence = str(it.get("evidence") or "").strip()
        try:
            conf = float(it.get("confidence"))
            if not math.isfinite(conf):
                conf = 0.0
        except Exception:
            conf = 0.0
        out[no] = {
            "conclusion": conclusion,
            "reason": reason,
            "process": _clip_sentence(_process_text(conclusion, reason), 360),
            "advice": "无" if conclusion == CONFORM else (advice or ""),
            "evidence": _clip_sentence(evidence, 1200) if evidence else "",
            "confidence": max(0.0, min(1.0, conf)),
        }
    missing = sorted(wanted - set(out))
    return out, missing


# 进程内缓存：同一次分析里重复跑（比如用户切了平台又切回来）不重复花钱。
#
# 必须**有上限**：本地 Web 版是常驻进程，每份政策 × 97 项 × 两档 × 带不带 SDK
# 清单都是一条缓存。跑几十份政策后无上限 dict 会一直涨，而每条的价值只在
# 同一份政策重跑时才体现——留最近的足够，旧的靠 LRU 淘汰。
_CACHE_MAX = 4000
_CACHE: "OrderedDict[str, Dict]" = OrderedDict()
_CACHE_LOCK = threading.Lock()


def _cache_get(key: str) -> Optional[Dict]:
    with _CACHE_LOCK:
        hit = _CACHE.get(key)
        if hit is not None:
            _CACHE.move_to_end(key)
            return dict(hit)
        return None


def _cache_put(key: str, value: Dict) -> None:
    with _CACHE_LOCK:
        _CACHE[key] = dict(value)
        _CACHE.move_to_end(key)
        while len(_CACHE) > _CACHE_MAX:
            _CACHE.popitem(last=False)


# 上一次 adjudicate 里失败的批次说明。上层用它判断「AI 到底有没有生效」——
# 全部批次失败时必须如实说降级了，不能因为「有结论」就谎报成功。
#
# 必须**按线程隔离**：本地 Web 版是 ThreadingHTTPServer，两个分析请求会同时跑。
# 用模块级 list 时，A 请求 `clear()` 会清掉 B 请求刚记下的失败，B 读到的却是
# A 的结果——表现为「明明全部成功却提示 AI 未生效」，或反过来把失败吞掉。
_TLS = threading.local()


def _failed_store() -> List[str]:
    lst = getattr(_TLS, "failed", None)
    if lst is None:
        lst = []
        _TLS.failed = lst
    return lst


def last_failed_batches() -> List[str]:
    return list(_failed_store())


def last_usage_summary() -> Dict:
    u = getattr(_TLS, "usage", None)
    return dict(u) if isinstance(u, dict) else {}


def _cache_key(policy, rule: Rule, model: str, standard: str = "strict",
               sdk_brief: str = "", package_brief: str = "",
               links_brief: str = "", base_url: str = DEFAULT_BASE_URL) -> str:
    # 档位、规则摘要、服务商地址、SDK/包/外链简报均进键，防跨平台/跨网关串缓存。
    h = hashlib.sha1((policy.full_text or "").encode("utf-8")).hexdigest()[:16]
    topics = ",".join(str(t) for t in (getattr(rule, "topic", []) or []))
    r_sig = hashlib.sha1(
        ("%s\n%s\n%s\n%s\n%s" % (
            rule.title or "", rule.requirement or "", rule.standard or "",
            getattr(rule, "priority", "") or "", topics,
        )).encode("utf-8")
    ).hexdigest()[:8]
    b_sig = hashlib.sha1(
        (normalize_base_url(base_url) or DEFAULT_BASE_URL).lower().encode("utf-8")
    ).hexdigest()[:6]
    s = hashlib.sha1((sdk_brief or "").encode("utf-8")).hexdigest()[:6] if sdk_brief else "0"
    p = hashlib.sha1((package_brief or "").encode("utf-8")).hexdigest()[:6] if package_brief else "0"
    lk = hashlib.sha1((links_brief or "").encode("utf-8")).hexdigest()[:6] if (links_brief and _rule_needs_links(rule)) else "0"
    return "%s|%s|%s|%s|%s|%s|%s|%s|%s" % (h, rule.no, r_sig, b_sig, model, standard, s, p, lk)


# ---------------------------------------------------------------------------
# 对外主函数
# ---------------------------------------------------------------------------

def adjudicate(policy, rules: List[Rule], base_findings: Optional[List[Finding]] = None,
               api_key: Optional[str] = None, *,
               base_url: str = DEFAULT_BASE_URL, model: str = "",
               batch_size: int = BATCH_SIZE, max_workers: int = 8, timeout: int = 120,
               progress: Optional[Callable[[int, int, str], None]] = None,
               only_pending: bool = False, standard: str = "strict",
               sdk_brief: str = "", package_brief: str = "",
               links_brief: str = "",
               cancel_event: Optional[threading.Event] = None) -> List[Finding]:
    """对 97 项做 AI 研判，返回与 rules 顺序一致的 Finding 列表。

    base_findings：规则引擎初判。AI 判成功的项用 AI 结论，失败的项原样沿用初判，
    这样即使 AI 半路挂掉，用户拿到的仍是"规则引擎 + 部分 AI"的可用结果。
    standard：strict / lenient。宽松档换用 LENIENT_PROMPT，并把档位编进缓存键——
    否则同一份政策先跑严格档、再跑宽松档会直接命中严格档的旧缓存，两档结果一样。
    """
    t0 = time.monotonic()
    _TLS.usage = {}
    _failed_store().clear()
    raw_base = normalize_base_url(base_url) or DEFAULT_BASE_URL
    try:
        clean_base = validate_http_base_url(raw_base)
    except ValueError as exc:
        raise AiError(str(exc)) from exc
    try:
        clean_key = sanitize_api_key(api_key or "")
    except ValueError as exc:
        raise AiError(str(exc)) from exc
    if not clean_key and not is_keyless_base_url(clean_base):
        raise AiError("未提供 API Key")
    standard = "lenient" if str(standard or "").strip().lower() in (
        "lenient", "loose", "宽松", "宽") else "strict"

    model = resolve_model(clean_base, model)
    effective_workers = min(max_workers, 4) if is_reasoning_model(model) else max_workers
    client = DeepSeekClient(clean_key, base_url=clean_base, model=model,
                            timeout=timeout, cancel_event=cancel_event)
    rules = list(rules)
    base = list(base_findings or [])
    base_by_no = {f.no: f for f in base}

    # 找出这次真的要送 AI 的项
    todo: List[Rule] = []
    for r in rules:
        if getattr(r, "mode", "") == "manual":
            continue
        if is_date_rule(r):
            continue
        if only_pending and r.no in base_by_no:
            if base_by_no[r.no].conclusion != PENDING:
                continue
        todo.append(r)
    todo_nos = {r.no for r in todo}

    # 缓存命中先摘出去
    judged: Dict[str, Dict] = {}
    cached_nos = set()
    pending: List[Rule] = []
    for r in todo:
        k = _cache_key(policy, r, model, standard, sdk_brief, package_brief, links_brief, base_url=clean_base)
        hit = _cache_get(k)
        if hit is not None:
            judged[r.no] = hit
            cached_nos.add(r.no)
        else:
            pending.append(r)

    batch_size = max(1, int(batch_size or BATCH_SIZE))
    batches = [pending[i:i + batch_size] for i in range(0, len(pending), batch_size)]
    total_steps = len(batches) + (1 if judged else 0)
    done = 0
    def _call_progress(d, t, m):
        if not progress:
            return
        try:
            progress(d, t, m)
        except AiCancelledError:
            raise
        except Exception:
            pass

    _call_progress(0, max(1, total_steps), "已命中缓存 %d 项" % len(judged) if judged else "准备中")

    failed_batches: List[str] = []

    def run_one(batch: List[Rule]):
        if cancel_event is not None and cancel_event.is_set():
            raise AiCancelledError("已取消 AI 研判")
        try:
            got, missing = _judge_batch(client, policy, batch, standard, sdk_brief,
                                        package_brief, links_brief)
            return batch, got, missing, None
        except AiCancelledError:
            raise
        except AiError as exc:
            return batch, None, [], exc
        except Exception as exc:
            return batch, None, [], AiError(str(exc))

    def _put(batch_no_items: Dict[str, Dict]) -> None:
        for no, item in batch_no_items.items():
            judged[no] = item
            _cache_put(_cache_key(policy, _rule_by_no(rules, no), model,
                                  standard, sdk_brief, package_brief, links_brief,
                                  base_url=clean_base), item)

    _OUTPUT_SIDE = ("解析 JSON", "空内容", "items 数组", "漏答")

    def _retry_worthy(err_text: str) -> bool:
        return any(k in (err_text or "") for k in _OUTPUT_SIDE)

    retry_nos: List[str] = []

    def _run(batches_to_run: List[List[Rule]], phase: str) -> None:
        nonlocal done, total_steps
        if not batches_to_run:
            return
        pool = ThreadPoolExecutor(max_workers=max(1, min(effective_workers, len(batches_to_run))))
        cancelled = False
        try:
            fut_map = {pool.submit(run_one, b): b for b in batches_to_run}
            pending_futs = set(fut_map.keys())
            while pending_futs:
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    for f in pending_futs:
                        f.cancel()
                    raise AiCancelledError("已取消 AI 研判")
                finished, pending_futs = futures_wait(
                    pending_futs, timeout=0.15, return_when=FIRST_COMPLETED
                )
                for fut in finished:
                    if cancel_event is not None and cancel_event.is_set():
                        cancelled = True
                        for f in pending_futs:
                            f.cancel()
                        raise AiCancelledError("已取消 AI 研判")
                    try:
                        batch, result, missing, err = fut.result()
                    except AiCancelledError:
                        cancelled = True
                        for f in pending_futs:
                            f.cancel()
                        raise
                    done += 1
                    if result:
                        _put(result)
                    if err is not None:
                        failed_batches.append(str(err or "")[:200])
                        if _retry_worthy(str(err)):
                            retry_nos.extend(r.no for r in batch)
                        label = "第 %d 批失败，已降级：%s" % (done, str(err)[:80])
                    elif missing:
                        retry_nos.extend(missing)
                        label = "已完成 %d/%d 批，%d 项待重试" % (done, total_steps, len(missing))
                    else:
                        label = "已完成 %d/%d 批" % (done, total_steps)
                    try:
                        _call_progress(done, total_steps, label)
                    except AiCancelledError:
                        cancelled = True
                        for f in pending_futs:
                            f.cancel()
                        raise
        finally:
            pool.shutdown(wait=not cancelled, cancel_futures=cancelled)

    try:
        _run(batches, "首轮")

        if retry_nos:
            by_no = {r.no: r for r in rules}
            pending_retry = [by_no[n] for n in dict.fromkeys(retry_nos)
                             if n in by_no and n not in judged]
            if pending_retry:
                small = max(1, batch_size // 4)
                retry_batches = [pending_retry[i:i + small]
                                 for i in range(0, len(pending_retry), small)]
                total_steps += len(retry_batches)
                _call_progress(done, total_steps, "补漏重试 %d 项（批次缩到 %d）"
                               % (len(pending_retry), small))
                _run(retry_batches, "补漏")
                still = [n for n in retry_nos if n not in judged]
                if still:
                    failed_batches.append("补漏后仍未取得结论：%s" % "、".join(dict.fromkeys(still)))
    finally:
        if hasattr(client, "usage_summary"):
            u = client.usage_summary()
            u["elapsedMs"] = int((time.monotonic() - t0) * 1000)
            _TLS.usage = u

    # 装配最终结果
    out: List[Finding] = []
    for r in rules:
        if is_date_rule(r) and getattr(r, 'mode', 'policy') == 'policy':
            out.append(base_by_no.get(r.no) or date_finding(r, policy.full_text, standard))
            continue
        item = judged.get(r.no)
        if item is None:
            if r.no not in todo_nos:
                src = base_by_no.get(r.no)
                if src is not None:
                    out.append(src)
                elif getattr(r, "mode", "") == "manual":
                    out.append(Finding(
                        no=r.no, conclusion=PENDING,
                        process="待人工核实：本项目需结合实际功能测试结果判定",
                        advice="无", evidence=[], auto=True, note="manual"))
                else:
                    out.append(Finding(
                        no=r.no, conclusion=PENDING,
                        process="待人工核实：本项目未送 AI 研判",
                        advice="无", evidence=[], auto=True, note=""))
                continue
            out.append(_fallback_finding(r, base_by_no))
            continue
        conclusion = item["conclusion"]
        advice = item["advice"] or ("无" if conclusion == CONFORM else
                                    (r.advice or "建议补充完善隐私政策相关说明。"))
        if conclusion == CONFORM:
            advice = "无"
        ev = _anchor_evidence(policy, str(item.get("evidence") or ""))
        if not ev and r.no in base_by_no:
            ev = list(base_by_no[r.no].evidence)[:2]
        out.append(Finding(
            no=r.no, conclusion=conclusion, process=item["process"],
            advice=advice, evidence=ev, auto=True,
            note=(AI_CACHED if r.no in cached_nos else AI_OK),
        ))
    _failed_store().extend(failed_batches)
    return out


AI_OK = "ai"
AI_CACHED = "ai-cached"
AI_FALLBACK = "ai-fallback"


def _is_ai_note(note: str) -> bool:
    """这条结论是不是真由模型给出的。

    不能用「note 里没有 ai-fallback」来反推——人工项（mode=manual）的 note 是 manual，
    那样会把 21 个必然待核实的项算进「AI 生效」，Key 无效时也能谎报成功。
    """
    parts = set((note or "").split("+"))
    return AI_OK in parts or AI_CACHED in parts


def _rule_by_no(rules: List[Rule], no: str) -> Rule:
    for r in rules:
        if r.no == no:
            return r
    raise KeyError(no)


def _fallback_finding(rule: Rule, base_by_no: Dict[str, Finding]) -> Finding:
    """AI 没判出来时，沿用初判；连初判都没有就只能标待核实。"""
    src = base_by_no.get(rule.no)
    if src is not None:
        return Finding(
            no=src.no, conclusion=src.conclusion,
            process=src.process or "待人工核实：AI 研判不可用，需人工补充",
            advice=src.advice, evidence=list(src.evidence),
            auto=src.auto, note=(src.note + "+" + AI_FALLBACK).strip("+"),
        )
    return Finding(
        no=rule.no, conclusion=PENDING,
        process="待人工核实：AI 研判不可用，需人工补充", advice="无",
        evidence=[], auto=True, note=AI_FALLBACK,
    )


# ---------------------------------------------------------------------------
# 供 CLI / Web 用的便捷入口
# ---------------------------------------------------------------------------

def test_connection(api_key: str, base_url: str = DEFAULT_BASE_URL,
                    model: str = "", timeout: int = 30) -> Dict:
    """连通性自检：发一句最短的话，确认 Key/网络/模型都对。"""
    client = DeepSeekClient(api_key, base_url=base_url, model=model, timeout=timeout)
    reply = client.chat(
        [{"role": "user", "content": "只回复两个字：正常"}],
        temperature=0.0, max_tokens=16, json_mode=False,
    )
    return {"ok": True, "reply": reply.strip()[:40], "model": client.model,
            "usage": client.last_usage}


# ---------------------------------------------------------------------------
# 拉取服务商当前可用的模型
# ---------------------------------------------------------------------------

# 各家 /models 的返回形状不完全一样，这里只做「尽量读懂」，
# 读不懂就退回预设列表——绝不能因为服务商返回格式怪就让用户选不了模型。
# 已知形状：
#   OpenAI / DeepSeek / moonshot / siliconflow / ollama  {data: [{id: "..."}, ...]}
#   百炼兼容模式                                          {data: [{id: "qwen-plus"}, ...]}
#   智谱 v4                                               {data: [{id: "glm-4-plus"}, ...]}
#   Anthropic 风格                                        {data: [{id: "..."}], has_more: ...}
#   少数网关                                              {models: ["..."]} 或 ["..."]
def parse_models_payload(data) -> List[str]:
    """从 /models 响应里尽力取出模型 id 列表；取不到返回空列表。"""
    items = None
    if isinstance(data, dict):
        for key in ("data", "models", "result", "items"):
            if isinstance(data.get(key), (list, dict)):
                items = data[key]
                break
    elif isinstance(data, list):
        items = data

    # {data: {"models": [...]}} 这种再套一层的
    if isinstance(items, dict):
        for key in ("models", "data", "items", "list"):
            if isinstance(items.get(key), list):
                items = items[key]
                break

    if not isinstance(items, list):
        return []

    out: List[str] = []
    for item in items:
        mid = ""
        if isinstance(item, str):
            mid = item
        elif isinstance(item, dict):
            for key in ("id", "model", "name", "model_name", "modelName"):
                v = item.get(key)
                if isinstance(v, str) and v.strip():
                    mid = v
                    break
        mid = (mid or "").strip()
        if mid and mid not in out:
            out.append(mid)
    return out


def list_models(api_key: str, base_url: str = DEFAULT_BASE_URL,
                timeout: int = 20) -> Dict:
    """问服务商「你现在有哪些模型可用」，返回 {ok, models, source, ...}。

    source 说明列表从哪来：
      remote  —— 服务商真实返回的
      preset  —— 服务商没给 / 给不出，退回 providers.py 里预置的
      empty   —— 两边都没有（自定义网关常见）
    """
    try:
        base = validate_http_base_url(base_url or DEFAULT_BASE_URL)
    except ValueError as exc:
        return {"ok": False, "models": [], "source": "empty", "error": str(exc)}
    try:
        key = sanitize_api_key(api_key or "")
    except ValueError as exc:
        return {"ok": False, "models": [], "source": "empty", "error": str(exc)}

    # 少数服务商（如 ollama）不需要 Key；其余已知需鉴权的服务商没 Key 必定 401，不必白跑一趟。
    known_prov = provider_for_base_url(base)
    if (not key and not is_keyless_base_url(base)
            and known_prov is not None and known_prov.get("requiresKey", True) is not False):
        return {"ok": False, "models": [], "source": "empty",
                "error": "未提供 API Key"}
    url = base + "/models"
    req = urllib.request.Request(url, method="GET", headers={"Accept": "application/json"})
    if key:
        req.add_header("Authorization", "Bearer " + key)

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode("utf-8", "replace")
        except Exception:
            pass
        code = exc.code
        try:
            exc.close()
        except Exception:
            pass
        hint = ""
        if code in (401, 403):
            hint = "（Key 无效或没有列模型的权限）"
        elif code == 404:
            hint = "（该服务商没有 /models 接口，请手填模型名）"
        return {"ok": False, "models": [], "source": "empty",
                "error": "HTTP %s%s：%s" % (code, hint, (detail or str(exc))[:300])}
    except urllib.error.URLError as exc:
        return {"ok": False, "models": [], "source": "empty",
                "error": "网络错误：%s" % (str(exc.reason)[:300],)}
    except Exception as exc:
        return {"ok": False, "models": [], "source": "empty",
                "error": "请求失败：%s" % (str(exc)[:300],)}

    try:
        data = json.loads(raw)
    except Exception:
        return {"ok": False, "models": [], "source": "empty",
                "error": "响应不是合法 JSON：%s" % raw[:200]}

    models = parse_models_payload(data)
    if not models:
        return {"ok": False, "models": [], "source": "empty",
                "error": "服务商返回了内容，但里面没有可识别的模型 id"}
    return {"ok": True, "models": models, "source": "remote", "baseUrl": base,
            "count": len(models)}
