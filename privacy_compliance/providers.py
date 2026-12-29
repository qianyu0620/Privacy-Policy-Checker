# -*- coding: utf-8 -*-
"""可选模型服务商预设。

本地版服务端、DSH 插件的 health 接口都从这里取，前端下拉只认这一份；
新增服务商改这个文件即可，不要在别处再抄一遍。

`models` 字段的定位是**兜底**，不是白名单：
界面上的「拉取模型列表」会先问服务商的 /models 接口拿真实列表
（ai.list_models），成功就以真实列表为准；这里只是拉不到时给用户一个
能直接点的起点。所以这里不需要跟上服务商上新的节奏，写常见的即可。

`default` 是该服务商**留空模型名时**用的快速档（便宜、快、非推理）。
它只是「没填模型时的默认值」，不是推荐也不是绑定：模型名始终由用户自己选，
测通 Key 后前端会自动拉真实列表供挑选。不要把某个模型写成「本工具就用它」。
"""

PROVIDERS = {
    "deepseek": {
        "label": "DeepSeek",
        "baseUrl": "https://api.deepseek.com",
        "models": ["deepseek-chat", "deepseek-reasoner"],
        "default": "deepseek-chat",
        "note": "国内直连稳定、价格低。留空模型名时默认用快速档 deepseek-chat，也可自行改选其它模型。",
    },
    "openai": {
        "label": "OpenAI",
        "baseUrl": "https://api.openai.com/v1",
        "models": ["gpt-4o-mini", "gpt-4o", "gpt-4.1-mini"],
        "default": "gpt-4o-mini",
        "note": "需要海外网络；模型名以你有权限的为准。",
    },
    "moonshot": {
        "label": "Kimi（月之暗面）",
        "baseUrl": "https://api.moonshot.cn/v1",
        "models": ["moonshot-v1-8k", "moonshot-v1-32k", "kimi-k2-0905-preview"],
        "default": "moonshot-v1-8k",
        "note": "长上下文版本适合把整段政策一起送进去。",
    },
    "dashscope": {
        "label": "通义千问（阿里云百炼）",
        "baseUrl": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "models": ["qwen-turbo", "qwen-plus", "qwen-max"],
        "default": "qwen-turbo",
        "note": "走百炼的 OpenAI 兼容模式。",
    },
    "zhipu": {
        "label": "智谱 GLM",
        "baseUrl": "https://open.bigmodel.cn/api/paas/v4",
        "models": ["glm-4-flash", "glm-4-air", "glm-4-plus"],
        "default": "glm-4-flash",
        "note": "快速档 glm-4-flash 便宜，适合先跑通流程。",
    },
    "siliconflow": {
        "label": "硅基流动",
        "baseUrl": "https://api.siliconflow.cn/v1",
        "models": ["Qwen/Qwen2.5-7B-Instruct", "deepseek-ai/DeepSeek-V3",
                   "Qwen/Qwen2.5-72B-Instruct"],
        "default": "Qwen/Qwen2.5-7B-Instruct",
        "note": "聚合平台，模型名带组织前缀。",
    },
    "ollama": {
        "label": "本地 Ollama",
        "baseUrl": "http://127.0.0.1:11434/v1",
        "models": ["qwen2.5:7b", "qwen2.5:14b", "llama3.1:8b"],
        "default": "qwen2.5:7b",
        "requiresKey": False,
        "note": "本机跑模型，政策不出内网；需要先 ollama serve。",
    },
    "custom": {
        "label": "自定义（OpenAI 兼容）",
        "baseUrl": "",
        "models": [],
        "default": "",
        "note": "填任意 OpenAI 兼容网关的 baseUrl（到 /v1 为止）与模型名。",
    },
}


def normalize_base_url(base_url: str) -> str:
    """清理 baseUrl 尾部斜杠及误粘的 /chat/completions、/completions、/models 端点后缀。"""
    u = (base_url or "").strip().rstrip("/")
    if not u:
        return ""
    low = u.lower()
    for suffix in ("/chat/completions", "/completions", "/models"):
        if low.endswith(suffix):
            u = u[:len(u) - len(suffix)].rstrip("/")
            break
    return u


def validate_http_base_url(base_url: str) -> str:
    """规范化并校验 baseUrl 必须为 http:// 或 https:// 且含有效主机名。"""
    from urllib.parse import urlsplit
    u = normalize_base_url(base_url)
    if not u:
        raise ValueError("接口地址不能为空")
    sp = urlsplit(u)
    if sp.scheme.lower() not in ("http", "https") or not sp.hostname:
        raise ValueError("接口地址只支持 http:// 或 https://")
    return u


def sanitize_api_key(api_key: str) -> str:
    """清理不可见零宽字符与误粘贴的 Bearer 前缀，并拒绝非法控制/非 ASCII 字符。"""
    import re
    s = str(api_key or "").translate({
        0x200B: None, 0x200C: None, 0x200D: None, 0xFEFF: None, 0x2060: None,
    }).strip()
    s = re.sub(r"^bearer\s+", "", s, flags=re.I).strip()
    for ch in s:
        code = ord(ch)
        if code < 0x20 or code >= 0x7F:
            raise ValueError("API Key 包含非法字符（如中文或控制字符），请重新复制粘贴")
    return s


def provider_for_base_url(base_url):
    """按 baseUrl 找回服务商预设（去尾斜杠、归一化端点后缀、忽略大小写）。

    前端允许手改 baseUrl，所以不能只靠 provider 下拉的名字判断——
    用户切了服务商又手动改回地址时，以地址为准才不会拿错默认模型。
    """
    url = normalize_base_url(base_url).lower()
    if not url:
        return None
    for p in PROVIDERS.values():
        p_url = normalize_base_url(p.get("baseUrl") or "").lower()
        if not p_url:
            continue
        if p_url == url:
            return p
        if p_url == "https://api.deepseek.com" and url == "https://api.deepseek.com/v1":
            return p
        if p_url == "http://127.0.0.1:11434/v1" and url in (
            "http://localhost:11434/v1", "http://[::1]:11434/v1"
        ):
            return p
    return None


def default_model_for(base_url):
    """该接口地址对应的快速档默认模型；认不出服务商时返回空串。"""
    p = provider_for_base_url(base_url)
    if not p:
        return ""
    return p.get("default") or (p.get("models") or [""])[0]


def is_keyless_base_url(base_url: str) -> bool:
    """判断接口地址是否允许不填 API Key（仅限 http/https 的 Ollama 或本机回环服务）。"""
    import ipaddress
    from urllib.parse import urlsplit

    raw = normalize_base_url(base_url)
    if not raw:
        return False
    try:
        sp = urlsplit(raw)
    except Exception:
        return False
    if sp.scheme.lower() not in ("http", "https"):
        return False
    p = provider_for_base_url(raw)
    if p and p.get("requiresKey") is False:
        return True
    host = (sp.hostname or "").strip().lower().strip("[]").rstrip(".")
    if not host:
        return False
    if host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped is not None:
            return bool(mapped.is_loopback)
        return bool(ip.is_loopback)
    except ValueError:
        return False
