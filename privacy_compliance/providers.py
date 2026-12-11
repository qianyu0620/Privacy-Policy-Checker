# -*- coding: utf-8 -*-
"""可选模型服务商预设。

本地版服务端、DSH 插件的 health 接口都从这里取，前端下拉只认这一份；
新增服务商改这个文件即可，不要在别处再抄一遍。

`models` 字段的定位是**兜底**，不是白名单：
界面上的「拉取模型列表」会先问服务商的 /models 接口拿真实列表
（ai.list_models），成功就以真实列表为准；这里只是拉不到时给用户一个
能直接点的起点。所以这里不需要跟上服务商上新的节奏，写常见的即可。
"""

PROVIDERS = {
    "deepseek": {
        "label": "DeepSeek",
        "baseUrl": "https://api.deepseek.com",
        "models": ["deepseek-chat", "deepseek-reasoner"],
        "note": "在国内直连最稳，价格低；deepseek-chat 足够做本工具的逐项研判。",
    },
    "openai": {
        "label": "OpenAI",
        "baseUrl": "https://api.openai.com/v1",
        "models": ["gpt-4o-mini", "gpt-4o", "gpt-4.1-mini"],
        "note": "需要海外网络；模型名以你有权限的为准。",
    },
    "moonshot": {
        "label": "Kimi（月之暗面）",
        "baseUrl": "https://api.moonshot.cn/v1",
        "models": ["moonshot-v1-8k", "moonshot-v1-32k", "kimi-k2-0905-preview"],
        "note": "长上下文版本适合把整段政策一起送进去。",
    },
    "dashscope": {
        "label": "通义千问（阿里云百炼）",
        "baseUrl": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "models": ["qwen-plus", "qwen-max", "qwen-turbo"],
        "note": "走百炼的 OpenAI 兼容模式。",
    },
    "zhipu": {
        "label": "智谱 GLM",
        "baseUrl": "https://open.bigmodel.cn/api/paas/v4",
        "models": ["glm-4-plus", "glm-4-air", "glm-4-flash"],
        "note": "glm-4-flash 便宜，适合先跑通流程。",
    },
    "siliconflow": {
        "label": "硅基流动",
        "baseUrl": "https://api.siliconflow.cn/v1",
        "models": ["deepseek-ai/DeepSeek-V3", "Qwen/Qwen2.5-72B-Instruct"],
        "note": "聚合平台，模型名带组织前缀。",
    },
    "ollama": {
        "label": "本地 Ollama",
        "baseUrl": "http://127.0.0.1:11434/v1",
        "models": ["qwen2.5:14b", "deepseek-r1:14b", "llama3.1:8b"],
        "note": "本机跑模型，政策不出内网；需要先 ollama serve。",
    },
    "custom": {
        "label": "自定义（OpenAI 兼容）",
        "baseUrl": "",
        "models": [],
        "note": "填任意 OpenAI 兼容网关的 baseUrl（到 /v1 为止）与模型名。",
    },
}
