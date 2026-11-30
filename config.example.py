# -*- coding: utf-8 -*-
"""
config.example.py —— 配置模板

用法：复制成 config.py 再填自己的值
    Windows:  copy config.example.py config.py
    macOS/Linux:  cp config.example.py config.py

注意：config.py 已在 .gitignore 中排除，不会被提交、也不会外泄。
"""
# 你的 API Key（DeepSeek 平台申请：https://platform.deepseek.com）
API_KEY = "sk-在这里填你的key"

# OpenAI 兼容接口地址；换厂商只改这一行
BASE_URL = "https://api.deepseek.com"

# 模型名
MODEL = "deepseek-chat"
