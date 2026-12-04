from django.apps import AppConfig


class LlmProxyConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "llm_proxy"
    verbose_name = "COMPL-AI Private LLM Proxy"
