"""URL routing for the COMPL-AI OpenAI-compatible LLM proxy."""

from django.urls import re_path

from .views import ChatCompletionsView, ModelsListView

urlpatterns = [
    re_path(r"^models/?$", ModelsListView.as_view(), name="llm-proxy-models"),
    re_path(r"^chat/completions/?$", ChatCompletionsView.as_view(), name="llm-proxy-chat-completions"),
]
