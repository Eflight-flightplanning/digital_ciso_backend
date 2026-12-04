"""OpenAI-compatible REST endpoints for COMPL-AI developer access to Qwen 3.5 9B."""

from __future__ import annotations

import logging
import time
import uuid

from django.conf import settings
from django.http import StreamingHttpResponse
from rest_framework import status
from rest_framework.exceptions import (
    APIException,
    AuthenticationFailed,
    NotAuthenticated,
    PermissionDenied,
    Throttled,
)
from rest_framework.parsers import JSONParser
from rest_framework.renderers import JSONRenderer
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView, exception_handler as drf_exception_handler

from .permissions import HasValidComplAIDeveloperKey
from .services import (
    LLMProxyError,
    forward_chat_completion,
    get_allowed_model_id,
    open_chat_completion_stream,
    validate_chat_completion_payload,
    validate_request_body_size,
)

logger = logging.getLogger("llm_proxy")


def _extract_request_id(request) -> str:
    header_id = request.META.get("HTTP_X_REQUEST_ID", "").strip()
    if header_id and len(header_id) <= 128:
        return header_id
    return f"req_{uuid.uuid4().hex}"


def llm_proxy_exception_handler(exc, context):
    """Return consistent OpenAI-compatible JSON errors for all llm_proxy exceptions."""
    if isinstance(exc, LLMProxyError):
        return Response(exc.to_payload(), status=exc.status_code)

    if isinstance(exc, (NotAuthenticated, AuthenticationFailed)):
        code = getattr(exc.detail, "code", None) if hasattr(exc, "detail") else "invalid_api_key"
        resp = Response(
            {
                "error": {
                    "message": str(exc.detail),
                    "type": "authentication_error",
                    "param": None,
                    "code": str(code or "invalid_api_key"),
                }
            },
            status=status.HTTP_401_UNAUTHORIZED,
        )
        resp["WWW-Authenticate"] = 'Bearer realm="llm_proxy"'
        return resp

    if isinstance(exc, PermissionDenied):
        code = getattr(exc.detail, "code", None) if hasattr(exc, "detail") else "permission_denied"
        return Response(
            {
                "error": {
                    "message": str(exc.detail),
                    "type": "permission_error",
                    "param": None,
                    "code": str(code or "permission_denied"),
                }
            },
            status=status.HTTP_403_FORBIDDEN,
        )

    if isinstance(exc, Throttled):
        resp = Response(
            {
                "error": {
                    "message": "Rate limit exceeded. Please retry after waiting.",
                    "type": "rate_limit_error",
                    "param": None,
                    "code": "rate_limit_exceeded",
                }
            },
            status=status.HTTP_429_TOO_MANY_REQUESTS,
        )
        if exc.wait is not None:
            resp["Retry-After"] = str(int(exc.wait))
        return resp

    if isinstance(exc, APIException):
        return Response(
            {
                "error": {
                    "message": str(exc.detail),
                    "type": "invalid_request_error" if exc.status_code == 400 else "api_error",
                    "param": None,
                    "code": getattr(exc, "default_code", "api_error"),
                }
            },
            status=exc.status_code,
        )

    return drf_exception_handler(exc, context)


class ComplAIRateThrottle(ScopedRateThrottle):
    """Throttle requests per authenticated developer key ID (and client IP)."""

    scope = "llm-proxy"

    def get_cache_key(self, request, view):
        if not self.scope:
            return None
        key_id = getattr(request, "complai_key_id", None) or "anonymous"
        ident = self.get_ident(request)
        return self.cache_format % {"scope": self.scope, "ident": f"{key_id}:{ident}"}


class ComplAIBaseAPIView(APIView):
    """Base view for machine-to-machine COMPL-AI OpenAI-compatible endpoints.

    Explicitly disables Django session / JWT authentication and uses
    standard JSON parser/renderer instead of JSON:API.
    """

    authentication_classes = []
    permission_classes = [HasValidComplAIDeveloperKey]
    throttle_classes = [ComplAIRateThrottle]
    throttle_scope = "llm-proxy"
    parser_classes = [JSONParser]
    renderer_classes = [JSONRenderer]

    def get_exception_handler(self):
        return llm_proxy_exception_handler

    def initial(self, request, *args, **kwargs):
        request.llm_proxy_request_id = _extract_request_id(request)
        request.llm_proxy_started_at = time.perf_counter()

        require_https = getattr(settings, "LLM_PROXY_REQUIRE_HTTPS", False)
        if require_https and not request.is_secure():
            raise PermissionDenied(
                detail="HTTPS is required for LLM proxy access.",
                code="https_required",
            )

        super().initial(request, *args, **kwargs)


class ModelsListView(ComplAIBaseAPIView):
    """GET /v1/models — Expose only the authorized Qwen 3.5 9B model."""

    def get(self, request):
        request_id = getattr(request, "llm_proxy_request_id", _extract_request_id(request))
        started = getattr(request, "llm_proxy_started_at", time.perf_counter())
        key_id = getattr(request, "complai_key_id", "unknown")

        model_id = get_allowed_model_id()
        payload = {
            "object": "list",
            "data": [
                {
                    "id": model_id,
                    "object": "model",
                    "owned_by": "internal",
                }
            ],
        }
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        logger.info(
            "llm_proxy list_models request_id=%s key_id=%s model=%s status=200 latency_ms=%s",
            request_id,
            key_id,
            model_id,
            latency_ms,
        )
        response = Response(payload, status=status.HTTP_200_OK)
        response["X-Request-ID"] = request_id
        return response


class ChatCompletionsView(ComplAIBaseAPIView):
    """POST /v1/chat/completions — OpenAI-compatible chat completion proxy to private vLLM."""

    def post(self, request):
        request_id = getattr(request, "llm_proxy_request_id", _extract_request_id(request))
        key_id = getattr(request, "complai_key_id", "unknown")

        raw_body = validate_request_body_size(request)
        sanitized_payload = validate_chat_completion_payload(raw_body)

        if sanitized_payload.get("stream"):
            stream_iter = open_chat_completion_stream(
                sanitized_payload,
                request_id=request_id,
                key_id=key_id,
            )
            response = StreamingHttpResponse(
                stream_iter,
                status=status.HTTP_200_OK,
                content_type="text/event-stream; charset=utf-8",
            )
            response["Cache-Control"] = "no-cache, no-store"
            response["X-Accel-Buffering"] = "no"
            response["X-Request-ID"] = request_id
            return response

        data = forward_chat_completion(
            sanitized_payload,
            request_id=request_id,
            key_id=key_id,
        )
        response = Response(data, status=status.HTTP_200_OK)
        response["X-Request-ID"] = request_id
        return response
