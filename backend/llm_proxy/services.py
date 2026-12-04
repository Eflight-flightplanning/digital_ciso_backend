"""Service layer for validating requests and proxying inference to private vLLM."""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from contextlib import contextmanager
from typing import Any, Iterator

import httpx
from django.conf import settings

logger = logging.getLogger("llm_proxy")

VALID_ROLES = frozenset({"system", "developer", "user", "assistant", "tool"})
DEFAULT_VLLM_BASE_URL = "http://10.0.0.4:8000/v1"
DEFAULT_COMPLAI_MODEL_ID = "/home/azureuser/models/qwen3.5-9b"
DEFAULT_MAX_BODY_BYTES = 1_048_576  # 1 MiB
DEFAULT_MAX_PROMPT_TOKENS = 6144
DEFAULT_MAX_OUTPUT_TOKENS = 2048
DEFAULT_TIMEOUT_SECONDS = 120.0
DEFAULT_CONNECT_TIMEOUT_SECONDS = 5.0
DEFAULT_MAX_CONCURRENCY = 8


class LLMProxyError(Exception):
    """Base error mapped to an OpenAI-compatible JSON error response."""

    status_code: int = 500
    error_type: str = "api_error"
    code: str | None = None
    param: str | None = None

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        error_type: str | None = None,
        code: str | None = None,
        param: str | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        if status_code is not None:
            self.status_code = status_code
        if error_type is not None:
            self.error_type = error_type
        if code is not None:
            self.code = code
        if param is not None:
            self.param = param

    def to_payload(self) -> dict[str, Any]:
        return {
            "error": {
                "message": self.message,
                "type": self.error_type,
                "param": self.param,
                "code": self.code,
            }
        }


class InvalidRequestError(LLMProxyError):
    status_code = 400
    error_type = "invalid_request_error"
    code = "invalid_request"


class PayloadTooLargeError(LLMProxyError):
    status_code = 413
    error_type = "invalid_request_error"
    code = "payload_too_large"


class ConcurrencyLimitError(LLMProxyError):
    status_code = 429
    error_type = "rate_limit_error"
    code = "concurrency_limit_exceeded"


class UpstreamAuthError(LLMProxyError):
    status_code = 502
    error_type = "api_error"
    code = "upstream_auth_failed"


class UpstreamUnavailableError(LLMProxyError):
    status_code = 503
    error_type = "api_error"
    code = "upstream_unavailable"


class UpstreamTimeoutError(LLMProxyError):
    status_code = 504
    error_type = "timeout_error"
    code = "upstream_timeout"


def _get_setting(name: str, env_names: tuple[str, ...], default: Any) -> Any:
    val = getattr(settings, name, None)
    if val not in (None, ""):
        return val
    for env_name in env_names:
        env_val = os.getenv(env_name)
        if env_val not in (None, ""):
            return env_val
    return default


def get_allowed_model_id() -> str:
    return str(
        _get_setting("COMPLAI_MODEL_ID", ("COMPLAI_MODEL_ID",), DEFAULT_COMPLAI_MODEL_ID)
    ).strip()


def get_vllm_base_url() -> str:
    raw = str(
        _get_setting(
            "VLLM_BASE_URL",
            ("VLLM_BASE_URL", "VLLM_AZURE_ENDPOINT", "VLLM_ENDPOINT"),
            DEFAULT_VLLM_BASE_URL,
        )
    ).strip().rstrip("/")
    if not raw.endswith("/v1"):
        raw = f"{raw}/v1"
    return raw


def get_vllm_api_key() -> str:
    return str(
        _get_setting("VLLM_API_KEY", ("VLLM_API_KEY", "VLLM_AZURE_API_KEY"), "")
    ).strip()


def get_max_body_bytes() -> int:
    return max(1024, int(_get_setting("LLM_PROXY_MAX_BODY_BYTES", ("LLM_PROXY_MAX_BODY_BYTES",), DEFAULT_MAX_BODY_BYTES)))


def get_max_prompt_tokens() -> int:
    return max(128, int(_get_setting("LLM_PROXY_MAX_PROMPT_TOKENS", ("LLM_PROXY_MAX_PROMPT_TOKENS",), DEFAULT_MAX_PROMPT_TOKENS)))


def get_max_output_tokens() -> int:
    return max(1, int(_get_setting("LLM_PROXY_MAX_OUTPUT_TOKENS", ("LLM_PROXY_MAX_OUTPUT_TOKENS",), DEFAULT_MAX_OUTPUT_TOKENS)))


def get_timeout_seconds() -> float:
    return max(1.0, float(_get_setting("LLM_PROXY_TIMEOUT_SECONDS", ("LLM_PROXY_TIMEOUT_SECONDS",), DEFAULT_TIMEOUT_SECONDS)))


def get_disable_thinking() -> bool:
    val = _get_setting("LLM_PROXY_DISABLE_THINKING", ("LLM_PROXY_DISABLE_THINKING",), True)
    if isinstance(val, bool):
        return val
    return str(val).strip().lower() in ("1", "true", "yes", "on")


def get_max_concurrency() -> int:
    return max(1, int(_get_setting("LLM_PROXY_MAX_CONCURRENCY", ("LLM_PROXY_MAX_CONCURRENCY",), DEFAULT_MAX_CONCURRENCY)))


_semaphore_lock = threading.Lock()
_semaphores: dict[int, threading.BoundedSemaphore] = {}


def _get_concurrency_semaphore() -> threading.BoundedSemaphore:
    cap = get_max_concurrency()
    with _semaphore_lock:
        sem = _semaphores.get(cap)
        if sem is None:
            sem = threading.BoundedSemaphore(cap)
            _semaphores[cap] = sem
        return sem


@contextmanager
def _concurrency_slot():
    sem = _get_concurrency_semaphore()
    if not sem.acquire(timeout=0.05):
        raise ConcurrencyLimitError("Too many concurrent inference requests. Please retry shortly.")
    try:
        yield
    finally:
        sem.release()


def validate_request_body_size(request) -> bytes:
    """Enforce maximum request body size before JSON parsing."""
    max_bytes = get_max_body_bytes()
    content_length = request.META.get("CONTENT_LENGTH")
    if content_length not in (None, ""):
        try:
            declared = int(content_length)
        except (TypeError, ValueError) as exc:
            raise InvalidRequestError("Invalid Content-Length header.", code="invalid_content_length") from exc
        if declared < 0:
            raise InvalidRequestError("Invalid Content-Length header.", code="invalid_content_length")
        if declared > max_bytes:
            raise PayloadTooLargeError(
                f"Request body exceeds maximum allowed size of {max_bytes} bytes."
            )

    raw_body = request.body or b""
    if len(raw_body) > max_bytes:
        raise PayloadTooLargeError(
            f"Request body exceeds maximum allowed size of {max_bytes} bytes."
        )
    return raw_body


def _estimate_message_tokens(messages: list[dict[str, Any]]) -> int:
    total_chars = 0
    for msg in messages:
        content = msg.get("content")
        if isinstance(content, str):
            total_chars += len(content)
        elif isinstance(content, list):
            for part in content:
                if isinstance(part, dict):
                    total_chars += len(str(part.get("text", "")))
        if msg.get("tool_calls"):
            total_chars += len(json.dumps(msg["tool_calls"], default=str))
    # Conservative ~3 chars/token + per-message framing overhead
    return (total_chars // 3) + (len(messages) * 4) + 16


def validate_chat_completion_payload(raw_body: bytes) -> dict[str, Any]:
    """Parse and strictly validate an OpenAI-compatible chat completions request."""
    if not raw_body.strip():
        raise InvalidRequestError("Request body must not be empty.", code="invalid_json")

    try:
        decoded = raw_body.decode("utf-8")
        payload = json.loads(decoded)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InvalidRequestError("Malformed JSON request body.", code="invalid_json") from exc

    if not isinstance(payload, dict):
        raise InvalidRequestError("JSON payload must be an object.", code="invalid_json")

    allowed_model = get_allowed_model_id()
    requested_model = payload.get("model")
    if not isinstance(requested_model, str) or not requested_model.strip():
        raise InvalidRequestError(
            "Field 'model' is required.",
            code="model_not_found",
            param="model",
        )
    if requested_model.strip() != allowed_model:
        raise InvalidRequestError(
            f"Model '{requested_model}' is not authorized or does not exist.",
            code="model_not_found",
            param="model",
        )

    messages = payload.get("messages")
    if not isinstance(messages, list) or len(messages) == 0:
        raise InvalidRequestError(
            "Field 'messages' must be a non-empty array.",
            code="invalid_messages",
            param="messages",
        )

    sanitized_messages: list[dict[str, Any]] = []
    for idx, msg in enumerate(messages):
        if not isinstance(msg, dict):
            raise InvalidRequestError(
                f"messages[{idx}] must be an object.",
                code="invalid_messages",
                param="messages",
            )
        role = msg.get("role")
        if not isinstance(role, str) or role not in VALID_ROLES:
            raise InvalidRequestError(
                f"messages[{idx}].role must be one of {sorted(VALID_ROLES)}.",
                code="invalid_messages",
                param="messages",
            )
        content = msg.get("content")
        has_tool_calls = isinstance(msg.get("tool_calls"), list)
        if content is None and not has_tool_calls:
            raise InvalidRequestError(
                f"messages[{idx}].content is required.",
                code="invalid_messages",
                param="messages",
            )
        if content is not None and not isinstance(content, (str, list)):
            raise InvalidRequestError(
                f"messages[{idx}].content must be a string or content parts array.",
                code="invalid_messages",
                param="messages",
            )
        clean_msg: dict[str, Any] = {"role": role, "content": content}
        for opt_key in ("name", "tool_call_id", "tool_calls"):
            if opt_key in msg and msg[opt_key] is not None:
                clean_msg[opt_key] = msg[opt_key]
        sanitized_messages.append(clean_msg)

    max_prompt_tokens = get_max_prompt_tokens()
    est_tokens = _estimate_message_tokens(sanitized_messages)
    if est_tokens > max_prompt_tokens:
        raise InvalidRequestError(
            f"Estimated prompt length ({est_tokens} tokens) exceeds maximum allowed ({max_prompt_tokens} tokens).",
            code="context_length_exceeded",
            param="messages",
        )

    upstream_payload: dict[str, Any] = {
        "model": allowed_model,
        "messages": sanitized_messages,
    }

    if "temperature" in payload and payload["temperature"] is not None:
        temp = payload["temperature"]
        if isinstance(temp, bool) or not isinstance(temp, (int, float)) or not (0.0 <= float(temp) <= 2.0):
            raise InvalidRequestError(
                "Field 'temperature' must be a number between 0.0 and 2.0.",
                code="invalid_value",
                param="temperature",
            )
        upstream_payload["temperature"] = float(temp)

    if "top_p" in payload and payload["top_p"] is not None:
        top_p = payload["top_p"]
        if isinstance(top_p, bool) or not isinstance(top_p, (int, float)) or not (0.0 < float(top_p) <= 1.0):
            raise InvalidRequestError(
                "Field 'top_p' must be a number in (0.0, 1.0].",
                code="invalid_value",
                param="top_p",
            )
        upstream_payload["top_p"] = float(top_p)

    # Support both max_tokens and OpenAI newer max_completion_tokens; normalize to max_tokens for vLLM.
    max_output_limit = get_max_output_tokens()
    raw_max_tokens = payload.get("max_tokens")
    if raw_max_tokens is None and "max_completion_tokens" in payload:
        raw_max_tokens = payload.get("max_completion_tokens")
        token_param_name = "max_completion_tokens"
    else:
        token_param_name = "max_tokens"

    if raw_max_tokens is not None:
        if isinstance(raw_max_tokens, bool) or not isinstance(raw_max_tokens, int) or raw_max_tokens < 1:
            raise InvalidRequestError(
                f"Field '{token_param_name}' must be a positive integer.",
                code="invalid_value",
                param=token_param_name,
            )
        if raw_max_tokens > max_output_limit:
            raise InvalidRequestError(
                f"Field '{token_param_name}' ({raw_max_tokens}) exceeds maximum allowed ({max_output_limit}).",
                code="invalid_value",
                param=token_param_name,
            )
        upstream_payload["max_tokens"] = raw_max_tokens
    else:
        upstream_payload["max_tokens"] = max_output_limit

    if "stream" in payload and payload["stream"] is not None:
        if not isinstance(payload["stream"], bool):
            raise InvalidRequestError(
                "Field 'stream' must be a boolean.",
                code="invalid_value",
                param="stream",
            )
        upstream_payload["stream"] = payload["stream"]
    else:
        upstream_payload["stream"] = False

    if "stream_options" in payload and payload["stream_options"] is not None:
        if not isinstance(payload["stream_options"], dict):
            raise InvalidRequestError(
                "Field 'stream_options' must be an object.",
                code="invalid_value",
                param="stream_options",
            )
        upstream_payload["stream_options"] = payload["stream_options"]

    if "stop" in payload and payload["stop"] is not None:
        stop_val = payload["stop"]
        if isinstance(stop_val, str):
            upstream_payload["stop"] = stop_val
        elif isinstance(stop_val, list) and all(isinstance(s, str) for s in stop_val) and len(stop_val) <= 16:
            upstream_payload["stop"] = stop_val
        else:
            raise InvalidRequestError(
                "Field 'stop' must be a string or an array of up to 16 strings.",
                code="invalid_value",
                param="stop",
            )

    for penalty_key in ("presence_penalty", "frequency_penalty"):
        if penalty_key in payload and payload[penalty_key] is not None:
            val = payload[penalty_key]
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not (-2.0 <= float(val) <= 2.0):
                raise InvalidRequestError(
                    f"Field '{penalty_key}' must be a number between -2.0 and 2.0.",
                    code="invalid_value",
                    param=penalty_key,
                )
            upstream_payload[penalty_key] = float(val)

    if "n" in payload and payload["n"] is not None:
        n_val = payload["n"]
        if isinstance(n_val, bool) or not isinstance(n_val, int) or not (1 <= n_val <= 4):
            raise InvalidRequestError(
                "Field 'n' must be an integer between 1 and 4.",
                code="invalid_value",
                param="n",
            )
        upstream_payload["n"] = n_val

    if "seed" in payload and payload["seed"] is not None:
        seed_val = payload["seed"]
        if isinstance(seed_val, bool) or not isinstance(seed_val, int):
            raise InvalidRequestError(
                "Field 'seed' must be an integer.",
                code="invalid_value",
                param="seed",
            )
        upstream_payload["seed"] = seed_val

    for passthrough_obj_key in ("response_format", "tool_choice"):
        if passthrough_obj_key in payload and payload[passthrough_obj_key] is not None:
            upstream_payload[passthrough_obj_key] = payload[passthrough_obj_key]

    if "tools" in payload and payload["tools"] is not None:
        if not isinstance(payload["tools"], list):
            raise InvalidRequestError(
                "Field 'tools' must be an array.",
                code="invalid_value",
                param="tools",
            )
        upstream_payload["tools"] = payload["tools"]

    if "logprobs" in payload and payload["logprobs"] is not None:
        if not isinstance(payload["logprobs"], bool):
            raise InvalidRequestError(
                "Field 'logprobs' must be a boolean.",
                code="invalid_value",
                param="logprobs",
            )
        upstream_payload["logprobs"] = payload["logprobs"]

    if "top_logprobs" in payload and payload["top_logprobs"] is not None:
        tlp = payload["top_logprobs"]
        if isinstance(tlp, bool) or not isinstance(tlp, int) or not (0 <= tlp <= 20):
            raise InvalidRequestError(
                "Field 'top_logprobs' must be an integer between 0 and 20.",
                code="invalid_value",
                param="top_logprobs",
            )
        upstream_payload["top_logprobs"] = tlp

    if "chat_template_kwargs" in payload and payload["chat_template_kwargs"] is not None:
        if not isinstance(payload["chat_template_kwargs"], dict):
            raise InvalidRequestError(
                "Field 'chat_template_kwargs' must be an object.",
                code="invalid_value",
                param="chat_template_kwargs",
            )
        upstream_payload["chat_template_kwargs"] = payload["chat_template_kwargs"]
    elif get_disable_thinking():
        upstream_payload["chat_template_kwargs"] = {"enable_thinking": False}

    return upstream_payload


def _build_upstream_headers(request_id: str) -> dict[str, str]:
    headers = {
        "Content-Type": "application/json",
        "X-Request-ID": request_id,
    }
    vllm_api_key = get_vllm_api_key()
    if vllm_api_key:
        headers["Authorization"] = f"Bearer {vllm_api_key}"
    return headers


def _build_timeout() -> httpx.Timeout:
    return httpx.Timeout(
        connect=DEFAULT_CONNECT_TIMEOUT_SECONDS,
        read=get_timeout_seconds(),
        write=15.0,
        pool=10.0,
    )


def _handle_upstream_error_status(status_code: int, raw_body: bytes, request_id: str) -> None:
    """Map upstream HTTP failure status to a sanitized LLMProxyError without leaking internals."""
    if status_code in (401, 403):
        logger.error("vLLM upstream authentication failure request_id=%s status=%s", request_id, status_code)
        raise UpstreamAuthError("Upstream LLM authentication failed.")

    if status_code >= 500:
        logger.error("vLLM upstream server error request_id=%s status=%s", request_id, status_code)
        raise UpstreamUnavailableError("Upstream LLM service is temporarily unavailable.")

    # Attempt to preserve safe OpenAI validation message on 400/404/422 without leaking URLs/keys
    message = "Upstream LLM rejected the request."
    try:
        parsed = json.loads(raw_body.decode("utf-8"))
        if isinstance(parsed, dict):
            err = parsed.get("error")
            if isinstance(err, dict) and isinstance(err.get("message"), str):
                message = err["message"][:500]
            elif isinstance(parsed.get("message"), str):
                message = parsed["message"][:500]
    except Exception:
        pass

    raise LLMProxyError(
        message,
        status_code=status_code if 400 <= status_code < 500 else 502,
        error_type="invalid_request_error" if status_code == 400 else "api_error",
        code="upstream_bad_request",
    )


def forward_chat_completion(
    payload: dict[str, Any],
    *,
    request_id: str,
    key_id: str,
) -> dict[str, Any]:
    """Forward a non-streaming chat completion request to vLLM."""
    started = time.perf_counter()
    url = f"{get_vllm_base_url()}/chat/completions"
    headers = _build_upstream_headers(request_id)

    with _concurrency_slot():
        try:
            with httpx.Client(timeout=_build_timeout()) as client:
                response = client.post(url, json=payload, headers=headers)
        except httpx.TimeoutException as exc:
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            logger.warning(
                "llm_proxy upstream_timeout request_id=%s key_id=%s model=%s latency_ms=%s",
                request_id,
                key_id,
                payload.get("model"),
                latency_ms,
            )
            raise UpstreamTimeoutError("Upstream LLM request timed out.") from exc
        except httpx.RequestError as exc:
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            logger.error(
                "llm_proxy upstream_connect_error request_id=%s key_id=%s model=%s latency_ms=%s err=%s",
                request_id,
                key_id,
                payload.get("model"),
                latency_ms,
                type(exc).__name__,
            )
            raise UpstreamUnavailableError("Upstream LLM service is unreachable.") from exc

    latency_ms = round((time.perf_counter() - started) * 1000, 2)
    if response.status_code != 200:
        _handle_upstream_error_status(response.status_code, response.content, request_id)

    try:
        data = response.json()
    except ValueError as exc:
        logger.error("llm_proxy invalid_upstream_json request_id=%s", request_id)
        raise UpstreamUnavailableError("Upstream LLM returned an invalid JSON response.") from exc

    usage = data.get("usage") if isinstance(data, dict) else None
    logger.info(
        "llm_proxy chat_completion request_id=%s key_id=%s model=%s stream=false status=200 latency_ms=%s usage=%s",
        request_id,
        key_id,
        payload.get("model"),
        latency_ms,
        usage if isinstance(usage, dict) else None,
    )
    return data


def _close_stream_resources(
    stream_cm: Any,
    client: httpx.Client | None,
    semaphore: threading.BoundedSemaphore,
) -> None:
    try:
        if stream_cm is not None:
            stream_cm.__exit__(None, None, None)
    except Exception:
        pass
    try:
        if client is not None:
            client.close()
    except Exception:
        pass
    try:
        semaphore.release()
    except Exception:
        pass


def open_chat_completion_stream(
    payload: dict[str, Any],
    *,
    request_id: str,
    key_id: str,
) -> Iterator[bytes]:
    """Open an upstream SSE stream to vLLM and yield chunks without buffering.

    Upstream status/connection errors are raised synchronously before returning the
    iterator so the view can return a proper HTTP error JSON response.
    """
    started = time.perf_counter()
    url = f"{get_vllm_base_url()}/chat/completions"
    headers = _build_upstream_headers(request_id)

    semaphore = _get_concurrency_semaphore()
    if not semaphore.acquire(timeout=0.05):
        raise ConcurrencyLimitError("Too many concurrent inference requests. Please retry shortly.")

    client = httpx.Client(timeout=_build_timeout())
    stream_cm = client.stream("POST", url, json=payload, headers=headers)
    try:
        upstream_resp = stream_cm.__enter__()
    except httpx.TimeoutException as exc:
        _close_stream_resources(None, client, semaphore)
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        logger.warning(
            "llm_proxy stream_timeout request_id=%s key_id=%s model=%s latency_ms=%s",
            request_id,
            key_id,
            payload.get("model"),
            latency_ms,
        )
        raise UpstreamTimeoutError("Upstream LLM stream timed out.") from exc
    except httpx.RequestError as exc:
        _close_stream_resources(None, client, semaphore)
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        logger.error(
            "llm_proxy stream_connect_error request_id=%s key_id=%s model=%s latency_ms=%s err=%s",
            request_id,
            key_id,
            payload.get("model"),
            latency_ms,
            type(exc).__name__,
        )
        raise UpstreamUnavailableError("Upstream LLM service is unreachable.") from exc
    except Exception:
        _close_stream_resources(None, client, semaphore)
        raise

    if upstream_resp.status_code != 200:
        try:
            err_body = upstream_resp.read()
        except Exception:
            err_body = b""
        finally:
            _close_stream_resources(stream_cm, client, semaphore)
        _handle_upstream_error_status(upstream_resp.status_code, err_body, request_id)

    def _stream_iterator() -> Iterator[bytes]:
        try:
            for chunk in upstream_resp.iter_bytes():
                if chunk:
                    yield chunk
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            logger.info(
                "llm_proxy chat_completion request_id=%s key_id=%s model=%s stream=true status=200 latency_ms=%s",
                request_id,
                key_id,
                payload.get("model"),
                latency_ms,
            )
        except httpx.TimeoutException:
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            logger.warning(
                "llm_proxy midstream_timeout request_id=%s key_id=%s latency_ms=%s",
                request_id,
                key_id,
                latency_ms,
            )
            yield b'data: {"error":{"message":"Upstream LLM stream timed out.","type":"timeout_error","code":"upstream_timeout"}}\n\n'
            yield b"data: [DONE]\n\n"
        except httpx.HTTPError as exc:
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            logger.error(
                "llm_proxy midstream_error request_id=%s key_id=%s latency_ms=%s err=%s",
                request_id,
                key_id,
                latency_ms,
                type(exc).__name__,
            )
            yield b'data: {"error":{"message":"Upstream LLM stream interrupted.","type":"api_error","code":"upstream_stream_error"}}\n\n'
            yield b"data: [DONE]\n\n"
        finally:
            _close_stream_resources(stream_cm, client, semaphore)

    return _stream_iterator()
