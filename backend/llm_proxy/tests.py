"""Automated tests for the COMPL-AI private LLM proxy (llm_proxy).

Run:
    .venv\\Scripts\\python.exe -m unittest llm_proxy.tests
"""

from __future__ import annotations

import json
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

import httpx

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.django.devel")
os.environ.setdefault("TESTING", "True")

# Prevent api.apps.ApiConfig from touching ~/.config/prowler-api during standalone unit tests.
if not os.environ.get("DJANGO_TOKEN_SIGNING_KEY"):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    _priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    os.environ["DJANGO_TOKEN_SIGNING_KEY"] = _priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    os.environ["DJANGO_TOKEN_VERIFYING_KEY"] = _priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

import django  # noqa: E402

django.setup()

from django.core.cache import cache  # noqa: E402
from django.test import SimpleTestCase, override_settings  # noqa: E402
from rest_framework.test import APIClient  # noqa: E402

MODEL_ID = "/home/azureuser/models/qwen3.5-9b"
DEV_KEY = "dev-complai-secret-key-001"
VLLM_KEY = "internal-vllm-super-secret-999"

TEST_SETTINGS = dict(
    COMPLAI_CLIENT_API_KEY=DEV_KEY,
    COMPLAI_CLIENT_API_KEYS="",
    COMPLAI_REVOKED_KEY_IDS=[],
    VLLM_BASE_URL="http://10.0.0.4:8000/v1",
    VLLM_API_KEY=VLLM_KEY,
    COMPLAI_MODEL_ID=MODEL_ID,
    LLM_PROXY_REQUIRE_HTTPS=False,
    LLM_PROXY_MAX_BODY_BYTES=65536,
    LLM_PROXY_MAX_PROMPT_TOKENS=4096,
    LLM_PROXY_MAX_OUTPUT_TOKENS=1024,
    LLM_PROXY_TIMEOUT_SECONDS=30.0,
    LLM_PROXY_MAX_CONCURRENCY=4,
    CACHES={
        "default": {
            "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
            "LOCATION": "llm-proxy-tests",
        }
    },
)


def _valid_chat_body(**overrides):
    body = {
        "model": MODEL_ID,
        "messages": [{"role": "user", "content": "Explain EU AI Act compliance risks briefly."}],
        "temperature": 0.1,
        "max_tokens": 256,
    }
    body.update(overrides)
    return body


@override_settings(**TEST_SETTINGS)
class LLMProxyTests(SimpleTestCase):
    def setUp(self):
        cache.clear()
        self.client = APIClient()

    def _auth_headers(self, key: str = DEV_KEY) -> dict[str, str]:
        return {"HTTP_AUTHORIZATION": f"Bearer {key}"}

    # 1. Valid developer API key & 4. Successful model listing
    def test_valid_developer_key_lists_authorized_model(self):
        resp = self.client.get("/v1/models", **self._auth_headers())
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(
            resp.json(),
            {
                "object": "list",
                "data": [
                    {
                        "id": MODEL_ID,
                        "object": "model",
                        "owned_by": "internal",
                    }
                ],
            },
        )
        self.assertIn("X-Request-ID", resp)

    # 2. Missing developer API key
    def test_missing_developer_api_key_returns_401(self):
        resp = self.client.get("/v1/models")
        self.assertEqual(resp.status_code, 401)
        data = resp.json()
        self.assertEqual(data["error"]["type"], "authentication_error")
        self.assertEqual(data["error"]["code"], "missing_api_key")
        self.assertIn("Bearer", resp["WWW-Authenticate"])

    # 3. Invalid developer API key
    def test_invalid_developer_api_key_returns_401(self):
        resp = self.client.post(
            "/v1/chat/completions",
            data=json.dumps(_valid_chat_body()),
            content_type="application/json",
            **self._auth_headers("wrong-key"),
        )
        self.assertEqual(resp.status_code, 401)
        data = resp.json()
        self.assertEqual(data["error"]["type"], "authentication_error")
        self.assertEqual(data["error"]["code"], "invalid_api_key")

    # Rotation & revocation support
    @override_settings(
        COMPLAI_CLIENT_API_KEY="",
        COMPLAI_CLIENT_API_KEYS=json.dumps({"dev-a": "key-a", "dev-b": "key-b"}),
        COMPLAI_REVOKED_KEY_IDS=["dev-a"],
    )
    def test_revoked_and_active_individual_developer_keys(self):
        revoked_resp = self.client.get("/v1/models", **self._auth_headers("key-a"))
        self.assertEqual(revoked_resp.status_code, 401)

        active_resp = self.client.get("/v1/models", **self._auth_headers("key-b"))
        self.assertEqual(active_resp.status_code, 200)

    # 5. Successful chat completion + 14. Ensure no internal vLLM API key returned
    def test_successful_chat_completion_forwards_internal_key_and_hides_secrets(self):
        upstream_payload = {
            "id": "chatcmpl-123",
            "object": "chat.completion",
            "created": 1730000000,
            "model": MODEL_ID,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": "EU AI Act risk summary."},
                    "finish_reason": "stop",
                }
            ],
            "usage": {"prompt_tokens": 18, "completion_tokens": 10, "total_tokens": 28},
        }
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = upstream_payload

        captured = {}

        def fake_post(url, json=None, headers=None):
            captured["url"] = url
            captured["json"] = json
            captured["headers"] = headers
            return mock_response

        mock_client = MagicMock()
        mock_client.__enter__.return_value = mock_client
        mock_client.post.side_effect = fake_post

        with patch("llm_proxy.services.httpx.Client", return_value=mock_client):
            with self.assertLogs("llm_proxy", level="INFO") as cm:
                resp = self.client.post(
                    "/v1/chat/completions",
                    data=json.dumps(_valid_chat_body(max_completion_tokens=128, max_tokens=None)),
                    content_type="application/json",
                    **self._auth_headers(),
                )

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json(), upstream_payload)
        self.assertEqual(captured["url"], "http://10.0.0.4:8000/v1/chat/completions")
        self.assertEqual(captured["headers"]["Authorization"], f"Bearer {VLLM_KEY}")
        self.assertEqual(captured["json"]["model"], MODEL_ID)
        self.assertEqual(captured["json"]["max_tokens"], 128)
        self.assertNotIn(VLLM_KEY, resp.content.decode("utf-8"))
        self.assertNotIn(DEV_KEY, resp.content.decode("utf-8"))

        joined_logs = "\n".join(cm.output)
        self.assertNotIn(VLLM_KEY, joined_logs)
        self.assertNotIn(DEV_KEY, joined_logs)
        self.assertNotIn("Explain EU AI Act compliance risks briefly.", joined_logs)
        self.assertIn("latency_ms=", joined_logs)

    # 6. Invalid model ID
    def test_invalid_model_id_rejected(self):
        resp = self.client.post(
            "/v1/chat/completions",
            data=json.dumps(_valid_chat_body(model="gpt-4o")),
            content_type="application/json",
            **self._auth_headers(),
        )
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()["error"]["code"], "model_not_found")

    # 7. Invalid JSON payload
    def test_invalid_json_payload_rejected(self):
        resp = self.client.post(
            "/v1/chat/completions",
            data="{not-valid-json",
            content_type="application/json",
            **self._auth_headers(),
        )
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()["error"]["code"], "invalid_json")

    # 8. Oversized request body
    @override_settings(LLM_PROXY_MAX_BODY_BYTES=2048)
    def test_oversized_request_body_returns_413(self):
        huge = _valid_chat_body(
            messages=[{"role": "user", "content": "A" * 5000}]
        )
        resp = self.client.post(
            "/v1/chat/completions",
            data=json.dumps(huge),
            content_type="application/json",
            **self._auth_headers(),
        )
        self.assertEqual(resp.status_code, 413)
        self.assertEqual(resp.json()["error"]["code"], "payload_too_large")

    # Token limits
    @override_settings(LLM_PROXY_MAX_OUTPUT_TOKENS=512)
    def test_excessive_max_tokens_rejected(self):
        resp = self.client.post(
            "/v1/chat/completions",
            data=json.dumps(_valid_chat_body(max_tokens=2048)),
            content_type="application/json",
            **self._auth_headers(),
        )
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()["error"]["code"], "invalid_value")

    # 9. vLLM authentication failure (does not leak internal VLLM_API_KEY or VM IP)
    def test_vllm_auth_failure_returns_502_without_leaking_secrets(self):
        mock_response = MagicMock()
        mock_response.status_code = 401
        mock_response.content = b'{"error": {"message": "Invalid vLLM key"}}'

        mock_client = MagicMock()
        mock_client.__enter__.return_value = mock_client
        mock_client.post.return_value = mock_response

        with patch("llm_proxy.services.httpx.Client", return_value=mock_client):
            resp = self.client.post(
                "/v1/chat/completions",
                data=json.dumps(_valid_chat_body()),
                content_type="application/json",
                **self._auth_headers(),
            )

        self.assertEqual(resp.status_code, 502)
        body_text = resp.content.decode("utf-8")
        self.assertEqual(resp.json()["error"]["code"], "upstream_auth_failed")
        self.assertNotIn(VLLM_KEY, body_text)
        self.assertNotIn("10.0.0.4", body_text)

    # 10. vLLM connection timeout
    def test_vllm_timeout_returns_504(self):
        mock_client = MagicMock()
        mock_client.__enter__.return_value = mock_client
        mock_client.post.side_effect = httpx.ReadTimeout("timed out")

        with patch("llm_proxy.services.httpx.Client", return_value=mock_client):
            resp = self.client.post(
                "/v1/chat/completions",
                data=json.dumps(_valid_chat_body()),
                content_type="application/json",
                **self._auth_headers(),
            )

        self.assertEqual(resp.status_code, 504)
        self.assertEqual(resp.json()["error"]["code"], "upstream_timeout")
        self.assertNotIn("10.0.0.4", resp.content.decode("utf-8"))

    # 11. vLLM unavailable
    def test_vllm_unavailable_returns_503(self):
        mock_client = MagicMock()
        mock_client.__enter__.return_value = mock_client
        mock_client.post.side_effect = httpx.ConnectError("connection refused to 10.0.0.4:8000")

        with patch("llm_proxy.services.httpx.Client", return_value=mock_client):
            resp = self.client.post(
                "/v1/chat/completions",
                data=json.dumps(_valid_chat_body()),
                content_type="application/json",
                **self._auth_headers(),
            )

        self.assertEqual(resp.status_code, 503)
        body_text = resp.content.decode("utf-8")
        self.assertEqual(resp.json()["error"]["code"], "upstream_unavailable")
        self.assertNotIn("10.0.0.4", body_text)

    # 12. Streaming behavior (unbuffered SSE chunk forwarding + [DONE] + cleanup)
    def test_streaming_chat_completion_forwards_sse_chunks_and_closes_upstream(self):
        sse_chunks = [
            b'data: {"id":"cmpl-1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"Hello"}}]}\n\n',
            b'data: {"id":"cmpl-1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":" world"}}]}\n\n',
            b"data: [DONE]\n\n",
        ]

        mock_upstream_resp = MagicMock()
        mock_upstream_resp.status_code = 200
        mock_upstream_resp.iter_bytes.return_value = iter(sse_chunks)

        mock_stream_cm = MagicMock()
        mock_stream_cm.__enter__.return_value = mock_upstream_resp

        mock_client = MagicMock()
        mock_client.stream.return_value = mock_stream_cm

        with patch("llm_proxy.services.httpx.Client", return_value=mock_client):
            resp = self.client.post(
                "/v1/chat/completions",
                data=json.dumps(_valid_chat_body(stream=True)),
                content_type="application/json",
                **self._auth_headers(),
            )
            self.assertEqual(resp.status_code, 200)
            self.assertTrue(resp.streaming)
            self.assertIn("text/event-stream", resp["Content-Type"])
            self.assertEqual(resp["X-Accel-Buffering"], "no")

            received = list(resp.streaming_content)

        self.assertEqual(received, sse_chunks)
        mock_stream_cm.__exit__.assert_called_once()
        mock_client.close.assert_called_once()

    def test_streaming_client_disconnect_closes_upstream_connection(self):
        def infinite_chunks():
            yield b'data: {"choices":[{"delta":{"content":"part1"}}]}\n\n'
            yield b'data: {"choices":[{"delta":{"content":"part2"}}]}\n\n'

        mock_upstream_resp = MagicMock()
        mock_upstream_resp.status_code = 200
        mock_upstream_resp.iter_bytes.return_value = infinite_chunks()

        mock_stream_cm = MagicMock()
        mock_stream_cm.__enter__.return_value = mock_upstream_resp

        mock_client = MagicMock()
        mock_client.stream.return_value = mock_stream_cm

        with patch("llm_proxy.services.httpx.Client", return_value=mock_client):
            resp = self.client.post(
                "/v1/chat/completions",
                data=json.dumps(_valid_chat_body(stream=True)),
                content_type="application/json",
                **self._auth_headers(),
            )
            gen = resp.streaming_content
            first = next(gen)
            self.assertIn(b"part1", first)
            resp.close()

        mock_stream_cm.__exit__.assert_called_once()
        mock_client.close.assert_called_once()

    # 13. Rate limiting
    def test_rate_limiting_returns_429(self):
        with patch("llm_proxy.views.ComplAIRateThrottle.get_rate", return_value="2/minute"):
            r1 = self.client.get("/v1/models", **self._auth_headers())
            r2 = self.client.get("/v1/models", **self._auth_headers())
            r3 = self.client.get("/v1/models", **self._auth_headers())

        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(r3.status_code, 429)
        self.assertEqual(r3.json()["error"]["code"], "rate_limit_exceeded")

    # HTTPS enforcement check
    @override_settings(LLM_PROXY_REQUIRE_HTTPS=True)
    def test_https_required_blocks_plain_http_and_allows_https(self):
        plain = self.client.get("/v1/models", **self._auth_headers())
        self.assertEqual(plain.status_code, 403)
        self.assertEqual(plain.json()["error"]["code"], "https_required")

        https_resp = self.client.get(
            "/v1/models",
            HTTP_X_FORWARDED_PROTO="https",
            **self._auth_headers(),
        )
        self.assertEqual(https_resp.status_code, 200)

    # Existing Digital CISO endpoints remain protected
    def test_existing_application_endpoints_remain_protected(self):
        resp = self.client.post(
            "/api/v1/ai/advisor/query",
            data=json.dumps({"question": "hello"}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 401)
        from django.conf import settings as dj_settings

        self.assertIn(
            "api.authentication.CombinedJWTOrAPIKeyAuthentication",
            dj_settings.REST_FRAMEWORK["DEFAULT_AUTHENTICATION_CLASSES"],
        )
        self.assertIn(
            "rest_framework.permissions.IsAuthenticated",
            dj_settings.REST_FRAMEWORK["DEFAULT_PERMISSION_CLASSES"],
        )

    def test_disable_thinking_flag_controls_chat_template_kwargs(self):
        from llm_proxy.services import validate_chat_completion_payload

        with override_settings(LLM_PROXY_DISABLE_THINKING=True):
            p_disabled = validate_chat_completion_payload(json.dumps(_valid_chat_body()).encode("utf-8"))
        self.assertEqual(p_disabled.get("chat_template_kwargs"), {"enable_thinking": False})

        with override_settings(LLM_PROXY_DISABLE_THINKING=False):
            p_enabled = validate_chat_completion_payload(json.dumps(_valid_chat_body()).encode("utf-8"))
        self.assertNotIn("chat_template_kwargs", p_enabled)


if __name__ == "__main__":
    unittest.main()
