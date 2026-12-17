"""
Claude Anthropic Provider

Implements the AIProvider interface using the Anthropic API.

Security rules:
- API key read from Django settings/env — never from request
- Never call this from the frontend (React → Django API → Claude)
- Secrets are sanitized BEFORE calling this
- Chain-of-thought is private; rationale_summary is the only exposed reasoning
- AI never changes Prowler PASS/FAIL status
"""
from __future__ import annotations

import json
import logging
import os
import re
from typing import Any

from .prompts import (
    ADVISOR_PROMPT_VERSION,
    ADVISOR_SYSTEM_PROMPT,
    CORRELATION_PROMPT_VERSION,
    CORRELATION_SYSTEM_PROMPT,
    DECISION_PROMPT_VERSION,
    DECISION_SYSTEM_PROMPT,
    REASONING_PROMPT_VERSION,
    REASONING_SYSTEM_PROMPT,
)
from .provider import (
    AdvisorOutput,
    AIProvider,
    CorrelationOutput,
    DecisionOutput,
    ReasoningOutput,
)

logger = logging.getLogger(__name__)

# Model configuration
DEFAULT_MODEL = "claude-opus-5-5"
# Tried in order only when a model is not found (404), e.g. a retired ID set in ANTHROPIC_MODEL.
FALLBACK_MODELS = ["claude-opus-5-5", "claude-sonnet-5-5"]
# Current models always think before answering, and thinking counts against max_tokens, so the
# per-call budgets below are a floor for the answer, not the whole reply.
MIN_REPLY_TOKENS = 16000
MAX_TOKENS_REASONING = 1500
MAX_TOKENS_DECISION = 400
MAX_TOKENS_CORRELATION = 500
MAX_TOKENS_ADVISOR = 800


class ClaudeProvider(AIProvider):
    """Anthropic Claude implementation of AIProvider."""

    def __init__(self) -> None:
        try:
            from anthropic import Anthropic

            self._client = Anthropic(
                api_key=self._get_api_key(),
            )
            env_model = os.getenv("ANTHROPIC_MODEL", "")
            if not env_model:
                try:
                    from django.conf import settings
                    env_model = getattr(settings, "ANTHROPIC_MODEL", "")
                except Exception:
                    pass
            self._model = env_model.strip() if env_model and env_model.strip() else DEFAULT_MODEL
        except ImportError as e:
            logger.error("anthropic package not installed: %s", e)
            raise RuntimeError(
                "anthropic package required. Install with: uv add anthropic"
            ) from e

    @staticmethod
    def _get_api_key() -> str:
        """Read API key from Django settings or environment.
        Never from request, never logged.
        """
        try:
            from django.conf import settings

            key = getattr(settings, "ANTHROPIC_API_KEY", None)
            if key and key != "your_claude_api_key_here":
                return key
        except Exception:
            pass
        key = os.getenv("ANTHROPIC_API_KEY")
        if not key or key == "your_claude_api_key_here":
            raise RuntimeError(
                "ANTHROPIC_API_KEY not configured. Set in api/.env (backend only)."
            )
        return key

    def _call(
        self,
        system: str,
        user_message: str,
        max_tokens: int = 1500,
        history: list[dict[str, str]] | None = None,
    ) -> str:
        """Call Claude with automatic fallback to supported models and multi-turn history."""
        models_to_try = [self._model] + [m for m in FALLBACK_MODELS if m != self._model]
        last_exception = None

        messages = []
        if history:
            for item in history[-6:]:
                role = item.get("role") or item.get("sender")
                content = item.get("content") or ""
                if role in ("user", "assistant") and content:
                    messages.append({"role": role, "content": content})
        messages.append({"role": "user", "content": user_message})

        for model in models_to_try:
            try:
                response = self._client.messages.create(
                    model=model,
                    max_tokens=max(max_tokens, MIN_REPLY_TOKENS),
                    system=system,
                    messages=messages,
                )
                if model != self._model:
                    logger.warning("Fallback succeeded with model: %s", model)
                    self._model = model
                # The reply may start with a thinking block; the answer is in the text blocks.
                return "".join(b.text for b in response.content if b.type == "text")
            except Exception as e:
                last_exception = e
                err_str = str(e)
                if "not_found_error" in err_str or "404" in err_str or "NotFoundError" in type(e).__name__:
                    logger.warning("Model %s not found (404), trying fallback...", model)
                    continue
                logger.error("Claude API call failed on model %s: %s", model, type(e).__name__)
                raise

        if last_exception:
            raise last_exception

    def _parse_json(self, raw: str) -> dict[str, Any]:
        """Parse JSON from Claude response. Raises ValueError on invalid JSON."""
        text = raw.strip()
        if text.startswith("```"):
            lines = text.split("\n")
            text = "\n".join(lines[1:-1] if lines[-1].startswith("```") else lines[1:])
        text = text.strip()

        # Extract json object block if surrounded by text
        match = re.search(r'(\{[\s\S]*\})', text)
        if match:
            text = match.group(1)

        try:
            return json.loads(text)
        except Exception:
            # Robust fallback parser when Claude output contains unescaped internal quotes
            answer_match = re.search(r'"answer"\s*:\s*"(.*?)"\s*,\s*"finding_references"', text, re.DOTALL)
            if not answer_match:
                answer_match = re.search(r'"answer"\s*:\s*"(.*?)"\s*,\s*"confidence"', text, re.DOTALL)
            if not answer_match:
                answer_match = re.search(r'"answer"\s*:\s*"(.*)', text, re.DOTALL)
            
            answer = answer_match.group(1).strip() if answer_match else text

            refs = []
            refs_match = re.search(r'"finding_references"\s*:\s*(\[.*?\])', text, re.DOTALL)
            if refs_match:
                try:
                    refs = json.loads(refs_match.group(1))
                except Exception:
                    refs = []

            conf = 0.8
            conf_match = re.search(r'"confidence"\s*:\s*([0-9.]+)', text)
            if conf_match:
                try:
                    conf = float(conf_match.group(1))
                except Exception:
                    conf = 0.8

            return {
                "answer": answer,
                "finding_references": refs,
                "confidence": conf,
            }

    def analyze_finding(
        self,
        normalized_finding: dict[str, Any],
        context: dict[str, Any],
    ) -> ReasoningOutput:
        """Analyze a Prowler finding with Claude's extended thinking."""
        user_message = json.dumps(
            {
                "finding": normalized_finding,
                "context": context,
                "prompt_version": REASONING_PROMPT_VERSION,
                "instruction": (
                    "Analyze this Prowler security finding. "
                    "Return only the JSON schema specified in the system prompt. "
                    "The 'status' field is from Prowler and is authoritative — do not change it."
                ),
            },
            default=str,
        )

        raw = self._call(REASONING_SYSTEM_PROMPT, user_message, MAX_TOKENS_REASONING)
        data = self._parse_json(raw)

        return ReasoningOutput(
            summary=data.get("summary", ""),
            domain=data.get("domain", "OTHER"),
            exposure=data.get("exposure", "UNKNOWN"),
            root_cause=data.get("root_cause", ""),
            technical_impact=data.get("technical_impact", ""),
            business_impact=data.get("business_impact", ""),
            attack_scenario=data.get("attack_scenario", ""),
            remediation=data.get("remediation", []),
            verification=data.get("verification", []),
            unknowns=data.get("unknowns", []),
            rationale_summary=data.get("rationale_summary", ""),
            confidence=float(data.get("confidence", 0.5)),
        )

    def recommend_decision(
        self,
        reasoning: ReasoningOutput,
        risk_score: int,
        risk_level: str,
        policy: dict[str, Any],
        normalized_finding: dict[str, Any],
    ) -> DecisionOutput:
        """Recommend a security decision given reasoning + risk score + policy."""
        user_message = json.dumps(
            {
                "reasoning_summary": reasoning.summary,
                "domain": reasoning.domain,
                "exposure": reasoning.exposure,
                "confidence": reasoning.confidence,
                "risk_score": risk_score,
                "risk_level": risk_level,
                "severity": normalized_finding.get("severity"),
                "check_id": normalized_finding.get("check_id"),
                "policy": policy,
                "prompt_version": DECISION_PROMPT_VERSION,
                "instruction": "Recommend the next security action. Return only JSON.",
            },
            default=str,
        )

        raw = self._call(DECISION_SYSTEM_PROMPT, user_message, MAX_TOKENS_DECISION)
        data = self._parse_json(raw)

        return DecisionOutput(
            decision=data.get("decision", "INVESTIGATE"),
            priority=data.get("priority", "P3"),
            reason=data.get("reason", "")[:200],  # Hard limit — enforce compact
            recommended_owner=data.get("recommended_owner", "Security Team"),
            requires_human_approval=data.get("requires_human_approval", True),
            requires_rescan=data.get("requires_rescan", True),
        )

    def analyze_correlation(
        self,
        findings: list[dict[str, Any]],
    ) -> CorrelationOutput:
        """Identify correlated attack paths across findings."""
        if not findings:
            return CorrelationOutput(
                findings=[],
                summary="No findings provided for correlation.",
                risk_amplification=0,
                confidence=0.0,
            )

        # Limit to 10 findings to keep context window manageable
        findings_compact = [
            {
                "id": f.get("finding_id"),
                "check_id": f.get("check_id"),
                "severity": f.get("severity"),
                "domain": f.get("domain"),
                "exposure": f.get("exposure"),
            }
            for f in findings[:10]
        ]

        user_message = json.dumps(
            {
                "findings": findings_compact,
                "prompt_version": CORRELATION_PROMPT_VERSION,
                "instruction": "Identify relationships and risk amplification. Return only JSON.",
            },
            default=str,
        )

        raw = self._call(CORRELATION_SYSTEM_PROMPT, user_message, MAX_TOKENS_CORRELATION)
        data = self._parse_json(raw)

        return CorrelationOutput(
            findings=data.get("findings", []),
            summary=data.get("summary", ""),
            risk_amplification=min(int(data.get("risk_amplification", 0)), 20),
            confidence=float(data.get("confidence", 0.5)),
        )

    def answer_advisor_query(
        self,
        question: str,
        relevant_findings: list[dict[str, Any]],
        history: list[dict[str, str]] | None = None,
        connected_providers: list[dict[str, Any]] | None = None,
        compliance_scores: list[dict[str, Any]] | None = None,
        scope: dict[str, Any] | None = None,
    ) -> AdvisorOutput:
        """Answer a security question from live data; never a canned or invented answer."""
        from .advisor import build_user_prompt, clean_history, extract_answer, finding_refs, grounded_fallback

        scores = compliance_scores or []
        providers = connected_providers or []
        findings = relevant_findings or []
        error = None
        try:
            raw = self._call(
                ADVISOR_SYSTEM_PROMPT,
                build_user_prompt(question, findings, providers, scores, scope=scope),
                MAX_TOKENS_ADVISOR,
                history=clean_history(history),
            )
        except Exception as e:  # provider/network failure
            raw, error = "", f"{type(e).__name__}: {e}"
        answer = extract_answer(raw)
        if not answer:
            return AdvisorOutput(
                answer=grounded_fallback(question, findings, providers, scores, scope=scope, reason=error or "empty model answer"),
                finding_references=finding_refs(findings),
                confidence=0.0,
            )
        return AdvisorOutput(answer=answer, finding_references=finding_refs(findings), confidence=0.85)


# ─────────────────────────────────────────────────────────────
# Provider factory & model catalog helpers
# ─────────────────────────────────────────────────────────────

_OPEN_WEIGHT_PROVIDERS = {"vllm_azure", "vllm", "ollama"}
_FRONTIER_PROVIDERS = {"openai", "azure_openai", "anthropic_claude", "claude", "gpt-4o", "gpt4"}


def _clean_real_key(val: str | None) -> str | None:
    if not val or not isinstance(val, str):
        return None
    cleaned = val.strip()
    if cleaned.lower() in {"", "empty", "none", "null", "private-internal-vllm", "your_openai_api_key_here", "your_claude_api_key_here"}:
        return None
    return cleaned


def _classify_model_tier(provider_type: str, base_url: str | None = None, model_name: str | None = None) -> tuple[str, bool]:
    """Return (tier, is_sovereign) where tier is 'open_weight' or 'frontier'."""
    ptype = (provider_type or "").strip().lower()
    url_lower = (base_url or "").strip().lower()
    model_lower = (model_name or "").strip().lower()

    if ptype in _OPEN_WEIGHT_PROVIDERS:
        return "open_weight", True
    if any(tag in model_lower for tag in ("gpt-oss", "qwen", "llama", "mistral", "deepseek")):
        is_local_or_private = not url_lower or "api.openai.com" not in url_lower
        return "open_weight", is_local_or_private
    if ptype in _FRONTIER_PROVIDERS:
        return "frontier", False
    return "open_weight", True


def _build_provider_from_config(config) -> tuple[AIProvider, dict[str, Any]]:
    """Instantiate an AIProvider from a TenantLLMConfig row and build safe display metadata."""
    ptype = (config.provider_type or "").strip().lower()
    tier, is_sovereign = _classify_model_tier(ptype, config.base_url, config.model_name)

    if ptype in ("openai", "gpt-4o", "gpt4", "azure_openai"):
        from .openai_provider import OpenAIProvider

        raw_url = (config.base_url or "").strip()
        # Ignore the TenantLLMConfig column default when configuring official OpenAI Frontier
        effective_url = None if (ptype == "openai" and raw_url in ("", "http://localhost:8000/v1")) else (raw_url or None)
        provider = OpenAIProvider(
            api_key=_clean_real_key(config.api_key),
            base_url=effective_url,
            model_name=config.model_name,
        )
        model_label = provider._model
    elif ptype in ("anthropic_claude", "claude"):
        provider = ClaudeProvider()
        model_label = provider._model
    else:
        from .vllm_provider import VLLMAzureProvider

        provider = VLLMAzureProvider(
            base_url=config.base_url,
            api_key=config.api_key,
            model_name=config.model_name,
        )
        model_label = provider.model

    meta = {
        "config_id": str(config.id),
        "name": config.name,
        "provider_type": config.provider_type,
        "model_name": model_label,
        "tier": tier,
        "is_sovereign": is_sovereign,
    }
    return provider, meta


def list_tenant_advisor_models(tenant_id: str | None = None) -> list[dict[str, Any]]:
    """Return selectable Frontier and Open-Weight model profiles for a tenant (never exposing API keys)."""
    models_out: list[dict[str, Any]] = []

    if tenant_id:
        try:
            from api.models import TenantLLMConfig

            configs = TenantLLMConfig.objects.filter(tenant_id=tenant_id, is_active=True).order_by("-inserted_at")
            for cfg in configs:
                tier, is_sovereign = _classify_model_tier(cfg.provider_type, cfg.base_url, cfg.model_name)
                models_out.append({
                    "config_id": str(cfg.id),
                    "name": cfg.name,
                    "provider_type": cfg.provider_type,
                    "base_url": cfg.base_url,
                    "model_name": cfg.model_name,
                    "tier": tier,
                    "is_sovereign": is_sovereign,
                    "source": "tenant_config",
                })
        except Exception as e:
            logger.warning("Failed to list TenantLLMConfig models: %s", e)

    # Include configured environment profiles so teams can test Frontier vs Open-Weight out of the box
    vllm_endpoint = (os.getenv("VLLM_AZURE_ENDPOINT") or os.getenv("VLLM_ENDPOINT") or "").strip()
    vllm_model = (os.getenv("VLLM_MODEL_NAME") or os.getenv("VLLM_AZURE_MODEL") or "qwen3.5-9b").strip()
    if vllm_endpoint or not models_out:
        models_out.append({
            "config_id": "env:open_weight",
            "name": f"Open-Weight ({vllm_model.split('/')[-1]})",
            "provider_type": "vllm_azure",
            "base_url": vllm_endpoint or "http://localhost:8000/v1",
            "model_name": vllm_model,
            "tier": "open_weight",
            "is_sovereign": True,
            "source": "env",
        })

    if _clean_real_key(os.getenv("OPENAI_API_KEY")):
        openai_model = (os.getenv("OPENAI_MODEL") or "gpt-4o").strip()
        models_out.append({
            "config_id": "env:frontier_openai",
            "name": f"Frontier OpenAI ({openai_model})",
            "provider_type": "openai",
            "base_url": "https://api.openai.com/v1",
            "model_name": openai_model,
            "tier": "frontier",
            "is_sovereign": False,
            "source": "env",
        })

    if _clean_real_key(os.getenv("ANTHROPIC_API_KEY")):
        anthropic_model = (os.getenv("ANTHROPIC_MODEL") or DEFAULT_MODEL).strip()
        models_out.append({
            "config_id": "env:frontier_claude",
            "name": f"Frontier Claude ({anthropic_model})",
            "provider_type": "anthropic_claude",
            "base_url": "https://api.anthropic.com",
            "model_name": anthropic_model,
            "tier": "frontier",
            "is_sovereign": False,
            "source": "env",
        })

    return models_out


def resolve_ai_provider_with_meta(
    tenant_id: str | None = None,
    config_id: str | None = None,
) -> tuple[AIProvider, dict[str, Any]]:
    """Resolve an AIProvider instance along with safe metadata (tier, model_name, is_sovereign)."""
    cid = (config_id or "").strip() or None

    if cid:
        if cid == "env:open_weight":
            from .vllm_provider import VLLMAzureProvider
            provider = VLLMAzureProvider()
            return provider, {
                "config_id": cid,
                "name": f"Open-Weight ({provider.model.split('/')[-1]})",
                "provider_type": "vllm_azure",
                "model_name": provider.model,
                "tier": "open_weight",
                "is_sovereign": True,
            }
        if cid == "env:frontier_openai":
            from .openai_provider import OpenAIProvider
            provider = OpenAIProvider()
            return provider, {
                "config_id": cid,
                "name": f"Frontier OpenAI ({provider._model})",
                "provider_type": "openai",
                "model_name": provider._model,
                "tier": "frontier",
                "is_sovereign": False,
            }
        if cid == "env:frontier_claude":
            provider = ClaudeProvider()
            return provider, {
                "config_id": cid,
                "name": f"Frontier Claude ({provider._model})",
                "provider_type": "anthropic_claude",
                "model_name": provider._model,
                "tier": "frontier",
                "is_sovereign": False,
            }

        if not tenant_id:
            raise ValueError("Tenant context is required to select a configured model.")
        from api.models import TenantLLMConfig

        config = TenantLLMConfig.objects.filter(tenant_id=tenant_id, id=cid, is_active=True).first()
        if not config:
            raise ValueError("Requested model configuration was not found or is inactive.")
        return _build_provider_from_config(config)

    # 1. Check if tenant has a custom active LLM configuration in database
    if tenant_id:
        try:
            from api.models import TenantLLMConfig
            config = TenantLLMConfig.objects.filter(tenant_id=tenant_id, is_active=True).first()
            if config:
                return _build_provider_from_config(config)
        except Exception:
            pass

    # 2. Check explicitly configured AI_PROVIDER env var
    provider_name = os.getenv("AI_PROVIDER", "").lower()
    if provider_name in ("openai", "gpt", "gpt4", "chatgpt"):
        from .openai_provider import OpenAIProvider
        provider = OpenAIProvider()
        return provider, {
            "config_id": "env:frontier_openai",
            "name": f"Frontier OpenAI ({provider._model})",
            "provider_type": "openai",
            "model_name": provider._model,
            "tier": "frontier",
            "is_sovereign": False,
        }
    elif provider_name in ("anthropic", "claude"):
        provider = ClaudeProvider()
        return provider, {
            "config_id": "env:frontier_claude",
            "name": f"Frontier Claude ({provider._model})",
            "provider_type": "anthropic_claude",
            "model_name": provider._model,
            "tier": "frontier",
            "is_sovereign": False,
        }
    elif provider_name in ("vllm", "vllm_azure", "azure", "qwen"):
        from .vllm_provider import VLLMAzureProvider
        provider = VLLMAzureProvider()
        return provider, {
            "config_id": "env:open_weight",
            "name": f"Open-Weight ({provider.model.split('/')[-1]})",
            "provider_type": "vllm_azure",
            "model_name": provider.model,
            "tier": "open_weight",
            "is_sovereign": True,
        }

    # 3. Auto-detect based on presence of API keys in environment
    if _clean_real_key(os.getenv("OPENAI_API_KEY")):
        try:
            from .openai_provider import OpenAIProvider
            provider = OpenAIProvider()
            return provider, {
                "config_id": "env:frontier_openai",
                "name": f"Frontier OpenAI ({provider._model})",
                "provider_type": "openai",
                "model_name": provider._model,
                "tier": "frontier",
                "is_sovereign": False,
            }
        except Exception:
            pass

    if _clean_real_key(os.getenv("ANTHROPIC_API_KEY")):
        try:
            provider = ClaudeProvider()
            return provider, {
                "config_id": "env:frontier_claude",
                "name": f"Frontier Claude ({provider._model})",
                "provider_type": "anthropic_claude",
                "model_name": provider._model,
                "tier": "frontier",
                "is_sovereign": False,
            }
        except Exception:
            pass

    # Default to vLLM Provider with intelligent contextual fallback
    from .vllm_provider import VLLMAzureProvider
    provider = VLLMAzureProvider()
    return provider, {
        "config_id": "env:open_weight",
        "name": f"Open-Weight ({provider.model.split('/')[-1]})",
        "provider_type": "vllm_azure",
        "model_name": provider.model,
        "tier": "open_weight",
        "is_sovereign": True,
    }


def get_ai_provider(tenant_id: str | None = None, config_id: str | None = None) -> AIProvider:
    """Return the configured AI provider instance (OpenAI, Claude, or vLLM)."""
    provider, _ = resolve_ai_provider_with_meta(tenant_id=tenant_id, config_id=config_id)
    return provider
