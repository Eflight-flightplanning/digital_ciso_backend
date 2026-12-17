"""
OpenAI Provider for Digital CISO Platform
Supports official OpenAI models (GPT-4o, GPT-4o-mini) and OpenAI-compatible endpoints (Groq, Ollama, OpenRouter).
"""
from __future__ import annotations

import json
import logging
import os
import re
from typing import Any

from .prompts import (
    ADVISOR_SYSTEM_PROMPT,
    CORRELATION_SYSTEM_PROMPT,
    DECISION_SYSTEM_PROMPT,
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

DEFAULT_OPENAI_MODEL = "gpt-4o"
DEFAULT_FALLBACK_MODELS = ["gpt-4o-mini", "gpt-4-turbo", "gpt-3.5-turbo"]


class OpenAIProvider(AIProvider):
    """OpenAI API implementation of AIProvider."""

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        model_name: str | None = None,
    ) -> None:
        try:
            from openai import OpenAI

            key = api_key or self._get_api_key()
            kwargs: dict[str, Any] = {"api_key": key}
            if base_url:
                kwargs["base_url"] = base_url

            self._client = OpenAI(**kwargs)
            self._explicit_model = bool(model_name and model_name.strip())
            self._has_custom_base_url = bool(base_url and base_url.strip())
            self._model = model_name.strip() if self._explicit_model else os.getenv("OPENAI_MODEL", DEFAULT_OPENAI_MODEL)
        except ImportError as e:
            logger.error("openai package required: %s", e)
            raise RuntimeError("openai package required. Install with: pip install openai") from e

    @staticmethod
    def _get_api_key() -> str:
        """Read API key from Django settings or environment."""
        try:
            from django.conf import settings
            key = getattr(settings, "OPENAI_API_KEY", None)
            if key and key != "your_openai_api_key_here":
                return key
        except Exception:
            pass
        key = os.getenv("OPENAI_API_KEY")
        if not key or key == "your_openai_api_key_here":
            raise RuntimeError("OPENAI_API_KEY not configured. Set in .env or AI Settings.")
        return key

    def _call(
        self,
        system: str,
        user_message: str,
        max_tokens: int = 1500,
        history: list[dict[str, str]] | None = None,
        json_mode: bool = True,
    ) -> str:
        """Call OpenAI with model fallback when using default OpenAI models, and multi-turn history."""
        if getattr(self, "_explicit_model", False) or getattr(self, "_has_custom_base_url", False):
            models_to_try = [self._model]
        else:
            models_to_try = [self._model] + [m for m in DEFAULT_FALLBACK_MODELS if m != self._model]
        last_exception = None

        messages = [{"role": "system", "content": system}]
        if history:
            for item in history[-6:]:
                role = item.get("role") or item.get("sender")
                content = item.get("content") or ""
                if role in ("user", "assistant") and content:
                    messages.append({"role": role, "content": content})
        messages.append({"role": "user", "content": user_message})

        for model in models_to_try:
            try:
                response = self._client.chat.completions.create(
                    model=model,
                    messages=messages,
                    temperature=0.1 if json_mode else 0.3,
                    max_tokens=max_tokens,
                    **({"response_format": {"type": "json_object"}} if json_mode else {"presence_penalty": 0.3, "frequency_penalty": 0.3}),
                )
                return response.choices[0].message.content or "{}"
            except Exception as e:
                last_exception = e
                logger.warning("OpenAI model %s failed: %s, trying fallback...", model, e)
                continue

        if last_exception:
            raise last_exception
        return "{}"

    def _parse_json(self, raw: str) -> dict[str, Any]:
        """Parse JSON response safely."""
        text = raw.strip()
        if text.startswith("```"):
            lines = text.split("\n")
            text = "\n".join(lines[1:-1] if lines[-1].startswith("```") else lines[1:])
        text = text.strip()

        match = re.search(r"(\{[\s\S]*\})", text)
        if match:
            text = match.group(1)

        try:
            return json.loads(text)
        except Exception:
            return {"raw_text": text}

    def analyze_finding(
        self,
        normalized_finding: dict[str, Any],
        context: dict[str, Any],
    ) -> ReasoningOutput:
        user_message = (
            f"Normalized Finding:\n{json.dumps(normalized_finding, indent=2)}\n\n"
            f"Context:\n{json.dumps(context, indent=2)}"
        )
        raw = self._call(REASONING_SYSTEM_PROMPT, user_message, 1500)
        data = self._parse_json(raw)
        return ReasoningOutput(
            summary=data.get("summary", ""),
            domain=data.get("domain", "General Security"),
            exposure=data.get("exposure", "Internal"),
            root_cause=data.get("root_cause", ""),
            technical_impact=data.get("technical_impact", ""),
            business_impact=data.get("business_impact", ""),
            attack_scenario=data.get("attack_scenario", ""),
            confidence=float(data.get("confidence", 0.9)),
            raw_response=data,
        )

    def recommend_decision(
        self,
        reasoning: ReasoningOutput,
        risk_score: int,
        risk_level: str,
        policy: dict[str, Any],
        normalized_finding: dict[str, Any],
    ) -> DecisionOutput:
        user_message = (
            f"Reasoning:\n{json.dumps(reasoning.to_dict(), indent=2)}\n\n"
            f"Risk Score: {risk_score} ({risk_level})\n"
            f"Policy:\n{json.dumps(policy, indent=2)}\n\n"
            f"Finding:\n{json.dumps(normalized_finding, indent=2)}"
        )
        raw = self._call(DECISION_SYSTEM_PROMPT, user_message, 400)
        data = self._parse_json(raw)
        return DecisionOutput(
            decision=str(data.get("decision") or data.get("action") or "REVIEW_REQUIRED"),
            priority=str(data.get("priority") or "P2"),
            reason=str(data.get("reason") or data.get("rationale") or ""),
            recommended_owner=str(data.get("recommended_owner") or "Security Team"),
            requires_human_approval=bool(data.get("requires_human_approval", True)),
            requires_rescan=bool(data.get("requires_rescan", False)),
        )

    def analyze_correlation(
        self,
        findings: list[dict[str, Any]],
    ) -> CorrelationOutput:
        user_message = f"Findings to correlate:\n{json.dumps(findings, indent=2)}"
        raw = self._call(CORRELATION_SYSTEM_PROMPT, user_message, 500)
        data = self._parse_json(raw)
        return CorrelationOutput(
            findings=data.get("findings", [f.get("id", "") for f in findings]),
            summary=str(data.get("summary", "")),
            risk_amplification=int(data.get("risk_amplification", 0)),
            confidence=float(data.get("confidence", 0.85)),
        )

    def decide_action(
        self,
        finding_id: str,
        reasoning_output: ReasoningOutput,
        policy_rules: list[dict[str, Any]],
        context: dict[str, Any],
    ) -> DecisionOutput:
        return self.recommend_decision(
            reasoning_output,
            risk_score=int(context.get("risk_score", 50)),
            risk_level=str(context.get("risk_level", "MEDIUM")),
            policy={"rules": policy_rules},
            normalized_finding={"id": finding_id, **context},
        )

    def correlate_findings(
        self,
        findings: list[dict[str, Any]],
        network_topology: dict[str, Any],
    ) -> CorrelationOutput:
        return self.analyze_correlation(findings)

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
                1800,
                history=clean_history(history),
                json_mode=False,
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

