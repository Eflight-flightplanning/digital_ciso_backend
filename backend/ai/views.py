"""
AI API Views for Digital CISO

All views require authentication (via Prowler's existing JWT auth).
All AI calls go through the service — never direct from request to Claude.

Endpoints:
  POST /ai/findings/{id}/analyze    — Trigger AI analysis
  GET  /ai/findings/{id}/assessment — Get cached AI assessment
  GET  /ai/findings/{id}/decision   — Get security decision
  GET  /ai/decisions                — Decision log (paginated)
  PATCH /ai/decisions/{id}          — Submit human review
  POST /ai/advisor/query            — AI Advisor query
"""
from __future__ import annotations

import logging
import os
import re
from typing import Any

from django.http import JsonResponse
from rest_framework import status
from rest_framework.decorators import action
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.parsers import JSONParser
from rest_framework_json_api.parsers import JSONParser as JSONAPIParser
from rest_framework.renderers import JSONRenderer
from rest_framework_json_api.renderers import JSONRenderer as JSONAPIRenderer

logger = logging.getLogger(__name__)


def _ai_unavailable_response() -> JsonResponse:
    """Return a graceful 503 when AI service is unavailable."""
    return JsonResponse(
        {
            "errors": [
                {
                    "status": "503",
                    "title": "AI Service Unavailable",
                    "detail": (
                        "AI analysis is temporarily unavailable. "
                        "Prowler finding data is still accessible from other endpoints."
                    ),
                }
            ]
        },
        status=503,
        content_type="application/vnd.api+json",
    )


def _is_ai_enabled() -> bool:
    return os.getenv("AI_ENABLED", "true").lower() == "true"


def _json_api_success(data: dict[str, Any], resource_type: str, resource_id: str) -> Response:
    """Wrap data in a JSON:API response envelope."""
    return Response(
        {
            "type": resource_type,
            "id": resource_id,
            "attributes": data,
        },
        status=status.HTTP_200_OK,
        content_type="application/vnd.api+json",
    )


def _json_api_list(items: list[dict[str, Any]], resource_type: str, total: int, page: int, page_size: int) -> Response:
    """Wrap list data in a JSON:API response envelope with pagination."""
    return Response(
        {
            "data": [
                {"type": resource_type, "id": item.get("id", ""), "attributes": item}
                for item in items
            ],
            "meta": {
                "pagination": {
                    "count": total,
                    "page": page,
                    "pages": (total + page_size - 1) // page_size if page_size else 1,
                    "next": page * page_size < total,
                    "previous": page > 1,
                }
            },
        },
        status=status.HTTP_200_OK,
        content_type="application/vnd.api+json",
    )


from rest_framework.exceptions import NotAuthenticated, PermissionDenied
from rest_framework.permissions import IsAuthenticated


def _request_tenant_id(request) -> str:
    """Tenant of the authenticated caller (JWT / API-key claim). Never guessed."""
    tid = getattr(request, "tenant_id", None)
    auth = getattr(request, "auth", None)
    if not tid and auth is not None and hasattr(auth, "get"):
        tid = auth.get("tenant_id")
    if not tid:
        raise PermissionDenied("No tenant associated with this credential.")
    return str(tid)


class TenantScopedAPIView(APIView):
    """Authenticated-only APIView; subclasses must scope queries by tenant."""

    permission_classes = [IsAuthenticated]
    throttle_scope = "ai"

    def initial(self, request, *args, **kwargs):
        # Runs after authentication/permission checks and outside any
        # view-level try/except, so a missing tenant is a clean 403.
        super().initial(request, *args, **kwargs)
        self.tenant_id = _request_tenant_id(request)
        if not getattr(request, "tenant_id", None):
            request.tenant_id = self.tenant_id

class AIFindingAnalysisView(TenantScopedAPIView):
    """
    POST /ai/findings/{finding_id}/analyze
    Trigger AI analysis for a Prowler finding.
    """

    def post(self, request: Request, finding_id: str) -> Response:
        if not _is_ai_enabled():
            return _ai_unavailable_response()

        try:
            from ai.service import ai_analysis_service
            from api.models import Finding

            # Fetch Prowler finding (authoritative source)
            try:
                finding = Finding.objects.get(id=finding_id, tenant_id=self.tenant_id)
            except Finding.DoesNotExist:
                return Response(
                    {
                        "errors": [
                            {
                                "status": "404",
                                "title": "Finding Not Found",
                                "detail": f"Finding {finding_id} not found.",
                            }
                        ]
                    },
                    status=404,
                    content_type="application/vnd.api+json",
                )

            # Build finding data dict compatible with normalizer
            finding_data = _finding_to_dict(finding)
            force = request.data.get("force_reanalysis", False)

            result = ai_analysis_service.analyze(
                finding_id=str(finding.id),
                finding_data=finding_data,
                force_reanalysis=bool(force),
                tenant_id=str(finding.tenant_id),
            )

            if result.get("error"):
                logger.warning("AI analysis error for %s: %s", finding_id, result["error"])
                return _ai_unavailable_response()

            return Response(
                {
                    "data": {
                        "type": "ai-analysis",
                        "id": finding_id,
                        "attributes": {
                            "from_cache": result.get("from_cache", False),
                            "assessment_id": result.get("assessment", {}).get("id"),
                            "decision_id": result.get("decision", {}).get("id"),
                            "risk_score": result.get("decision", {}).get("risk_score"),
                            "risk_level": result.get("decision", {}).get("risk_level"),
                        },
                    }
                },
                status=status.HTTP_202_ACCEPTED,
                content_type="application/vnd.api+json",
            )

        except Exception as e:
            logger.error("AI analyze endpoint error: %s", e)
            return _ai_unavailable_response()


class AIFindingAssessmentView(TenantScopedAPIView):
    """
    GET /ai/findings/{finding_id}/assessment
    Retrieve cached AI assessment for a finding.
    """

    def get(self, request: Request, finding_id: str) -> Response:
        if not _is_ai_enabled():
            return _ai_unavailable_response()

        try:
            from api.models import AIAssessment
            from ai.service import ai_analysis_service

            assessment = AIAssessment.objects.filter(finding_id=finding_id, tenant_id=self.tenant_id).first()
            if not assessment:
                return Response(
                    {
                        "errors": [
                            {
                                "status": "404",
                                "title": "No AI Assessment",
                                "detail": "No AI assessment found for this finding. Trigger analysis to generate one.",
                            }
                        ]
                    },
                    status=404,
                    content_type="application/vnd.api+json",
                )

            data = ai_analysis_service._assessment_to_dict(assessment)
            return _json_api_success(data, "ai-assessments", str(assessment.id))
        except Exception as e:
            logger.error("AI assessment view error: %s", e)
            return _ai_unavailable_response()


class AIFindingDecisionView(TenantScopedAPIView):
    """
    GET /ai/findings/{finding_id}/decision
    Retrieve security decision for a finding.
    """

    def get(self, request: Request, finding_id: str) -> Response:
        if not _is_ai_enabled():
            return _ai_unavailable_response()

        try:
            from api.models import SecurityDecision
            from ai.service import ai_analysis_service

            decision = SecurityDecision.objects.filter(finding_id=finding_id, tenant_id=self.tenant_id).first()
            if not decision:
                return Response(
                    {"errors": [{"status": "404", "title": "No Decision", "detail": "No decision found."}]},
                    status=404,
                    content_type="application/vnd.api+json",
                )

            data = ai_analysis_service._decision_to_dict(decision)
            return _json_api_success(data, "security-decisions", str(decision.id))
        except Exception as e:
            logger.error("AI decision view error: %s", e)
            return _ai_unavailable_response()


class AIDecisionLogView(TenantScopedAPIView):
    """
    GET /ai/decisions — List all decisions (paginated)
    """

    def get(self, request: Request) -> Response:
        if not _is_ai_enabled():
            return _ai_unavailable_response()

        try:
            from api.models import SecurityDecision
            from ai.service import ai_analysis_service

            page = int(request.query_params.get("page[number]", 1))
            page_size = int(request.query_params.get("page[size]", 20))

            qs = SecurityDecision.objects.filter(tenant_id=self.tenant_id).order_by("-inserted_at")

            # Filters
            prio = request.query_params.get("filter[priority]")
            if prio:
                qs = qs.filter(priority=prio)
            review_status = request.query_params.get("filter[human_review_status]")
            if review_status:
                qs = qs.filter(human_review_status=review_status)
            dec = request.query_params.get("filter[decision]")
            if dec:
                qs = qs.filter(decision=dec)

            total = qs.count()
            start = (page - 1) * page_size
            end = start + page_size
            decisions = qs[start:end]

            items = [ai_analysis_service._decision_to_dict(d) for d in decisions]
            return _json_api_list(items, "security-decisions", total, page, page_size)
        except Exception as e:
            logger.error("Decision log view error: %s", e)
            return _ai_unavailable_response()


class AIDecisionDetailView(TenantScopedAPIView):
    """
    PATCH /ai/decisions/{decision_id} — Submit human review
    """

    def patch(self, request: Request, decision_id: str) -> Response:
        if not _is_ai_enabled():
            return _ai_unavailable_response()

        try:
            from django.utils import timezone
            from api.models import SecurityDecision
            from ai.service import ai_analysis_service

            decision = SecurityDecision.objects.filter(id=decision_id, tenant_id=self.tenant_id).first()
            if not decision:
                return Response(
                    {"errors": [{"status": "404", "title": "Not Found", "detail": "Decision not found."}]},
                    status=404,
                    content_type="application/vnd.api+json",
                )

            data = request.data.get("data", {}).get("attributes", request.data)
            status_val = data.get("human_review_status")
            if status_val:
                decision.human_review_status = status_val
                decision.reviewed_at = timezone.now()
                if request.user and request.user.is_authenticated:
                    decision.reviewed_by = getattr(request.user, "email", str(request.user))
                else:
                    decision.reviewed_by = data.get("assigned_to", "Reviewer")

            notes = data.get("notes")
            if notes and status_val and "REJECTED" in status_val:
                decision.remediation_status = "REJECTED"
            elif notes and status_val and "MODIFIED" in status_val:
                decision.remediation_status = "RISK_ACCEPTED"

            decision.save()

            out_data = ai_analysis_service._decision_to_dict(decision)
            return _json_api_success(out_data, "security-decisions", str(decision.id))
        except Exception as e:
            logger.error("Decision detail patch error: %s", e)
            return _ai_unavailable_response()


class AIDecisionCreateJiraTicketView(TenantScopedAPIView):
    """
    POST /ai/decisions/{decision_id}/jira-ticket

    Create a real Jira ticket for this decision's finding using the
    tenant's existing connected Jira integration (see
    tasks/jobs/integrations.py::send_findings_to_jira — the same code path
    the manual Findings-page "send to Jira" flow uses). Idempotent: if a
    ticket was already created for this decision, returns the existing one
    instead of creating a duplicate.
    """

    def post(self, request: Request, decision_id: str) -> Response:
        try:
            from api.db_utils import rls_transaction
            from api.models import Integration, SecurityDecision

            tenant_id = self.tenant_id
            if not tenant_id:
                return Response(
                    {"errors": [{"status": "400", "title": "No tenant resolved for this request."}]},
                    status=400,
                    content_type="application/vnd.api+json",
                )

            # Enforce RBAC: Read-Only / Auditor accounts cannot dispatch Jira remediation tickets.
            from api.rbac.permissions import is_admin_or_owner, get_role, Permissions
            tenant_str = str(tenant_id)
            if not is_admin_or_owner(request.user, tenant_str):
                user_has_perm = False
                try:
                    role = get_role(request.user, tenant_str)
                    role_name = (getattr(role, "name", "") or "").lower()
                    is_auditor = any(k in role_name for k in ("auditor", "read-only", "readonly", "viewer"))
                    if not is_auditor and getattr(role, Permissions.MANAGE_INTEGRATIONS.value, False):
                        user_has_perm = True
                except Exception:
                    user_has_perm = False

                if not user_has_perm:
                    return Response(
                        {
                            "errors": [
                                {
                                    "status": "403",
                                    "title": "Permission Denied",
                                    "detail": "Read-only auditor accounts are not permitted to dispatch Jira remediation tickets.",
                                }
                            ]
                        },
                        status=403,
                        content_type="application/vnd.api+json",
                    )

            with rls_transaction(tenant_id):
                decision = SecurityDecision.objects.filter(
                    id=decision_id, tenant_id=tenant_id
                ).first()
                if not decision:
                    return Response(
                        {"errors": [{"status": "404", "title": "Not Found", "detail": "Decision not found."}]},
                        status=404,
                        content_type="application/vnd.api+json",
                    )

                # Idempotent — don't spam a new ticket on repeat clicks.
                if decision.jira_ticket_key:
                    from ai.service import ai_analysis_service
                    return _json_api_success(
                        ai_analysis_service._decision_to_dict(decision),
                        "security-decisions",
                        str(decision.id),
                    )

                integration = Integration.objects.filter(
                    tenant_id=tenant_id,
                    integration_type=Integration.IntegrationChoices.JIRA,
                    enabled=True,
                    connected=True,
                ).first()
                if integration is None:
                    return Response(
                        {"errors": [{"status": "400", "title": "No connected Jira integration is configured for this tenant."}]},
                        status=400,
                        content_type="application/vnd.api+json",
                    )

                body = request.data.get("data", {}).get("attributes", request.data) if isinstance(request.data, dict) else {}
                project_key = body.get("project_key") or integration.configuration.get("default_project_key")
                issue_type = body.get("issue_type") or integration.configuration.get("default_issue_type")
                if not project_key or not issue_type:
                    return Response(
                        {"errors": [{"status": "400", "title": "project_key/issue_type not provided and no default is configured on the Jira integration."}]},
                        status=400,
                        content_type="application/vnd.api+json",
                    )

            from tasks.jobs.integrations import send_findings_to_jira

            result = send_findings_to_jira(
                tenant_id=str(tenant_id),
                integration_id=str(integration.id),
                project_key=project_key,
                issue_type=issue_type,
                finding_ids=[str(decision.finding_id)],
            )

            ticket = result.get("tickets", {}).get(str(decision.finding_id))
            if not ticket:
                return Response(
                    {"errors": [{"status": "502", "title": "Jira ticket creation failed", "detail": result.get("error", "Unknown error.")}]},
                    status=502,
                    content_type="application/vnd.api+json",
                )

            with rls_transaction(tenant_id):
                decision.jira_ticket_key = ticket["key"]
                decision.jira_ticket_url = ticket["url"]
                decision.save(update_fields=["jira_ticket_key", "jira_ticket_url", "updated_at"])

            from ai.service import ai_analysis_service
            return _json_api_success(
                ai_analysis_service._decision_to_dict(decision),
                "security-decisions",
                str(decision.id),
            )
        except Exception as e:
            logger.error("Create Jira ticket error: %s", e)
            return Response(
                {"errors": [{"status": "500", "title": "Failed to create Jira ticket", "detail": str(e)}]},
                status=500,
                content_type="application/vnd.api+json",
            )


def _prepare_advisor_context(request: Request) -> tuple[dict[str, Any] | None, Response | None]:
    """Parse advisor request payload, sanitize input, enforce RBAC scope, and retrieve grounded context."""
    raw_data = request.data
    if isinstance(raw_data, dict):
        _attrs = raw_data.get("data", {}).get("attributes", {}) if isinstance(raw_data.get("data"), dict) else raw_data.get("attributes", {})
        if not isinstance(_attrs, dict):
            _attrs = {}
        question = (raw_data.get("question") or _attrs.get("question") or "").strip()
        history = raw_data.get("history") or _attrs.get("history") or []
        scope_name = str(_attrs.get("scope") or raw_data.get("scope") or "").strip().lower() or None
        raw_prov = _attrs.get("provider") or raw_data.get("provider")
        config_id = str(_attrs.get("config_id") or raw_data.get("config_id") or "").strip() or None
        config_a_id = str(_attrs.get("config_a_id") or raw_data.get("config_a_id") or "").strip() or None
        config_b_id = str(_attrs.get("config_b_id") or raw_data.get("config_b_id") or "").strip() or None
    else:
        question = ""
        history = []
        scope_name = None
        raw_prov = None
        config_id = None
        config_a_id = None
        config_b_id = None

    if not isinstance(history, list):
        history = []

    if not question:
        return None, Response(
            {"errors": [{"status": "400", "title": "Bad Request", "detail": "question is required"}]},
            status=400,
            content_type="application/vnd.api+json",
        )

    if len(question) > 1000:
        return None, Response(
            {"errors": [{"status": "400", "title": "Bad Request", "detail": "question too long (max 1000 chars)"}]},
            status=400,
            content_type="application/vnd.api+json",
        )

    if scope_name not in (None, "oracle_saas"):
        return None, Response(
            {"errors": [{"status": "400", "title": "Bad Request", "detail": "unknown scope"}]},
            status=400,
            content_type="application/vnd.api+json",
        )

    from ai.sanitizer import sanitizer

    clean_question = sanitizer.sanitize_string(question)
    q_lower = clean_question.lower()
    detected_provs = []
    if any(k in q_lower for k in ("oracle saas", "oracle_saas", "oracale saas", "fusion", "erp", "hcm", "saas", "sod matrix", "toxic combination", "idcs")):
        detected_provs.append("oracle_saas")
    if any(k in q_lower for k in ("oci", "oracle cloud", "oraclecloud", "oracale cloud", "tenancy", "compartment", "vcn", "security zone", "object storage bucket")):
        detected_provs.append("oraclecloud")
    if any(k in q_lower for k in ("azure", "entra", "entra id", "defender", "virtual machine", "vnet", "nsg", "microsoft", "active directory", "iam account", "iam accounts", "privilege escalation", "subscription", "blob storage", "key vault", "app service", "appservice", "app_http", "http_logs", "webapp", "app_")):
        detected_provs.append("azure")
    if any(k in q_lower for k in ("aws", "amazon", "s3", "ec2", "iam role", "cloudwatch", "guardduty", "cloudtrail", "dynamodb", "sqs", "sns", "lambda", "rds", "kms", "route53")):
        detected_provs.append("aws")
    if any(k in q_lower for k in ("gcp", "google cloud", "bigquery", "cloud storage", "gke", "cloud function", "cloud sql", "service account")):
        detected_provs.append("gcp")
    if any(k in q_lower for k in ("k8s", "kubernetes", "pod", "deployment", "clusterrole", "kube-apiserver", "daemonset", "statefulset", "ingress", "serviceaccount")):
        detected_provs.append("kubernetes")
    if any(k in q_lower for k in ("github", "repository", "branch protection", "github actions", "dependabot", "codeql")):
        detected_provs.append("github")
    if any(k in q_lower for k in ("m365", "microsoft 365", "office 365", "exchange online", "sharepoint", "intune")):
        detected_provs.append("m365")
    if any(k in q_lower for k in ("alibaba", "aliyun", "actiontrail")):
        detected_provs.append("alibabacloud")
    if any(k in q_lower for k in ("cloudflare", "dnssec", "waf ruleset")):
        detected_provs.append("cloudflare")
    if any(k in q_lower for k in ("okta", "okta user", "okta application")):
        detected_provs.append("okta")

    provider_filter = None
    if scope_name:
        provider_filter = scope_name
    elif len(detected_provs) == 1 and not any(m in q_lower for m in ("multi-cloud", "multicloud", "all cloud", "across", "both", "overall", "compare", "posture")):
        provider_filter = detected_provs[0]
    elif len(detected_provs) > 1 or any(m in q_lower for m in ("multi-cloud", "multicloud", "all cloud", "across", "both", "overall", "compare", "posture")):
        provider_filter = None
    elif raw_prov:
        p_lower = str(raw_prov).strip().lower()
        prov_aliases = {
            "oracle_saas": "oracle_saas", "oracle-saas": "oracle_saas", "fusion": "oracle_saas",
            "fusion_saas": "oracle_saas", "fusion-saas": "oracle_saas", "oracle fusion saas": "oracle_saas", "oracle saas": "oracle_saas",
            "oci": "oraclecloud", "oracle": "oraclecloud", "oraclecloud": "oraclecloud",
            "azure": "azure", "az": "azure",
            "aws": "aws", "amazon": "aws",
            "gcp": "gcp", "google": "gcp", "googlecloud": "gcp",
            "k8s": "kubernetes", "kubernetes": "kubernetes",
            "github": "github", "gh": "github",
            "m365": "m365", "microsoft365": "m365", "o365": "m365", "office365": "m365",
            "alibabacloud": "alibabacloud", "alibaba": "alibabacloud", "aliyun": "alibabacloud",
            "cloudflare": "cloudflare", "cf": "cloudflare",
            "okta": "okta",
        }
        provider_filter = prov_aliases.get(p_lower, p_lower)

    tenant_id = _request_tenant_id(request)

    connected_providers = []
    try:
        from api.models import Provider
        prov_qs = Provider.objects.all()
        if tenant_id:
            prov_qs = prov_qs.filter(tenant_id=tenant_id)
        for p in prov_qs:
            connected_providers.append({
                "id": str(p.id),
                "provider": str(p.provider).lower(),
                "alias": str(p.alias or p.provider),
                "uid": str(p.uid or ""),
            })
    except Exception as pe:
        logger.warning("Could not fetch connected providers for advisor: %s", pe)

    compliance_scores = []
    try:
        from api.models import ComplianceOverview
        co_qs = ComplianceOverview.objects.select_related("scan__provider").order_by("-inserted_at")
        if tenant_id:
            co_qs = co_qs.filter(tenant_id=tenant_id)
        latest_scan: dict[tuple, Any] = {}
        agg: dict[tuple, dict[str, Any]] = {}
        for co in co_qs[:2000]:
            prov = co.scan.provider.provider if (co.scan and co.scan.provider) else ""
            key = (prov, co.compliance_id)
            latest_scan.setdefault(key, co.scan_id)
            if latest_scan[key] != co.scan_id:
                continue
            a = agg.setdefault(key, {
                "provider": prov,
                "framework": co.framework,
                "compliance_id": co.compliance_id,
                "version": co.version or "",
                "passed": 0, "failed": 0, "manual": 0, "total": 0,
            })
            a["passed"] += co.requirements_passed or 0
            a["failed"] += co.requirements_failed or 0
            a["manual"] += co.requirements_manual or 0
            a["total"] = max(a["total"], co.total_requirements or 0)
        for a in agg.values():
            evaluated = a["passed"] + a["failed"]
            a["score"] = round(a["passed"] / evaluated * 100) if evaluated else 0
            compliance_scores.append(a)
    except Exception as ce:
        logger.warning("Could not fetch compliance overviews for advisor: %s", ce)

    allowed_providers = _visible_provider_types(request, tenant_id)
    if allowed_providers is not None:
        connected_providers = [p for p in connected_providers if p["provider"] in allowed_providers]
        compliance_scores = [s for s in compliance_scores if s.get("provider") in allowed_providers]
        if scope_name and scope_name not in allowed_providers:
            return None, Response(
                {"errors": [{"status": "403", "title": "Forbidden", "detail": "Your role has no access to this environment."}]},
                status=403,
                content_type="application/vnd.api+json",
            )

    scope = None
    if scope_name == "oracle_saas":
        connected_providers = [p for p in connected_providers if p["provider"] == "oracle_saas"]
        compliance_scores = [
            s for s in compliance_scores
            if s.get("provider") == "oracle_saas" and (s.get("passed", 0) + s.get("failed", 0)) > 0
        ]
        scope = _oracle_saas_scope(tenant_id, clean_question, history)
        aliases = scope.pop("_aliases", None) or {}
        if aliases:
            history = _alias_history(history, aliases)
    else:
        aliases = {}

    relevant_findings = _retrieve_relevant_findings(
        request, clean_question, provider=provider_filter, history=history, scope=scope_name,
        allowed_providers=allowed_providers,
    )

    return {
        "tenant_id": tenant_id,
        "clean_question": clean_question,
        "history": history,
        "connected_providers": connected_providers,
        "compliance_scores": compliance_scores,
        "relevant_findings": relevant_findings,
        "scope": scope,
        "aliases": aliases,
        "config_id": config_id,
        "config_a_id": config_a_id,
        "config_b_id": config_b_id,
    }, None


def _execute_resolved_advisor(
    ctx: dict[str, Any],
    ai_provider,
    model_info: dict[str, Any],
) -> dict[str, Any]:
    """Run answer_advisor_query on an already-resolved provider and attach timing/metadata."""
    import time

    t0 = time.perf_counter()
    result = ai_provider.answer_advisor_query(
        question=ctx["clean_question"],
        relevant_findings=ctx["relevant_findings"],
        history=ctx["history"],
        connected_providers=ctx["connected_providers"],
        compliance_scores=ctx["compliance_scores"],
        scope=ctx["scope"],
    )
    latency_ms = round((time.perf_counter() - t0) * 1000)
    out = result.to_dict()
    aliases = ctx["aliases"]
    if aliases and isinstance(out.get("answer"), str):
        out["answer"] = _ALIAS_RE.sub(lambda m: aliases.get(m.group(0), m.group(0)), out["answer"])
    out["model_info"] = {**model_info, "latency_ms": latency_ms}
    return out


def _run_advisor_for_config(ctx: dict[str, Any], config_id: str | None) -> dict[str, Any]:
    """Resolve one model config on the request thread and execute the advisor query."""
    from ai.claude_provider import resolve_ai_provider_with_meta

    ai_provider, model_info = resolve_ai_provider_with_meta(
        tenant_id=ctx["tenant_id"],
        config_id=config_id,
    )
    return _execute_resolved_advisor(ctx, ai_provider, model_info)


class AIAdvisorQueryView(TenantScopedAPIView):
    """
    POST /ai/advisor/query  — Ask the AI Advisor a security question

    Accepts optional `config_id` to route to a specific Frontier or Open-Weight profile.
    """
    parser_classes = [JSONParser, JSONAPIParser]
    renderer_classes = [JSONRenderer, JSONAPIRenderer]
    resource_name = "advisor-queries"

    def post(self, request: Request) -> Response:
        if not _is_ai_enabled():
            return _ai_unavailable_response()

        ctx, err_resp = _prepare_advisor_context(request)
        if err_resp is not None:
            return err_resp

        try:
            out = _run_advisor_for_config(ctx, ctx["config_id"])
            return JsonResponse(out, status=200)
        except ValueError as ve:
            return Response(
                {"errors": [{"status": "404", "title": "Model Not Found", "detail": str(ve)}]},
                status=404,
                content_type="application/vnd.api+json",
            )
        except Exception as e:
            logger.error("AI Advisor query error: %s", e, exc_info=True)
            return _ai_unavailable_response()


class AIAdvisorModelsView(TenantScopedAPIView):
    """GET /ai/advisor/models — List active Frontier & Open-Weight profiles for Spectra."""
    parser_classes = [JSONParser, JSONAPIParser]
    renderer_classes = [JSONRenderer, JSONAPIRenderer]

    def get(self, request: Request) -> Response:
        tenant_id = _request_tenant_id(request)
        from ai.claude_provider import list_tenant_advisor_models
        return JsonResponse({"models": list_tenant_advisor_models(tenant_id=tenant_id)}, status=200)


class AIAdvisorCompareView(TenantScopedAPIView):
    """POST /ai/advisor/compare — Run the same sanitized query against two models in parallel."""
    parser_classes = [JSONParser, JSONAPIParser]
    renderer_classes = [JSONRenderer, JSONAPIRenderer]

    def post(self, request: Request) -> Response:
        if not _is_ai_enabled():
            return _ai_unavailable_response()

        ctx, err_resp = _prepare_advisor_context(request)
        if err_resp is not None:
            return err_resp

        from concurrent.futures import ThreadPoolExecutor
        from ai.claude_provider import list_tenant_advisor_models, resolve_ai_provider_with_meta

        avail = list_tenant_advisor_models(tenant_id=ctx["tenant_id"])
        avail_by_id = {m["config_id"]: m for m in avail}

        config_a_id = ctx["config_a_id"]
        config_b_id = ctx["config_b_id"]
        if not config_a_id or not config_b_id:
            frontier = next((m["config_id"] for m in avail if m["tier"] == "frontier"), None)
            open_w = next((m["config_id"] for m in avail if m["tier"] == "open_weight"), None)
            config_a_id = config_a_id or frontier or (avail[0]["config_id"] if avail else None)
            config_b_id = config_b_id or open_w or (avail[1]["config_id"] if len(avail) > 1 else config_a_id)

        # Resolve ORM models on the main request thread (preserves RLS/DB session cleanly)
        resolved_slots: list[tuple[str, Any, dict[str, Any] | None, str | None]] = []
        for slot, cid in (("a", config_a_id), ("b", config_b_id)):
            try:
                prov, info = resolve_ai_provider_with_meta(tenant_id=ctx["tenant_id"], config_id=cid)
                resolved_slots.append((slot, prov, info, None))
            except Exception as exc:
                logger.warning("Compare slot %s (%s) resolution failed: %s", slot, cid, exc)
                fallback_meta = avail_by_id.get(cid or "", {})
                resolved_slots.append((
                    slot,
                    None,
                    {
                        "config_id": cid or "default",
                        "name": fallback_meta.get("name") or f"Slot {slot.upper()}",
                        "provider_type": fallback_meta.get("provider_type") or "unknown",
                        "model_name": fallback_meta.get("model_name") or "unavailable",
                        "tier": fallback_meta.get("tier") or "open_weight",
                        "is_sovereign": fallback_meta.get("is_sovereign", True),
                        "latency_ms": 0,
                    },
                    str(exc),
                ))

        def _run_slot(entry: tuple[str, Any, dict[str, Any] | None, str | None]) -> dict[str, Any]:
            slot, prov, info, resolve_err = entry
            if prov is None or resolve_err:
                return {
                    "slot": slot,
                    "answer": f"Model slot `{slot}` could not start: {resolve_err}",
                    "finding_references": [],
                    "confidence": 0.0,
                    "model_info": info,
                }
            try:
                res = _execute_resolved_advisor(ctx, prov, info or {})
                return {"slot": slot, **res}
            except Exception as exc:
                logger.warning("Compare slot %s execution failed: %s", slot, exc)
                return {
                    "slot": slot,
                    "answer": f"Model slot `{slot}` failed: {exc}",
                    "finding_references": [],
                    "confidence": 0.0,
                    "model_info": {**(info or {}), "latency_ms": 0},
                }

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(_run_slot, resolved_slots))

        return JsonResponse({"results": results}, status=200)


class AIAdvisorTestConnectionView(TenantScopedAPIView):
    """POST /ai/advisor/test-connection — Probe an OpenAI-compatible /v1/models endpoint."""
    parser_classes = [JSONParser, JSONAPIParser]
    renderer_classes = [JSONRenderer, JSONAPIRenderer]

    def post(self, request: Request) -> Response:
        import time
        from urllib.parse import urlparse
        import httpx
        from ai.claude_provider import _clean_real_key

        body = request.data if isinstance(request.data, dict) else {}
        provider_type = str(body.get("provider_type") or "vllm_azure").strip().lower()
        base_url = str(body.get("base_url") or "").strip()
        api_key = _clean_real_key(body.get("api_key"))

        if provider_type == "openai" and not base_url:
            base_url = "https://api.openai.com/v1"
            api_key = api_key or _clean_real_key(os.getenv("OPENAI_API_KEY"))

        if not base_url:
            return JsonResponse({"ok": False, "detail": "base_url is required", "models": []}, status=400)

        parsed = urlparse(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return JsonResponse({"ok": False, "detail": "Invalid http/https endpoint URL", "models": []}, status=400)

        target = base_url.rstrip("/")
        if not target.endswith("/v1"):
            target = f"{target}/v1"

        headers: dict[str, str] = {}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        t0 = time.perf_counter()
        try:
            with httpx.Client(timeout=httpx.Timeout(6.0, connect=3.0)) as client:
                res = client.get(f"{target}/models", headers=headers)
            latency_ms = round((time.perf_counter() - t0) * 1000)
            if not res.is_success:
                return JsonResponse(
                    {"ok": False, "detail": f"HTTP {res.status_code} from {target}/models", "latency_ms": latency_ms, "models": []},
                    status=200,
                )
            data = res.json().get("data", [])
            model_ids = [str(m["id"]) for m in data if isinstance(m, dict) and "id" in m][:25]
            return JsonResponse({"ok": True, "latency_ms": latency_ms, "models": model_ids}, status=200)
        except Exception as exc:
            latency_ms = round((time.perf_counter() - t0) * 1000)
            return JsonResponse(
                {"ok": False, "detail": f"{type(exc).__name__}: {exc}", "latency_ms": latency_ms, "models": []},
                status=200,
            )


_CIS_STOP = {
    "what", "which", "how", "the", "and", "for", "are", "our", "with", "about", "show", "tell", "give", "does",
    "have", "has", "this", "that", "from", "any", "all", "can", "you", "why", "should", "fix", "control",
    "controls", "cis", "oracle", "saas", "fusion", "failing", "failed", "fail", "pass", "passed", "status",
    "risk", "risks", "findings", "finding", "list", "explain", "please", "assessment", "benchmark", "score",
}


def _visible_provider_types(request, tenant_id: str | None) -> set[str] | None:
    """Provider types the caller's role may see, or None for full visibility (admins, owners)."""
    if not tenant_id:
        return None
    try:
        from api.rbac.permissions import visible_provider_types

        types = visible_provider_types(request.user, tenant_id)
        if types is not None and "*" in types:
            return None
        return types
    except Exception as e:
        logger.warning("Could not resolve provider visibility for Spectra: %s", e)
        return set()  # fail closed


_ALIAS_RE = re.compile(r"\b(?:GHOST|DORMANT|ACTIVE)-\d{3,4}\b")
_LIST_RE = re.compile(r"\b(list|names?|who|which (?:users?|accounts?|employees?)|show|them|those|these|each|all of)\b")
# The whole prompt is capped at advisor.MAX_CONTEXT_CHARS (14,000); ~85 characters a row keeps a list inside it.
_LIST_LIMIT = {"ghost": 60, "dormant": 60, "active": 60}


def _identity_kinds_asked(question: str, history: list[dict[str, str]] | None) -> list[str]:
    """Which account lists (ghost / dormant / active) the question asks for, looking at the last turns for follow-ups
    like "can you list them"."""
    def kinds_in(text: str) -> list[str]:
        t = text.lower()
        out = []
        if "ghost" in t:
            out.append("ghost")
        if "dormant" in t or "inactive" in t:
            out.append("dormant")
        if re.search(r"\bactive (?:users?|accounts?)\b", t):
            out.append("active")
        return out

    if not _LIST_RE.search(question.lower()):
        return []
    kinds = kinds_in(question)
    for msg in reversed((history or [])[-4:]):
        if kinds:
            break
        kinds = kinds_in(str(msg.get("content", "")))
    return kinds


def _identity_aliases(run) -> tuple[dict[str, str], dict[str, list], dict[int, str]]:
    """Stable labels for the accounts of a run: {label: username}, the rows per kind in display order, {row id: label}."""
    rows: dict[str, list] = {}
    for kind in ("ghost", "dormant", "active"):
        qs = list(run.identities.filter(kind=kind))
        if kind == "ghost":
            qs.sort(key=lambda i: i.username.lower())
        else:
            qs.sort(key=lambda i: (not (i.details or {}).get("privileged"), -int((i.details or {}).get("days_inactive") or 0), i.username.lower()))
        rows[kind] = qs
    width = {"ghost": 3, "dormant": 4, "active": 3}
    labels = {i.pk: f"{k.upper()}-{n + 1:0{width[k]}d}" for k, qs in rows.items() for n, i in enumerate(qs)}
    aliases = {labels[i.pk]: i.username for qs in rows.values() for i in qs}
    return aliases, rows, labels


def _alias_history(history: list[dict[str, str]], aliases: dict[str, str]) -> list[dict[str, str]]:
    """Replace account names in earlier turns with their labels, so names never go back to the model."""
    names = sorted(((u, a) for a, u in aliases.items() if u), key=lambda x: -len(x[0]))
    out = []
    for msg in history or []:
        text = str(msg.get("content", ""))
        for name, alias in names:
            if name in text:
                text = text.replace(name, alias)
        out.append({**msg, "content": text})
    return out


def _identity_list_section(kind: str, rows: list, labels: dict[int, str]) -> str:
    limit = _LIST_LIMIT[kind]
    title = {"ghost": "Potential ghost employees (CIS 5.3.7)", "dormant": "Dormant accounts (CIS 1.14)",
             "active": "Active accounts (CIS 1.14)"}[kind]
    lines = [f"## {title}: {len(rows)} accounts"
             + (f", first {limit} shown" if len(rows) > limit else ""),
             "Accounts are shown as labels (for example GHOST-001); use the labels exactly as written, the platform "
             "turns them into account names for the reader. Never invent labels."]
    for i in rows[:limit]:
        d = i.details or {}
        if kind == "ghost":
            parts = [f"hire: {', '.join(d.get('hire_roles') or []) or '-'}",
                     f"{len(d.get('payroll_roles') or [])} payroll roles", f"{len(d.get('timecard_roles') or [])} time-card roles"]
        else:
            parts = [f"{d.get('days_inactive', '?')} days since sign-in", "privileged" if d.get("privileged") else "not privileged"]
        lines.append(f"- {labels[i.pk]} | " + " | ".join(parts))
    if len(rows) > limit:
        lines.append(f"The other {len(rows) - limit} are on the Identity risks page.")
    return "\n".join(lines)


def _oracle_saas_scope(tenant_id: str | None, question: str, history: list[dict[str, str]] | None = None) -> dict[str, Any]:
    """Context for the Spectra panel of the Oracle SaaS dashboard: the latest CIS assessment.

    Usernames and e-mail addresses in check reasons are masked before they reach the model. Account lists are sent
    as labels only (scope["_aliases"] maps them back to names for the answer).
    """
    scope: dict[str, Any] = {"scope": "oracle_saas", "label": "Oracle Fusion SaaS", "sections": [], "matched": False}
    if not tenant_id:
        return scope
    try:
        from oracle_cis import services as ocis
        from oracle_cis.masking import mask
        from oracle_cis.models import OcisRun

        run = OcisRun.objects.filter(tenant_id=tenant_id, status=OcisRun.FINISHED).order_by("-started_at").first()
        if not run:
            scope["sections"].append(
                "## CIS Oracle SaaS assessment\nNo CIS assessment has finished for this organisation yet."
            )
            scope["fallback"] = "No CIS Oracle SaaS assessment has finished yet."
            return scope

        c = ocis.effective_counts(run)
        score = round(c["PASS"] / c["assessed"] * 100) if c.get("assessed") else 0
        results = sorted(run.results.all(), key=ocis.sort_key)
        ident = ocis.identity_summary(run)
        superusers = ident.get("superusers")
        if isinstance(superusers, (list, tuple, set, dict)):
            superusers = len(superusers)

        head = [
            "## CIS Oracle SaaS Cloud Applications Benchmark v1.0.0: latest assessment",
            f"Run #{run.pk}, finished {run.finished_at:%Y-%m-%d %H:%M} UTC"
            + (f", identity domain {run.tenant_name}" if run.tenant_name else "") + ".",
            f"Controls: {c['total']} total, {c['PASS']} PASS, {c['FAIL']} FAIL, {c['MANUAL']} MANUAL "
            f"({c['manual_controls']} are checked by an assessor, not the tool; {c['not_completed']} could not be tested). "
            f"Score {score}% = PASS / (PASS + FAIL).",
            "This is the assessment this dashboard shows. A 'CIS Oracle SaaS' entry under Compliance scores, if any, "
            "comes from the platform scanner, which uses different checks, so the two scores differ: say which one you quote.",
        ]
        idl = [f"{ident['monitored']} accounts monitored", f"{ident['dormant']} dormant"]
        if ident.get("threshold_days"):
            idl[-1] += f" (no sign-in for {ident['threshold_days']}+ days)"
        idl.append(f"{ident['dormant_privileged']} dormant with privileged roles")
        idl.append(f"{ident['ghost']} potential ghost employees" if ident.get("ghost") is not None else "ghost-employee check not completed")
        if superusers is not None:
            idl.append(f"{superusers} IT superuser role holders")
        head.append("Identities: " + ", ".join(idl) + ".")
        head.append(
            "The full account lists are on this dashboard's Identity risks page (tabs: Dormant accounts, Active users, "
            "Potential ghost employees), where each account can get a Jira ticket or a remediation."
        )

        # Connection state (configured or not; never the values), so the model does not
        # guess that MANUAL controls mean missing credentials.
        try:
            from oracle_cis import connections as ocis_conn

            conn = ocis_conn.resolved(tenant_id)
            idcs_ok = all(conn[k][0] for k in ("idcs_base", "idcs_client_id", "idcs_client_secret"))
            fusion_ok = all(conn[k][0] for k in ("fusion_pod_url", "fusion_username", "fusion_password"))
            head.append(
                "Connections: identity domain (IDCS) " + ("configured" if idcs_ok else "NOT configured")
                + "; Fusion pod " + ("configured" if fusion_ok else "NOT configured") + "."
            )
        except Exception as ce:
            logger.debug("Oracle SaaS connection state for Spectra unavailable: %s", ce)

        # Why controls are MANUAL: by design (need access the tool does not use) vs. a check
        # that could not run (with its error).
        from oracle_cis.status import AUTOMATED_CHECK_FAILED

        by_access: dict[str, list[str]] = {}
        not_run = []
        for r in results:
            if r.status != "MANUAL":
                continue
            if ocis.is_manual_control(r):
                m = re.search(r"Needs:\s*(.+?)(?:\s*\(|\.\s|\.$|$)", r.reason or "")
                by_access.setdefault(m.group(1).strip() if m else "assessor review", []).append(r.control_id)
            elif AUTOMATED_CHECK_FAILED in (r.flags or []):
                why = re.sub(r"\s+", " ", str(mask(r.reason or r.raw_status)))[:160]
                not_run.append(f"- {r.control_id} {r.title}: {why}")
        if by_access or not_run:
            lines = ["## Why controls are MANUAL"]
            if by_access:
                lines.append(
                    f"{sum(len(v) for v in by_access.values())} are manual by design in this benchmark: the tool cannot "
                    "check them, an assessor does, using access the tool does not have. This is not a missing or wrong "
                    "credential. By the access they need:"
                )
                lines += [f"- {k}: {len(v)} ({', '.join(v)})" for k, v in sorted(by_access.items(), key=lambda kv: -len(kv[1]))]
            if not_run:
                lines.append(f"{len(not_run)} are automated checks that could not run this time, so they show as MANUAL:")
                lines += not_run
            head.append("\n".join(lines))

        def line(r, with_reason=False):
            s = f"- {r.control_id} [{(r.severity or '').upper()}] {r.title} | {r.section_name} | L{r.level[-1:] or '?'} | {r.status}"
            if ocis.is_manual_control(r):
                s += " (assessor-checked)"
            if with_reason and r.reason:
                reason = re.sub(r"\s+", " ", str(mask(r.reason)))[:300]
                s += "\n  reason: " + reason
            return s

        words = [w for w in re.findall(r"[a-z0-9][a-z0-9_.\-]{2,}", question.lower()) if w not in _CIS_STOP]
        ids = set(re.findall(r"\b\d+(?:\.\d+){1,2}\b", question))
        scored = []
        for r in results:
            text = f"{r.title} {r.section_name} {r.check_id}".lower()
            hits = sum(1 for w in words if w in text) + (5 if r.control_id in ids else 0)
            if hits:
                scored.append((-hits, 0 if r.status == "FAIL" else 1, ocis.sort_key(r), r))
        matched = [x[-1] for x in sorted(scored, key=lambda x: x[:3])][:8]
        scope["matched"] = bool(matched)

        sections = ["\n".join(head)]
        if matched:
            sections.append("## CIS controls that match the question\n" + "\n".join(line(r, True) for r in matched))
        failing = [r for r in results if r.status == "FAIL" and r not in matched]
        if failing:
            sections.append("## Other failing CIS controls\n" + "\n".join(line(r) for r in failing[:30]))
        aliases, id_rows, labels = _identity_aliases(run)
        scope["_aliases"] = aliases
        asked = _identity_kinds_asked(question, history)
        if asked:
            for kind in asked:
                sections.append(_identity_list_section(kind, id_rows[kind], labels))
            scope["matched"] = True
        scope["sections"] = sections
        scope["fallback"] = (
            f"**CIS Oracle SaaS assessment (run #{run.pk}):** {c['PASS']} PASS, {c['FAIL']} FAIL, {c['MANUAL']} MANUAL; score {score}%."
            + ("\n\n**Matching controls:**\n" + "\n".join(f"- {r.control_id} {r.title}: **{r.status}**" for r in matched) if matched else "")
        )
    except Exception as e:  # never let the assessment context break the answer
        logger.warning("Oracle SaaS CIS context for Spectra failed: %s", e)
    return scope


def _retrieve_relevant_findings(
    request: Request,
    question: str,
    limit: int = 35,
    provider: str | None = None,
    history: list[dict[str, str]] | None = None,
    scope: str | None = None,
    allowed_providers: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Retrieve relevant findings from DB for AI Advisor context.

    Prioritizes findings that match keywords, check IDs, or resource names in the query,
    then pads with top-severity failing findings.
    """
    try:
        from contextlib import nullcontext
        from django.db.models import Case, IntegerField, Q, Value, When

        from api.db_utils import rls_transaction
        from api.models import Finding

        q_lower = question.strip().lower()

        # Security/technical terms that signify a real technical query
        security_terms = [
            "oci", "oracle", "azure", "aws", "gcp", "saas", "erp", "cloud",
            "high", "critical", "medium", "low", "risk", "finding", "vulnerability", "threat",
            "infrastructure", "network", "subnet", "gateway", "nsg", "iam", "policy", "role", "user",
            "sod", "mfa", "audit", "log", "guard", "topic", "storage", "bucket", "database", "sql",
            "cve", "compliance", "cis", "sox", "itgc", "remediate", "remediation", "patch", "fix"
        ]
        has_security_topic = any(term in q_lower for term in security_terms)

        # 1. Detect pure conversational / greeting questions (ONLY when no security topics are mentioned)
        if not has_security_topic:
            conversational_patterns = [
                "will you work", "will ou work", "hello", "hi", "hey", "who are you", "what can you do",
                "how do you work", "help", "good morning", "good evening", "how are you",
                "are you working", "can you help me", "what is your name", "test"
            ]
            if any(q_lower == p or q_lower.startswith(p + " ") or q_lower.startswith(p + "?") for p in conversational_patterns):
                return []

        # 2. Detect conversational follow-ups (rely on chat history rather than pulling new random findings)
        if history and not has_security_topic and any(k in q_lower for k in ["for that", "about that", "step by step", "explain step", "write code", "generate script", "checklist", "summarize that", "tell me more", "how to fix that", "in detail"]):
            return []

        tenant_id = _request_tenant_id(request)

        if tenant_id:
            cm = rls_transaction(tenant_id)
        else:
            cm = nullcontext()

        def _vis(qs):
            """Only findings from clouds the role can see (None = unrestricted)."""
            if allowed_providers is None:
                return qs
            return qs.filter(scan__provider__provider__in=list(allowed_providers))

        def _can_see(prov: str) -> bool:
            return allowed_providers is None or prov in allowed_providers

        with cm:
            # --- UUID pinned lookup: extract any UUIDs from the question and fetch them directly ---
            # This ensures "Analyze finding ... (01a05876-d3a8-...)" always resolves the specific
            # finding even if keyword matching would miss it or if it has status PASS/MUTED.
            _uuid_pattern = re.compile(
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                re.IGNORECASE,
            )
            pinned_ids = _uuid_pattern.findall(question)
            matching_ids = set()
            matching_findings = []

            def _serialize_finding(f, pinned: bool = False, relevance: str = "match"):
                meta = f.check_metadata or {}
                first_resource = f.resources.first()
                res_name = (
                    getattr(f, "resource_name", None)
                    or (first_resource.name if first_resource else "")
                    or meta.get("ResourceIdTemplate", "")
                    or meta.get("resource_id", "")
                )
                if not res_name and f.uid:
                    parts = f.uid.split("-")
                    if len(parts) > 1:
                        res_name = parts[-1]

                # Derive cloud provider — check scan relationship first, check_metadata, then uid prefix / check_id
                prov = provider  # default to what was requested
                meta_prov = str(meta.get("Provider") or meta.get("provider") or "").lower()
                if meta_prov in ("azure", "oraclecloud", "oci", "oracle_saas", "aws", "gcp", "kubernetes", "github", "m365", "alibabacloud", "cloudflare", "okta"):
                    prov = "oraclecloud" if meta_prov == "oci" else meta_prov
                elif f.scan and f.scan.provider:
                    prov = f.scan.provider.provider
                elif (f.uid or "").startswith(("prowler-oracle_saas", "oracle_saas-")) or (f.check_id or "").startswith(("erp_", "sox_", "itgc_")):
                    prov = "oracle_saas"
                elif (f.uid or "").startswith(("prowler-oraclecloud", "prowler-oci", "oci-")) or (f.check_id or "").startswith("oci_"):
                    prov = "oraclecloud"
                elif (
                    (f.uid or "").startswith(("prowler-azure", "azure-"))
                    or any((f.check_id or "").startswith(pfx) for pfx in ("vm_", "virtualmachine_", "defender_", "entra_", "app_", "appservice_", "storage_ensure_", "sqlserver_", "nsg_", "keyvault_", "aks_", "network_"))
                ):
                    prov = "azure"
                elif (
                    (f.uid or "").startswith(("prowler-aws", "aws-"))
                    or any((f.check_id or "").startswith(pfx) for pfx in ("iam_", "s3_", "ec2_", "cloudwatch_", "cloudtrail_", "guardduty_", "rds_", "kms_", "dynamodb_", "sqs_", "sns_", "lambda_", "vpc_", "elb_", "elbv2_", "accessanalyzer_", "autoscaling_"))
                ):
                    prov = "aws"
                elif (
                    (f.uid or "").startswith(("prowler-gcp", "gcp-"))
                    or any((f.check_id or "").startswith(pfx) for pfx in ("gcp_", "bigquery_", "gke_", "cloudsql_", "compute_", "dns_", "logging_", "monitoring_"))
                ):
                    prov = "gcp"
                elif (
                    (f.uid or "").startswith(("prowler-kubernetes", "prowler-k8s", "k8s-", "kubernetes-"))
                    or any((f.check_id or "").startswith(pfx) for pfx in ("apiserver_", "kubelet_", "rbac_", "pod_", "networkpolicy_", "container_"))
                ):
                    prov = "kubernetes"
                elif (f.uid or "").startswith(("prowler-github", "github-")) or (f.check_id or "").startswith(("github_", "repo_", "branch_")):
                    prov = "github"
                elif (f.uid or "").startswith(("prowler-m365", "m365-")) or (f.check_id or "").startswith(("m365_", "exchange_", "sharepoint_", "teams_")):
                    prov = "m365"
                elif (f.uid or "").startswith(("prowler-alibabacloud", "alibabacloud-")) or (f.check_id or "").startswith(("ram_", "oss_", "actiontrail_")):
                    prov = "alibabacloud"
                elif (f.uid or "").startswith(("prowler-cloudflare", "cloudflare-")) or (f.check_id or "").startswith("cloudflare_"):
                    prov = "cloudflare"
                elif (f.uid or "").startswith(("prowler-okta", "okta-")) or (f.check_id or "").startswith("okta_"):
                    prov = "okta"
                prov = prov or "azure"

                title = meta.get("checktitle") or meta.get("check_title") or meta.get("CheckTitle") or f.check_id.replace("_", " ")

                rem = ""
                if isinstance(meta.get("remediation"), dict):
                    rem = meta["remediation"].get("recommendation", {}).get("text") or meta["remediation"].get("code", {}).get("cli") or ""
                elif isinstance(meta.get("remediation"), str):
                    rem = meta["remediation"]
                elif meta.get("remediation_text"):
                    rem = meta["remediation_text"]

                result = {
                    "finding_id": str(f.id),
                    "uid": f.uid or "",
                    "check_id": f.check_id,
                    "check_title": title,
                    "severity": f.severity,
                    "status": f.status,
                    "status_extended": f.status_extended or "",
                    "remediation": rem,
                    "provider": prov,
                    "resource": {"name": res_name or "Cloud Resource"},
                }
                if pinned:
                    result["_pinned"] = True  # signal to the LLM prompt formatter
                result["_relevance"] = "pinned" if pinned else relevance
                return result

            # 1. Directly resolve any UUIDs found in the question from the database
            if pinned_ids:
                try:
                    pinned_qs = _vis(Finding.all_objects).filter(id__in=pinned_ids).select_related("scan", "scan__provider").prefetch_related("resources")
                    for pf in pinned_qs:
                        if pf.id not in matching_ids:
                            matching_ids.add(pf.id)
                            matching_findings.insert(0, _serialize_finding(pf, pinned=True))
                            logger.info("Pinned finding UUID resolved from DB: %s (%s)", pf.id, pf.check_id)
                except Exception as p_err:
                    logger.debug("Pinned UUID lookup error: %s", p_err)

            # 2. Extract explicit check IDs (e.g. check_id: xxx or check: xxx or quoted identifiers)
            explicit_checks = re.findall(r'(?:check(?:_id)?|finding)[\s:=]+["\']?([a-zA-Z0-9_]{3,}_[a-zA-Z0-9_]+)["\']?', question, re.IGNORECASE)
            quoted_terms = re.findall(r'["\']([a-zA-Z0-9_]{4,})["\']', question)
            target_candidates = [c for c in list(dict.fromkeys(explicit_checks + quoted_terms)) if not _uuid_pattern.match(c) and "_" in c and c.lower() not in ("finding", "check", "severity", "resource")]
            found_candidate = bool(matching_findings)
            for cand in target_candidates:
                try:
                    exact_f = _vis(Finding.all_objects).filter(
                        Q(check_id__iexact=cand) | Q(uid__icontains=cand)
                    ).select_related("scan", "scan__provider").prefetch_related("resources").first()
                    if not exact_f:
                        exact_f = _vis(Finding.all_objects).filter(
                            Q(check_id__icontains=cand)
                        ).select_related("scan", "scan__provider").prefetch_related("resources").first()
                    if exact_f and exact_f.id not in matching_ids:
                        matching_ids.add(exact_f.id)
                        matching_findings.insert(0, _serialize_finding(exact_f, pinned=True))
                        found_candidate = True
                        logger.info("Explicit check_id resolved from DB: %s -> %s (%s)", cand, exact_f.id, exact_f.check_id)
                except Exception as c_err:
                    logger.debug("Check lookup error for %s: %s", cand, c_err)

            if target_candidates and not found_candidate and not matching_findings:
                unresolved = [c for c in target_candidates if len(c) >= 4 and "_" in c and c.lower() not in ("finding", "check", "severity", "resource")]
                if unresolved:
                    matching_findings.append({
                        "_not_found_target": unresolved[0],
                        "provider": provider or "azure",
                    })

            # Ingest Oracle Fusion SaaS / ERP / Identity Telemetry ONLY when explicitly targeted for SaaS and NOT for other clouds
            is_saas_query = _can_see("oracle_saas") and scope == "oracle_saas" or _can_see("oracle_saas") and (
                (provider is None or provider == "oracle_saas")
                and provider not in ("azure", "aws", "gcp", "oraclecloud", "oci", "kubernetes", "github", "m365")
                and any(k in q_lower for k in ("oracle saas", "fusion", "erp", "hcm", "sod", "toxic combination", "consultant", "superuser", "dormant", "oracle erp"))
            )
            if is_saas_query:
                try:
                    from api.v1.oracle_saas_views import SOD_TOXIC_MATRICES
                    from oracle_cis.pod_users import load_pod_users
                    saas_users = load_pod_users(_request_tenant_id(request))
                    if saas_users:
                        # Filter relevant users based on question keywords
                        relevant_saas_users = []
                        for u in saas_users:
                            dept = (u.get("department") or "").lower()
                            uname = (u.get("username") or "").lower()
                            roles = " ".join(u.get("roles") or []).lower()
                            if any(k in q_lower for k in ("finance", "ap", "gl", "payables", "ledger")) and any(fk in (dept + " " + roles + " " + uname) for fk in ("finance", "ap", "gl", "payables", "account")):
                                relevant_saas_users.append(u)
                            elif any(k in q_lower for k in ("hr", "hcm", "human resource")) and any(hk in (dept + " " + roles + " " + uname) for hk in ("hr", "hcm", "human", "resource", "person")):
                                relevant_saas_users.append(u)
                            elif "pam" in q_lower or "superuser" in q_lower or "consultant" in q_lower:
                                if u.get("is_superuser"):
                                    relevant_saas_users.append(u)
                            elif "sod" in q_lower:
                                if u.get("sod_conflicts"):
                                    relevant_saas_users.append(u)

                        if not relevant_saas_users:
                            relevant_saas_users = saas_users[:10]

                        matching_findings.append({
                            "finding_id": "ORACLE-SAAS-TELEMETRY-SUMMARY",
                            "uid": "oracle_saas-identity-governance",
                            "check_id": "oracle_saas_identity_governance",
                            "check_title": "Oracle Fusion SaaS Identity Governance & SoD Posture",
                            "severity": "CRITICAL" if any(u.get("is_superuser") or u.get("sod_conflicts") for u in relevant_saas_users) else "MEDIUM",
                            "status": "FAIL" if any(u.get("is_superuser") or u.get("sod_conflicts") for u in relevant_saas_users) else "PASS",
                            "status_extended": f"Total Monitored SaaS Users: {len(saas_users)}. Active Accounts: {len([u for u in saas_users if u.get('days_inactive', 0) < 30 and not u.get('is_suspended')])}, Dormant: {len([u for u in saas_users if u.get('days_inactive', 0) >= 30])}, Superusers/PAM: {len([u for u in saas_users if u.get('is_superuser')])}, SoD Toxic Combinations: {sum(len(u.get('sod_conflicts', [])) for u in saas_users)}. Inspected Users: {', '.join(u.get('username') for u in relevant_saas_users[:5])}.",
                            "remediation": "",
                            "provider": "oracle_saas",
                            "resource": {"name": "Oracle Fusion SaaS pod"},
                        })
                except Exception as s_err:
                    logger.debug("SaaS telemetry inclusion error: %s", s_err)

            # Ingest OCI Infrastructure / Tenancy Architecture Telemetry for OCI queries
            is_oci_query = _can_see("oraclecloud") and (
                (provider is None or provider in ("oraclecloud", "oci"))
                and provider not in ("azure", "aws", "gcp", "kubernetes", "github", "m365")
                and any(k in q_lower for k in ("oci", "oracle cloud", "oraclecloud", "tenancy", "compartment", "vcn", "security zone", "cloud guard", "object storage", "bucket"))
            )
            if is_oci_query:
                try:
                    from api.models import Provider, Resource
                    oci_provs = list(Provider.objects.filter(provider="oraclecloud"))
                    if oci_provs:
                        oci_res_count = Resource.objects.filter(provider__provider="oraclecloud").count()
                        matching_findings.append({
                            "finding_id": "OCI-TENANCY-SUMMARY",
                            "uid": "oraclecloud-tenancy-summary",
                            "check_id": "oraclecloud_inventory_summary",
                            "check_title": "OCI inventory summary",
                            "severity": "",
                            "status": "INFO",
                            "status_extended": (
                                "Connected OCI tenancies: "
                                + ", ".join(f"{p.alias or p.uid} ({p.uid})" for p in oci_provs[:5])
                                + f". Resources inventoried by the last scans: {oci_res_count}."
                            ),
                            "remediation": "",
                            "provider": "oraclecloud",
                            "resource": {"name": "OCI tenancy"},
                        })
                except Exception as o_err:
                    logger.debug("OCI telemetry inclusion error: %s", o_err)

            # Ingest live Compliance Framework & CIS Benchmark summaries from database
            # Word-boundary match — a naive substring check here previously matched "cis"
            # inside resource names like "digitalciso", spuriously pulling unrelated
            # compliance framework summaries into answers about a specific VM/finding.
            _compliance_trigger_re = re.compile(
                r"\b(cis|compliance|benchmark|nis2|iso|soc|sox|score|posture|overview)\b"
            )
            if _compliance_trigger_re.search(q_lower):
                try:
                    from api.models import ComplianceOverview
                    comp_qs = _vis(ComplianceOverview.all_objects.select_related("scan__provider").all())
                    if provider:
                        comp_qs = comp_qs.filter(
                            Q(scan__provider__provider__iexact=provider)
                            | (Q(scan__provider__provider__iexact="oraclecloud") if provider == "oci" else Q())
                        )
                    comp_map = {}
                    for c in comp_qs[:20]:
                        p_name = c.scan.provider.provider.lower() if (c.scan and c.scan.provider) else "cloud"
                        key = f"{p_name}_{c.framework}_{c.version}"
                        if key not in comp_map:
                            tot = (c.requirements_passed or 0) + (c.requirements_failed or 0)
                            pct = round((c.requirements_passed / tot * 100), 1) if tot > 0 else 0
                            comp_map[key] = {
                                "provider": p_name,
                                "framework": c.framework,
                                "version": c.version,
                                "passed": c.requirements_passed,
                                "failed": c.requirements_failed,
                                "score_pct": f"{pct}%",
                            }
                    for item in list(comp_map.values())[:6]:
                        matching_findings.append({
                            "finding_id": f"COMPLIANCE-{item['provider'].upper()}-{item['framework'].upper()}",
                            "uid": f"{item['provider']}-{item['framework']}",
                            "check_id": f"{item['provider']}_{item['framework']}_benchmark",
                            "check_title": f"{item['provider'].upper()} {item['framework']} Benchmark Status",
                            "severity": "CRITICAL" if float(item['score_pct'].replace('%', '')) < 60 else "HIGH" if float(item['score_pct'].replace('%', '')) < 80 else "MEDIUM",
                            "status": "FAIL" if item['failed'] > 0 else "PASS",
                            "status_extended": f"Cloud: {item['provider'].upper()}. Framework: {item['framework']} {item['version']}. Score: {item['score_pct']} ({item['passed']} Passed, {item['failed']} Failed).",
                            "remediation": f"Remediate failing benchmark controls in {item['provider'].upper()} to achieve full compliance.",
                            "provider": item['provider'],
                            "resource": {"name": f"{item['provider'].upper()} ({item['framework']})"},
                        })

                    # If no explicit compliance overview rows exist for requested provider, compute live from findings
                    target_provs = [provider] if provider else ["oraclecloud", "azure", "aws", "gcp", "oracle_saas"]
                    for tp in [tp for tp in target_provs if _can_see("oraclecloud" if tp == "oci" else tp)]:
                        tp_norm = "oraclecloud" if tp == "oci" else tp
                        if not any(k.startswith(tp_norm) or k.startswith(tp) for k in comp_map):
                            tp_findings = _vis(Finding.all_objects).filter(
                                Q(scan__provider__provider__iexact=tp_norm)
                                | Q(scan__provider__provider__iexact=tp)
                                | Q(uid__icontains=tp_norm)
                                | Q(uid__icontains=tp)
                            )
                            tp_total = tp_findings.count()
                            if tp_total > 0:
                                tp_pass = tp_findings.filter(status="PASS").count()
                                tp_fail = tp_findings.filter(status="FAIL").count()
                                score_pct = round((tp_pass / tp_total * 100), 1) if tp_total > 0 else 0
                                matching_findings.append({
                                    "finding_id": f"COMPLIANCE-{tp_norm.upper()}-CIS",
                                    "uid": f"{tp_norm}-cis-benchmark",
                                    "check_id": f"{tp_norm}_cis_benchmark_score",
                                    "check_title": f"{tp_norm.upper()} check pass rate (no compliance framework scored yet)",
                                    "severity": "HIGH" if score_pct < 80 else "MEDIUM",
                                    "status": "FAIL" if tp_fail > 0 else "PASS",
                                    "status_extended": f"Provider: {tp_norm.upper()}. No compliance framework overview exists yet; across all scanned checks: {tp_total} results ({tp_pass} PASS, {tp_fail} FAIL), pass rate {score_pct}%. This is not a CIS benchmark score.",
                                    "remediation": "",
                                    "provider": tp_norm,
                                    "resource": {"name": f"{tp_norm.upper()} Tenancy Assessment"},
                                })
                except Exception as ce:
                    logger.debug("Compliance overview inclusion error: %s", ce)

            base_qs = _vis(Finding.all_objects.all()).select_related(
                "scan", "scan__provider"
            ).prefetch_related("resources")

            # Apply provider scope filter when requested
            if provider:
                if provider == "oracle_saas":
                    base_qs = base_qs.filter(
                        Q(scan__provider__provider__iexact="oracle_saas")
                        | Q(uid__startswith="prowler-oracle_saas")
                        | Q(uid__startswith="oracle_saas-")
                        | Q(check_id__startswith="erp_")
                    )
                elif provider in ("oraclecloud", "oci"):
                    base_qs = base_qs.filter(
                        Q(scan__provider__provider__iexact="oraclecloud")
                        | Q(scan__provider__provider__iexact="oci")
                        | Q(uid__startswith="prowler-oraclecloud")
                        | Q(uid__startswith="prowler-oci")
                        | Q(uid__startswith="oci-")
                        | Q(check_id__startswith="oci_")
                    )
                elif provider == "azure":
                    base_qs = base_qs.filter(
                        Q(scan__provider__provider__iexact="azure")
                        | Q(uid__startswith="prowler-azure")
                        | Q(uid__startswith="azure-")
                    )
                elif provider == "aws":
                    base_qs = base_qs.filter(
                        Q(scan__provider__provider__iexact="aws")
                        | Q(uid__startswith="prowler-aws")
                        | Q(uid__startswith="aws-")
                    )
                elif provider == "gcp":
                    base_qs = base_qs.filter(
                        Q(scan__provider__provider__iexact="gcp")
                        | Q(uid__startswith="prowler-gcp")
                        | Q(uid__startswith="gcp-")
                    )
                elif provider in ("kubernetes", "k8s"):
                    base_qs = base_qs.filter(
                        Q(scan__provider__provider__iexact="kubernetes")
                        | Q(scan__provider__provider__iexact="k8s")
                        | Q(uid__startswith="prowler-kubernetes")
                        | Q(uid__startswith="prowler-k8s")
                        | Q(uid__startswith="k8s-")
                        | Q(uid__startswith="kubernetes-")
                    )
                elif provider in ("github", "gh"):
                    base_qs = base_qs.filter(
                        Q(scan__provider__provider__iexact="github")
                        | Q(uid__startswith="prowler-github")
                        | Q(uid__startswith="github-")
                    )
                elif provider in ("m365", "microsoft365", "o365", "office365"):
                    base_qs = base_qs.filter(
                        Q(scan__provider__provider__iexact="m365")
                        | Q(uid__startswith="prowler-m365")
                        | Q(uid__startswith="m365-")
                    )
                elif provider in ("alibabacloud", "alibaba", "aliyun"):
                    base_qs = base_qs.filter(
                        Q(scan__provider__provider__iexact="alibabacloud")
                        | Q(scan__provider__provider__iexact="alibaba")
                        | Q(uid__startswith="prowler-alibabacloud")
                        | Q(uid__startswith="alibabacloud-")
                    )
                elif provider in ("cloudflare", "cf"):
                    base_qs = base_qs.filter(
                        Q(scan__provider__provider__iexact="cloudflare")
                        | Q(uid__startswith="prowler-cloudflare")
                        | Q(uid__startswith="cloudflare-")
                    )
                elif provider in ("okta",):
                    base_qs = base_qs.filter(
                        Q(scan__provider__provider__iexact="okta")
                        | Q(uid__startswith="prowler-okta")
                        | Q(uid__startswith="okta-")
                    )
                else:
                    base_qs = base_qs.filter(scan__provider__provider__iexact=provider)

            # Keyword matching: meaningful terms only (question words and filler never match).
            stop_words = {
                "analyze", "analyse", "finding", "findings", "what", "whats", "risk", "risks", "and", "how", "we", "remediate",
                "the", "with", "for", "show", "give", "tell", "about", "which", "are", "from", "that", "this", "these",
                "can", "our", "all", "does", "have", "has", "first", "today", "high", "critical", "medium", "low", "find",
                "infrastructure", "environment", "account", "accounts", "missing", "enforce", "enforcement", "status",
                "check", "checks", "user", "users", "you", "your", "why", "when", "where", "who", "should", "would",
                "could", "will", "please", "explain", "list", "any", "there", "into", "need", "want", "know", "get",
                "fix", "issue", "issues", "problem", "problems", "security", "secure", "cloud", "my", "me", "is", "it",
                "its", "was", "were", "been", "being", "did", "do", "not", "but", "out", "more", "most", "some", "than",
                "then", "them", "they", "also", "just", "like", "make", "made", "use", "used", "using", "provide",
                "details", "detail", "step", "steps", "help", "summary", "summarize", "current", "currently",
                "compliance", "score", "posture", "overall", "report", "briefing", "top", "biggest", "main",
                "answer", "answers", "know", "knew", "think", "really", "sure", "okay", "thanks", "thank", "yes",
                "right", "wrong", "correct", "mean", "again", "same", "said", "say", "says", "did", "doing", "done",
                "good", "great", "nice", "fine", "well", "now", "here", "one", "two", "thing", "things", "something",
                "anything", "everything", "question", "questions", "ask", "asked", "talk", "work", "working",
            }
            words = re.findall(r"[a-zA-Z0-9][a-zA-Z0-9_\-]{2,}", question)
            search_kws = list(dict.fromkeys(
                w for w in words
                if w.lower() not in stop_words and w.lower() not in ("administrator", "administrators", "admin", "admins")
            ))[:8]

            def _add_ranked(qs, relevance_tag, cap):
                """One row per (check_id, status), keeping a count of affected resources."""
                rows = {}
                order = []
                for f in qs:
                    key = (f.check_id, f.status)
                    if key in rows:
                        rows[key]["affected_resources"] = rows[key].get("affected_resources", 1) + 1
                        continue
                    if len(order) >= cap or f.id in matching_ids:
                        continue
                    item = _serialize_finding(f, relevance=relevance_tag)
                    item["affected_resources"] = 1
                    rows[key] = item
                    order.append(key)
                for key in order:
                    matching_findings.append(rows[key])
                    matching_ids.add(rows[key]["finding_id"])

            status_order = Case(
                When(status="FAIL", then=Value(0)),
                When(status="MANUAL", then=Value(1)),
                default=Value(2),
                output_field=IntegerField(),
            )
            severity_order = Case(
                When(severity="critical", then=Value(0)),
                When(severity="high", then=Value(1)),
                When(severity="medium", then=Value(2)),
                When(severity="low", then=Value(3)),
                default=Value(4),
                output_field=IntegerField(),
            )

            if search_kws:
                q_obj = Q()
                kw_score = Value(0, output_field=IntegerField())
                for kw in search_kws:
                    kw_q = (
                        Q(check_id__icontains=kw)
                        | Q(status_extended__icontains=kw)
                        | Q(uid__icontains=kw)
                        | Q(resources__name__icontains=kw)
                    )
                    q_obj |= kw_q
                    kw_score = kw_score + Case(When(kw_q, then=Value(1)), default=Value(0), output_field=IntegerField())
                matched_ids = list(
                    base_qs.exclude(id__in=matching_ids).filter(q_obj).values_list("id", flat=True).distinct()[:400]
                )
                matched_qs = (
                    base_qs.filter(id__in=matched_ids)
                    .annotate(kw_hits=kw_score, status_rank=status_order, severity_rank=severity_order)
                    .order_by("-kw_hits", "status_rank", "severity_rank", "-inserted_at")
                )
                _add_ranked(matched_qs, "match", 10)

            # Background: highest-severity open findings, labelled so the model only uses them
            # for questions about overall risk (they used to make every answer look the same).
            fill_qs = (
                base_qs.exclude(id__in=matching_ids)
                .filter(status="FAIL", muted=False)
                .annotate(severity_rank=severity_order)
                .order_by("severity_rank", "-inserted_at")[:150]
            )
            _add_ranked(fill_qs, "background", 6)

            return matching_findings
    except Exception as e:
        logger.warning("Failed to retrieve findings for advisor: %s", e)
        return []


def _finding_to_dict(finding: Any) -> dict[str, Any]:
    """Convert a Prowler Finding model instance to a normalizer-compatible dict."""
    resource = getattr(finding, "resource", None)
    scan = getattr(finding, "scan", None)
    provider = getattr(resource, "provider", None) if resource else None

    return {
        "id": str(finding.id),
        "attributes": {
            "uid": finding.uid or "",
            "status": finding.status,
            "status_extended": finding.status_extended or "",
            "severity": finding.severity,
            "check_id": finding.check_id,
            "muted": finding.muted,
            "muted_reason": finding.muted_reason,
            "check_metadata": finding.check_metadata or {},
            "raw_result": finding.raw_result,
            "inserted_at": str(finding.inserted_at) if finding.inserted_at else "",
            "updated_at": str(finding.updated_at) if finding.updated_at else "",
            "first_seen_at": str(finding.first_seen_at) if getattr(finding, "first_seen_at", None) else None,
        },
        "relationships": {
            "resource": {
                "attributes": {
                    "name": resource.name if resource else "",
                    "uid": resource.uid if resource else "",
                    "region": resource.region if resource else "",
                    "service": resource.service if resource else "",
                    "type": resource.type if resource else "",
                    "tags": resource.tags if resource else {},
                }
                if resource
                else {}
            },
            "scan": {
                "attributes": {
                    "name": scan.name if scan else "",
                    "trigger": scan.trigger if scan else "",
                }
                if scan
                else {}
            },
            "provider": {
                "data": {
                    "type": provider.provider if provider else "",
                    "id": str(provider.id) if provider else "",
                }
                if provider
                else {}
            },
        },
    }





class AIReasoningProxyView(TenantScopedAPIView):
    """
    Spectra Developer Reasoning Proxy (Qwen 3.5 9B on Azure VM).
    Accepts arbitrary security prompts or telemetry contexts and returns structured CISO reasoning.
    """
    throttle_scope = "ai-proxy"
    MAX_PROMPT_CHARS = 8000
    parser_classes = [JSONParser, JSONAPIParser]
    renderer_classes = [JSONRenderer, JSONAPIRenderer]

    def post(self, request: Request) -> Response:
        prompt = request.data.get("prompt")
        if not prompt:
            return Response(
                {"error": "Field 'prompt' is required."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if not isinstance(prompt, str) or len(prompt) > self.MAX_PROMPT_CHARS:
            return Response(
                {"error": f"'prompt' must be a string of at most {self.MAX_PROMPT_CHARS} characters."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        tenant_id = self.tenant_id
        from ai.claude_provider import get_ai_provider
        provider = get_ai_provider(tenant_id=tenant_id)

        system_prompt = request.data.get(
            "system_prompt",
            "You are Spectra, an elite Digital CISO reasoning engine. Analyze the cloud security context and return structured JSON.",
        )
        temperature = float(request.data.get("temperature", 0.10))
        max_tokens = int(request.data.get("max_tokens", 2048))

        if hasattr(provider, "_call_vllm_chat"):
            result = provider._call_vllm_chat(
                system_prompt=system_prompt,
                user_prompt=prompt,
                temperature=temperature,
                max_tokens=max_tokens,
            )
        else:
            result = {"summary": "Analysis completed", "raw_output": str(provider)}

        return Response({
            "status": "success",
            "model": getattr(provider, "model", "qwen-3.5-9b"),
            "data": result,
        }, status=status.HTTP_200_OK)


class AIRemediationTemplateCatalogView(TenantScopedAPIView):
    """
    Exposes the full verified remediation template catalog (the same source of truth used by
    the AI Advisor and AIRemediationGeneratorView) as a flat check_id -> template map, so other
    surfaces (e.g. the Aegis remediation queue) can render the identical, real CLI/Terraform/
    Console content instead of maintaining their own separate copy that can drift out of sync.
    """

    def get(self, request: Request) -> Response:
        from ai.remediation_library import REMEDIATION_LIBRARY

        catalog = {
            check_id: {
                "title": template.title,
                "cli": template.cli,
                "terraform": template.terraform,
                "manual": template.manual,
                "compliance": template.compliance,
                "references": template.references,
                "safe_to_automate": template.safe_to_automate,
            }
            for check_id, template in REMEDIATION_LIBRARY.items()
        }
        return Response({"data": catalog}, status=status.HTTP_200_OK)


class AIRemediationGeneratorView(TenantScopedAPIView):
    """
    Auto-generates Terraform / CLI remediation playbooks for a specific finding using Qwen 3.5 9B.
    """
    def post(self, request: Request, finding_id: str) -> Response:
        script_type = request.data.get("script_type", "terraform").lower()
        
        from api.models import Finding, RemediationPlaybook, Tenant
        from ai.claude_provider import get_ai_provider

        tenant_id = self.tenant_id
        finding = Finding.objects.filter(id=finding_id, tenant_id=tenant_id).first()
        if not finding:
            return Response(
                {"error": f"Finding {finding_id} not found."},
                status=status.HTTP_404_NOT_FOUND,
            )

        from ai.remediation_library import get_remediation
        template = get_remediation(finding.check_id.lower().strip())
        res_name = getattr(finding, "resource_id", "Resource")
        provider = get_ai_provider(tenant_id=tenant_id)
        
        if template:
            cli_code = template.cli.format(resource=res_name, rg="rg-production") if "{resource}" in template.cli else template.cli
            tf_code = template.terraform.format(resource=res_name, rg="rg-production") if "{resource}" in template.terraform else template.terraform
            manual_steps = "\n".join(f"{i+1}. {s.format(resource=res_name, rg='rg-production') if '{resource}' in s else s}" for i, s in enumerate(template.manual))
            data = {
                "title": template.title,
                "code_snippet": tf_code if script_type == "terraform" else cli_code,
                "cli_command": cli_code,
                "terraform_code": tf_code,
                "console_steps": manual_steps,
                "rollback_snippet": "# Rollback steps\n# Revert configuration changes",
                "estimated_downtime_minutes": 0,
                "requires_maintenance_window": not template.safe_to_automate,
                "compliance": template.compliance,
            }
        elif hasattr(provider, "_call_vllm_chat"):
            finding_provider = (
                finding.scan.provider.provider
                if finding.scan and finding.scan.provider
                else "unknown"
            )
            system_prompt = (
                "You are Spectra, an expert cloud security remediation engine. Given a security "
                "finding, respond with ONLY a JSON object (no markdown, no commentary) with these "
                'exact keys: "title" (short remediation title), "cli_command" (a real, runnable CLI '
                'command for the finding\'s cloud provider), "terraform_code" (a real Terraform '
                'resource block), "console_steps" (numbered step-by-step instructions as a single '
                'string), "compliance" (a list of relevant compliance control references). '
                "Ground every command and step strictly in the specific cloud provider named below — "
                "never invent syntax for a different provider."
            )
            meta = finding.check_metadata or {}
            finding_title = meta.get("checktitle") or meta.get("CheckTitle") or finding.check_id.replace("_", " ")
            user_prompt = (
                f"Finding: {finding_title}\n"
                f"Check ID: {finding.check_id}\n"
                f"Cloud Provider: {finding_provider}\n"
                f"Severity: {finding.severity}\n"
                f"Resource: {res_name}\n"
                f"Status detail: {finding.status_extended or ''}\n"
            )
            result = provider._call_vllm_chat(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                temperature=0.1,
                max_tokens=1200,
            )
            if not result or result.get("_ai_unavailable"):
                return Response(
                    {
                        "error": "No verified remediation template exists for this check, and live "
                        "AI generation failed. Please try again shortly."
                    },
                    status=status.HTTP_503_SERVICE_UNAVAILABLE,
                )
            data = {
                "title": result.get("title") or f"Remediate {finding.check_id}",
                "code_snippet": result.get("terraform_code") if script_type == "terraform" else result.get("cli_command"),
                "cli_command": result.get("cli_command", ""),
                "terraform_code": result.get("terraform_code", ""),
                "console_steps": result.get("console_steps", ""),
                "rollback_snippet": "# Review changes carefully before applying; no automated rollback is available for AI-generated remediation.",
                "estimated_downtime_minutes": 0,
                "requires_maintenance_window": True,
                "compliance": result.get("compliance", []),
            }
        else:
            return Response(
                {
                    "error": "No verified remediation template exists for this check, and this AI "
                    "provider does not support live remediation generation."
                },
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )

        # Save to RemediationPlaybook if tenant exists
        if tenant_id:
            tenant_obj = Tenant.objects.filter(id=tenant_id).first()
            if tenant_obj:
                playbook = RemediationPlaybook.objects.create(
                    tenant=tenant_obj,
                    finding_id=finding.id,
                    title=data.get("title", f"Remediate {finding.check_id}"),
                    script_type=script_type,
                    code_snippet=data.get("code_snippet", ""),
                    rollback_snippet=data.get("rollback_snippet", ""),
                    estimated_downtime_minutes=int(data.get("estimated_downtime_minutes", 0)),
                    requires_maintenance_window=bool(data.get("requires_maintenance_window", False)),
                    is_automated=False,
                )
                data["playbook_id"] = str(playbook.id)

        return Response({
            "status": "success",
            "finding_id": finding_id,
            "script_type": script_type,
            "data": data,
        }, status=status.HTTP_200_OK)