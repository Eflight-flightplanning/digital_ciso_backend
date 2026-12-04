"""Authentication & permission classes for the COMPL-AI private LLM proxy.

Validates machine-to-machine developer API keys supplied via:
    Authorization: Bearer <DEVELOPER_API_KEY>

Design goals:
- Constant-time comparison (``hmac.compare_digest``) on every key check.
- Never relies on Django session authentication or JWT/tenant user objects.
- Supports a single ``COMPLAI_CLIENT_API_KEY`` as well as multi-key registries
  (``COMPLAI_CLIENT_API_KEYS``) and revocation lists (``COMPLAI_REVOKED_KEY_IDS``)
  so individual developer keys can be issued, rotated, and revoked independently.
- Raises DRF ``AuthenticationFailed`` / ``NotAuthenticated`` (HTTP 401) when
  credentials are missing, malformed, revoked, or invalid.
"""

from __future__ import annotations

import hmac
import json
import os
from dataclasses import dataclass

from django.conf import settings
from rest_framework.exceptions import AuthenticationFailed, NotAuthenticated
from rest_framework.permissions import BasePermission


@dataclass(frozen=True)
class DeveloperKeyRecord:
    """Represents a single issuable/revocable developer API key."""

    key_id: str
    secret: str
    revoked: bool = False


def _parse_revoked_ids() -> set[str]:
    raw = getattr(settings, "COMPLAI_REVOKED_KEY_IDS", None)
    if raw is None:
        raw = os.getenv("COMPLAI_REVOKED_KEY_IDS", "")
    if isinstance(raw, (list, tuple, set)):
        return {str(item).strip() for item in raw if str(item).strip()}
    return {part.strip() for part in str(raw).split(",") if part.strip()}


def get_developer_keys() -> list[DeveloperKeyRecord]:
    """Load configured developer API keys from Django settings / environment.

    Supports:
    - ``COMPLAI_CLIENT_API_KEY``: single secret mapped to key_id ``"complai-default"``
    - ``COMPLAI_CLIENT_API_KEYS``:
        * JSON object ``{"alice": "secret1", "bob": "secret2"}``
        * JSON list of objects ``[{"id": "alice", "key": "secret1", "revoked": false}]``
        * Comma-separated ``key_id:secret`` pairs ``"alice:secret1,bob:secret2"``
    - ``COMPLAI_REVOKED_KEY_IDS``: comma-separated or list of revoked ``key_id`` values.
    """
    revoked_ids = _parse_revoked_ids()
    records: list[DeveloperKeyRecord] = []

    single_key = getattr(settings, "COMPLAI_CLIENT_API_KEY", None)
    if single_key is None:
        single_key = os.getenv("COMPLAI_CLIENT_API_KEY", "")
    single_key = str(single_key).strip()
    if single_key:
        records.append(
            DeveloperKeyRecord(
                key_id="complai-default",
                secret=single_key,
                revoked=("complai-default" in revoked_ids),
            )
        )

    multi_raw = getattr(settings, "COMPLAI_CLIENT_API_KEYS", None)
    if multi_raw is None:
        multi_raw = os.getenv("COMPLAI_CLIENT_API_KEYS", "")

    if isinstance(multi_raw, dict):
        for kid, secret in multi_raw.items():
            kid_s = str(kid).strip()
            sec_s = str(secret).strip()
            if kid_s and sec_s:
                records.append(
                    DeveloperKeyRecord(
                        key_id=kid_s,
                        secret=sec_s,
                        revoked=(kid_s in revoked_ids),
                    )
                )
    elif isinstance(multi_raw, list):
        for entry in multi_raw:
            if not isinstance(entry, dict):
                continue
            kid_s = str(entry.get("id") or entry.get("key_id") or "").strip()
            sec_s = str(entry.get("key") or entry.get("secret") or "").strip()
            is_revoked = bool(entry.get("revoked", False)) or (kid_s in revoked_ids)
            if kid_s and sec_s:
                records.append(DeveloperKeyRecord(key_id=kid_s, secret=sec_s, revoked=is_revoked))
    elif isinstance(multi_raw, str) and multi_raw.strip():
        stripped = multi_raw.strip()
        parsed = None
        if stripped.startswith("{") or stripped.startswith("["):
            try:
                parsed = json.loads(stripped)
            except ValueError:
                parsed = None
        if isinstance(parsed, dict):
            for kid, secret in parsed.items():
                kid_s = str(kid).strip()
                sec_s = str(secret).strip()
                if kid_s and sec_s:
                    records.append(
                        DeveloperKeyRecord(
                            key_id=kid_s,
                            secret=sec_s,
                            revoked=(kid_s in revoked_ids),
                        )
                    )
        elif isinstance(parsed, list):
            for entry in parsed:
                if not isinstance(entry, dict):
                    continue
                kid_s = str(entry.get("id") or entry.get("key_id") or "").strip()
                sec_s = str(entry.get("key") or entry.get("secret") or "").strip()
                is_revoked = bool(entry.get("revoked", False)) or (kid_s in revoked_ids)
                if kid_s and sec_s:
                    records.append(DeveloperKeyRecord(key_id=kid_s, secret=sec_s, revoked=is_revoked))
        else:
            for item in stripped.split(","):
                item = item.strip()
                if ":" not in item:
                    continue
                kid_s, sec_s = item.split(":", 1)
                kid_s, sec_s = kid_s.strip(), sec_s.strip()
                if kid_s and sec_s:
                    records.append(
                        DeveloperKeyRecord(
                            key_id=kid_s,
                            secret=sec_s,
                            revoked=(kid_s in revoked_ids),
                        )
                    )

    return records


def verify_developer_key(token: str) -> DeveloperKeyRecord | None:
    """Validate a developer bearer token using constant-time comparison across all keys.

    Returns the matching active ``DeveloperKeyRecord`` or ``None`` if invalid/revoked.
    Iterates across all configured records so timing does not short-circuit on key position.
    """
    if not token:
        return None

    token_bytes = token.encode("utf-8")
    records = get_developer_keys()
    if not records:
        return None

    matched: DeveloperKeyRecord | None = None
    for record in records:
        secret_bytes = record.secret.encode("utf-8")
        if hmac.compare_digest(token_bytes, secret_bytes) and not record.revoked:
            matched = record
    return matched


class HasValidComplAIDeveloperKey(BasePermission):
    """DRF permission class enforcing Bearer developer API key authentication."""

    message = "Invalid or missing API key."

    def has_permission(self, request, view) -> bool:
        auth_header = request.META.get("HTTP_AUTHORIZATION", "")
        if not auth_header:
            raise NotAuthenticated(
                detail="Missing Authorization header. Expected: Authorization: Bearer <API_KEY>.",
                code="missing_api_key",
            )

        parts = auth_header.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            raise AuthenticationFailed(
                detail="Invalid Authorization header format. Expected: Bearer <API_KEY>.",
                code="invalid_auth_header",
            )

        token = parts[1].strip()
        record = verify_developer_key(token)
        if record is None:
            raise AuthenticationFailed(
                detail="Incorrect API key provided.",
                code="invalid_api_key",
            )

        # Store non-secret key identifier on request for throttling & audit logging
        request.complai_key_id = record.key_id
        return True
