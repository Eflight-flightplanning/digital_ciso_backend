"""API key sign-in (api/authentication.py).

Run:  .venv\\Scripts\\python.exe -m unittest api.test_api_key_auth

A key whose user was deleted has no owner (entity is SET_NULL). It must be refused with a clean 401,
not crash the request with a 500. The key lookup is replaced, so these tests run without PostgreSQL.
"""
import os
import sys
import time
import unittest
import uuid
from types import SimpleNamespace
from unittest.mock import patch

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.django.devel")

import django  # noqa: E402

django.setup()

from django.test import SimpleTestCase, override_settings  # noqa: E402
from rest_framework.exceptions import AuthenticationFailed  # noqa: E402
from rest_framework.test import APIRequestFactory  # noqa: E402

from api.authentication import TenantAPIKeyAuthentication  # noqa: E402

PK = uuid.uuid4()


class FakeCrypto:
    def decrypt(self, _key):
        return {"_pk": str(PK), "_exp": time.time() + 3600}


def stored_key(owner):
    return SimpleNamespace(id=PK, revoked=False, blacklisted_ips=[], whitelisted_ips=[], tenant_id=uuid.uuid4(),
                           entity=owner, entity_id=getattr(owner, "id", None), last_used_at=None,
                           save=lambda **_: None)


class ApiKeyOwnerTests(SimpleTestCase):
    def sign_in(self, key, ip="127.0.0.1"):
        auth = TenantAPIKeyAuthentication()
        auth._key_crypto = FakeCrypto()
        req = APIRequestFactory().get("/api/v1/findings", HTTP_AUTHORIZATION="Api-Key pk_test.secret", REMOTE_ADDR=ip)
        with patch("api.authentication.TenantAPIKey.objects") as objects:
            objects.using.return_value.get.return_value = key
            return auth.authenticate(req)

    def test_a_key_without_an_owner_is_refused_cleanly(self):
        with self.assertRaises(AuthenticationFailed) as caught:
            self.sign_in(stored_key(None))
        self.assertEqual(caught.exception.status_code, 401)

    def test_a_key_with_an_owner_signs_in_as_that_owner(self):
        owner = SimpleNamespace(id=uuid.uuid4())
        user, auth = self.sign_in(stored_key(owner))
        self.assertIs(user, owner)
        self.assertEqual(auth["sub"], str(owner.id))

    # Lock-down: with DJANGO_API_KEY_ALLOWED_IPS set, keys work only from the panel's addresses.
    @override_settings(API_KEY_ALLOWED_IPS=["10.20.0.0/24", "203.0.113.7"])
    def test_keys_are_accepted_from_the_panels_addresses(self):
        owner = SimpleNamespace(id=uuid.uuid4())
        for ip in ("10.20.0.15", "203.0.113.7"):
            user, _ = self.sign_in(stored_key(owner), ip=ip)
            self.assertIs(user, owner)

    @override_settings(API_KEY_ALLOWED_IPS=["10.20.0.0/24"])
    def test_keys_are_refused_from_any_other_address(self):
        owner = SimpleNamespace(id=uuid.uuid4())
        for ip in ("198.51.100.9", "not-an-ip"):
            with self.assertRaises(AuthenticationFailed) as caught:
                self.sign_in(stored_key(owner), ip=ip)
            self.assertEqual(caught.exception.status_code, 401)

    @override_settings(API_KEY_ALLOWED_IPS=["10.20.0.0/24"])
    def test_a_forwarded_for_header_cannot_get_around_it(self):
        auth = TenantAPIKeyAuthentication()
        auth._key_crypto = FakeCrypto()
        req = APIRequestFactory().get("/api/v1/findings", HTTP_AUTHORIZATION="Api-Key pk_test.secret",
                                      REMOTE_ADDR="198.51.100.9", HTTP_X_FORWARDED_FOR="10.20.0.15")
        with self.assertRaises(AuthenticationFailed):
            auth.authenticate(req)


if __name__ == "__main__":
    unittest.main()
