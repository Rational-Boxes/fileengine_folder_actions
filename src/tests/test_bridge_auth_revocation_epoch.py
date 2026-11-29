# Copyright (C) 2026 James Hickman
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""S5 auto_disable: a bridge JWT issued before the user's suspension epoch in
the tenant it acts in is refused here, not honoured until its exp."""
import base64
import hashlib
import hmac
import json
import time

import pytest

import folder_actions.token_revocation as tr
from folder_actions.bridge_auth import BridgeTokenVerifier
from folder_actions.http_auth import resolve_identity
from folder_actions.token_store import TokenStore

SECRET = "shared-test-secret"
NOW = int(time.time())


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def mint(claims: dict) -> str:
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64(json.dumps(claims).encode())
    sig = _b64(hmac.new(SECRET.encode(), f"{header}.{payload}".encode(), hashlib.sha256).digest())
    return f"{header}.{payload}.{sig}"


def session(iat, sub="Alice", tenants=("acme", "other")):
    claims = {"sub": sub, "exp": NOW + 600, "jti": "j-" + str(iat),
              "roles": {t: ["users"] for t in tenants}}
    if iat is not None:
        claims["iat"] = iat
    return mint(claims)


@pytest.fixture
def epochs(monkeypatch):
    store = {}
    checker = tr.RevocationChecker(
        cache_ttl=0,
        lookup=lambda jti: False,
        epoch_lookup=lambda key: store.get(key, tr.NO_EPOCH),
    )
    monkeypatch.setattr(tr, "_default", checker)
    yield store
    tr.reset_default()


def verifier():
    return BridgeTokenVerifier("", jwt_secret=SECRET)


def test_token_issued_before_the_epoch_is_refused(epochs):
    epochs["auth:revoked_user:acme:alice"] = NOW - 10
    assert verifier().verify(session(NOW - 100), "acme") is None


def test_token_issued_after_the_epoch_is_allowed(epochs):
    epochs["auth:revoked_user:acme:alice"] = NOW - 10
    ident = verifier().verify(session(NOW - 5), "acme")
    assert ident is not None and ident.user == "Alice"


def test_token_without_iat_is_refused_when_the_epoch_exists(epochs):
    epochs["auth:revoked_user:acme:alice"] = NOW - 10
    assert verifier().verify(session(None), "acme") is None


def test_another_tenant_is_unaffected(epochs):
    epochs["auth:revoked_user:acme:alice"] = NOW - 10
    assert verifier().verify(session(NOW - 100), "other") is not None


def test_the_active_tenant_defaults_to_the_token_claim(epochs):
    epochs["auth:revoked_user:acme:alice"] = NOW - 10
    tok = mint({"sub": "alice", "exp": NOW + 600, "iat": NOW - 100,
                "tenant": "acme", "roles": {"acme": ["users"]}})
    assert verifier().verify(tok, "") is None


def test_resolve_identity_refuses_the_revoked_session(epochs):
    # resolve_identity -> None is what the HTTP layer answers 401 to.
    epochs["auth:revoked_user:acme:alice"] = NOW - 10
    store = TokenStore()
    assert resolve_identity("Bearer " + session(NOW - 100), "acme", None, store,
                            bridge=verifier()) is None
    assert resolve_identity("Bearer " + session(NOW - 1), "acme", None, store,
                            bridge=verifier()).user == "Alice"
