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
"""Seeded fuzz of the tenant name rule (decision 1) against an independent oracle,
with out-of-range values mixed in: wrong types, NUL, newlines, DN specials,
homoglyphs, KELVIN SIGN / dotted I (which ``str.lower`` maps into ASCII), 100k
characters."""
import pytest

from folder_actions import http_auth
from folder_actions.schema import schema_name
from folder_actions.tenant_access import valid_tenant_name
from tests.fuzz_util import HOMOGLYPHS, HUGE_INTS, ITERATIONS, STRINGS, rng, where

_ALLOWED = "abcdefghijklmnopqrstuvwxyz0123456789_"
_ALPHABET = "abcXYZ019_-.,= +\\\x00\n\téKİаK*()"
_JUNK = [*STRINGS, *HOMOGLYPHS, *HUGE_INTS, None, [], ["a"], {}, b"acme", 1.5, True,
         "acme\n", "a,ou=x", "Kcme", "A_B", "a" * 5000]


def oracle(value) -> bool:
    """Decision 1, written independently of valid_tenant_name."""
    return (isinstance(value, str) and value != "" and value.isascii()
            and all(c in _ALLOWED for c in value.lower()))


def _value(r):
    if r.random() < 0.5:
        return "".join(r.choice(_ALPHABET) for _ in range(r.randint(0, 12)))
    return r.choice(_JUNK)


def test_fuzz_valid_tenant_name_matches_the_oracle():
    r = rng("valid_tenant_name")
    for i in range(ITERATIONS):
        v = _value(r)
        out = valid_tenant_name(v)
        assert out == (v.lower() if oracle(v) else ""), where(i, v)


def test_fuzz_extract_tenant_never_passes_an_unusable_name_through(monkeypatch):
    monkeypatch.delenv("LOGIN_SUBDOMAIN", raising=False)
    r = rng("extract_tenant_rule")
    for i in range(ITERATIONS):
        v = _value(r)
        s = v if isinstance(v, str) else repr(v)
        headers = {"x-tenant": s} if r.random() < 0.5 else {}
        host = r.choice([f"{s}.example.com", f"{s}-drive.example.com", "x.y.z", s])
        out = http_auth.extract_tenant(headers, host, "default")
        ctx = where(i, (headers, host))
        assert out in ("", "default") or (oracle(out) and out == out.lower()), ctx
        explicit = s.strip(" \t")
        if headers and explicit and explicit.lower() not in {"www", "api", "localhost", "login"}:
            assert out == (explicit.lower() if oracle(explicit) else ""), ctx


def test_fuzz_schema_name_is_the_rule_or_a_refusal():
    r = rng("schema_name")
    seen = {}
    for i in range(ITERATIONS):
        v = _value(r)
        try:
            out = schema_name(v)
        except ValueError:
            assert v and not oracle(v), where(i, v)
            continue
        if not v:
            assert out == "tenant_default", where(i, v)
            continue
        assert oracle(v) and out == "tenant_" + v.lower(), where(i, v)
        # injective up to case: two names share a schema only if they are case variants
        assert seen.setdefault(out, v.lower()) == v.lower(), where(i, v)
