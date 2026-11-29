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

"""directory.Directory resolves principals for notifications with a service
bind. It carried its own copy of the old ``administrators -> system_admin``
mapping and copied every group cn verbatim (PLAN_security_and_function_gaps.md
S12): no USER may come out of it holding system_admin."""
import types

import pytest

from folder_actions import directory as directory_mod
from folder_actions.directory import Directory


class _Entry:
    def __init__(self, dn, **attrs):
        self.entry_dn = dn
        self._attrs = attrs
        for k, v in attrs.items():
            setattr(self, k, v)

    def __contains__(self, k):
        return k in self._attrs


class _Conn:
    def __init__(self, groups):
        self.groups = groups
        self.entries = []

    def search(self, base, filt, **kw):
        if base.startswith("ou=users"):
            self.entries = [_Entry("uid=carl,ou=users,dc=x", uid="carl", cn="Carl",
                                   mail="carl@x.com")]
        else:
            self.entries = [_Entry(f"cn={g}", cn=g) for g in self.groups]
        return True

    def unbind(self):
        pass


def _cfg():
    return types.SimpleNamespace(ldap_uri="ldap://x", ldap_bind_dn="cn=svc",
                                 ldap_bind_password="pw", ldap_user_base="ou=users,dc=x",
                                 ldap_tenant_base="ou=tenants,dc=x", tenant="default")


@pytest.fixture
def groups(monkeypatch):
    held = []
    monkeypatch.setattr(directory_mod, "Server", lambda *a, **k: object())
    monkeypatch.setattr(directory_mod, "Connection", lambda *a, **k: _Conn(held))
    return held


def test_administrators_resolves_to_tenant_admin_never_system_admin(groups):
    groups.append("administrators")
    got = Directory(_cfg()).resolve_principal("carl")
    assert got.email == "carl@x.com"
    assert "tenant_admin" in got.roles and "system_admin" not in got.roles


@pytest.mark.parametrize("forged", ["system_admin", "System_Owner", "tenant_admin",
                                    "erasure_admin"])
def test_a_tenant_group_with_a_reserved_name_confers_nothing(groups, forged):
    groups.extend(["users", forged])
    got = Directory(_cfg()).resolve_principal("carl")
    assert got.roles == ["users"]


def test_search_applies_the_same_rule(groups):
    groups.extend(["administrators", "system_admin"])
    (got,) = Directory(_cfg()).search("carl")
    assert "system_admin" not in got.roles and "tenant_admin" in got.roles
    assert got.roles.count("tenant_admin") == 1
