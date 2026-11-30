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


# --- scoped to the event's tenant (same class as S11) ------------------------
#
# Directory searched the whole tenant base, so a principal's roles were the union
# of their groups across every tenant, and a member of tenant A resolved (and was
# emailed) for tenant B's events by uid. Now: roles held IN the tenant, and no
# group there means not a member -> None, as discussion's Directory does.

class _ScopedConn(_Conn):
    def __init__(self, cfg, by_tenant):
        super().__init__([])
        self.cfg = cfg
        self.by_tenant = by_tenant
        self.bases = []

    def search(self, base, filt, **kw):
        self.bases.append(base)
        if base.startswith("ou=users"):
            return super().search(base, filt, **kw)
        cns = []
        for tenant, groups in self.by_tenant.items():
            if base in (f"ou={tenant},{self.cfg.ldap_tenant_base}", self.cfg.ldap_tenant_base):
                cns.extend(groups)
        self.entries = [_Entry(f"cn={g}", cn=g) for g in cns]
        return True


@pytest.fixture
def scoped(monkeypatch):
    cfg = _cfg()
    conn = _ScopedConn(cfg, {"alpha": ["engineering"], "beta": ["users"]})
    monkeypatch.setattr(directory_mod, "Server", lambda *a, **k: object())
    monkeypatch.setattr(directory_mod, "Connection", lambda *a, **k: conn)
    return cfg, conn


def test_resolve_principal_returns_only_the_tenants_roles(scoped):
    cfg, conn = scoped
    got = Directory(cfg).resolve_principal("carl", tenant="beta")
    assert got.roles == ["users"] and got.tenant == "beta"
    assert cfg.ldap_tenant_base not in conn.bases            # never the union


def test_a_principal_with_no_group_in_the_tenant_is_not_resolved(scoped):
    cfg, _ = scoped
    assert Directory(cfg).resolve_principal("carl", tenant="gamma") is None


def test_resolve_principal_defaults_to_the_configured_tenant(scoped):
    cfg, conn = scoped
    cfg.tenant = "alpha"
    assert Directory(cfg).resolve_principal("carl").roles == ["engineering"]


def test_search_offers_only_members_of_the_tenant(scoped):
    cfg, _ = scoped
    (got,) = Directory(cfg).search("carl", tenant="alpha")
    assert got.roles == ["engineering"] and got.tenant == "alpha"
    assert Directory(cfg).search("carl", tenant="gamma") == []


def test_notify_resolves_recipients_in_the_events_tenant():
    from folder_actions.plugins.notify import NotifyAction
    asked, sent = [], []

    class Dir:
        def resolve_principal(self, ident, tenant=None):
            asked.append(tenant)
            # carl is a member of alpha only.
            if tenant == "alpha":
                return types.SimpleNamespace(user=ident, email=f"{ident}@x.com")
            return None

    class Mailer:
        configured = True

        def send(self, to, subject, text, html):
            sent.append(to)
            return True

    def ctx(tenant):
        core = types.SimpleNamespace(principal_can_read=lambda ident, uid: True)
        return types.SimpleNamespace(tenant=tenant, folder_uid="f", binding_id="b", core=core,
                                     mailer=Mailer(), directory=Dir(), store=None,
                                     config=types.SimpleNamespace(frontend_base_url=""))
    ev = {"type": "file.created", "actor": "bob", "file_uid": "f1", "name": "n"}
    cfgm = NotifyAction.ConfigModel(recipients=["carl"])
    NotifyAction().execute({**ev, "tenant": "beta"}, cfgm, ctx("beta"))
    assert asked == ["beta"] and sent == []          # not a member of beta: no email
    NotifyAction().execute({**ev, "tenant": "alpha"}, cfgm, ctx("alpha"))
    assert sent == ["carl@x.com"]
