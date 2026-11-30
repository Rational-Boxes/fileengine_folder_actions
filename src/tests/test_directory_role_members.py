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

"""Directory.role_members: who a ``role:<name>`` notify recipient reaches.

It used to ask the core, whose role table is always empty (roles travel on each
request; membership lives in LDAP), so every role recipient emailed nobody.
"""
import types

import pytest

from folder_actions import directory as directory_mod
from folder_actions.directory import Directory

USERS = "ou=users,dc=x"
TENANTS = "ou=tenants,dc=x"


class _Attr:
    def __init__(self, values):
        self.values = list(values)

    def __str__(self):
        return self.values[0] if self.values else ""

    def __bool__(self):
        return bool(self.values)


class _Entry:
    def __init__(self, dn, **attrs):
        self.entry_dn = dn
        self._attrs = attrs
        for k, v in attrs.items():
            setattr(self, k, _Attr(v if isinstance(v, list) else [v]))

    def __contains__(self, k):
        return k in self._attrs


class _Dir:
    """A tiny directory: groups per tenant (cn -> member DNs) and people."""

    def __init__(self):
        self.groups = {}        # (tenant, cn) -> [dn]
        self.people = {}        # dn -> {uid, mail}
        self.filters = []

    def conn(self):
        d = self

        class C:
            entries = []

            def search(self, base, filt, search_scope=None, attributes=None, **kw):
                d.filters.append(filt)
                tenant = base.split(",")[0].split("=", 1)[1] if base.endswith(TENANTS) else None
                if tenant and "(cn=" in filt:
                    cn = filt.split("(cn=", 1)[1].split(")", 1)[0]
                    m = d.groups.get((tenant, cn))
                    self.entries = [_Entry(f"cn={cn},{base}", member=m)] if m is not None else []
                elif tenant and "(member=" in filt:
                    dn = filt.split("(member=", 1)[1].rsplit("))", 1)[0]
                    self.entries = [_Entry(f"cn={cn}", cn=cn) for (t, cn), ms in d.groups.items()
                                    if t == tenant and dn in ms]
                elif base in d.people:
                    p = d.people[base]
                    self.entries = [_Entry(base, **{k: v for k, v in p.items() if v})]
                else:
                    self.entries = []
                return True

            def unbind(self):
                pass

        return C()


def _person(d, uid, mail=None, base=USERS):
    dn = f"uid={uid},{base}"
    d.people[dn] = {"uid": uid, "mail": mail if mail is not None else f"{uid}@x.com"}
    return dn


@pytest.fixture
def d(monkeypatch):
    world = _Dir()
    monkeypatch.setattr(directory_mod, "Server", lambda *a, **k: object())
    monkeypatch.setattr(directory_mod, "Connection", lambda *a, **k: world.conn())
    return world


def _cfg(**kw):
    base = dict(ldap_uri="ldap://x", ldap_bind_dn="cn=admin,dc=x", ldap_bind_password="pw",
                ldap_user_base=USERS, ldap_tenant_base=TENANTS, ldap_service_base="ou=services,dc=x",
                tenant="default", agent_user="svc-fa@x.com", service_principals="")
    base.update(kw)
    return types.SimpleNamespace(**base)


def test_a_role_lists_its_members_with_their_roles_in_that_tenant(d):
    ann, bob = _person(d, "ann"), _person(d, "bob")
    d.groups[("acme", "qa")] = [ann, bob]
    d.groups[("acme", "users")] = [ann, bob]
    d.groups[("acme", "administrators")] = [bob]
    got = {m.user: m for m in Directory(_cfg()).role_members("qa", tenant="acme")}
    assert set(got) == {"ann", "bob"}
    assert got["ann"].email == "ann@x.com" and got["ann"].tenant == "acme"
    assert set(got["ann"].roles) == {"qa", "users"}
    assert "tenant_admin" in got["bob"].roles


def test_the_same_role_name_in_another_tenant_is_not_mixed_in(d):
    ann, zed = _person(d, "ann"), _person(d, "zed")
    d.groups[("acme", "qa")] = [ann]
    d.groups[("other", "qa")] = [zed]
    assert [m.user for m in Directory(_cfg()).role_members("qa", tenant="acme")] == ["ann"]


def test_placeholders_machine_accounts_and_service_principals_are_left_out(d):
    ann = _person(d, "ann")
    svc_dn = _person(d, "svc-csai", base="ou=services,dc=x")
    agent = _person(d, "svc-fa@x.com")
    stray = "uid=ghost,ou=elsewhere,dc=x"
    d.groups[("acme", "qa")] = ["cn=admin,dc=x", ann, svc_dn, agent, stray]
    assert [m.user for m in Directory(_cfg()).role_members("qa", tenant="acme")] == ["ann"]


def test_a_member_without_mail_is_reached_at_an_email_shaped_uid(d):
    dn = f"uid=ann@x.com,{USERS}"
    d.people[dn] = {"uid": "ann@x.com", "mail": ""}
    plain = f"uid=bob,{USERS}"
    d.people[plain] = {"uid": "bob", "mail": ""}
    d.groups[("acme", "qa")] = [dn, plain]
    d.groups[("acme", "users")] = [dn, plain]
    got = {m.user: m.email for m in Directory(_cfg()).role_members("qa", tenant="acme")}
    assert got == {"ann@x.com": "ann@x.com", "bob": ""}


def test_a_member_whose_entry_is_gone_is_skipped(d):
    ann = _person(d, "ann")
    d.groups[("acme", "qa")] = [ann, f"uid=deleted,{USERS}"]
    assert [m.user for m in Directory(_cfg()).role_members("qa", tenant="acme")] == ["ann"]


@pytest.mark.parametrize("name", ["system_admin", "System_Owner", "erasure_admin", ""])
def test_a_reserved_or_empty_role_has_no_members(d, name):
    d.groups[("acme", name)] = [_person(d, "ann")]
    assert Directory(_cfg()).role_members(name, tenant="acme") == []


def test_tenant_admin_means_the_administrators_group(d):
    boss = _person(d, "boss")
    d.groups[("acme", "administrators")] = [boss]
    assert [m.user for m in Directory(_cfg()).role_members("tenant_admin", tenant="acme")] == ["boss"]


def test_role_names_are_escaped_in_the_filter(d):
    Directory(_cfg()).role_members("qa)(cn=*", tenant="acme")
    assert any("qa\\29\\28cn=\\2a" in f for f in d.filters), d.filters


def test_a_huge_role_is_capped(d, monkeypatch):
    monkeypatch.setattr(directory_mod, "MAX_ROLE_MEMBERS", 3)
    dns = [_person(d, f"u{i}") for i in range(10)]
    d.groups[("acme", "everyone_here")] = dns
    assert len(Directory(_cfg()).role_members("everyone_here", tenant="acme")) == 3


def test_an_unreachable_directory_gives_nobody(monkeypatch):
    from ldap3.core.exceptions import LDAPException

    def boom(*a, **k):
        raise LDAPException("down")
    monkeypatch.setattr(directory_mod, "Server", lambda *a, **k: object())
    monkeypatch.setattr(directory_mod, "Connection", boom)
    assert Directory(_cfg()).role_members("qa", tenant="acme") == []


def test_a_principal_lookup_escapes_the_identifier(d):
    Directory(_cfg()).resolve_principal("*)(uid=*", tenant="acme")
    assert any("\\2a\\29\\28uid=\\2a" in f for f in d.filters), d.filters
