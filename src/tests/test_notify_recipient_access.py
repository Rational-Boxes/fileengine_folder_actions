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

"""Notify emails only people who can open what the email is about.

A recipient typed as a raw address was emailed as typed even when the directory
said they were not a member, and a member was emailed about a file they could
not read. Either way the email carried the file name, the tenant and the actor.
"""
import types

from folder_actions.ldap_auth import Identity
from folder_actions.plugins.base import STATUS_DONE, STATUS_SKIPPED
from folder_actions.plugins.notify import NotifyAction

MEMBERS = {
    "ann": Identity(user="ann", roles=["users"], tenant="acme", email="ann@acme.test"),
    "ann@acme.test": Identity(user="ann", roles=["users"], tenant="acme", email="ann@acme.test"),
    "bob": Identity(user="bob", roles=["users"], tenant="acme", email="bob@acme.test"),
    "nomail": Identity(user="nomail", roles=["users"], tenant="acme", email=""),
}


asked_roles = []


def _ctx(readable, role_members=()):
    sent, asked = [], []
    asked_roles.clear()

    class Mailer:
        configured = True

        def send(self, to, subject, text, html):
            sent.append(to)
            return True

    class Directory:
        def resolve_principal(self, ident, tenant=None):
            assert tenant == "acme"
            return MEMBERS.get(ident)

        def role_members(self, role, tenant=None):
            assert tenant == "acme"
            asked_roles.append(role)
            return [MEMBERS[u] for u in role_members]

    class Core:
        def users_for_role(self, role):
            raise AssertionError("role members come from the directory, not the core")

        def principal_can_read(self, identity, uid):
            asked.append((identity.user, uid))
            return (identity.user, uid) in readable

    ctx = types.SimpleNamespace(
        tenant="acme", folder_uid="fold-1", binding_id="b",
        mailer=Mailer(), directory=Directory(), core=Core(), store=None,
        config=types.SimpleNamespace(frontend_base_url="https://app.example"),
    )
    return ctx, sent, asked


def _run(recipients, ctx, etype="file.created", actor="carol"):
    ev = {"type": etype, "actor": actor, "file_uid": "f1", "tenant": "acme", "name": "plan.pdf"}
    return NotifyAction().execute(ev, NotifyAction.ConfigModel(recipients=recipients), ctx)


def test_a_raw_address_outside_the_workspace_is_not_emailed():
    ctx, sent, _ = _ctx(readable={("ann", "f1")})
    r = _run(["outsider@evil.test", "ann"], ctx)
    assert sent == ["ann@acme.test"]
    assert r.status == STATUS_DONE and r.detail["not_member"] == 1


def test_a_member_who_cannot_read_the_file_is_not_emailed():
    ctx, sent, asked = _ctx(readable={("ann", "f1")})
    r = _run(["ann", "bob"], ctx)
    assert sent == ["ann@acme.test"]
    assert ("bob", "f1") in asked
    assert r.detail["no_access"] == 1


def test_a_members_address_is_used_from_the_directory():
    ctx, sent, _ = _ctx(readable={("ann", "f1")})
    _run(["ann@acme.test"], ctx)
    assert sent == ["ann@acme.test"]


def test_a_member_without_an_address_is_skipped():
    ctx, sent, _ = _ctx(readable={("nomail", "f1")})
    r = _run(["nomail"], ctx)
    assert sent == [] and r.status == STATUS_SKIPPED
    assert r.detail["no_address"] == 1 and r.detail["not_member"] == 0


def test_a_role_emails_its_members_who_can_read_the_file():
    # The role came out of the directory; each member is still access-checked.
    ctx, sent, asked = _ctx(readable={("bob", "f1")}, role_members=["ann", "bob"])
    r = _run(["role:qa"], ctx)
    assert asked_roles == ["qa"]
    assert sent == ["bob@acme.test"]
    assert {u for u, _ in asked} == {"ann", "bob"}
    assert r.detail["no_access"] == 1


def test_a_role_and_a_named_member_of_it_are_emailed_once():
    ctx, sent, asked = _ctx(readable={("ann", "f1"), ("bob", "f1")}, role_members=["ann", "bob"])
    _run(["ann", "role:qa"], ctx)
    assert sorted(sent) == ["ann@acme.test", "bob@acme.test"]
    assert sorted(asked) == [("ann", "f1"), ("bob", "f1")]


def test_the_actor_is_not_emailed_through_their_role():
    ctx, sent, _ = _ctx(readable={("ann", "f1"), ("bob", "f1")}, role_members=["ann", "bob"])
    _run(["role:qa"], ctx, actor="bob")
    assert sent == ["ann@acme.test"]


def test_an_empty_role_sends_nothing():
    ctx, sent, _ = _ctx(readable=set(), role_members=[])
    r = _run(["role:nobody"], ctx)
    assert sent == [] and r.status == STATUS_SKIPPED


def test_one_check_per_person_even_when_listed_twice():
    ctx, sent, asked = _ctx(readable={("ann", "f1")})
    _run(["ann", "ann@acme.test", "ann"], ctx)
    assert sent == ["ann@acme.test"]
    assert asked == [("ann", "f1")]


def test_a_deleted_file_is_checked_against_the_folder():
    ctx, sent, asked = _ctx(readable={("ann", "fold-1")})
    _run(["ann"], ctx, etype="file.deleted")
    assert asked == [("ann", "fold-1")]
    assert sent == ["ann@acme.test"]


def test_nobody_with_access_means_nothing_is_sent():
    ctx, sent, _ = _ctx(readable=set())
    r = _run(["ann", "bob", "x@y.test"], ctx)
    assert sent == []
    assert r.status == STATUS_SKIPPED
    assert r.detail["no_access"] == 2 and r.detail["not_member"] == 1


def test_the_actor_is_still_not_emailed():
    ctx, sent, asked = _ctx(readable={("ann", "f1")})
    _run(["ann"], ctx, actor="ann")
    assert sent == [] and asked == []


# ── CoreClient.principal_can_read asks as the recipient, and fails closed ─────

def _core(monkeypatch, *, perm=True, exists=True, boom=False):
    from folder_actions import core_client
    made = []

    class FakeMF:
        def __init__(self, ident):
            self.ident = ident
            made.append(ident)

        def check_permission(self, uid, perm_, tenant=None):
            if boom:
                raise RuntimeError("core down")
            assert perm_ == "r" and tenant == "acme"
            return perm

        def entity_exists(self, uid):
            return exists

        def close(self):
            pass

    monkeypatch.setattr(core_client, "client_for", lambda ident, cfg: FakeMF(ident))
    c = core_client.CoreClient(types.SimpleNamespace(tenant="default", agent_user="svc"), tenant="acme")
    return c, made


def test_the_check_runs_as_the_recipient_with_their_roles(monkeypatch):
    c, made = _core(monkeypatch)
    assert c.principal_can_read(MEMBERS["ann"], "f1") is True
    assert made[0].user == "ann" and made[0].roles == ["users"] and made[0].tenant == "acme"


def test_a_missing_file_is_not_readable(monkeypatch):
    c, _ = _core(monkeypatch, exists=False)
    assert c.principal_can_read(MEMBERS["ann"], "f1") is False


def test_a_refusal_or_an_error_is_a_no(monkeypatch):
    c, _ = _core(monkeypatch, perm=False)
    assert c.principal_can_read(MEMBERS["ann"], "f1") is False
    c, _ = _core(monkeypatch, boom=True)
    assert c.principal_can_read(MEMBERS["ann"], "f1") is False
    assert c.principal_can_read(MEMBERS["ann"], "") is False
