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

"""raise_review with a ``role:<name>`` reviewer.

The role was expanded by asking the core, whose role table is always empty, so a
role reviewer raised no review. Members now come from the directory, and a
member who cannot read the file is left out before discussion sees the list —
discussion refuses the whole request if any reviewer lacks access.
"""
import types

from folder_actions.ldap_auth import Identity
from folder_actions.plugins.base import STATUS_DONE, STATUS_SKIPPED
from folder_actions.plugins.raise_review import RaiseReviewAction


def _who(u):
    return Identity(user=u, roles=["users"], tenant="acme", email=f"{u}@acme.test")


def _ctx(members, readable, status=201):
    raised, asked = [], []

    class Directory:
        def role_members(self, role, tenant=None):
            assert tenant == "acme"
            return [_who(u) for u in members.get(role, [])]

    class Core:
        def users_for_role(self, role):
            raise AssertionError("role members come from the directory, not the core")

        def principal_can_read(self, identity, uid):
            asked.append((identity.user, uid))
            return identity.user in readable

    class Discussion:
        def raise_review(self, file_uid, reviewers, tenant, version=""):
            raised.append((file_uid, list(reviewers), tenant, version))
            return status, {"reviews": [{} for _ in reviewers]}

    ctx = types.SimpleNamespace(tenant="acme", folder_uid="fold-1", binding_id="b",
                                directory=Directory(), core=Core(), discussion=Discussion())
    return ctx, raised, asked


def _run(reviewers, ctx, actor="carol"):
    ev = {"type": "file.created", "actor": actor, "file_uid": "f1", "version": "v1"}
    return RaiseReviewAction().execute(ev, RaiseReviewAction.ConfigModel(reviewers=reviewers), ctx)


def test_a_role_raises_a_review_for_each_member_who_can_read_the_file():
    ctx, raised, asked = _ctx({"qa": ["ann", "bob", "cid"]}, readable={"ann", "cid"})
    r = _run(["role:qa"], ctx)
    assert r.status == STATUS_DONE
    assert raised == [("f1", ["ann", "cid"], "acme", "v1")]
    assert sorted(u for u, _ in asked) == ["ann", "bob", "cid"]
    assert all(uid == "f1" for _, uid in asked)
    assert r.detail["role_no_access"] == 1


def test_a_named_reviewer_is_passed_through_unchecked_here():
    # discussion validates named reviewers and refuses if one cannot see the file.
    ctx, raised, asked = _ctx({}, readable=set())
    _run(["dan@acme.test"], ctx)
    assert raised[0][1] == ["dan@acme.test"] and asked == []


def test_a_role_and_a_named_member_are_one_reviewer():
    ctx, raised, _ = _ctx({"qa": ["ann", "bob"]}, readable={"ann", "bob"})
    _run(["ann", "role:qa"], ctx)
    assert raised[0][1] == ["ann", "bob"]


def test_the_actor_is_not_asked_to_review_through_their_role():
    ctx, raised, _ = _ctx({"qa": ["ann", "bob"]}, readable={"ann", "bob"})
    _run(["role:qa"], ctx, actor="bob")
    assert raised[0][1] == ["ann"]


def test_nobody_in_the_role_can_read_it_raises_nothing():
    ctx, raised, _ = _ctx({"qa": ["ann"]}, readable=set())
    r = _run(["role:qa"], ctx)
    assert r.status == STATUS_SKIPPED and raised == []
    assert r.detail["reason"] == "no_reviewers" and r.detail["role_no_access"] == 1


def test_each_member_is_checked_once_across_roles():
    ctx, raised, asked = _ctx({"qa": ["ann"], "leads": ["ann"]}, readable={"ann"})
    _run(["role:qa", "role:leads"], ctx)
    assert asked == [("ann", "f1")] and raised[0][1] == ["ann"]
