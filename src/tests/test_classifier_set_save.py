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

"""F1/F2: saving a classifier set keeps its id.

The old PUT deleted the set and recreated it: a new id (every binding that
referenced the old one then failed ``classifier_set_missing``), ``managed_by``
dropped, sorter routes nulled by the FK, and each step committed on its own, so
a failure part-way lost the set. These pin the replacement: one transaction on
one connection, the row locked, the id / managed_by / created_by kept, a
``revision`` bumped and checked (409 on a stale save), and a POST that takes the
classifications with it (provisioning sent them and they were silently dropped).

Two layers. The Store tests drive the real SQL-issuing code against a scripted
connection, so "one connection, one commit, rollback on failure, never delete the
set row" is checked on what the code actually sends. The HTTP tests check the
wire shapes the frontend and provisioning are written against.
"""
from __future__ import annotations

import copy
import itertools
from types import SimpleNamespace as NS

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from folder_actions import classifier_api, schema, stores
from folder_actions.deps import identity, require_tenant_admin
from folder_actions.ldap_auth import Identity
from folder_actions.plugins.base import ActionContext
from folder_actions.plugins.extract import ExtractAction
from folder_actions.plugins.sorter import SorterAction


# --------------------------------------------------------------------- schema
def test_ddl_adds_the_revision_column_idempotently():
    ddl = schema.tenant_ddl("t")
    assert ('ALTER TABLE "tenant_t".classifier_set ADD COLUMN IF NOT EXISTS '
            'revision integer NOT NULL DEFAULT 1') in ddl
    assert ('ALTER TABLE "tenant_t".classifier_set ADD COLUMN IF NOT EXISTS '
            'updated_at timestamptz NOT NULL DEFAULT now()') in ddl


# ------------------------------------------------- scripted psycopg connection
class _Col:
    def __init__(self, name):
        self.name = name


class _Cur:
    def __init__(self, conn):
        self.conn = conn
        self._rows: list[tuple] = []
        self.description = None
        self.rowcount = 0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=()):
        norm = " ".join(sql.split())
        self.conn.log.append((norm, tuple(params or ())))
        for needle, respond in self.conn.script:
            if needle in norm:
                out = respond(norm, tuple(params or ()))
                break
        else:
            out = None
        if isinstance(out, Exception):
            raise out
        if out is None:
            self._rows, self.description, self.rowcount = [], None, 1
            return
        cols, rows = out
        self.description = [_Col(c) for c in cols]
        self._rows = [tuple(r) for r in rows]
        self.rowcount = len(rows)

    def fetchone(self):
        return self._rows.pop(0) if self._rows else None

    def fetchall(self):
        rows, self._rows = self._rows, []
        return rows


class _Conn:
    def __init__(self, script):
        self.script = script
        self.log: list[tuple[str, tuple]] = []
        self.commits = 0
        self.rollbacks = 0
        self.closed = False

    def cursor(self):
        return _Cur(self)

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1

    def close(self):
        self.closed = True

    def sql(self):
        return [s for s, _ in self.log]


_ids = itertools.count(1)


def _new_id(*_):
    return (["id"], [(f"c{next(_ids)}",)])


def _store_with(monkeypatch, script):
    """A Store whose every connection is the one scripted connection, counting opens."""
    conn = _Conn(script)
    opened = []

    def fake_connect(config, tenant, readonly=False, provision=False):
        opened.append(readonly)
        return conn
    monkeypatch.setattr(stores, "connect_for_tenant", fake_connect)
    return stores.Store(NS(tenant="t")), conn, opened


def _locked(revision=3):
    return ("FOR UPDATE", lambda s, p: (["id", "revision"], [("s1", revision)]))


BODY = [{"name": "invoice", "terms": [{"term": "total due", "distance": 1, "weight": 3.0},
                                      {"term": "remit", "distance": 0, "weight": 1.0}]},
        {"name": "receipt", "terms": [{"term": "paid", "distance": 0, "weight": 1.0}]}]


def _update_ok(s, p):
    return (["revision"], [(4,)])


def test_save_is_one_transaction_on_one_connection_with_the_row_locked(monkeypatch):
    store, conn, opened = _store_with(monkeypatch, [
        _locked(3),
        ("UPDATE classifier_set", _update_ok),
        ("INSERT INTO classifier_term", lambda s, p: None),
        ("INSERT INTO classifier (", _new_id),
    ])
    rev = store.replace_classifier_set("t", "s1", name="Invoices v2", classifiers=BODY,
                                       expected_revision=3)
    assert rev == 4
    assert opened == [False], "the whole save must run on ONE writable connection"
    assert conn.commits == 1 and conn.rollbacks == 0
    sql = conn.sql()
    assert "FOR UPDATE" in sql[0], "the row must be locked before anything changes"
    # in place: the set row is never deleted or re-inserted, so its id cannot change
    assert not any(s.startswith("DELETE FROM classifier_set") for s in sql)
    assert not any(s.startswith("INSERT INTO classifier_set") for s in sql)
    upd = next(s for s in sql if s.startswith("UPDATE classifier_set"))
    assert "revision = revision + 1" in upd and "updated_at = now()" in upd
    for kept in ("created_by", "managed_by", "created_at"):
        assert kept not in upd.split("WHERE")[0], f"{kept} must not be rewritten"
    assert any(s.startswith("DELETE FROM classifier WHERE set_id") for s in sql)
    assert sum(s.startswith("INSERT INTO classifier (") for s in sql) == 2
    assert sum(s.startswith("INSERT INTO classifier_term") for s in sql) == 3
    # the delete of the old classifications comes after the lock, before the inserts
    i_del = next(i for i, s in enumerate(sql) if s.startswith("DELETE FROM classifier "))
    i_ins = next(i for i, s in enumerate(sql) if s.startswith("INSERT INTO classifier ("))
    assert 0 < i_del < i_ins


def test_a_stale_revision_is_refused_before_anything_changes(monkeypatch):
    store, conn, _ = _store_with(monkeypatch, [_locked(5)])
    with pytest.raises(stores.RevisionConflict) as e:
        store.replace_classifier_set("t", "s1", name="x", classifiers=BODY,
                                     expected_revision=3)
    assert e.value.current_revision == 5
    assert conn.commits == 0 and conn.rollbacks == 1
    assert [s for s in conn.sql() if not s.startswith("SELECT")] == []


def test_a_missing_set_is_not_found_and_nothing_is_written(monkeypatch):
    store, conn, _ = _store_with(monkeypatch, [("FOR UPDATE", lambda s, p: (["id", "revision"], []))])
    with pytest.raises(stores.ClassifierSetNotFound):
        store.replace_classifier_set("t", "gone", name="x", classifiers=BODY)
    assert conn.commits == 0
    assert [s for s in conn.sql() if not s.startswith("SELECT")] == []


def test_a_failing_term_insert_rolls_back_and_never_commits(monkeypatch):
    calls = itertools.count()

    def term(s, p):
        # the second term fails part-way through the re-insert
        return RuntimeError("term insert failed") if next(calls) == 1 else None
    store, conn, _ = _store_with(monkeypatch, [
        _locked(3), ("UPDATE classifier_set", _update_ok),
        ("INSERT INTO classifier_term", term), ("INSERT INTO classifier (", _new_id)])
    with pytest.raises(RuntimeError):
        store.replace_classifier_set("t", "s1", name="x", classifiers=BODY, expected_revision=3)
    # the DELETE of the old classifications and the UPDATE happened on this
    # connection inside the transaction; rolling it back leaves the old definition
    assert conn.commits == 0 and conn.rollbacks == 1 and conn.closed


def test_a_save_without_a_revision_skips_the_check(monkeypatch):
    store, conn, _ = _store_with(monkeypatch, [
        _locked(9), ("UPDATE classifier_set", lambda s, p: (["revision"], [(10,)])),
        ("INSERT INTO classifier_term", lambda s, p: None), ("INSERT INTO classifier (", _new_id)])
    assert store.replace_classifier_set("t", "s1", name="x", classifiers=BODY) == 10
    assert conn.commits == 1


def test_a_rename_alone_keeps_the_classifications(monkeypatch):
    store, conn, _ = _store_with(monkeypatch, [
        _locked(1), ("UPDATE classifier_set", lambda s, p: (["revision"], [(2,)]))])
    assert store.replace_classifier_set("t", "s1", name="Renamed", classifiers=None) == 2
    assert not any(s.startswith("DELETE") or s.startswith("INSERT") for s in conn.sql())
    upd = next((s, p) for s, p in conn.log if s.startswith("UPDATE classifier_set"))
    assert "Renamed" in upd[1]


def test_create_with_classifiers_is_one_transaction(monkeypatch):
    store, conn, opened = _store_with(monkeypatch, [
        ("INSERT INTO classifier_set", lambda s, p: (["id"], [("s9",)])),
        ("INSERT INTO classifier_term", lambda s, p: None),
        ("INSERT INTO classifier (", _new_id)])
    sid = store.create_classifier_set("t", "Invoices", created_by="a@x", managed_by="acme",
                                      classifiers=BODY)
    assert sid == "s9"
    assert opened == [False] and conn.commits == 1
    ins = next((s, p) for s, p in conn.log if s.startswith("INSERT INTO classifier_set"))
    assert ins[1] == ("Invoices", "a@x", "acme")
    assert sum(s.startswith("INSERT INTO classifier (") for s in conn.sql()) == 2
    assert sum(s.startswith("INSERT INTO classifier_term") for s in conn.sql()) == 3


def test_create_rolls_back_when_a_term_fails(monkeypatch):
    store, conn, _ = _store_with(monkeypatch, [
        ("INSERT INTO classifier_set", lambda s, p: (["id"], [("s9",)])),
        ("INSERT INTO classifier_term", lambda s, p: RuntimeError("boom")),
        ("INSERT INTO classifier (", _new_id)])
    with pytest.raises(RuntimeError):
        store.create_classifier_set("t", "Invoices", classifiers=BODY)
    assert conn.commits == 0 and conn.rollbacks == 1


def test_list_filters_by_managed_by_and_returns_the_revision(monkeypatch):
    store, conn, _ = _store_with(monkeypatch, [
        ("FROM classifier_set", lambda s, p: (["id", "name", "revision", "managed_by"], []))])
    store.list_classifier_sets("t", managed_by="acme-crm")
    s, p = conn.log[-1]
    assert "WHERE managed_by = %s" in s and p == ("acme-crm",)
    assert "revision" in s
    store.list_classifier_sets("t")
    s, p = conn.log[-1]
    assert "WHERE" not in s and p == ()


def test_get_full_returns_revision_and_markers(monkeypatch):
    store, conn, _ = _store_with(monkeypatch, [
        ("FROM classifier_set WHERE id", lambda s, p: (
            ["id", "name", "revision", "managed_by", "created_by"],
            [("s1", "Invoices", 4, "acme", "a@x")])),
        ("FROM classifier WHERE set_id", lambda s, p: (["id", "name"], []))])
    full = store.get_classifier_set_full("t", "s1")
    assert full["revision"] == 4 and full["managed_by"] == "acme"
    assert "revision" in conn.log[0][0] and "created_by" in conn.log[0][0]


# ------------------------------------------------------------- HTTP surface
class _MemStore:
    """In-memory store with the new Store contract (lock + check + replace)."""

    def __init__(self):
        self.sets = {"s1": {"id": "s1", "name": "Invoices", "revision": 1,
                            "managed_by": "acme-crm", "created_by": "owner@x",
                            "classifiers": [{"id": "c0", "name": "invoice", "terms": [
                                {"term": "total due", "distance": 1, "weight": 3.0}]}]}}
        self.list_calls = []
        self.created = []
        self.fail_terms = False

    def list_classifier_sets(self, tenant, managed_by=None):
        self.list_calls.append(managed_by)
        return [{k: v for k, v in s.items() if k != "classifiers"} for s in self.sets.values()
                if managed_by is None or s["managed_by"] == managed_by]

    def get_classifier_set_full(self, tenant, set_id):
        s = self.sets.get(set_id)
        return copy.deepcopy(s) if s else None

    def create_classifier_set(self, tenant, name, created_by="", managed_by=None,
                              classifiers=None):
        sid = f"s{len(self.sets) + 1}"
        self.created.append({"name": name, "managed_by": managed_by, "classifiers": classifiers})
        self.sets[sid] = {"id": sid, "name": name, "revision": 1, "managed_by": managed_by,
                          "created_by": created_by,
                          "classifiers": [{"id": f"{sid}c{i}", "name": c["name"],
                                           "terms": c.get("terms", [])}
                                          for i, c in enumerate(classifiers or [])]}
        return sid

    def replace_classifier_set(self, tenant, set_id, *, name=None, classifiers=None,
                               expected_revision=None):
        s = self.sets.get(set_id)
        if s is None:
            raise stores.ClassifierSetNotFound(set_id)
        if expected_revision is not None and expected_revision != s["revision"]:
            raise stores.RevisionConflict(s["revision"])
        new = copy.deepcopy(s)
        if name:
            new["name"] = name
        if classifiers is not None:
            if self.fail_terms:
                raise RuntimeError("term insert failed")
            new["classifiers"] = [{"id": f"n{i}", "name": c["name"], "terms": c.get("terms", [])}
                                  for i, c in enumerate(classifiers)]
        new["revision"] += 1
        self.sets[set_id] = new
        return new["revision"]


def _client(store, roles=("users", "administrators")):
    app = FastAPI()
    app.state.store = store
    app.include_router(classifier_api.router)
    ident = Identity(user="editor@x", tenant="acme", roles=list(roles))
    app.dependency_overrides[identity] = lambda: ident

    def _admin_only():
        if not ident.is_admin:
            raise HTTPException(status_code=403, detail="tenant administrator required")
        return ident
    app.dependency_overrides[require_tenant_admin] = _admin_only
    return TestClient(app, raise_server_exceptions=False)


NEW_DEF = [{"name": "invoice", "terms": [{"term": "amount due", "distance": 0, "weight": 2}]},
           {"name": "credit note", "terms": [{"term": "credit", "distance": 0, "weight": 1}]}]


def test_put_keeps_id_managed_by_and_created_by_and_bumps_the_revision():
    st = _MemStore()
    r = _client(st).put("/classifier-sets/s1",
                        json={"name": "Invoices v2", "revision": 1, "classifiers": NEW_DEF})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["id"] == "s1"
    assert body["revision"] == 2
    assert body["managed_by"] == "acme-crm" and body["created_by"] == "owner@x"
    assert body["name"] == "Invoices v2"
    assert [c["name"] for c in body["classifiers"]] == ["invoice", "credit note"]
    assert list(st.sets) == ["s1"], "no second set may be minted"


def test_put_with_a_stale_revision_is_409_with_the_current_revision():
    st = _MemStore()
    st.sets["s1"]["revision"] = 4
    r = _client(st).put("/classifier-sets/s1",
                        json={"name": "x", "revision": 3, "classifiers": NEW_DEF})
    assert r.status_code == 409
    assert r.json() == {"detail": {"code": "revision_conflict", "current_revision": 4}}
    assert st.sets["s1"]["name"] == "Invoices"


def test_put_on_a_missing_set_is_404():
    r = _client(_MemStore()).put("/classifier-sets/nope", json={"name": "x", "revision": 1})
    assert r.status_code == 404


def test_put_that_fails_part_way_leaves_the_old_definition():
    st = _MemStore()
    st.fail_terms = True
    c = _client(st)
    r = c.put("/classifier-sets/s1", json={"name": "x", "revision": 1, "classifiers": NEW_DEF})
    assert r.status_code == 500
    after = c.get("/classifier-sets/s1").json()
    assert after["name"] == "Invoices" and after["revision"] == 1
    assert [t["term"] for t in after["classifiers"][0]["terms"]] == ["total due"]


def test_put_rejects_a_classification_without_a_name():
    r = _client(_MemStore()).put("/classifier-sets/s1",
                                 json={"revision": 1, "classifiers": [{"terms": []}]})
    assert r.status_code == 422


def test_post_creates_the_set_with_its_classifiers():
    st = _MemStore()
    r = _client(st).post("/classifier-sets", json={
        "name": "acme/Invoices", "managed_by": "acme-crm", "classifiers": NEW_DEF})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["id"] == "s2" and body["revision"] == 1 and body["managed_by"] == "acme-crm"
    assert [c["name"] for c in body["classifiers"]] == ["invoice", "credit note"]
    sent = st.created[0]["classifiers"]
    assert sent[0]["terms"][0] == {"term": "amount due", "distance": 0, "weight": 2.0}


def test_post_without_classifiers_still_works():
    st = _MemStore()
    r = _client(st).post("/classifier-sets", json={"name": "Empty"})
    assert r.status_code == 200 and r.json()["revision"] == 1
    assert st.created[0]["classifiers"] in (None, [])


def test_list_filters_by_managed_by_and_carries_revision_and_marker():
    st = _MemStore()
    st.create_classifier_set("acme", "Mine")
    c = _client(st)
    r = c.get("/classifier-sets", params={"managed_by": "acme-crm"})
    assert r.status_code == 200
    assert [s["id"] for s in r.json()] == ["s1"]
    assert r.json()[0]["revision"] == 1 and r.json()[0]["managed_by"] == "acme-crm"
    assert st.list_calls[-1] == "acme-crm"
    assert len(c.get("/classifier-sets").json()) == 2
    assert st.list_calls[-1] is None


def test_get_one_carries_revision_and_managed_by():
    body = _client(_MemStore()).get("/classifier-sets/s1").json()
    assert body["revision"] == 1 and body["managed_by"] == "acme-crm"


# -------------------------------------- bindings still resolve after a save
class _Csai:
    def __init__(self, text):
        self.text = text
        self.jobs = []

    def get_text(self, file_uid, tenant):
        return self.text

    def start_extract_job(self, tenant, **kw):
        self.jobs.append(kw)
        return "xj_1"


class _Core:
    def __init__(self):
        self.moves = []

    def stat(self, uid):
        return NS(version="v2", parent_uid="INBOX")

    def metadata(self, uid):
        return {}

    def move(self, uid, dest):
        self.moves.append((uid, dest))
        return True


class _RoutedStore(_MemStore):
    def get_routes(self, tenant, binding_id):
        return [{"classification_name": "credit note", "threshold": 0.5,
                 "destination_folder": "CREDITS", "priority": 0, "classifier_set_id": "s1"}]


def _ctx(store, csai, core):
    return ActionContext(tenant="acme", binding_id="b1", folder_uid="INBOX", core=core,
                         csai=csai, directory=None, discussion=None, mailer=None, secrets=None,
                         mime=NS(resolve=lambda uid: "application/pdf"), store=store,
                         config=None)


EVENT = {"type": "conversion.complete", "file_uid": "d1", "version": "v2",
         "renditions": ["text"], "tenant": "acme"}


def test_a_sorter_binding_still_resolves_its_set_after_a_save():
    st = _RoutedStore()
    cfg = SorterAction.ConfigModel(classifier_set_id="s1")      # saved before the edit
    assert _client(st).put("/classifier-sets/s1", json={
        "revision": 1, "classifiers": NEW_DEF}).status_code == 200
    core = _Core()
    r = SorterAction().execute(EVENT, cfg, _ctx(st, _Csai("a credit for you"), core))
    assert r.status == "done", r.detail
    assert core.moves == [("d1", "CREDITS")]


def test_an_extract_binding_still_resolves_its_set_after_a_save():
    st = _MemStore()
    cfg = ExtractAction.ConfigModel(mode="by_classification", classifier_set_id="s1",
                                    by_label={"credit note": "ps_credit"})
    assert _client(st).put("/classifier-sets/s1", json={
        "revision": 1, "classifiers": NEW_DEF}).status_code == 200
    csai = _Csai("a credit for you")
    r = ExtractAction().execute(EVENT, cfg, _ctx(st, csai, _Core()))
    assert r.status == "done", r.detail
    assert [j["prompt_set"] for j in csai.jobs] == ["ps_credit"]
