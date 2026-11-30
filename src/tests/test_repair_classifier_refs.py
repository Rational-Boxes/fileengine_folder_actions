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

"""F1 repair: bindings left pointing at a classifier set the old PUT deleted.

LIST is the default and must be safe to run against production: read-only SQL on
a read-only connection, no schema provisioning. APPLY re-points only the bindings
named by an explicit ``--map`` and goes through the binding PUT's validation.
"""
from __future__ import annotations

import io
import json
from datetime import datetime, timezone
from types import SimpleNamespace as NS

import pytest

from folder_actions import repair_classifier_refs as rep

T0 = datetime(2026, 11, 1, tzinfo=timezone.utc)


def _ts(day):
    return T0.replace(day=day)


class _Catalog:
    def __init__(self):
        self.tenants_list = ["acme", "beta"]
        self.rows = {
            "acme": [
                {"binding_id": "b_sort", "action_type": "sorter", "folder_uid": "INBOX",
                 "enabled": True, "classifier_set_id": "old1", "config":
                     {"classifier_set_id": "old1"},
                 "failed_runs": 4, "first_failed_at": _ts(10), "last_failed_at": _ts(12),
                 "route_names": ["invoice", "receipt"]},
                {"binding_id": "b_ext", "action_type": "extract", "folder_uid": "DOCS",
                 "enabled": True, "classifier_set_id": "old2", "config":
                     {"mode": "by_classification", "classifier_set_id": "old2",
                      "by_label": {"door": "ps_door"}},
                 "failed_runs": 0, "first_failed_at": None, "last_failed_at": None,
                 "route_names": []},
            ],
            "beta": [
                {"binding_id": "b_beta", "action_type": "sorter", "folder_uid": "X",
                 "enabled": False, "classifier_set_id": "old9", "config":
                     {"classifier_set_id": "old9"},
                 "failed_runs": 1, "first_failed_at": _ts(3), "last_failed_at": _ts(3),
                 "route_names": ["zzz"]},
            ],
        }
        self.sets_by_tenant = {
            "acme": [
                {"id": "n_old", "name": "Invoices", "created_at": _ts(2),
                 "classifications": ["invoice", "receipt"]},
                {"id": "n_new", "name": "Invoices", "created_at": _ts(9),
                 "classifications": ["invoice", "receipt", "credit"]},
                {"id": "partial", "name": "Other", "created_at": _ts(11),
                 "classifications": ["invoice"]},
                {"id": "doors", "name": "Doors", "created_at": _ts(5),
                 "classifications": ["door", "window"]},
            ],
            "beta": [],
        }

    def tenants(self):
        return list(self.tenants_list)

    def dangling(self, tenant):
        return [dict(r) for r in self.rows.get(tenant, [])]

    def sets(self, tenant):
        return list(self.sets_by_tenant.get(tenant, []))


class _NoWrites:
    def __getattr__(self, name):
        raise AssertionError(f"list mode touched the store: {name}")


def _run(argv, **kw):
    out, err = io.StringIO(), io.StringIO()
    code = rep.main(argv, stdout=out, stderr=err, **kw)
    lines = [json.loads(l) for l in out.getvalue().splitlines() if l.strip()]
    return code, lines, err.getvalue()


def test_list_reports_every_dangling_binding_as_json_lines_with_a_summary():
    code, lines, _ = _run([], catalog=_Catalog(), store=_NoWrites(), csai=None, config=NS())
    assert code == 0
    rows, summary = lines[:-1], lines[-1]
    assert [r["binding_id"] for r in rows] == ["b_sort", "b_ext", "b_beta"]
    s = rows[0]
    assert s["tenant"] == "acme" and s["action_type"] == "sorter" and s["folder_uid"] == "INBOX"
    assert s["missing_classifier_set_id"] == "old1"
    assert s["failed_runs"] == 4 and s["last_failed_at"] == _ts(12).isoformat()
    # honest: nothing records the deleted set's name
    assert s["old_set_name"] is None and s["old_set_name_source"] == "unrecoverable"
    # successor: newest set holding every classification the routes use
    assert s["referenced_classifications"] == ["invoice", "receipt"]
    assert s["candidate"]["id"] == "n_new" and s["candidate"]["name"] == "Invoices"
    assert [c["id"] for c in s["candidates"]] == ["n_new", "n_old"]
    assert rows[1]["candidate"]["id"] == "doors"              # extract: by_label keys
    assert rows[2]["candidate"] is None                        # nothing covers "zzz"
    assert summary["summary"]["dangling"] == 3
    assert summary["summary"]["with_candidate"] == 2
    assert summary["summary"]["failed_runs"] == 5
    assert summary["summary"]["mode"] == "list"


def test_tenant_limits_the_scope():
    code, lines, _ = _run(["--tenant", "beta"], catalog=_Catalog(), store=_NoWrites(),
                          csai=None, config=NS())
    assert code == 0 and [r["binding_id"] for r in lines[:-1]] == ["b_beta"]


def test_apply_without_a_map_is_refused_and_writes_nothing():
    code, lines, err = _run(["--apply"], catalog=_Catalog(), store=_NoWrites(), csai=None,
                            config=NS())
    assert code == 2 and lines == [] and "--map" in err


def test_a_map_without_apply_is_refused():
    code, lines, err = _run(["--map", "b_sort=n_new"], catalog=_Catalog(), store=_NoWrites(),
                            csai=None, config=NS())
    assert code == 2 and "--apply" in err


def test_a_malformed_map_is_refused():
    code, _, err = _run(["--apply", "--map", "b_sort"], catalog=_Catalog(), store=_NoWrites(),
                        csai=None, config=NS())
    assert code == 2


class _Store:
    def __init__(self, cat):
        self.bindings = {r["binding_id"]: {"id": r["binding_id"], "action_type": r["action_type"],
                                           "folder_uid": r["folder_uid"],
                                           "config": dict(r["config"])}
                         for rows in cat.rows.values() for r in rows}
        self.routes = {"b_sort": [
            {"id": "r1", "binding_id": "b_sort", "classifier_set_id": None,
             "classification_name": "invoice", "threshold": 1.0, "destination_folder": "INV",
             "priority": 0},
            {"id": "r2", "binding_id": "b_sort", "classifier_set_id": None,
             "classification_name": "receipt", "threshold": 1.0, "destination_folder": "REC",
             "priority": 1}]}
        self.updates, self.route_saves = [], []

    def get_binding(self, tenant, bid):
        return self.bindings.get(bid)

    def update_binding(self, tenant, bid, **fields):
        self.updates.append((tenant, bid, fields))
        self.bindings[bid]["config"] = fields["config"]
        return self.bindings[bid]

    def get_routes(self, tenant, bid):
        return [dict(r) for r in self.routes.get(bid, [])]

    def set_routes(self, tenant, bid, routes):
        self.route_saves.append((tenant, bid, routes))


class _Csai:
    def list_prompt_sets(self, tenant):
        return [{"id": "ps_door", "managed": "application", "revision": 7}]


def _cfg():
    return NS(enabled_actions=None)


def test_apply_repoints_only_the_mapped_bindings_through_the_put_validation():
    cat = _Catalog()
    st = _Store(cat)
    code, lines, err = _run(["--apply", "--map", "b_sort=n_new", "--map", "b_ext=doors"],
                            catalog=cat, store=st, csai=_Csai(), config=_cfg())
    assert code == 0, err
    assert [(t, b) for t, b, _ in st.updates] == [("acme", "b_sort"), ("acme", "b_ext")]
    assert st.bindings["b_sort"]["config"]["classifier_set_id"] == "n_new"
    assert st.bindings["b_ext"]["config"]["classifier_set_id"] == "doors"
    # the binding PUT's save step ran (extract pins application prompt sets)
    assert st.bindings["b_ext"]["config"]["pinned"] == {"ps_door": 7}
    # sorter routes re-saved against the new set
    assert len(st.route_saves) == 1
    t, b, routes = st.route_saves[0]
    assert (t, b) == ("acme", "b_sort")
    assert {r["classifier_set_id"] for r in routes} == {"n_new"}
    assert [r["destination_folder"] for r in routes] == ["INV", "REC"]
    assert "b_beta" not in [b for _, b, _ in st.updates]
    applied = [l for l in lines if l.get("applied")]
    assert {l["binding_id"] for l in applied} == {"b_sort", "b_ext"}
    assert lines[-1]["summary"]["mode"] == "apply" and lines[-1]["summary"]["applied"] == 2


def test_apply_refuses_a_set_that_does_not_exist_in_the_tenant():
    cat = _Catalog()
    st = _Store(cat)
    code, lines, _ = _run(["--apply", "--map", "b_sort=nope"], catalog=cat, store=st,
                          csai=_Csai(), config=_cfg())
    assert code == 1 and st.updates == [] and st.route_saves == []
    assert lines[0]["applied"] is False and "nope" in lines[0]["error"]


def test_apply_refuses_a_binding_that_is_not_dangling():
    cat = _Catalog()
    st = _Store(cat)
    code, lines, _ = _run(["--apply", "--map", "b_healthy=n_new"], catalog=cat, store=st,
                          csai=_Csai(), config=_cfg())
    assert code == 1 and st.updates == []
    assert lines[0]["applied"] is False


def test_apply_reports_a_validation_refusal_and_writes_nothing():
    cat = _Catalog()
    cat.rows["acme"][0]["action_type"] = "not_a_plugin"
    st = _Store(cat)
    code, lines, _ = _run(["--apply", "--map", "b_sort=n_new"], catalog=cat, store=st,
                          csai=_Csai(), config=_cfg())
    assert code == 1 and st.updates == [] and st.route_saves == []
    assert lines[0]["applied"] is False


# ---------------------------------------------- the real catalog is read-only
class _Cur:
    def __init__(self, conn):
        self.conn = conn
        self.description = []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=()):
        self.conn.sql.append(" ".join(sql.split()))
        self.description = []

    def fetchall(self):
        return []

    def fetchone(self):
        return None


class _Conn:
    def __init__(self):
        self.sql = []
        self.read_only = False
        self.commits = 0

    def cursor(self):
        return _Cur(self)

    def commit(self):
        self.commits += 1

    def rollback(self):
        pass


def test_the_catalog_only_reads_on_a_read_only_connection():
    conn = _Conn()
    cat = rep.Catalog(conn)
    assert conn.read_only is True
    cat.tenants()
    cat.dangling("acme")
    cat.sets("acme")
    assert conn.sql, "expected queries"
    for s in conn.sql:
        assert s.split()[0].upper() in ("SELECT", "WITH"), s
    # schema-qualified: no search_path change (which would need provisioning)
    assert any('"tenant_acme".action_binding' in s for s in conn.sql)
    assert conn.commits == 0


def test_the_catalog_holds_no_transaction_open_between_queries():
    """The catalog's reads must not pin locks for the life of the process.

    In apply mode the Store's first write in a fresh process runs the tenant's
    schema DDL (ALTER TABLE ... ADD COLUMN IF NOT EXISTS), which needs an
    ACCESS EXCLUSIVE lock. A catalog connection left inside a transaction holds
    ACCESS SHARE on the same tables, so the tool deadlocked against ITSELF —
    and, worse, every later query on those tables (the live service's included)
    queued behind the waiting ALTER. Production, 2026-11-30, arcdigital: hung
    until killed; one reconcile sweep timed out."""
    conn = _Conn()
    rep.Catalog(conn)
    assert getattr(conn, "autocommit", False) is True


def test_a_real_catalog_read_does_not_block_schema_ddl():
    """The same, against a real Postgres (the dev database the app is
    configured for): after catalog reads, a second connection can still take
    the ACCESS EXCLUSIVE lock the Store's provisioning needs."""
    import uuid

    psycopg = pytest.importorskip("psycopg")
    from folder_actions.config import Config, load_dotenv
    load_dotenv()
    cfg = Config()
    try:
        admin = psycopg.connect(cfg.pg_dsn, autocommit=True, connect_timeout=3)
    except Exception as e:  # pragma: no cover - only without a database
        pytest.skip(f"no database: {e}")
    tenant = "zzlock" + uuid.uuid4().hex[:8]
    schema = f'"tenant_{tenant}"'
    try:
        from folder_actions.db import ensure_tenant_schema
        ensure_tenant_schema(admin, tenant)          # the app's own tables
        reader = psycopg.connect(cfg.pg_dsn, connect_timeout=3)
        try:
            cat = rep.Catalog(reader)
            cat.dangling(tenant)
            cat.sets(tenant)
            writer = psycopg.connect(cfg.pg_dsn, autocommit=True, connect_timeout=3)
            try:
                with writer.cursor() as cur:
                    cur.execute("SET lock_timeout = '3s'")
                    cur.execute(f"ALTER TABLE {schema}.action_binding "
                                "ADD COLUMN IF NOT EXISTS zz_probe integer")
            finally:
                writer.close()
        finally:
            reader.close()
    finally:
        with admin.cursor() as cur:
            cur.execute(f"DROP SCHEMA IF EXISTS {schema} CASCADE")
        admin.close()
