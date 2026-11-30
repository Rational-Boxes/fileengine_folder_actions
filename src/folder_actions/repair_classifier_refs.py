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

"""Repair bindings left pointing at a deleted classifier set (F1).

Until the in-place save, ``PUT /classifier-sets/{id}`` deleted the set and created
a new one with a new id. Every binding whose ``config.classifier_set_id`` named the
old id then failed each run with ``classifier_set_missing``, and the FK nulled the
sorter routes' ``classifier_set_id``.

LIST (the default) is read-only and safe to run against production: plain
SELECTs, schema-qualified, on a read-only connection, with no schema provisioning.
Per tenant it prints one JSON line per dangling binding, then a summary line.

The deleted set's NAME is not recoverable: the run log records only
``classifier_set_id`` (plugins/sorter.py, plugins/extract.py), the binding config
holds only the id, and the set row is gone. So the candidate successor is matched
on what IS left: the classification names the binding still uses (its sorter
routes' ``classification_name`` / the extract ``by_label`` keys). The candidate is
the NEWEST set holding all of them; names are not unique, so an administrator
confirms every re-point.

APPLY (``--apply --map <binding_id>=<set_id>`` ...) re-points only the listed
bindings, through the same validation + save-time step the binding PUT runs
(``api.validate_binding_config``), and re-saves a sorter's routes against the new
set. Without ``--map`` nothing is applied. The reconcile sweep (or the folder's
"Re-run" / ``POST /folders/{uid}/replay``) then picks up the files whose runs
failed, since a failed run never counts as coverage.

    folder-actions-repair-classifier-refs                       # list, all tenants
    folder-actions-repair-classifier-refs --tenant acme         # list, one tenant
    folder-actions-repair-classifier-refs --tenant acme --apply \\
        --map 5e0c...=9a41... --map 77b2...=9a41...
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
from datetime import datetime
from typing import Any, Iterable, Optional

from .schema import schema_name

MISSING_REASON = "classifier_set_missing"
_MAX_CANDIDATES = 5


def _rows(cur) -> list[dict]:
    cols = [d.name for d in (cur.description or [])]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


class Catalog:
    """Read-only view over every tenant schema. Never provisions, never writes."""

    def __init__(self, conn):
        self.conn = conn
        # AUTOCOMMIT, so no read leaves a transaction open. A catalog connection
        # held inside a transaction pins ACCESS SHARE locks on every table it
        # touched; in apply mode the Store's first write runs the tenant's
        # schema DDL, which waits for ACCESS EXCLUSIVE on those same tables — the
        # tool deadlocked against itself, and every later query on the tables
        # (the live service's too) queued behind the waiting ALTER. Production,
        # 2026-11-30. Read-only still applies to each statement.
        conn.autocommit = True
        conn.read_only = True

    def _query(self, sql: str, params: Optional[tuple] = None) -> list[dict]:
        try:
            with self.conn.cursor() as cur:
                cur.execute(sql, params)
                return _rows(cur)
        except Exception:
            self.conn.rollback()
            raise

    def tenants(self) -> list[str]:
        rows = self._query(
            "SELECT schema_name FROM information_schema.schemata "
            "WHERE schema_name LIKE 'tenant\\_%' ORDER BY schema_name")
        return [r["schema_name"][len("tenant_"):] for r in rows]

    def dangling(self, tenant: str) -> list[dict]:
        s = schema_name(tenant)
        return self._query(f'''
            SELECT b.id::text AS binding_id, b.action_type, b.folder_uid, b.enabled,
                   b.config->>'classifier_set_id' AS classifier_set_id, b.config,
                   COALESCE(r.failed_runs, 0) AS failed_runs,
                   r.first_failed_at, r.last_failed_at,
                   COALESCE((SELECT array_agg(DISTINCT sr.classification_name)
                               FROM "{s}".sorter_route sr WHERE sr.binding_id = b.id),
                            '{{}}') AS route_names
              FROM "{s}".action_binding b
              LEFT JOIN LATERAL (
                   SELECT count(*) AS failed_runs, min(ar.ts) AS first_failed_at,
                          max(ar.ts) AS last_failed_at
                     FROM "{s}".action_run ar
                    WHERE ar.binding_id = b.id AND ar.status = 'failed'
                      AND ar.detail->>'reason' = %s) r ON true
             WHERE COALESCE(b.config->>'classifier_set_id', '') <> ''
               AND NOT EXISTS (SELECT 1 FROM "{s}".classifier_set cs
                                WHERE cs.id::text = b.config->>'classifier_set_id')
             ORDER BY b.created_at, b.id''', (MISSING_REASON,))

    def sets(self, tenant: str) -> list[dict]:
        s = schema_name(tenant)
        return self._query(f'''
            SELECT cs.id::text AS id, cs.name, cs.created_at,
                   COALESCE(array_agg(c.name ORDER BY c.position, c.name)
                            FILTER (WHERE c.name IS NOT NULL), '{{}}') AS classifications
              FROM "{s}".classifier_set cs
              LEFT JOIN "{s}".classifier c ON c.set_id = cs.id
             GROUP BY cs.id, cs.name, cs.created_at
             ORDER BY cs.created_at DESC''')


# ------------------------------------------------------------------- report
def _referenced(row: dict) -> list[str]:
    """Classification names the binding still uses — the only trace of what the
    deleted set contained."""
    if row.get("action_type") == "extract":
        by_label = (row.get("config") or {}).get("by_label") or {}
        if isinstance(by_label, list):     # the editor's {label, prompt_set} rows
            names = [str(r.get("label") or "").strip() for r in by_label if isinstance(r, dict)]
        else:
            names = list(by_label)
        return sorted({n for n in names if n})
    return sorted({n for n in (row.get("route_names") or []) if n})


def _iso(v):
    return v.isoformat() if isinstance(v, datetime) else v


def _candidates(referenced: list[str], sets: list[dict]) -> list[dict]:
    if not referenced:
        return []
    need = set(referenced)
    hits = [s for s in sets if need <= set(s.get("classifications") or [])]
    hits.sort(key=lambda s: s.get("created_at") or datetime.min, reverse=True)
    return [{"id": s["id"], "name": s["name"], "created_at": _iso(s.get("created_at")),
             "classifications": list(s.get("classifications") or [])}
            for s in hits[:_MAX_CANDIDATES]]


def report(catalog, tenants: Iterable[str]) -> list[dict]:
    """One entry per binding whose classifier set no longer exists."""
    out: list[dict] = []
    for tenant in tenants:
        sets = catalog.sets(tenant)
        for row in catalog.dangling(tenant):
            referenced = _referenced(row)
            cands = _candidates(referenced, sets)
            out.append({
                "tenant": tenant,
                "binding_id": row["binding_id"],
                "action_type": row["action_type"],
                "folder_uid": row["folder_uid"],
                "enabled": row.get("enabled"),
                "missing_classifier_set_id": row["classifier_set_id"],
                "failed_runs": int(row.get("failed_runs") or 0),
                "first_failed_at": _iso(row.get("first_failed_at")),
                "last_failed_at": _iso(row.get("last_failed_at")),
                "old_set_name": None,
                "old_set_name_source": "unrecoverable",
                "referenced_classifications": referenced,
                "candidate_basis": ("newest set containing every referenced classification"
                                    if referenced else "no classification names to match on"),
                "candidate": cands[0] if cands else None,
                "candidates": cands,
            })
    return out


# -------------------------------------------------------------------- apply
def apply_mapping(*, store, config, csai, catalog, rows: list[dict],
                  mapping: list[tuple[str, str]]) -> list[dict]:
    """Re-point each mapped binding (and only those). Returns one result each."""
    from fastapi import HTTPException

    from .api import validate_binding_config

    by_id = {r["binding_id"]: r for r in rows}
    set_ids: dict[str, set] = {}
    results = []
    for binding_id, set_id in mapping:
        res: dict[str, Any] = {"binding_id": binding_id, "classifier_set_id": set_id,
                               "applied": False}
        row = by_id.get(binding_id)
        if row is None:
            res["error"] = "not a dangling classifier-set reference in scope"
            results.append(res)
            continue
        tenant = row["tenant"]
        res["tenant"] = tenant
        if tenant not in set_ids:
            set_ids[tenant] = {s["id"] for s in catalog.sets(tenant)}
        if set_id not in set_ids[tenant]:
            res["error"] = f"classifier set {set_id} does not exist in tenant {tenant}"
            results.append(res)
            continue
        binding = store.get_binding(tenant, binding_id)
        if binding is None:
            res["error"] = "binding no longer exists"
            results.append(res)
            continue
        cfg = copy.deepcopy(binding.get("config") or {})
        res["previous_classifier_set_id"] = cfg.get("classifier_set_id")
        cfg["classifier_set_id"] = set_id
        try:
            cfg = validate_binding_config(config, csai, tenant, binding["action_type"], cfg)
        except HTTPException as e:
            res["error"] = f"refused by binding validation ({e.status_code}): {e.detail}"
            results.append(res)
            continue
        store.update_binding(tenant, binding_id, config=cfg)
        if binding["action_type"] == "sorter":
            routes = store.get_routes(tenant, binding_id)
            for r in routes:
                r["classifier_set_id"] = set_id
            store.set_routes(tenant, binding_id, routes)
            res["routes_resaved"] = len(routes)
        res["applied"] = True
        results.append(res)
    return results


# ---------------------------------------------------------------------- CLI
def _parse_map(values: list[str]) -> list[tuple[str, str]]:
    out = []
    for v in values:
        bid, sep, sid = v.partition("=")
        if not sep or not bid.strip() or not sid.strip():
            raise ValueError(f"--map expects <binding_id>=<set_id>, got {v!r}")
        out.append((bid.strip(), sid.strip()))
    return out


def main(argv: Optional[list[str]] = None, *, catalog=None, store=None, csai=None,
         config=None, stdout=None, stderr=None) -> int:
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    p = argparse.ArgumentParser(
        prog="folder-actions-repair-classifier-refs",
        description="List (default, read-only) or re-point bindings whose classifier set "
                    "was deleted by the old delete-and-recreate save.")
    p.add_argument("--tenant", action="append", default=[],
                   help="limit to this tenant (repeatable); default: every tenant schema")
    p.add_argument("--apply", action="store_true",
                   help="re-point the bindings named by --map (nothing else)")
    p.add_argument("--map", action="append", default=[], metavar="BINDING_ID=SET_ID",
                   help="with --apply: re-point this binding at this set (repeatable)")
    try:
        args = p.parse_args(argv)
    except SystemExit as e:
        return int(e.code or 2)

    if args.apply and not args.map:
        print("refusing --apply without --map: name every binding to re-point as "
              "--map <binding_id>=<set_id> (run without --apply to list candidates)",
              file=stderr)
        return 2
    if args.map and not args.apply:
        print("--map given without --apply: nothing would be written; add --apply",
              file=stderr)
        return 2
    try:
        mapping = _parse_map(args.map)
    except ValueError as e:
        print(str(e), file=stderr)
        return 2

    conn = None
    if config is None:
        from .config import Config, load_dotenv
        load_dotenv()
        config = Config()
    if catalog is None:
        from .db import connect
        conn = connect(config, readonly=True)
        catalog = Catalog(conn)

    def emit(obj):
        print(json.dumps(obj, default=_iso, sort_keys=False), file=stdout)

    try:
        tenants = args.tenant or catalog.tenants()
        rows = report(catalog, tenants)
        if not args.apply:
            for r in rows:
                emit(r)
            emit({"summary": {
                "mode": "list", "tenants": len(tenants), "dangling": len(rows),
                "with_candidate": sum(1 for r in rows if r["candidate"]),
                "failed_runs": sum(r["failed_runs"] for r in rows)}})
            return 0

        if store is None:
            from .stores import Store
            store = Store(config)
        if csai is None:
            from .csai_client import CsaiClient
            csai = CsaiClient(config)
        from .plugins.base import load_entrypoint_plugins
        load_entrypoint_plugins()
        results = apply_mapping(store=store, config=config, csai=csai, catalog=catalog,
                                rows=rows, mapping=mapping)
        for r in results:
            emit(r)
        applied = sum(1 for r in results if r["applied"])
        emit({"summary": {"mode": "apply", "requested": len(results), "applied": applied,
                          "refused": len(results) - applied}})
        return 0 if applied == len(results) else 1
    finally:
        if conn is not None:
            conn.close()


def cli() -> None:  # console script
    sys.exit(main())


if __name__ == "__main__":  # pragma: no cover
    cli()
