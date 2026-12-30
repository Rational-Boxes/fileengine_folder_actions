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

"""Per-tenant Postgres schema for folder_actions (SPECIFICATIONS.md §10).

The schema *is* the tenant (``tenant_<slug>``); tables carry no tenant column.
DDL is idempotent (``IF NOT EXISTS`` + ``ADD COLUMN IF NOT EXISTS``) so a cold
tenant is provisioned on first touch and older tenants self-heal. ``gen_random_uuid()``
is native in PostgreSQL 13+ (no extension needed). NOTE: this string is fed through
``str.format`` — every literal ``{`` / ``}`` must be doubled."""
from __future__ import annotations

from .tenant_access import valid_tenant_name


def schema_name(tenant: str) -> str:
    """``tenant_<name>`` for a tenant name ([a-z0-9_]+ after lower-casing).

    An unusable name raises ``ValueError``. It used to be sanitised (every other
    byte became ``_``), which mapped distinct strings such as ``a-b``, ``a.b`` and
    ``a_b`` onto ONE schema, i.e. one tenant's data (decision 1, 2026-12-30).
    Empty still means the default tenant."""
    t = tenant or ""
    if not t:
        return "tenant_default"
    name = valid_tenant_name(t)     # no strip: "acme\n" is not "acme"
    if not name:
        raise ValueError(f"not a tenant name: {str(t)[:80]!r}")
    return "tenant_" + name


_TENANT_DDL = '''
CREATE SCHEMA IF NOT EXISTS "{schema}";

-- One (folder, event, action) rule.
CREATE TABLE IF NOT EXISTS "{schema}".action_binding (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    folder_uid   text NOT NULL,
    recursive    boolean NOT NULL DEFAULT false,
    action_type  text NOT NULL,
    on_events    text[] NOT NULL DEFAULT '{{}}',
    mime_types   text[] NOT NULL DEFAULT '{{}}',
    config       jsonb NOT NULL DEFAULT '{{}}'::jsonb,
    enabled      boolean NOT NULL DEFAULT true,
    created_by   text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);
-- Self-heal tenants provisioned before mime_types existed.
ALTER TABLE "{schema}".action_binding ADD COLUMN IF NOT EXISTS mime_types text[] NOT NULL DEFAULT '{{}}';
CREATE INDEX IF NOT EXISTS action_binding_folder_idx
    ON "{schema}".action_binding (folder_uid) WHERE enabled;

-- Reusable classifier sets (SmolDocBot), authored or imported.
CREATE TABLE IF NOT EXISTS "{schema}".classifier_set (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL,
    created_by  text NOT NULL DEFAULT '',
    managed_by  text,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
-- Externally-managed marker (provisioning §14a): when set, an integration owns this
-- config; the admin UI warns that edits may be overwritten on the next sync.
ALTER TABLE "{schema}".classifier_set ADD COLUMN IF NOT EXISTS managed_by text;
-- Optimistic concurrency for the editor (F1): every save bumps it, and a save that
-- carries the revision it loaded is refused (409) when someone saved in between.
ALTER TABLE "{schema}".classifier_set ADD COLUMN IF NOT EXISTS revision integer NOT NULL DEFAULT 1;
ALTER TABLE "{schema}".classifier_set ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();
CREATE TABLE IF NOT EXISTS "{schema}".classifier (
    id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    set_id    uuid NOT NULL REFERENCES "{schema}".classifier_set(id) ON DELETE CASCADE,
    name      text NOT NULL,
    position  integer NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS classifier_set_idx ON "{schema}".classifier (set_id);
CREATE TABLE IF NOT EXISTS "{schema}".classifier_term (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    classifier_id  uuid NOT NULL REFERENCES "{schema}".classifier(id) ON DELETE CASCADE,
    term           text NOT NULL,
    distance       integer NOT NULL DEFAULT 0,
    weight         double precision NOT NULL DEFAULT 1.0
);
CREATE INDEX IF NOT EXISTS classifier_term_idx ON "{schema}".classifier_term (classifier_id);

-- Per-binding routing over a classifier set (classification -> threshold + dest).
CREATE TABLE IF NOT EXISTS "{schema}".sorter_route (
    id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    binding_id           uuid NOT NULL REFERENCES "{schema}".action_binding(id) ON DELETE CASCADE,
    classifier_set_id    uuid REFERENCES "{schema}".classifier_set(id) ON DELETE SET NULL,
    classification_name  text NOT NULL,
    threshold            double precision NOT NULL DEFAULT 0,
    destination_folder   text NOT NULL,
    priority             integer NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS sorter_route_binding_idx ON "{schema}".sorter_route (binding_id);

-- Encrypted webhook credentials (never returned by the API).
CREATE TABLE IF NOT EXISTS "{schema}".webhook_secret (
    binding_id  uuid PRIMARY KEY REFERENCES "{schema}".action_binding(id) ON DELETE CASCADE,
    ciphertext  bytea NOT NULL
);

-- Reusable event-notification email templates (used by the notify action).
-- subject/body carry placeholder tokens (in braces): actor, event, name,
-- file_uid, version, tenant, folder_uid, link.
CREATE TABLE IF NOT EXISTS "{schema}".notify_template (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL,
    subject     text NOT NULL DEFAULT '',
    body_text   text NOT NULL DEFAULT '',
    body_html   text NOT NULL DEFAULT '',
    created_by  text NOT NULL DEFAULT '',
    managed_by  text,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
-- Externally-managed marker (provisioning §14a), as on classifier_set above.
ALTER TABLE "{schema}".notify_template ADD COLUMN IF NOT EXISTS managed_by text;

-- Idempotency + execution log. One row per (event, binding).
CREATE TABLE IF NOT EXISTS "{schema}".action_run (
    event_id    text NOT NULL,
    binding_id  uuid NOT NULL,
    action_type text NOT NULL DEFAULT '',
    file_uid    text NOT NULL DEFAULT '',
    version     text NOT NULL DEFAULT '',
    status      text NOT NULL,
    detail      jsonb NOT NULL DEFAULT '{{}}'::jsonb,
    ts          timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (event_id, binding_id)
);
CREATE INDEX IF NOT EXISTS action_run_binding_ts_idx ON "{schema}".action_run (binding_id, ts DESC);
CREATE INDEX IF NOT EXISTS action_run_file_idx ON "{schema}".action_run (file_uid);
-- The reconcile sweep collapses on content rather than event id (§8): "has this
-- binding already run for this file at this version, under ANY event id?".
CREATE INDEX IF NOT EXISTS action_run_content_idx
    ON "{schema}".action_run (binding_id, file_uid, version);

-- Reconcile watermark (§8). One row per tenant schema: the start time of the last
-- sweep that completed. The next sweep's window opens there (minus an overlap), so
-- a Redis outage longer than stream retention is still recovered — bounded by
-- FA_RECONCILE_LOOKBACK_S. Absent row => first sweep, clamped to the lookback.
CREATE TABLE IF NOT EXISTS "{schema}".reconcile_state (
    id             smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    last_swept_at  timestamptz NOT NULL DEFAULT now()
);
'''


def tenant_ddl(tenant: str) -> str:
    return _TENANT_DDL.format(schema=schema_name(tenant))


# Namespace for the provisioning advisory lock — fixed, so these locks cannot
# collide with any other advisory lock taken on this database.
_PROVISION_LOCK_CLASS = 0x0D15C


def ensure_tenant_schema(conn, tenant: str) -> str:
    """Create the tenant's schema + tables if absent. Idempotent.

    Serialised across PROCESSES by an advisory lock: idempotent DDL is not the
    same as concurrency-safe DDL, and two transactions running these statements
    at once take table locks in interleaved order, which Postgres resolves by
    killing one with DeadlockDetected. ``db.connect_for_tenant`` holds the
    matching in-process lock; this covers the separate worker, consumer and job
    processes, which cannot see each other's memo.

    Transaction-scoped, so the commit below releases it — this must therefore
    NOT be handed an autocommit connection, or the lock would be dropped before
    the DDL it guards."""
    name = schema_name(tenant)
    with conn.cursor() as cur:
        cur.execute("SELECT pg_advisory_xact_lock(%s, hashtext(%s))",
                    (_PROVISION_LOCK_CLASS, name))
        cur.execute(tenant_ddl(tenant))
    conn.commit()
    return name
