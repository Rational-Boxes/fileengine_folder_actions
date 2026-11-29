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

"""Resolve a mention/reviewer *target* to a principal without authenticating them.

A mention or review can address any email/uid (§5.1). To enforce "you cannot flag
someone into a document they can't see", we must evaluate the *target's* READ on the
anchor — which needs the target's roles, not their password. Role membership is a
service-bind group lookup (no bind as the user), so we can resolve a principal
(uid + roles) from an identifier and hand it to Permissions.can_read.

Returns an Identity with ``authenticated=False`` (we did not authenticate them —
only resolved their identity for an ACL check). ``None`` if not found / unreachable.
"""
from __future__ import annotations

import logging
from typing import Optional

from ldap3 import Server, Connection, ALL, SUBTREE
from ldap3.core.exceptions import LDAPException

from .ldap_auth import Identity
from .tenant_access import roles_in_tenant

log = logging.getLogger("folder_actions.directory")


class Directory:
    def __init__(self, config):
        self.config = config

    def resolve_principal(self, identifier: str,
                          tenant: Optional[str] = None) -> Optional[Identity]:
        """Resolve one identifier to a principal of ``tenant`` (default: the
        configured one), with the roles they hold IN that tenant.

        ``None`` when they hold no group there: not a member. This used to
        search the whole tenant base, so a principal's roles were the union of
        their groups in every tenant and a member of another tenant resolved
        (and was emailed about this tenant's files) by uid. The rule is
        tenant_access.roles_in_tenant, shared with the credential paths: reserved
        names confer nothing and ``administrators`` maps to ``tenant_admin``.
        """
        cfg = self.config
        identifier = (identifier or "").strip()
        if not identifier:
            return None
        try:
            server = Server(cfg.ldap_uri, get_info=ALL)
            svc = Connection(server, cfg.ldap_bind_dn, cfg.ldap_bind_password, auto_bind=True)
        except LDAPException:
            log.warning("directory: service bind failed", exc_info=True)
            return None
        try:
            # Address by uid OR email — the author may type either (§5.1).
            svc.search(cfg.ldap_user_base, f"(|(uid={identifier})(mail={identifier}))",
                       search_scope=SUBTREE, attributes=["uid", "cn", "mail"])
            if not svc.entries:
                return None
            entry = svc.entries[0]
            user_dn = entry.entry_dn
            uid = str(entry.uid) if "uid" in entry else identifier
            email = str(entry.mail) if "mail" in entry and entry.mail else (
                identifier if "@" in identifier else "")

            scope = tenant or cfg.tenant
            roles = roles_in_tenant(svc, cfg, user_dn, scope)
            if not roles:
                return None          # not a member of this tenant

            return Identity(user=uid, roles=roles, tenant=scope, authenticated=False, email=email)
        except LDAPException:
            log.warning("directory: lookup failed for %s", identifier, exc_info=True)
            return None
        finally:
            svc.unbind()

    def search(self, query: str, limit: int = 8,
               tenant: Optional[str] = None) -> list[Identity]:
        """MEMBERS of ``tenant`` (default: the configured one) matching ``query``
        (uid/email/name substring), with their roles IN that tenant. The LDAP
        user base is shared by every tenant, so a principal with no group in this
        one is never offered. Returns [] on empty query or an unreachable
        directory."""
        cfg = self.config
        q = (query or "").strip()
        if not q:
            return []
        try:
            server = Server(cfg.ldap_uri, get_info=ALL)
            svc = Connection(server, cfg.ldap_bind_dn, cfg.ldap_bind_password, auto_bind=True)
        except LDAPException:
            log.warning("directory: service bind failed", exc_info=True)
            return []
        scope = tenant or cfg.tenant
        out: list[Identity] = []
        try:
            svc.search(cfg.ldap_user_base, f"(|(uid=*{q}*)(mail=*{q}*)(cn=*{q}*))",
                       search_scope=SUBTREE, attributes=["uid", "cn", "mail"], size_limit=limit * 4)
            for entry in svc.entries[:limit]:
                uid = str(entry.uid) if "uid" in entry else ""
                if not uid:
                    continue
                email = str(entry.mail) if "mail" in entry and entry.mail else ""
                roles = roles_in_tenant(svc, cfg, entry.entry_dn, scope)
                if not roles:
                    continue     # not a member of this tenant — never offered
                out.append(Identity(user=uid, roles=roles, tenant=scope,
                                    authenticated=False, email=email))
        except LDAPException:
            log.warning("directory: search failed for %s", q, exc_info=True)
        finally:
            svc.unbind()
        return out
