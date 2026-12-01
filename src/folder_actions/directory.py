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

from ldap3 import Server, Connection, ALL, BASE, SUBTREE
from ldap3.core.exceptions import LDAPException
from ldap3.utils.conv import escape_filter_chars

from .ldap_auth import Identity
from .tenant_access import (is_reserved_role_name, is_service_principal, normalise_role_name,
                            roles_in_tenant, tenant_role_base)

#: Most members one role recipient may fan out to. A backstop: a binding that
#: notifies `role:users` in a large tenant should not mail thousands per event.
MAX_ROLE_MEMBERS = 500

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
            q = escape_filter_chars(identifier)
            svc.search(cfg.ldap_user_base, f"(|(uid={q})(mail={q}))",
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

    def role_members(self, role: str, tenant: Optional[str] = None) -> list[Identity]:
        """The PEOPLE in role ``role`` of ``tenant`` (default: the configured
        one), each with their email and the roles they hold in that tenant.

        Read from the directory, the authority for membership: the core's own
        role table is empty (roles travel on each request), so asking the core
        returned nobody and every ``role:<name>`` recipient emailed no one.

        Left out: the bind-DN placeholder a groupOfNames needs to exist, anyone
        outside the user base or inside the service base (machine accounts),
        service principals, and entries that no longer resolve. A reserved name
        confers nothing, so it has no members; ``tenant_admin`` means the
        ``administrators`` group it is derived from. At most MAX_ROLE_MEMBERS.
        ``[]`` when the role does not exist or the directory is unreachable.
        """
        cfg = self.config
        name = normalise_role_name(role)
        if name == "tenant_admin":
            name = "administrators"
        if not name or is_reserved_role_name(name):
            return []
        scope = tenant or cfg.tenant
        try:
            server = Server(cfg.ldap_uri, get_info=ALL)
            svc = Connection(server, cfg.ldap_bind_dn, cfg.ldap_bind_password, auto_bind=True)
        except LDAPException:
            log.warning("directory: service bind failed", exc_info=True)
            return []
        out: list[Identity] = []
        try:
            svc.search(tenant_role_base(cfg, scope),
                       f"(&(objectClass=groupOfNames)(cn={escape_filter_chars(name)}))",
                       search_scope=SUBTREE, attributes=["member"])
            dns: list[str] = []
            for entry in svc.entries:
                for dn in (entry.member.values if "member" in entry else []):
                    if dn not in dns:
                        dns.append(str(dn))
            user_base = (cfg.ldap_user_base or "").lower()
            service_base = (getattr(cfg, "ldap_service_base", "") or "").lower()
            bind_dn = (cfg.ldap_bind_dn or "").lower()
            for dn in dns:
                low = dn.lower()
                if low == bind_dn or not low.endswith(user_base) or (
                        service_base and low.endswith(service_base)):
                    continue
                if len(out) >= MAX_ROLE_MEMBERS:
                    log.warning("directory: role %s in %s has more than %d members; "
                                "the rest are not notified", name, scope, MAX_ROLE_MEMBERS)
                    break
                svc.search(dn, "(objectClass=*)", search_scope=BASE, attributes=["uid", "mail"])
                if not svc.entries:
                    continue
                e = svc.entries[0]
                uid = str(e.uid) if "uid" in e and e.uid else ""
                # Sign-in names on this platform are email addresses; a member
                # with no mail attribute is still reachable at the uid. (This is
                # the directory's own record, never an address someone typed.)
                email = str(e.mail) if "mail" in e and e.mail else (uid if "@" in uid else "")
                if not uid or is_service_principal(cfg, uid) or is_service_principal(cfg, email):
                    continue
                roles = roles_in_tenant(svc, cfg, dn, scope)
                if not roles:
                    continue
                out.append(Identity(user=uid, roles=roles, tenant=scope,
                                    authenticated=False, email=email))
        except LDAPException:
            log.warning("directory: members of %s in %s could not be read", name, scope,
                        exc_info=True)
            return []
        finally:
            svc.unbind()
        return out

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
            # Escaped: the query is what someone typed, and unescaped it could
            # add conditions (on any attribute, under the service bind) or
            # wildcards to the filter.
            e = escape_filter_chars(q)
            svc.search(cfg.ldap_user_base, f"(|(uid=*{e}*)(mail=*{e}*)(cn=*{e}*))",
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
