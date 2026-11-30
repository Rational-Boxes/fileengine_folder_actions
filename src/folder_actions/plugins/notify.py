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

"""Notify user/group action (SPECIFICATIONS.md §7.2).

On any event the binding is bound to (the binding's ``on_events`` — notify does not
re-declare its own event list), email the configured recipients in real time (one
email per event, not digested), best-effort via the SMTP mailer. A ``role:<name>``
recipient fans out to all members of the tenant role. The actor is never
self-notified; SMTP being unconfigured skips the run (logged, no email).

Every recipient must be a MEMBER of the event's tenant and able to READ the
file the email is about (the binding's folder, for a deleted file), checked as
that recipient. Anyone else is left out: an email names the file, its tenant
and who touched it, so a raw address used to send that to whoever typed it."""
from __future__ import annotations

import html as _html
import logging
import re
from typing import Callable, Optional

from pydantic import BaseModel, field_validator

from .base import ActionContext, ActionResult, FieldDescriptor, register

log = logging.getLogger("folder_actions.plugins.notify")

# A {placeholder}. Only names present in the value map are substituted; anything
# else (unknown names, ``{}``, ``{{x}}``) is left exactly as written.
_PLACEHOLDER = re.compile(r"\{([^{}\s]+)\}")
# What may not appear in a header line (mirrors ldap_manager email.render_subject).
_HEADER_UNSAFE = re.compile(r"[\r\n\t\x00-\x1f\x7f]+")


def _header_safe(s: str) -> str:
    """One header line: CR, LF and other control characters fold to a space."""
    return _HEADER_UNSAFE.sub(" ", s or "").strip()


def _fill(template: str, values: dict, transform: Callable[[str], str]) -> str:
    """Substitute every known {placeholder} in ONE pass, passing each value
    through ``transform``. One pass is the point: a value that itself contains
    ``{link}`` is output as typed, never expanded again (S4)."""
    def repl(m: "re.Match[str]") -> str:
        key = m.group(1)
        if key not in values:
            return m.group(0)
        return transform(str(values[key]))
    return _PLACEHOLDER.sub(repl, template or "")


def _esc(v: str) -> str:
    return _html.escape(v, quote=True)

# The recognized event types notify may bind to (SPECIFICATIONS.md §3.1).
SUPPORTED = frozenset({
    "file.created", "file.updated", "file.moved", "file.renamed", "file.deleted",
    "file.restored", "review.approved", "review.rejected", "thread.opened",
    "comment.created", "mention.created", "thread.resolved", "conversion.complete",
    "conversion.failed",
})


@register
class NotifyAction:
    type_name = "notify"
    label = "Notify a user or group"
    supported_events = SUPPORTED

    class ConfigModel(BaseModel):
        recipients: list[str] = []       # uids, emails, or "role:<name>"
        template: Optional[str] = None   # optional email template (§7.2)

        @field_validator("recipients", mode="before")
        @classmethod
        def _rows_to_principals(cls, v):
            # The binding editor renders `recipients` as a `group` of
            # {principal} rows (config_fields below), so that is the shape it
            # saves; API callers send plain strings. Accept both, or every
            # notify binding made in the UI is refused at save (422).
            if not isinstance(v, list):
                return v
            out = []
            for item in v:
                if isinstance(item, dict):
                    item = item.get("principal")
                if isinstance(item, str) and item.strip():
                    out.append(item.strip())
            return out

    @classmethod
    def config_fields(cls) -> list[FieldDescriptor]:
        return [
            FieldDescriptor(
                key="recipients", label="Recipients", type="group", required=True,
                help="Members or roles to email. A role fans out to all its members. "
                     "Only people who can open the file are emailed.",
                item_fields=[
                    FieldDescriptor(key="principal", label="User or role",
                                    type="principal", required=True),
                ],
            ),
            FieldDescriptor(
                key="template", label="Email template", type="ref", required=False,
                options_source="notify_templates",
                help="Optional event-notification email template (managed under "
                     "System → Email templates → Event notifications). Blank uses the "
                     "built-in default.",
            ),
        ]

    def execute(self, event: dict, config: "NotifyAction.ConfigModel",
                ctx: ActionContext) -> ActionResult:
        # Which events fire this action is the binding's on_events (enforced by the
        # consumer before we're called) — notify does not re-filter (no redundant
        # per-action event list).
        etype = event.get("type")
        if not ctx.mailer.configured:
            return ActionResult.skipped("smtp_unconfigured")

        # Who to email: each entry is (what was configured, the member it
        # resolved to). A role:<name> fans out to its members, read from the
        # directory (§7.2) — the core's role table is empty, so asking it
        # emailed nobody.
        expanded: list[tuple[str, object]] = []
        for r in config.recipients:
            r = (r or "").strip()
            if not r:
                continue
            if r.lower().startswith("role:"):
                members = ctx.directory.role_members(r.split(":", 1)[1].strip(), tenant=ctx.tenant)
                expanded.extend((m.user, m) for m in members)
            else:
                expanded.append((r, None))

        actor = (event.get("actor") or "").strip()
        file_uid = event.get("file_uid") or ""
        deep_link = self._deep_link(ctx, event)

        # Render a configured template if set (managed under System → Email
        # templates → Event notifications), else the built-in default body.
        tpl = None
        if config.template:
            try:
                tpl = ctx.store.get_notify_template(ctx.tenant, config.template)
            except Exception:
                tpl = None
        if tpl:
            subject, text, html = self._render_template(tpl, etype, event, deep_link, ctx)
        else:
            subject = _header_safe(f"[{event.get('tenant', ctx.tenant)}] {etype}")
            text, html = self._body(etype, event, deep_link)

        # What the email is about, for the access check. A deleted file is gone,
        # so for it the recipient must be able to read the binding's folder.
        target = (ctx.folder_uid if etype == "file.deleted" else file_uid) or ctx.folder_uid or ""

        sent, seen = 0, set()
        skipped_self = 0
        not_member = no_access = no_address = 0
        checked: dict[str, bool] = {}
        for ident_str, identity in expanded:
            # A principal of THIS event's tenant; None for someone who holds no
            # group here, so a uid of another tenant's member is not emailed.
            # (Role members arrive already resolved, in this tenant.)
            if identity is None:
                identity = ctx.directory.resolve_principal(ident_str, tenant=ctx.tenant)
            # Skip self-notification: the acting user is not emailed (§7.2).
            if actor and (ident_str == actor or (identity and identity.user == actor)):
                skipped_self += 1
                continue
            if identity is None:
                # Not a member here. A raw email is never used as typed: it
                # would reach anyone, member or not.
                not_member += 1
                continue
            if not identity.email:
                no_address += 1            # a member, but no address on file
                continue
            if identity.user not in checked:
                checked[identity.user] = bool(target) and ctx.core.principal_can_read(identity, target)
            if not checked[identity.user]:
                no_access += 1
                continue
            email = identity.email
            if email in seen:
                continue
            seen.add(email)
            if ctx.mailer.send(email, subject, text, html):
                sent += 1

        if not_member or no_access or no_address:
            log.info("notify: tenant=%s binding=%s left out %d non-member(s), %d "
                     "without access to %s and %d with no address", ctx.tenant,
                     ctx.binding_id, not_member, no_access, target, no_address)
        if sent == 0:
            return ActionResult.skipped("no_recipients_emailed",
                                        event=etype, self_skipped=skipped_self,
                                        not_member=not_member, no_access=no_access,
                                        no_address=no_address)
        return ActionResult.done(event=etype, emailed=sent, file_uid=file_uid,
                                 not_member=not_member, no_access=no_access,
                                 no_address=no_address)

    @staticmethod
    def _deep_link(ctx: ActionContext, event: dict) -> str:
        base = (getattr(ctx.config, "frontend_base_url", "") or "").rstrip("/")
        file_uid = event.get("file_uid") or ""
        if not base or not file_uid:
            return base
        thread_id = event.get("thread_id")
        if thread_id:
            return f"{base}/files/{file_uid}?thread={thread_id}"
        version = event.get("version")
        if version:
            return f"{base}/files/{file_uid}?version={version}"
        return f"{base}/files/{file_uid}"

    @staticmethod
    def _render_template(tpl: dict, etype: str, event: dict, link: str,
                         ctx: ActionContext) -> tuple[str, str, str]:
        """Substitute {placeholder} tokens in a stored template. Unknown tokens and
        literal braces are left untouched (explicit token replace, not str.format).

        Values are attacker-controlled (a file name is any non-empty string; an
        extracted value comes from an LLM reading the document), so (S4):
        the HTML body gets them HTML-escaped (quotes too: they may sit in an
        attribute), the plain-text body gets them as typed, and the subject is
        kept to one header line. Not escaped there: a subject is not HTML."""
        values = {
            "actor": event.get("actor") or "",
            "event": etype or "",
            "name": event.get("name") or event.get("file_uid") or "",
            "file_uid": event.get("file_uid") or "",
            "version": event.get("version") or "",
            "tenant": event.get("tenant") or ctx.tenant or "",
            "folder_uid": ctx.folder_uid or "",
            "link": link or "",
        }
        # Extra placeholders a calling action supplies, e.g. the extracted
        # values ({fire_rating}) when extraction_rules sends the email.
        for k, v in (event.get("template_values") or {}).items():
            values.setdefault(str(k), "" if v is None else str(v))

        subject = _header_safe(_fill(tpl.get("subject") or "[{tenant}] {event}", values,
                                     _header_safe))
        text = _fill(tpl.get("body_text") or "", values, lambda v: v)
        html = _fill(tpl.get("body_html") or "", values, _esc)
        if not text and not html:
            # An empty template still sends something sensible.
            line = f"{values['actor'] or 'someone'} triggered {etype} on {values['name']}."
            text = f"{line}\n\n{link}" if link else line
        if not html and text:
            html = "<pre>" + _html.escape(text, quote=True) + "</pre>"
        return subject, text, html

    @staticmethod
    def _body(etype: str, event: dict, link: str) -> tuple[str, str]:
        name = event.get("name") or event.get("file_uid") or "a file"
        actor = event.get("actor") or "someone"
        line = f"{actor} triggered {etype} on {name}."
        text = f"{line}\n\n{link}" if link else line
        html = (f"<p>{_esc(actor)} triggered {_esc(str(etype))} on {_esc(name)}.</p>"
                + (f'<p><a href="{_esc(link)}">Open in the app</a></p>' if link else ""))
        return text, html
