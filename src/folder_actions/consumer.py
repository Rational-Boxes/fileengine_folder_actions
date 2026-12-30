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

"""The recognized-event worker (SPECIFICATIONS.md §3, §8).

Reads the shared ``fileengine:events`` stream through the ``RedisEventSource``,
resolves each event to its matching folder bindings (``matching.py``), and runs
each binding's action plug-in as the folder_actions service principal. Execution is
idempotent per ``(event_id, binding_id)`` (the ``action_run`` unique key), bindings
are isolated (one failing never aborts the loop), and entries are acked at-least-once
only after they reach a terminal state — a plug-in that returns a *retryable*
``ActionResult`` leaves its entry un-acked for redelivery (§8)."""
from __future__ import annotations

import logging
import time

from pydantic import ValidationError

from .config import Config, load_dotenv
from .core_client import CoreClient, service_actor
from .discussion_client import DiscussionClient
from .csai_client import CsaiClient
from .directory import Directory
from .events import RedisEventSource
from .mailer import SmtpMailer
from .matching import bindings_for_event
from .tenant_access import valid_tenant_name
from .mime import MimeResolver, mime_matches
from .plugins.base import (
    STATUS_DONE,
    STATUS_FAILED,
    STATUS_SKIPPED,
    ActionContext,
    ActionResult,
    load_entrypoint_plugins,
    registry,
)
from .secrets import SecretBox
from .stores import Store

log = logging.getLogger("folder_actions.consumer")


class EventConsumer:
    """Consume recognized events and dispatch matching bindings to their plug-ins.

    Shared capability clients (core, csai, directory, mailer, secrets, mime) are
    constructed once and reused across every binding on every event; they can be
    injected (for tests) or are built from ``config`` by default."""

    def __init__(self, config: Config, store: Store, *, core=None, csai=None,
                 directory=None, mailer=None, secrets=None, mime=None,
                 discussion=None) -> None:
        self.config = config
        self.store = store
        self.csai = csai or CsaiClient(config)
        self.directory = directory or Directory(config)
        self.mailer = mailer or SmtpMailer(config)
        self.secrets = secrets or SecretBox(config.secret_key)
        self.discussion = discussion or DiscussionClient(config)
        self.service_actor = service_actor(config)
        # A core client per tenant — folder_actions consumes the shared multi-tenant
        # stream, so every core op must run in the *event's* tenant (§3.2). Injected
        # overrides (tests) win for the default tenant.
        self._core_override = core
        self._core_cache: dict[str, CoreClient] = {}

    def _core(self, tenant: str) -> CoreClient:
        t = tenant or "default"
        if self._core_override is not None and t == (self.config.tenant or "default"):
            return self._core_override
        if t not in self._core_cache:
            self._core_cache[t] = CoreClient(self.config, t)
        return self._core_cache[t]

    # ------------------------------------------------------------------ dispatch
    def handle(self, event: dict, *, collapse_on_content: bool = False,
               attempt: int = 1, final: bool = False) -> bool:
        """Process one event across all its matching bindings.

        Returns ``True`` if the entry should be left **un-acked** for redelivery
        (any binding produced a retryable, non-terminal result); ``False`` when the
        event is fully resolved and may be acked.

        ``collapse_on_content`` adds the ``(file_uid, version)`` idempotency check on
        top of the usual ``(event_id, binding_id)`` dedupe — used by the reconcile
        sweep (§8), whose synthesized event ids never collide with the core's.

        ``attempt`` is the delivery count; on the ``final`` attempt a retryable
        failure is recorded as failed (``retries_exhausted``) instead of being
        left for another redelivery."""
        event_type = event.get("type") or ""
        event_id = event.get("event_id") or ""

        # (1) CSAI's own rendition writes are ignored (avoid feedback, §3.1).
        if event.get("is_rendition"):
            log.debug("ignoring rendition event %s (%s)", event_id, event_type)
            return False

        # (2) Loop avoidance is now applied per-binding to the auto-moving sorter only
        # (see _run_binding) — other actions may react to service-principal moves so
        # human-gated chains (raise_review -> approve -> move -> raise_review) work.

        tenant = event.get("tenant") or "default"
        # An event whose tenant is not a tenant name has no schema here (and
        # never maps onto another tenant's): skip it, logged, rather than let
        # every store call raise on it.
        if not valid_tenant_name(tenant):
            log.warning("ignoring event %s: tenant %r is not a tenant name",
                        event_id, str(tenant)[:80])
            return False
        core = self._core(tenant)   # bound to the event's tenant (§3.2)
        try:
            bindings = bindings_for_event(event, self.store, core)
        except Exception:
            log.exception("failed to resolve bindings for event %s", event_id)
            return False

        redeliver = False
        for binding in bindings:
            try:
                if self._run_binding(event, binding, tenant, event_id, core,
                                     collapse_on_content=collapse_on_content,
                                     attempt=attempt, final=final):
                    redeliver = True
            except Exception:
                # Isolation: one binding failing never aborts the loop (§6/§8).
                log.exception("binding %s failed on event %s",
                              binding.get("id"), event_id)
                self._record_failed(tenant, event, binding, event_id,
                                    {"reason": "exception"})
        return redeliver

    def _run_binding(self, event: dict, binding: dict, tenant: str,
                     event_id: str, core: CoreClient, *,
                     collapse_on_content: bool = False,
                     attempt: int = 1, final: bool = False) -> bool:
        """Run a single binding for an event. Returns ``True`` iff the run was a
        retryable (non-terminal) failure and the entry should not yet be acked.
        ``core`` is bound to the event's tenant (§3.2)."""
        binding_id = str(binding.get("id"))
        action_type = binding.get("action_type") or ""
        file_uid = event.get("file_uid") or ""
        version = event.get("version") or ""

        # Dedupe: a completed (event_id, binding_id) run is a no-op (§8).
        if self.store.run_exists(tenant, event_id, binding_id):
            log.debug("binding %s already ran for event %s (dedupe)", binding_id, event_id)
            return False

        # Reconcile only: also collapse on content, so a file the live consumer
        # already handled under the core's event id is not run a second time (§8).
        # ``reconciled_since`` is the file's modified_at — see run_covers_file for
        # why matching on version alone is not enough.
        if collapse_on_content and file_uid:
            if self.store.run_covers_file(tenant, binding_id, file_uid, version,
                                          event.get("reconciled_since")):
                log.debug("binding %s already covers %s@%s (content dedupe)",
                          binding_id, file_uid, version)
                return False

        plugin_cls = registry(self.config.enabled_actions or None).get(action_type)
        if plugin_cls is None:
            log.warning("unknown/disabled action_type %r for binding %s; skipping",
                        action_type, binding_id)
            self.store.record_run(
                tenant, event_id=event_id, binding_id=binding_id,
                action_type=action_type, file_uid=file_uid, version=version,
                status=STATUS_SKIPPED,
                detail={"reason": "unknown_action_type", "action_type": action_type})
            return False

        # Loop avoidance (§3.3), from the plug-in manifest: an action that moves files
        # UNATTENDED (declares auto_moves=True, e.g. the sorter) must not re-fire on
        # folder_actions' own moves, or it could cascade with no human gate. Actions
        # without the flag DO react to service-principal moves, enabling human-gated
        # chains (raise_review -> approve -> move_review -> next folder's raise_review).
        if (getattr(plugin_cls, "auto_moves", False)
                and event.get("type") == "file.moved"
                and event.get("actor") == self.service_actor):
            log.debug("auto-moving action %s (%s) skips self-generated move %s",
                      action_type, binding_id, event_id)
            return False

        # Server-side config validation stays authoritative (§6.1).
        try:
            cfg_model = plugin_cls.ConfigModel.model_validate(binding.get("config") or {})
        except ValidationError as e:
            log.warning("invalid config for binding %s (%s): %s",
                        binding_id, action_type, e)
            self.store.record_run(
                tenant, event_id=event_id, binding_id=binding_id,
                action_type=action_type, file_uid=file_uid, version=version,
                status=STATUS_FAILED,
                detail={"reason": "invalid_config", "errors": e.errors()})
            return False

        # Binding-level MIME-type filter (applies to any action). Content-sniffed and
        # fail-closed: if a whitelist is set and the file's MIME can't be resolved or
        # doesn't match, skip (§7.4.1 generalized to the binding).
        mime_resolver = MimeResolver(core)  # content-sniff in the event's tenant
        mime_types = binding.get("mime_types") or []
        if mime_types:
            mime = mime_resolver.resolve(file_uid) if file_uid else None
            if mime is None or not mime_matches(mime, mime_types):
                self.store.record_run(
                    tenant, event_id=event_id, binding_id=binding_id,
                    action_type=action_type, file_uid=file_uid, version=version,
                    status=STATUS_SKIPPED,
                    detail={"reason": "mime_filtered", "mime": mime, "mime_types": mime_types})
                return False

        ctx = ActionContext(
            tenant=tenant, binding_id=binding_id,
            folder_uid=binding.get("folder_uid") or "",
            core=core, csai=self.csai, directory=self.directory,
            discussion=self.discussion, mailer=self.mailer, secrets=self.secrets,
            mime=mime_resolver, store=self.store, config=self.config, log=log,
            attempt=attempt)

        try:
            result = plugin_cls().execute(event, cfg_model, ctx)
        except Exception:
            log.exception("action %s raised on binding %s / event %s",
                          action_type, binding_id, event_id)
            self.store.record_run(
                tenant, event_id=event_id, binding_id=binding_id,
                action_type=action_type, file_uid=file_uid, version=version,
                status=STATUS_FAILED, detail={"reason": "exception"})
            return False

        if not isinstance(result, ActionResult):  # tolerate a misbehaving plug-in
            result = ActionResult()

        # A retryable failure is *not* terminal: leave the entry un-acked and do not
        # record a run (so redelivery re-attempts rather than dedupe-skipping) (§8).
        if result.retryable and result.status != STATUS_DONE:
            if not final:
                log.info("binding %s: retryable failure on event %s (attempt %d) — "
                         "leaving un-acked", binding_id, event_id, attempt)
                return True
            # Out of retries: record it, so the run log shows the failure and
            # a replay can pick it up, rather than retrying forever.
            log.warning("binding %s: giving up on event %s after %d attempts",
                        binding_id, event_id, attempt)
            self.store.record_run(
                tenant, event_id=event_id, binding_id=binding_id,
                action_type=action_type, file_uid=file_uid, version=version,
                status=STATUS_FAILED,
                detail={**(result.detail or {}), "reason": "retries_exhausted",
                        "attempts": attempt})
            return False

        self.store.record_run(
            tenant, event_id=event_id, binding_id=binding_id,
            action_type=action_type, file_uid=file_uid, version=version,
            status=result.status, detail=result.detail or {})
        return False

    def _record_failed(self, tenant: str, event: dict, binding: dict,
                       event_id: str, detail: dict) -> None:
        try:
            self.store.record_run(
                tenant, event_id=event_id, binding_id=str(binding.get("id")),
                action_type=binding.get("action_type") or "",
                file_uid=event.get("file_uid") or "",
                version=event.get("version") or "",
                status=STATUS_FAILED, detail=detail)
        except Exception:
            log.exception("failed to record run for binding %s / event %s",
                          binding.get("id"), event_id)

    # --------------------------------------------------------------------- loop
    def retry_pending(self, source) -> int:
        """Re-run entries left un-acked by a retryable failure once they have
        waited ``retry_delay_s``; give up after ``action_max_retries`` retries.
        Returns how many entries were resolved (acked)."""
        resolved = 0
        min_idle_ms = max(1, self.config.retry_delay_s) * 1000
        limit = max(0, self.config.action_max_retries) + 1     # first delivery + retries
        try:
            batch = source.claim_stale(min_idle_ms, count=32)
        except Exception:
            log.exception("folder_actions could not claim pending entries for retry")
            return 0
        for msg_id, event, deliveries in batch:
            if not event:                  # trimmed from the stream: nothing to run
                source.ack([msg_id])
                resolved += 1
                continue
            redeliver = False
            try:
                redeliver = self.handle(event, attempt=deliveries, final=deliveries >= limit)
            except Exception:
                log.exception("unhandled error retrying entry %s", msg_id)
            if not redeliver:
                source.ack([msg_id])
                resolved += 1
        return resolved

    def run_forever(self, source: RedisEventSource) -> None:
        """Poll the stream and process batches until interrupted (§8: ack after a
        terminal state; a retryable entry is left un-acked for redelivery)."""
        source.ensure_group()
        log.info("folder_actions consumer started (stream=%s group=%s consumer=%s)",
                 source.stream, source.group, source.consumer)

        # Drain our own PEL FIRST. XREADGROUP with ">" returns only entries never
        # delivered to the group, so anything this consumer had in flight when it
        # last stopped is invisible to the loop below and stays pending forever —
        # a restart during processing silently loses those events. The consumer
        # name is stable, so reading id "0" hands them back to us.
        #
        # This is not hypothetical: a redeploy left three delivered-but-un-acked
        # entries stranded, and the symptom was "folder actions are not firing"
        # with a healthy-looking consumer sitting at lag 0.
        try:
            recovered = 0
            while True:
                pending = source.read_pending(count=32)
                if not pending:
                    break
                for msg_id, event in pending:
                    redeliver = False
                    try:
                        redeliver = self.handle(event)
                    except Exception:
                        log.exception("unhandled error replaying pending entry %s", msg_id)
                        redeliver = False
                    if not redeliver:
                        source.ack([msg_id])
                        recovered += 1
            if recovered:
                log.warning("folder_actions replayed %d entry(ies) stranded by a "
                            "previous stop", recovered)
        except Exception:
            # Never let recovery keep the consumer from starting: new events
            # matter more than old ones.
            log.exception("folder_actions failed to drain pending entries; continuing")

        try:
            last_retry = time.monotonic()
            while True:
                for msg_id, event in source.read(count=32, block_ms=5000):
                    redeliver = False
                    try:
                        redeliver = self.handle(event)
                    except Exception:
                        # Poison / unexpected error: log, count, and ack (§8).
                        log.exception("unhandled error processing entry %s", msg_id)
                        redeliver = False
                    if not redeliver:
                        source.ack([msg_id])
                if time.monotonic() - last_retry >= max(1, self.config.retry_delay_s) / 2:
                    self.retry_pending(source)
                    last_retry = time.monotonic()
        except KeyboardInterrupt:  # pragma: no cover - operator stop
            log.info("folder_actions consumer stopping")


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    load_dotenv()
    config = Config()
    store = Store(config)
    # Register any third-party action plug-ins (built-ins register on import).
    load_entrypoint_plugins()
    consumer = EventConsumer(config, store)
    source = RedisEventSource(config, config.consumer_name)
    consumer.run_forever(source)


if __name__ == "__main__":  # pragma: no cover
    main()
