"""Fuzz: stream-entry parsing, event -> binding matching, and the consumer's
dispatch boundary, with deliberately out-of-range envelopes mixed in.

Properties (stronger than "did not throw" where one exists):
- ``_parse_payload`` of a JSON object round-trips it exactly; of anything else
  (missing field, invalid UTF-8, non-JSON, wrong type) never raises;
- ``binding_matches`` on a string event type returns a bool, and an ANCHORED
  event (review./comment./conversion./extraction. ...) is placed only by the
  core's view of the file's parent, never by a forged ``parent_uid``;
- ``EventConsumer.handle`` never raises for any dict envelope, returns a bool,
  and runs the action only when the event type is exactly one the binding
  listens for.
Known product bugs found here are pinned below as strict xfails."""
import json

import pytest
from pydantic import BaseModel

from folder_actions import matching
from folder_actions.consumer import EventConsumer
from folder_actions.events import _parse_payload
from folder_actions.plugins.base import ActionResult, _REGISTRY

from tests.fuzz_util import ITERATIONS, STRINGS, deep, maybe, nasty, rng, where

EVENT_TYPES = ["file.created", "file.updated", "file.moved", "file.deleted", "dir.created",
               "review.approved", "review.rejected", "comment.created", "thread.created",
               "mention.created", "conversion.complete", "extraction.complete",
               "extraction.failed"]


def _rand_event(r):
    ev = {}
    for key, good in (("type", r.choice(EVENT_TYPES)), ("event_id", f"e{r.randrange(10**6)}"),
                      ("tenant", r.choice(["default", "acme"])),
                      ("file_uid", r.choice(["x", "doc1", "F", "G"])),
                      ("parent_uid", r.choice(["F", "G", "OTHER", ""])),
                      ("version", r.choice(["v1", "", "20260817_120000.000"])),
                      ("actor", r.choice(["alice", "svc@example.com"])),
                      ("is_rendition", False)):
        if r.random() < 0.85:
            ev[key] = maybe(r, good, 0.7)
    if r.random() < 0.1:
        ev[str(nasty(r))[:50]] = nasty(r)
    return ev


# ------------------------------------------------------------------ parsing

def test_fuzz_parse_payload_round_trips_objects_and_never_raises_on_junk():
    r = rng("parse_payload")
    for i in range(ITERATIONS):
        obj = _rand_event(r)
        text = json.dumps(obj, ensure_ascii=r.random() < 0.5)
        try:
            raw = text.encode("utf-8") if r.random() < 0.5 else text
        except UnicodeEncodeError:            # a lone surrogate: redis-py hands back str
            raw = text
        got = _parse_payload({r.choice([b"payload", "payload"]): raw})
        # compared through dumps so NaN (which never equals itself) still round-trips
        assert isinstance(got, dict), where(i, obj)
        assert json.dumps(got, sort_keys=True) == json.dumps(json.loads(text), sort_keys=True), \
            where(i, obj)

        junk = r.choice([b"\xff\xfe{", b"{\"a\":", b"", b"nul\x00l", "\ud800", b"{" * 3,
                         b"\xed\xa0\x80", "x" * 100_000, b"\x00"])
        fields = r.choice([{}, {b"payload": junk}, {"payload": junk}, {b"other": b"{}"},
                           {b"payload": None}, {b"payload": 5}, {b"payload": [1]}])
        assert _parse_payload(fields) == {}, where(i, fields)


def test_parse_payload_of_a_missing_or_undecodable_field_is_empty():
    assert _parse_payload({}) == {}
    assert _parse_payload({b"payload": b"\xff\xfe"}) == {}
    assert _parse_payload({b"payload": b"not json"}) == {}


@pytest.mark.xfail(strict=True, raises=RecursionError, reason=(
    "PRODUCT BUG: a deeply nested payload raises RecursionError out of _parse_payload "
    "(only ValueError/TypeError are caught). RedisEventSource.read() calls it outside "
    "run_forever's per-entry try, so one hostile entry stops the consumer, and on "
    "restart the same entry poisons read_pending/claim_stale."))
def test_a_deeply_nested_payload_is_rejected_not_raised():
    raw = ("[" * 100_000 + "]" * 100_000).encode()
    assert _parse_payload({b"payload": raw}) == {}


@pytest.mark.xfail(strict=True, reason=(
    "PRODUCT BUG (minor): a JSON payload that is not an object (list/number/null/"
    "string) comes back as that value, not a dict; EventConsumer.handle then raises "
    "AttributeError on .get (caught and acked by the loop, but logged as a crash)."))
@pytest.mark.parametrize("raw", [b"[1]", b"5", b"null", b'"s"'])
def test_a_non_object_payload_is_an_empty_event(raw):
    assert _parse_payload({b"payload": raw}) == {}


# ------------------------------------------------------------------ matching

class Core:
    def __init__(self, parents):
        self.parents = parents

    def parent_of(self, uid):
        return self.parents.get(uid, "")


def test_fuzz_anchored_events_ignore_a_forged_parent_uid():
    r = rng("anchored")
    anchored = [t for t in EVENT_TYPES if matching._is_anchored_event(t)]
    assert anchored, "no anchored event types to fuzz"
    for i in range(ITERATIONS):
        etype = r.choice(anchored)
        real_parent = r.choice(["F", "OTHER", ""])
        core = Core({"doc1": real_parent})
        ev = {"type": etype, "file_uid": "doc1",
              "parent_uid": maybe(r, "F", 0.8)}            # forged: claims folder F
        b = {"id": "b", "folder_uid": "F", "enabled": True, "on_events": [etype],
             "recursive": False}
        got = matching.binding_matches(b, ev, core)
        assert got is (real_parent == "F"), where(i, (ev, real_parent))


def test_fuzz_binding_matches_is_a_bool_and_respects_on_events():
    r = rng("binding_matches")
    for i in range(ITERATIONS):
        ev = _rand_event(r)
        etype = ev.get("type")
        if not isinstance(etype, str):
            ev["type"] = r.choice(EVENT_TYPES + STRINGS[:10])
        # The matcher's input is the core's envelope (uids are strings or absent);
        # wrong-typed uids are the consumer's to absorb, fuzzed at handle() below.
        for k in ("file_uid", "parent_uid"):
            if k in ev and ev[k] is not None and not isinstance(ev[k], str):
                ev[k] = str(ev[k])[:50]
        on = r.sample(EVENT_TYPES, r.randrange(0, 4))
        fold = maybe(r, "F", 0.8)                 # a stored binding's folder is text or empty
        fold = fold if fold is None or isinstance(fold, str) else str(fold)[:50]
        b = {"id": "b", "folder_uid": fold, "enabled": maybe(r, True, 0.8),
             "on_events": on, "recursive": r.random() < 0.5}
        core = Core({"x": "F", "doc1": "F", "G": "F", "F": ""})
        got = matching.binding_matches(b, ev, core)
        assert isinstance(got, bool), where(i, (b, ev))
        if got:
            assert ev["type"] in on and b["enabled"] and b["folder_uid"], where(i, (b, ev))


def test_a_cyclic_or_endless_ancestry_terminates():
    class Endless:
        def parent_of(self, uid):
            return uid + "p"                    # never reaches a root

    ev = {"type": "file.created", "file_uid": "x", "parent_uid": "A"}
    b = {"folder_uid": "Z", "enabled": True, "on_events": ["file.created"], "recursive": True}
    assert matching.binding_matches(b, ev, Endless()) is False


# ------------------------------------------------------------------ dispatch

class Spy:
    type_name = "fuzzspy"
    label = "Spy"
    supported_events = frozenset(EVENT_TYPES)
    calls: list = []

    class ConfigModel(BaseModel):
        pass

    @classmethod
    def config_fields(cls):
        return []

    def execute(self, event, config, ctx):
        Spy.calls.append(event)
        return ActionResult()


@pytest.fixture
def spy():
    Spy.calls = []
    _REGISTRY["fuzzspy"] = Spy
    yield Spy
    _REGISTRY.pop("fuzzspy", None)


class Cfg:
    enabled_actions: set = set()
    agent_user = "svc@example.com"
    tenant = "default"


class Store:
    def __init__(self, on):
        self.on, self.recorded = on, []

    def run_exists(self, tenant, event_id, binding_id):
        return False

    def run_covers_file(self, *a, **k):
        return False

    def record_run(self, tenant, **kw):
        self.recorded.append(kw)

    def list_enabled_bindings(self, tenant):
        return [{"id": "b1", "folder_uid": "F", "recursive": False, "enabled": True,
                 "on_events": self.on, "action_type": "fuzzspy", "config": {},
                 "mime_types": []}]


def test_fuzz_handle_never_raises_and_runs_only_on_a_listened_event(spy):
    r = rng("handle")
    for i in range(ITERATIONS):
        on = r.sample(EVENT_TYPES, r.randrange(1, 4))
        store = Store(on)
        c = EventConsumer(Cfg(), store, core=Core({"x": "F", "doc1": "F", "F": "", "G": "F"}),
                          csai=object(), directory=object(), mailer=object(),
                          secrets=object(), mime=object(), discussion=object())
        ev = _rand_event(r)
        ev["tenant"] = "default"                  # the injected core serves this tenant
        before = len(spy.calls)
        try:
            out = c.handle(ev)
        except Exception as e:                     # pragma: no cover - the property
            pytest.fail(f"handle raised {type(e).__name__}: {e} -- {where(i, ev)}")
        assert out is False, where(i, ev)          # Spy is never retryable
        ran = spy.calls[before:]
        if ran:
            assert ev.get("type") in on, where(i, ev)
            assert not ev.get("is_rendition"), where(i, ev)
            assert len(ran) == 1, where(i, ev)


def test_a_rendition_event_runs_nothing(spy):
    store = Store(["file.created"])
    c = EventConsumer(Cfg(), store, core=Core({}), csai=object(), directory=object(),
                      mailer=object(), secrets=object(), mime=object(), discussion=object())
    assert c.handle({"type": "file.created", "event_id": "e", "file_uid": "x",
                     "parent_uid": "F", "is_rendition": True}) is False
    assert spy.calls == [] and store.recorded == []
    assert c.handle({"type": "file.created", "event_id": "e", "file_uid": "x",
                     "parent_uid": "F"}) is False
    assert len(spy.calls) == 1


def test_deep_values_inside_an_event_do_not_break_dispatch(spy):
    store = Store(["file.created"])
    c = EventConsumer(Cfg(), store, core=Core({"x": "F"}), csai=object(), directory=object(),
                      mailer=object(), secrets=object(), mime=object(), discussion=object())
    ev = {"type": "file.created", "event_id": "e", "file_uid": "x", "parent_uid": "F",
          "extra": deep(5000)}
    assert c.handle(ev) is False and len(spy.calls) == 1
