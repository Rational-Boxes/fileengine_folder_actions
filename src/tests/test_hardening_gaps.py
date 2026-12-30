"""Tests added to kill surviving mutants (see TESTING_REPORT.md).

Each pins behaviour no other test measured: the folder ACL check on the
binding API, the consumer's (event_id, binding_id) dedupe, the auto-moving
action's self-move guard, the binding MIME filter failing closed, and three
extraction-rule condition edges."""
import datetime as dt
import types

import pytest
from fastapi import HTTPException
from pydantic import BaseModel

from folder_actions import api
from folder_actions.consumer import EventConsumer
from folder_actions.plugins.base import ActionResult, _REGISTRY
from folder_actions.plugins.extraction_rules import RuleError, check_condition, condition_holds


# ------------------------------------------------- the binding API's folder ACL

class _MF:
    def __init__(self, perm=True, exists=True, boom=False):
        self.perm, self.exists, self.boom = perm, exists, boom
        self.asked, self.closed = [], False

    def check_permission(self, uid, perm, tenant=None):
        self.asked.append((uid, perm, tenant))
        if self.boom:
            raise RuntimeError("core down")
        return self.perm

    def entity_exists(self, uid):
        return self.exists

    def close(self):
        self.closed = True


def _ident():
    return types.SimpleNamespace(user="ann", roles=["users"], tenant="acme")


@pytest.fixture
def mf(monkeypatch):
    holder = {}

    def client_for(ident, cfg):
        return holder["mf"]

    from folder_actions import core_client
    monkeypatch.setattr(core_client, "client_for", client_for)
    return holder


def test_a_granted_existing_folder_passes_as_the_caller_in_their_tenant(mf):
    mf["mf"] = _MF()
    api._authorize_folder(None, _ident(), "F1", "w")
    assert mf["mf"].asked == [("F1", "w", "acme")] and mf["mf"].closed


@pytest.mark.parametrize("kw", [{"perm": False}, {"exists": False}, {"boom": True}])
def test_a_refusal_a_missing_folder_or_an_error_is_403(mf, kw):
    mf["mf"] = _MF(**kw)
    with pytest.raises(HTTPException) as e:
        api._authorize_folder(None, _ident(), "F1", "r")
    assert e.value.status_code == 403
    assert mf["mf"].closed


# ------------------------------------------------------------- the consumer

class Mover:
    type_name = "gapmover"
    label = "Mover"
    supported_events = frozenset({"file.created", "file.moved"})
    auto_moves = True
    calls: list = []

    class ConfigModel(BaseModel):
        pass

    @classmethod
    def config_fields(cls):
        return []

    def execute(self, event, config, ctx):
        Mover.calls.append(event["event_id"])
        return ActionResult()


@pytest.fixture(autouse=True)
def _mover():
    Mover.calls = []
    _REGISTRY["gapmover"] = Mover
    yield
    _REGISTRY.pop("gapmover", None)


class Cfg:
    enabled_actions: set = set()
    agent_user = "svc@example.com"
    tenant = "default"


class Store:
    def __init__(self, mime_types=()):
        self.recorded, self.mime_types = [], list(mime_types)

    def run_exists(self, tenant, event_id, binding_id):
        return any(r["event_id"] == event_id and r["binding_id"] == binding_id
                   for r in self.recorded)

    def run_covers_file(self, *a, **k):
        return False

    def record_run(self, tenant, **kw):
        self.recorded.append(kw)

    def list_enabled_bindings(self, tenant):
        return [{"id": "b1", "folder_uid": "F", "recursive": False, "enabled": True,
                 "on_events": ["file.created", "file.moved"], "action_type": "gapmover",
                 "config": {}, "mime_types": self.mime_types}]


class Core:
    def __init__(self, prefix=b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n", boom=False):
        self.prefix, self.boom = prefix, boom

    def parent_of(self, uid):
        return "F"

    def read_prefix(self, uid, n):
        if self.boom:
            raise RuntimeError("core down")
        return self.prefix[:n]


def _consumer(store, core=None):
    return EventConsumer(Cfg(), store, core=core or Core(), csai=object(), directory=object(),
                         mailer=object(), secrets=object(), mime=object(), discussion=object())


def _ev(eid="e1", etype="file.created", actor="alice"):
    return {"type": etype, "event_id": eid, "tenant": "default", "file_uid": "x",
            "parent_uid": "F", "version": "v1", "actor": actor}


def test_a_redelivered_event_runs_once():
    store = Store()
    c = _consumer(store)
    c.handle(_ev("e1"))
    c.handle(_ev("e1"))                    # at-least-once: the same entry again
    c.handle(_ev("e2"))
    assert Mover.calls == ["e1", "e2"]


def test_an_auto_mover_ignores_only_its_own_moves():
    c = _consumer(Store())
    c.handle(_ev("m1", "file.moved", actor="svc@example.com"))   # folder_actions' own move
    c.handle(_ev("m2", "file.moved", actor="alice"))             # a person's move
    c.handle(_ev("c1", "file.created", actor="svc@example.com"))  # not a move
    assert Mover.calls == ["m2", "c1"]


def test_the_mime_filter_runs_a_matching_file():
    store = Store(mime_types=["application/pdf"])
    _consumer(store).handle(_ev())
    assert Mover.calls == ["e1"]


@pytest.mark.parametrize("core", [Core(prefix=b"PK\x03\x04" + b"\x00" * 40), Core(boom=True),
                                  Core(prefix=b"")])
def test_the_mime_filter_fails_closed(core):
    """A whitelist with an unresolvable (or non-matching) MIME skips the action."""
    store = Store(mime_types=["application/pdf"])
    _consumer(store, core).handle(_ev())
    assert Mover.calls == []
    assert store.recorded and store.recorded[0]["detail"]["reason"] == "mime_filtered"


# ------------------------------------------------- extraction-rule edges

FIELDS = {"expiry": {"name": "expiry", "type": "date"},
          "epd": {"name": "epd", "type": "string"},
          "name": {"name": "name", "type": "string"}}
TODAY = dt.date(2026, 11, 2)


def test_an_empty_value_is_refused_like_a_missing_one():
    with pytest.raises(RuleError, match="needs a value"):
        check_condition({"field": "name", "op": "equals", "value": ""}, FIELDS)


def test_within_days_does_not_include_the_past():
    data = {"expiry": {"found": True, "value": "2026-10-01"}}
    cond = {"field": "expiry", "op": "within_days", "value": "90"}
    assert condition_holds(cond, FIELDS, data, {}, TODAY) is False
    data = {"expiry": {"found": True, "value": "2026-11-02"}}           # today counts
    assert condition_holds(cond, FIELDS, data, {}, TODAY) is True


def test_a_value_that_was_not_found_matches_no_comparison():
    data = {"epd": {"found": False, "value": None}}
    for op in ("not_equals", "equals", "contains", "matches"):
        assert condition_holds({"field": "epd", "op": op, "value": "x"}, FIELDS, data, {},
                               TODAY) is False, op
