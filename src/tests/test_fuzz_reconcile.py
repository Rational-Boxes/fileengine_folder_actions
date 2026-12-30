"""Fuzz: reconcile idempotency through the REAL dispatch path (SPECIFICATIONS.md §8).

Random folder trees (cycles, duplicate uids, containers, missing/naive/far-
future timestamps, hostile uids and versions) and random bindings are swept by
a real ``Reconciler`` driving a real ``EventConsumer`` and a recording plug-in.
The store fake answers ``run_exists`` / ``run_covers_file`` with the SQL's
semantics (same binding + file, and the same version OR a run recorded at/after
the file's last change; failed runs do not cover).

Properties:
- a sweep runs each (binding, file) at most once, whatever event types the
  binding listens for;
- a second sweep over the same state runs NOTHING (idempotent), and so does a
  sweep after the live consumer already handled the file under its own id;
- candidates never exceed the file budget, every one is inside the window,
  and dispatched + errors == candidates x synthesized types;
- ``sweep_once`` never raises, even with out-of-range configuration."""
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import BaseModel

from folder_actions.consumer import EventConsumer
from folder_actions.plugins.base import ActionResult, _REGISTRY
from folder_actions.reconcile import RECONCILABLE_EVENTS, Reconciler

from tests.fuzz_util import HUGE_INTS, ITERATIONS, STRINGS, TRAVERSAL, rng, where

NOW = datetime(2026, 8, 17, 12, 0, 0, tzinfo=timezone.utc)


class Spy:
    type_name = "reconspy"
    label = "Spy"
    supported_events = frozenset(RECONCILABLE_EVENTS)
    calls: list = []

    class ConfigModel(BaseModel):
        pass

    @classmethod
    def config_fields(cls):
        return []

    def execute(self, event, config, ctx):
        Spy.calls.append((ctx.binding_id, event["file_uid"]))
        return ActionResult()


@pytest.fixture(autouse=True)
def _spy():
    Spy.calls = []
    _REGISTRY["reconspy"] = Spy
    yield
    _REGISTRY.pop("reconspy", None)


class Cfg:
    enabled_actions: set = set()
    agent_user = "svc@example.com"
    tenant = "default"
    reconcile_lookback_s = 86400
    reconcile_overlap_s = 300
    reconcile_max_files = 5000
    reconcile_max_depth = 32
    reconcile_interval_s = 900
    reconcile_enabled = True


class Entry:
    def __init__(self, uid, modified_at=None, is_container=False):
        self.uid, self.modified_at, self.is_container = uid, modified_at, is_container
        self.name, self.modified_by = "f", "alice"


class Core:
    def __init__(self, tree, versions, parents):
        self.tree, self.versions, self.parents = tree, versions, parents

    def listdir(self, uid):
        if uid == "UNLISTABLE":
            raise RuntimeError("gone")
        return self.tree.get(uid, [])

    def stat(self, uid):
        if uid not in self.versions:
            raise RuntimeError("stat failed")
        return type("S", (), {"version": self.versions[uid]})()

    def parent_of(self, uid):
        return self.parents.get(uid, "")


class Store:
    """Runs keyed like action_run; coverage like Store.run_covers_file."""
    def __init__(self, bindings, clock):
        self.bindings, self.clock = bindings, clock
        self.runs, self.mark = [], None

    def list_tenants(self):
        return ["default"]

    def list_enabled_bindings(self, tenant):
        return self.bindings

    def get_reconcile_watermark(self, tenant):
        return self.mark

    def set_reconcile_watermark(self, tenant, when):
        self.mark = when

    def run_exists(self, tenant, event_id, binding_id):
        return any(r["event_id"] == event_id and r["binding_id"] == binding_id for r in self.runs)

    def run_covers_file(self, tenant, binding_id, file_uid, version, since=None):
        for r in self.runs:
            if r["binding_id"] != binding_id or r["file_uid"] != file_uid:
                continue
            if r["status"] == "failed":
                continue
            if r["version"] == version or (since is not None and r["at"] >= since):
                return True
        return False

    def record_run(self, tenant, **kw):
        self.runs.append({**kw, "at": self.clock[0]})


def _uid(r, n):
    if r.random() < 0.08:
        # hostile but bounded; no lone surrogates -- the core's uids arrive via
        # protobuf, which cannot carry them (pinned separately below)
        # (and never empty: the core never lists an entry without a uid, and an
        # empty file_uid deliberately skips the content collapse in the consumer)
        return r.choice([s for s in STRINGS[:9] if s and not _surrogate(s)] + TRAVERSAL[:4])[:200]
    return f"u{r.randrange(n)}"


def _surrogate(text):
    return any(0xD800 <= ord(c) <= 0xDFFF for c in text)


def _world(r):
    """A random tree under F (and sometimes G), with cycles and duplicates."""
    folders = ["F", "G"] + [f"d{i}" for i in range(r.randrange(0, 5))]
    tree, parents, versions = {f: [] for f in folders}, {}, {}
    for f in folders[2:]:
        parent = r.choice(folders[:2] + folders[2:])
        tree[parent].append(Entry(f, is_container=True))
        parents.setdefault(f, parent)
    if r.random() < 0.2:
        tree["F"].append(Entry("UNLISTABLE", is_container=True))
    for _ in range(r.randrange(0, 12)):
        uid = _uid(r, 8)
        folder = r.choice(folders)
        mod = r.choice([NOW - timedelta(minutes=r.randrange(1, 600)), None,
                        (NOW - timedelta(minutes=5)).replace(tzinfo=None),
                        NOW - timedelta(days=r.randrange(2, 4000)),
                        NOW + timedelta(days=r.randrange(1, 4000)),
                        datetime(1, 1, 2, tzinfo=timezone.utc),
                        datetime(9999, 12, 30, tzinfo=timezone.utc)])
        tree[folder].append(Entry(uid, modified_at=mod))
        parents.setdefault(uid, folder)
        if r.random() < 0.9:
            versions[uid] = r.choice(["v1", "", "20260817_120000.000", "\x00", "x" * 10_000,
                                      "\u202e", "../v"])
    bindings = []
    for i in range(r.randrange(1, 4)):
        bindings.append({"id": f"b{i}", "folder_uid": r.choice(["F", "G", "d0", "nowhere"]),
                         "recursive": r.random() < 0.5, "enabled": True,
                         "on_events": r.sample(list(RECONCILABLE_EVENTS) + ["review.approved",
                                                                            "file.moved"],
                                               r.randrange(1, 4)),
                         "action_type": "reconspy", "config": {}, "mime_types": []})
    return Core(tree, versions, parents), bindings


def _cfg(r):
    c = Cfg()
    c.reconcile_max_files = r.choice([5000, 0, -1, 1, 3, 2**63])
    c.reconcile_max_depth = r.choice([32, 0, -1, 1, 2, 2**63])
    c.reconcile_lookback_s = r.choice([86400, 0, -5, 3600 * 24 * 365 * 20])
    c.reconcile_overlap_s = r.choice([300, 0, -300, 10**6])
    return c


def _reconciler(cfg, store, core):
    consumer = EventConsumer(cfg, store, core=core, csai=object(), directory=object(),
                             mailer=object(), secrets=object(), mime=object(),
                             discussion=object())
    return Reconciler(cfg, store, consumer=consumer, core_factory=lambda t: core)


def test_fuzz_reconcile_is_idempotent_and_bounded():
    r = rng("reconcile")
    ran_any = 0
    for i in range(ITERATIONS):
        Spy.calls = []
        core, bindings = _world(r)
        cfg = _cfg(r)
        clock = [NOW]
        store = Store(bindings, clock)
        rec = _reconciler(cfg, store, core)
        case = where(i, (bindings, {k: getattr(cfg, k) for k in dir(cfg) if k.startswith("rec")}))

        types = rec._event_types_for(bindings)[0]
        counts = rec.sweep_tenant("default", now=NOW)

        budget = max(0, int(cfg.reconcile_max_files))
        assert counts["candidates"] <= budget, case
        assert counts["dispatched"] + counts["errors"] == counts["candidates"] * len(types), case
        assert all(v >= 0 for v in counts.values()), case
        first = list(Spy.calls)
        assert len(first) == len(set(first)), f"a (binding, file) ran twice -- {case}"
        for b_id, uid in first:
            b = next(b for b in bindings if b["id"] == b_id)
            assert set(b["on_events"]) & set(RECONCILABLE_EVENTS), case
        ran_any += bool(first)

        # the same state swept again -- with the watermark held (truncated) or
        # advanced, an hour later -- must run nothing new
        clock[0] = NOW + timedelta(hours=1)
        store.mark = None                         # widest window: a worst case
        rec.sweep_tenant("default", now=NOW)
        assert Spy.calls == first, f"second sweep re-ran work -- {case}"
    assert ran_any or ITERATIONS < 50, "the generator never produced a run: the property measured nothing"


def test_fuzz_a_file_the_live_consumer_handled_is_not_rerun():
    r = rng("live_then_reconcile")
    for i in range(ITERATIONS):
        mod = NOW - timedelta(minutes=r.randrange(1, 600))
        uid = f"u{r.randrange(100)}"
        version = r.choice(["v1", "20260817_120000.000", "x" * 1000])
        core = Core({"F": [Entry(uid, modified_at=mod)]}, {uid: version}, {uid: "F"})
        b = {"id": "b1", "folder_uid": "F", "recursive": False, "enabled": True,
             "on_events": ["file.created"], "action_type": "reconspy", "config": {},
             "mime_types": []}
        clock = [mod + timedelta(seconds=r.randrange(0, 3600))]   # ran after the change
        store = Store([b], clock)
        rec = _reconciler(Cfg(), store, core)
        # the live event: the core's own uuid, and file.created carries version ''
        rec.consumer.handle({"type": "file.created", "event_id": f"core-{i}",
                             "tenant": "default", "file_uid": uid, "parent_uid": "F",
                             "version": ""})
        assert Spy.calls == [("b1", uid)], where(i, uid)
        rec.sweep_tenant("default", now=NOW)
        assert Spy.calls == [("b1", uid)], f"reconcile re-ran live work -- {where(i, uid)}"
        Spy.calls = []


def test_fuzz_sweep_once_never_raises_on_out_of_range_config():
    r = rng("sweep_once_config")
    for i in range(max(20, ITERATIONS // 4)):
        core, bindings = _world(r)
        cfg = _cfg(r)
        cfg.reconcile_lookback_s = r.choice(HUGE_INTS + [86400])
        cfg.reconcile_overlap_s = r.choice(HUGE_INTS + [300])
        store = Store(bindings, [NOW])
        try:
            totals = _reconciler(cfg, store, core).sweep_once(now=NOW)
        except Exception as e:  # pragma: no cover - the property
            pytest.fail(f"sweep_once raised {type(e).__name__}: {e} -- {where(i, bindings)}")
        assert isinstance(totals, dict), where(i, bindings)


def test_a_failed_run_does_not_cover_the_file():
    """The fake's coverage rule matches the SQL's status filter; pin it so the
    idempotency property above cannot be satisfied by a fake that covers too much."""
    store = Store([], [NOW])
    store.record_run("default", event_id="e", binding_id="b1", file_uid="x", version="v1",
                     status="failed", action_type="reconspy", detail={})
    assert store.run_covers_file("default", "b1", "x", "v1", NOW - timedelta(hours=1)) is False


@pytest.mark.xfail(strict=True, raises=UnicodeEncodeError, reason=(
    "PRODUCT BUG (low; not reachable through protobuf): Reconciler._dispatch builds "
    "_event_id() OUTSIDE its try, so a uid/version that cannot be UTF-8 encoded raises "
    "out of sweep_tenant instead of counting an error. The tenant's sweep then aborts "
    "before _advance on every run, so its watermark never moves again."))
def test_an_unencodable_version_is_an_error_count_not_an_aborted_sweep():
    core = Core({"F": [Entry("a", modified_at=NOW)]}, {"a": "\ud800"}, {"a": "F"})
    b = {"id": "b1", "folder_uid": "F", "recursive": False, "enabled": True,
         "on_events": ["file.created"], "action_type": "reconspy", "config": {},
         "mime_types": []}
    store = Store([b], [NOW])
    counts = _reconciler(Cfg(), store, core).sweep_tenant("default", now=NOW)
    assert counts["errors"] == 1 and store.mark == NOW
