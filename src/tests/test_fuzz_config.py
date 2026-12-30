"""Fuzz: action config validation at save time (the binding PUT/POST path),
extraction-rule conditions and the name/path renderer.

Properties:
- ``validate_binding_config`` for every registered plug-in either returns the
  config (a dict) or refuses with HTTPException 400/422 -- never another
  exception, which the API would turn into a 500;
- ``check_condition`` returns None or raises RuleError; a condition it accepts
  is evaluated by ``condition_holds`` to a bool without raising;
- ``render`` output is path- and name-safe: no separator, reserved or control
  character, never ``.``/``..``, no leading/trailing space, dot or dash.

The fuzz loops tolerate ONLY the crash classes pinned as strict xfails at the
bottom (KNOWN_500S); any other exception fails with the seed and the case."""
import datetime as dt

import pytest
from fastapi import HTTPException

from folder_actions.api import validate_binding_config
from folder_actions.config import Config
from folder_actions.plugins.base import registry
from folder_actions.plugins.extraction_rules import (OPERATORS, RuleError, _SPECIAL,
                                                     check_condition, condition_holds, render)

from tests.fuzz_util import ITERATIONS, HUGE_INTS, STRINGS, TRAVERSAL, maybe, nasty, rng, where

FIELDS = {
    "fire_rating": {"name": "fire_rating", "type": "enum", "enum": ["EI 30", "EI 60"]},
    "width": {"name": "width", "type": "number", "unit": "mm"},
    "count": {"name": "count", "type": "integer"},
    "manufacturer": {"name": "manufacturer", "type": "string", "required": True},
    "expiry": {"name": "expiry", "type": "date"},
    "fsc": {"name": "fsc", "type": "boolean"},
    "standards": {"name": "standards", "type": "list"},
}
DATA = {"fire_rating": {"found": True, "value": "EI 60"},
        "width": {"found": True, "value": 926, "unit": "mm"},
        "count": {"found": True, "value": 3},
        "manufacturer": {"found": True, "value": "Acme/Doors"},
        "expiry": {"found": True, "value": "2026-12-15"},
        "fsc": {"found": True, "value": True},
        "standards": {"found": True, "value": ["EN 1634-1"]}}
TODAY = dt.date(2026, 11, 2)
GOOD_VALUES = ["EI 60", "900 mm..1000", "926", "926 mm", "90", "today+30", "2026-12-01",
               "^Acme", "en 1634-1", "EI 30, EI 60", "-5", "0", "1.5"]


class Csai:
    def list_prompt_sets(self, tenant):
        return [{"id": "ps", "revision": 2, "managed": "application",
                 "fields": list(FIELDS.values())}]


def _crash_is_known(plugin_name, exc, cfg) -> bool:
    """Only the pinned save-validation crashes are tolerated (see KNOWN_500S and
    test_a_non_dict_webhook_auth_is_refused_with_422)."""
    if plugin_name == "extraction_rules":
        return isinstance(exc, (TypeError, OverflowError))
    if plugin_name == "webhook":
        return isinstance(exc, TypeError) and not isinstance(cfg.get("auth"), (dict, type(None), str))
    return False


def _rand_condition(r):
    cond = {}
    if r.random() < 0.9:
        cond["field"] = maybe(r, r.choice(list(FIELDS) + ["nope"]), 0.75)
    if r.random() < 0.95:
        cond["op"] = maybe(r, r.choice(OPERATORS + sorted(_SPECIAL) + ["bogus"]), 0.75)
    if r.random() < 0.8:
        cond["value"] = r.choice([r.choice(GOOD_VALUES), nasty(r), f"today+{r.choice(HUGE_INTS)}",
                                  f"{r.choice(HUGE_INTS)} mm", str(r.choice(HUGE_INTS))])
    return cond


def _rand_rule(r):
    rule = {"name": maybe(r, f"rule{r.randrange(9)}", 0.8),
            "action": maybe(r, r.choice(["write_metadata", "move", "copy", "rename", "flag",
                                         "notify", "raise_review"]), 0.8)}
    if r.random() < 0.7:
        rule["conditions"] = [_rand_condition(r) for _ in range(r.randrange(4))] \
            if r.random() < 0.9 else nasty(r)
    for key, good in (("destination", "D"), ("subfolder", "{manufacturer}/{fire_rating}"),
                      ("name_template", "{manufacturer} {width}"),
                      ("reviewers", ["bob", {"principal": "role:qa"}]),
                      ("recipients", [{"principal": "ann"}])):
        if r.random() < 0.4:
            rule[key] = maybe(r, good, 0.6)
    return rule


def _rand_config(r, name):
    """A config shaped like the plug-in's own (so validation gets past the
    surface) with out-of-range values mixed into every key."""
    if name == "extraction_rules":
        return {"prompt_set": maybe(r, "ps", 0.8), "match": maybe(r, r.choice(["first", "all"]), 0.8),
                "rules": [_rand_rule(r) for _ in range(r.randrange(4))] if r.random() < 0.9
                else nasty(r)}
    if name == "webhook":
        return {"url": maybe(r, "https://x.example/h", 0.7), "timeout_s": maybe(r, 10, 0.5),
                "max_retries": maybe(r, 5, 0.5),
                "context": maybe(r, [{"key": "a", "value": "b"}], 0.5),
                "auth_type": maybe(r, "bearer", 0.5),
                "auth": maybe(r, {"type": "bearer"}, 0.6),
                "extraction_fields": maybe(r, [{"name": "width"}], 0.5),
                "extraction_attach": maybe(r, "latest", 0.5)}
    if name == "notify":
        return {"recipients": maybe(r, [{"principal": "bob"}, "role:qa"], 0.5),
                "template": maybe(r, None, 0.5)}
    if name == "extract":
        return {"mode": maybe(r, "fixed", 0.6), "prompt_sets": maybe(r, ["ps"], 0.6),
                "by_label": maybe(r, [{"label": "Invoice", "prompt_set": "ps"}], 0.5),
                "pinned": maybe(r, {"ps": 1}, 0.5), "pin_all": maybe(r, False, 0.6)}
    if name == "sorter":
        return {"classifier_set_id": maybe(r, "cs1", 0.6)}
    if name == "raise_review":
        return {"reviewers": maybe(r, ["bob", "role:qa"], 0.5)}
    if name == "move_review":
        return {"on_approved": maybe(r, "D1", 0.5), "on_rejected": maybe(r, "D2", 0.5)}
    return {str(nasty(r))[:20]: nasty(r) for _ in range(r.randrange(3))}


def test_the_fuzzed_registry_is_the_shipped_one():
    assert {"notify", "webhook", "sorter", "raise_review", "move_review", "extract",
            "extraction_rules"} <= set(registry())


def test_fuzz_binding_config_is_accepted_or_refused_never_a_500():
    r = rng("binding_config")
    cfg = Config()
    names = sorted(registry())
    outcomes = {"accepted": 0, "refused": 0, "known_500": 0}
    for i in range(ITERATIONS):
        name = r.choice(names + ["nope", "", "../notify", "NOTIFY", "notіfy"])
        body = _rand_config(r, name)
        try:
            out = validate_binding_config(cfg, Csai(), "t", name, body)
        except HTTPException as e:
            assert e.status_code in (400, 422), where(i, (name, body, e.status_code))
            if name not in names:
                assert e.status_code == 400, where(i, (name, body))
            outcomes["refused"] += 1
            continue
        except Exception as e:
            if _crash_is_known(name, e, body):
                outcomes["known_500"] += 1
                continue
            pytest.fail(f"{name} config raised {type(e).__name__}: {e} -- {where(i, body)}")
        assert name in names, where(i, (name, body))
        assert isinstance(out, dict), where(i, (name, body))
        outcomes["accepted"] += 1
    # the generator must actually reach both outcomes, or it measured nothing
    if ITERATIONS >= 50:                  # too few draws cannot be expected to reach both
        assert outcomes["accepted"] and outcomes["refused"], outcomes


def test_fuzz_check_condition_refuses_cleanly_and_accepted_ones_evaluate():
    r = rng("check_condition")
    accepted = refused = 0
    for i in range(ITERATIONS * 2):
        cond = _rand_condition(r)
        try:
            check_condition(cond, FIELDS)
        except RuleError:
            refused += 1
            continue
        except (TypeError, OverflowError):         # pinned below (KNOWN_500S)
            continue
        accepted += 1
        try:
            got = condition_holds(cond, FIELDS, DATA, {"counts": {"dropped": 0}}, TODAY)
        except OverflowError:                      # pinned below: within_days huge
            continue
        assert isinstance(got, bool), where(i, cond)
    if ITERATIONS >= 50:
        assert accepted and refused, (accepted, refused)


def test_fuzz_render_is_path_and_name_safe():
    r = rng("render")
    bad = set('\\/:*?"<>|') | {chr(c) for c in range(32)}
    for i in range(ITERATIONS):
        value = r.choice([nasty(r), r.choice(TRAVERSAL), r.choice(STRINGS),
                          [r.choice(TRAVERSAL), nasty(r)]])
        data = {**DATA, "manufacturer": {"found": True, "value": value}}
        template = r.choice(["{manufacturer}", "{manufacturer}/{fire_rating}",
                             "{manufacturer} {width}", "..{manufacturer}..", "{nope}{manufacturer}"])
        out = render(template, data, FIELDS)
        assert isinstance(out, str), where(i, (template, value))
        assert out == out.strip(" .-"), where(i, (template, value, out))
        # a "/" may only come from the template itself (sub-folder levels); the
        # values must never add one, nor any other reserved/control character
        assert out.count("/") <= template.count("/"), where(i, (template, value, out))
        for seg in out.split("/"):
            assert not (set(seg) & bad), where(i, (template, value, out))
        if "/" not in template:
            assert out not in (".", ".."), where(i, (template, value, out))


def test_render_neutralises_traversal_values():
    for value in ["../../etc/passwd", "/etc/passwd", "..\\..\\x", "..", "%2e%2e/x"]:
        out = render("{manufacturer}", {"manufacturer": {"found": True, "value": value}}, FIELDS)
        assert "/" not in out and "\\" not in out and not out.startswith("."), (value, out)


# -------------------------------------------------- known 500s (product bugs)
# Each pins a crash the fuzz loops above tolerate. Strict: when the product
# refuses these with 422, the xfail flips and the tolerance can be removed.

def _rules(*conditions, **rule):
    return {"prompt_set": "ps", "rules": [{"action": "flag", "conditions": list(conditions),
                                           **rule}]}


KNOWN_500S = {
    "a condition field that is a list": _rules({"field": ["expiry"], "op": "before",
                                                "value": "today"}),
    "an operator that is a list": _rules({"field": "expiry", "op": ["before"]}),
    "today+N beyond the date range": _rules({"field": "expiry", "op": "before",
                                            "value": f"today+{2**63}"}),
    "conditions that is a number": {"prompt_set": "ps", "rules": [{"action": "flag",
                                                                   "conditions": 5}]},
    "reviewers that is a number": {"prompt_set": "ps", "rules": [{"action": "flag",
                                                                  "reviewers": 5}]},
    "a subfolder that is a number": {"prompt_set": "ps", "rules": [{"action": "move",
                                                                    "destination": "D",
                                                                    "subfolder": 5}]},
}


@pytest.mark.xfail(strict=True, reason=(
    "PRODUCT BUG: extraction_rules save-time validation raises TypeError/OverflowError "
    "(not RuleError/ValidationError) on malformed rule JSON; _run_prepare only maps "
    "ValueError to 422, so the binding POST/PUT answers 500."))
@pytest.mark.parametrize("label", sorted(KNOWN_500S))
def test_malformed_extraction_rules_are_refused_with_422(label):
    with pytest.raises(HTTPException) as e:
        validate_binding_config(Config(), Csai(), "t", "extraction_rules", KNOWN_500S[label])
    assert e.value.status_code == 422


@pytest.mark.xfail(strict=True, reason=(
    "PRODUCT BUG: render() strips dots only from the ends of the WHOLE output, so a "
    "value of '..' or '.' between two template separators survives as a sub-folder "
    "segment and the move/copy action calls ensure_folder(dest, '..')."))
@pytest.mark.parametrize("value", ["..", ".", " .. "])
def test_a_value_never_renders_a_dot_segment(value):
    fields = {"a": {"type": "string"}, "b": {"type": "string"}}
    data = {"a": {"found": True, "value": value}, "b": {"found": True, "value": "X"}}
    segs = [p.strip() for p in render("{b}/{a}/{b}", data, fields).split("/") if p.strip()]
    assert not {".", ".."} & set(segs), segs


@pytest.mark.xfail(strict=True, reason=(
    "PRODUCT BUG: within_days only checks isdigit() at save, so a day count past "
    "timedelta's range (999999999 days) is accepted and then raises OverflowError on "
    "EVERY document (condition_holds catches only ValueError/TypeError/RuleError)."))
def test_an_out_of_range_within_days_is_refused_at_save():
    cond = {"field": "expiry", "op": "within_days", "value": str(10**10)}
    try:
        check_condition(cond, FIELDS)
    except RuleError:
        return
    assert condition_holds(cond, FIELDS, DATA, {}, TODAY) in (True, False)


@pytest.mark.xfail(strict=True, reason=(
    "PRODUCT BUG: WebhookAction.ConfigModel._flat_auth calls dict(data['auth']); a "
    "number or a list of non-pairs raises TypeError (a 'before' validator's TypeError "
    "is not turned into a ValidationError), so the binding save answers 500."))
@pytest.mark.parametrize("auth", [5, [1], [None]])
def test_a_non_dict_webhook_auth_is_refused_with_422(auth):
    with pytest.raises(HTTPException) as e:
        validate_binding_config(Config(), Csai(), "t", "webhook",
                                {"url": "https://x.example/h", "auth": auth})
    assert e.value.status_code == 422
