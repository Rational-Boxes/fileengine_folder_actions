#!/usr/bin/env python3
"""Curated mutation harness for folder_actions (no dependencies).

Each mutant replaces one exact snippet (which must occur exactly once) in a
product source file, runs ONLY the tests named for it, and expects them to
FAIL. A mutant whose tests still pass "survived": a test gap.

Safety: refuses to start if any target file has uncommitted changes (so a
crashed run can always be undone with git), applies one mutant at a time,
and restores the original bytes in a ``finally`` -- also on Ctrl-C.

    python3 tests/mutation/run_mutations.py            # all mutants
    python3 tests/mutation/run_mutations.py M03 M07    # some
    python3 tests/mutation/run_mutations.py --list

Exit status is 0 only when every selected mutant is killed."""
from __future__ import annotations

import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PKG = "src/folder_actions/"
T = "src/tests/"


@dataclass
class Mutant:
    id: str
    file: str
    find: str
    replace: str
    tests: list
    why: str


MUTANTS = [
    Mutant("M01", PKG + "matching.py",
           'if not binding.get("enabled", True):', 'if binding.get("enabled", True) is None:',
           [T + "test_matching.py"], "a disabled binding still fires"),
    Mutant("M02", PKG + "matching.py",
           "if event_type not in on_events:", "if event_type not in on_events and False:",
           [T + "test_matching.py"], "on_events no longer filters event types"),
    Mutant("M03", PKG + "matching.py",
           "if _is_anchored_event(event_type):", "if False and _is_anchored_event(event_type):",
           [T + "test_matching.py", T + "test_fuzz_events.py"],
           "anchored events trust the envelope's parent_uid instead of the core"),
    Mutant("M04", PKG + "matching.py",
           "if parent == ancestor_uid:", "if parent != ancestor_uid:",
           [T + "test_matching.py"], "recursive ancestry test inverted"),
    Mutant("M05", PKG + "events.py",
           'raw = fields.get(b"payload") or fields.get("payload")',
           'raw = fields.get(b"payload")',
           [T + "test_fuzz_events.py"], "str-keyed (decode_responses) payloads dropped"),
    Mutant("M06", PKG + "consumer.py",
           "if self.store.run_exists(tenant, event_id, binding_id):", "if False:",
           [T + "test_hardening_gaps.py"], "(event_id, binding_id) dedupe dropped"),
    Mutant("M07", PKG + "consumer.py",
           "if collapse_on_content and file_uid:", "if False and collapse_on_content and file_uid:",
           [T + "test_reconcile_collapse.py", T + "test_fuzz_reconcile.py"],
           "reconcile content-collapse dropped (double runs)"),
    Mutant("M08", PKG + "consumer.py",
           'and event.get("actor") == self.service_actor):',
           'and event.get("actor") != self.service_actor):',
           [T + "test_hardening_gaps.py"], "auto-mover loop guard inverted"),
    Mutant("M09", PKG + "consumer.py",
           "if mime is None or not mime_matches(mime, mime_types):",
           "if mime is not None and not mime_matches(mime, mime_types):",
           [T + "test_hardening_gaps.py"], "MIME filter fails OPEN on an unresolvable type"),
    Mutant("M10", PKG + "consumer.py",
           "if result.retryable and result.status != STATUS_DONE:",
           "if result.retryable and result.status == STATUS_DONE:",
           [T + "test_retries.py"], "retryable failures recorded as terminal"),
    Mutant("M11", PKG + "consumer.py",
           "final=deliveries >= limit)", "final=deliveries > limit)",
           [T + "test_retries.py"], "off-by-one: one retry too many"),
    Mutant("M12", PKG + "reconcile.py",
           "return max(start, floor)", "return start",
           [T + "test_reconcile.py"], "window not clamped to the lookback"),
    Mutant("M13", PKG + "reconcile.py",
           "if modified is None or modified < since:", "if modified is None or modified > since:",
           [T + "test_reconcile.py", T + "test_fuzz_reconcile.py"], "window edge inverted"),
    Mutant("M14", PKG + "reconcile.py",
           "                budget[0] -= 1\n", "                pass\n",
           [T + "test_reconcile.py", T + "test_fuzz_reconcile.py"], "file budget never spent"),
    Mutant("M15", PKG + "reconcile.py",
           '        if budget[0] <= 0:\n            counts["truncated"] += 1\n            log.warning(',
           '        if budget[0] < 0:\n            counts["truncated"] += 1\n            log.warning(',
           [T + "test_reconcile.py"], "watermark advanced past a truncated sweep"),
    Mutant("M16", PKG + "reconcile.py",
           'f"{event_type}|{file_uid}|{version}"', 'f"{event_type}|{file_uid}"',
           [T + "test_reconcile.py"], "synthetic event id ignores the version"),
    Mutant("M17", PKG + "reconcile.py",
           "self.consumer.handle(event, collapse_on_content=True)",
           "self.consumer.handle(event, collapse_on_content=False)",
           [T + "test_reconcile.py", T + "test_fuzz_reconcile.py"],
           "sweep dispatch skips the idempotency guard"),
    Mutant("M18", PKG + "api.py",
           "        if ok:\n            ok = bool(mf.entity_exists(folder_uid))",
           "        if False:\n            ok = bool(mf.entity_exists(folder_uid))",
           [T + "test_hardening_gaps.py"], "folder ACL check fails open on a missing uid"),
    Mutant("M19", PKG + "api.py",
           "    if unknown:\n", "    if False:\n",
           [T + "test_extraction_actions.py"], "binding accepts events its action never handles"),
    Mutant("M20", PKG + "tenant_access.py",
           "if active not in roles_map:", "if False:",
           [T + "test_tenant_membership_invariant.py"], "token for one tenant accepted in another"),
    Mutant("M21", PKG + "tenant_access.py",
           "return user, strip_reserved_roles(roles_map.get(active) or [])",
           "return user, list(roles_map.get(active) or [])",
           [T + "test_reserved_role_policy.py", T + "test_tenant_membership_invariant.py"],
           "reserved role names in a token are honoured"),
    Mutant("M22", PKG + "plugins/extraction_rules.py",
           'if value in (None, ""):', "if value is None:",
           [T + "test_hardening_gaps.py"], "an empty condition value is accepted"),
    Mutant("M23", PKG + "plugins/extraction_rules.py",
           "return t <= d <= t + _dt.timedelta(days=int(arg))",
           "return d <= t + _dt.timedelta(days=int(arg))",
           [T + "test_hardening_gaps.py"], "within_days matches past dates"),
    Mutant("M24", PKG + "plugins/extraction_rules.py",
           "    if not found:\n        return False\n", "",
           [T + "test_hardening_gaps.py"], "a not-found value satisfies not_equals"),
    Mutant("M25", PKG + "plugins/extraction_rules.py",
           "> _MAX_SUBFOLDER_DEPTH:", "> _MAX_SUBFOLDER_DEPTH + 1:",
           [T + "test_extraction_rules.py"], "off-by-one in the sub-folder depth cap"),
    # --- fix/hardening-findings regressions
    Mutant("M26", PKG + "events.py",
           "except (ValueError, TypeError, RecursionError):", "except (ValueError, TypeError):",
           [T + "test_fuzz_events.py"], "a deeply nested payload escapes _parse_payload"),
    Mutant("M27", PKG + "events.py",
           "return obj if isinstance(obj, dict) else {}", "return obj",
           [T + "test_fuzz_events.py"], "a non-object payload is returned as the event"),
    Mutant("M28", PKG + "plugins/extraction_rules.py",
           "if days > _MAX_WITHIN_DAYS:", "if days > _MAX_WITHIN_DAYS + 1:",
           [T + "test_fuzz_config.py"], "off-by-one in the within_days bound"),
    Mutant("M29", PKG + "plugins/extraction_rules.py",
           "except (ValueError, TypeError, OverflowError, RuleError):",
           "except (ValueError, TypeError, RuleError):",
           [T + "test_fuzz_config.py"], "an out-of-range within_days raises while evaluating"),
    Mutant("M30", PKG + "plugins/extraction_rules.py",
           "if not isinstance(name, str) or not isinstance(op, str):", "if False:",
           [T + "test_fuzz_config.py"], "a list-typed condition field/op reaches the dict lookup (500)"),
    Mutant("M31", PKG + "plugins/extraction_rules.py",
           "if not isinstance(r.get(k) or [], list):", "if False:",
           [T + "test_fuzz_config.py"], "numeric conditions/reviewers reach the list iteration (500)"),
    Mutant("M32", PKG + "plugins/extraction_rules.py",
           "if r.get(key) is not None and not isinstance(r.get(key), str):", "if False:",
           [T + "test_fuzz_config.py"], "a numeric subfolder reaches the template parser (500)"),
    Mutant("M33", PKG + "plugins/extraction_rules.py",
           "        except OverflowError:\n            raise RuleError(f\"{where}: {text!r} is outside",
           "        except ZeroDivisionError:\n            raise RuleError(f\"{where}: {text!r} is outside",
           [T + "test_fuzz_config.py"], "today+N past the calendar raises OverflowError (500)"),
    Mutant("M34", PKG + "plugins/extraction_rules.py",
           '"" if seg.strip(" .") == "" and "." in seg else seg', "seg",
           [T + "test_fuzz_config.py"], "a '..' value survives as a sub-folder segment"),
    Mutant("M35", PKG + "plugins/webhook.py",
           'raise ValueError("auth must be an object")', 'raise TypeError("auth must be an object")',
           [T + "test_fuzz_config.py"], "a non-dict webhook auth is a 500, not a 422"),
    Mutant("M36", PKG + "reconcile.py",
           "            return self._dispatch_one(tenant, event_type, f, version)\n        except Exception:",
           "            return self._dispatch_one(tenant, event_type, f, version)\n        except KeyError:",
           [T + "test_fuzz_reconcile.py"], "an unbuildable event aborts the tenant sweep"),
    # decision 1 (2026-12-30): the tenant name rule
    Mutant("M37", PKG + "tenant_access.py",
           'return name if TENANT_NAME.fullmatch(name) else ""',
           'return name if TENANT_NAME.match(name) else ""',
           [T + "test_tenant_name_rule.py", T + "test_fuzz_tenant_name.py"],
           "the tenant name rule accepts a valid prefix (match, not fullmatch)"),
    Mutant("M38", PKG + "tenant_access.py",
           "if not isinstance(value, str) or not value.isascii():",
           "if not isinstance(value, str):",
           [T + "test_tenant_name_rule.py", T + "test_fuzz_tenant_name.py"],
           "non-ASCII lower-cased into a tenant (KELVIN SIGN -> k)"),
    Mutant("M39", PKG + "http_auth.py",
           "        return valid_tenant_name(explicit)",
           "        return valid_tenant_name(explicit) or explicit",
           [T + "test_tenant_name_rule.py", T + "test_fuzz_tenant_name.py"],
           "an unusable X-Tenant is passed through verbatim again"),
    Mutant("M40", PKG + "http_auth.py",
           "            return valid_tenant_name(raw) or default",
           "            return first",
           [T + "test_tenant_name_rule.py", T + "test_fuzz_tenant_name.py"],
           "an unusable Host label is passed through"),
    Mutant("M40b", PKG + "http_auth.py",
           "            return valid_tenant_name(raw) or default",
           "            return valid_tenant_name(first) or default",
           [T + "test_tenant_name_rule.py"],
           "Host label validated after lower-casing (KELVIN SIGN -> 'k')"),
    Mutant("M41", PKG + "deps.py",
           "    if not tenant:\n        raise HTTPException(status_code=400, detail=\"invalid X-Tenant\")\n",
           "",
           [T + "test_tenant_name_rule.py"],
           "an unusable X-Tenant reaches credential resolution"),
    Mutant("M42", PKG + "schema.py",
           "    name = valid_tenant_name(t)",
           "    import re\n    name = re.sub(r'[^a-z0-9_]', '_', str(t).lower())",
           [T + "test_tenant_name_rule.py", T + "test_fuzz_tenant_name.py"],
           "schema_name sanitises again (a-b and a_b share one schema)"),
    Mutant("M43", PKG + "consumer.py",
           "        if not valid_tenant_name(tenant):\n",
           "        if False:\n",
           [T + "test_tenant_name_rule.py"],
           "an event with an unusable tenant is dispatched"),
]


def _dirty(paths) -> list:
    out = subprocess.run(["git", "status", "--porcelain", "--", *paths], cwd=ROOT,
                         capture_output=True, text=True, check=True).stdout
    return [line for line in out.splitlines() if line.strip()]


def _run_tests(tests) -> tuple[bool, float]:
    # No bytecode is written: a mutant of the same size as the original, written
    # and restored within one second, would otherwise leave a .pyc of the MUTANT
    # that Python keeps loading after the restore (it validates by mtime + size).
    # This happened while building the harness: M04 ("==" -> "!=") survived
    # into later runs as two "failing" matching tests on a clean tree.
    env = dict(os.environ, FUZZ_ITERATIONS=os.environ.get("FUZZ_ITERATIONS", "100"),
               PYTHONDONTWRITEBYTECODE="1")
    t0 = time.monotonic()
    p = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider",
                        "-W", "ignore", *tests], cwd=ROOT, env=env,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=600)
    return p.returncode == 0, time.monotonic() - t0


def main(argv) -> int:
    if "--list" in argv:
        for m in MUTANTS:
            print(f"{m.id}  {m.file}  {m.why}")
        return 0
    chosen = [m for m in MUTANTS if not argv or m.id in argv]
    files = sorted({m.file for m in chosen})
    dirty = _dirty(files)
    if dirty:
        print("refusing to start: target files have uncommitted changes:\n  " +
              "\n  ".join(dirty), file=sys.stderr)
        return 2
    # Sanity: the selected tests pass on the unmutated tree, else "killed" means nothing.
    for tests in sorted({tuple(m.tests) for m in chosen}):
        ok, _ = _run_tests(list(tests))
        if not ok:
            print(f"baseline FAILS for {tests}; fix that first", file=sys.stderr)
            return 2

    results = []
    for m in chosen:
        path = ROOT / m.file
        original = path.read_bytes()
        text = original.decode("utf-8")
        n = text.count(m.find)
        if n != 1:
            results.append((m, f"INVALID (snippet occurs {n}x)", 0.0))
            continue
        st = path.stat()
        try:
            path.write_bytes(text.replace(m.find, m.replace, 1).encode("utf-8"))
            # a distinct mtime, so no cached .pyc of the original can stand in for it
            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 7_000_000_000))
            passed, secs = _run_tests(m.tests)
        finally:
            path.write_bytes(original)
            os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))   # the original's pyc is valid again
        results.append((m, "SURVIVED" if passed else "killed", secs))
        print(f"{m.id} {results[-1][1]:9s} {secs:5.1f}s  {m.file}: {m.why}", flush=True)

    assert not _dirty(files), "a mutant was left in the tree"
    for f in files:                       # belt and braces: no stale bytecode survives
        for pyc in (ROOT / f).parent.glob("__pycache__/" + Path(f).stem + ".*.pyc"):
            pyc.unlink(missing_ok=True)
    killed = sum(1 for _, r, _ in results if r == "killed")
    print(f"\n{killed}/{len(results)} killed")
    print("\n| id | file | mutation | killing tests | result |\n|---|---|---|---|---|")
    for m, r, _ in results:
        print(f"| {m.id} | {m.file.replace(PKG, '')} | {m.why} | "
              f"{', '.join(t.replace(T, '') for t in m.tests)} | {r} |")
    return 0 if killed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
