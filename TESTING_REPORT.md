# folder_actions: testing report (branch `test/hardening-mutation-fuzz`, 2026-12-30)

## Scope and how to run

Everything here is hermetic: no core, LDAP, Redis or Postgres needed (one DB test skips without Postgres).

```bash
python3 -m pytest -q -p no:cacheprovider                  # whole suite (system python 3.14)
FUZZ_ITERATIONS=2000 FUZZ_SEED=7 python3 -m pytest -q src/tests/test_fuzz_*.py
python3 tests/mutation/run_mutations.py                   # all 36 mutants; --list; or name ids (M03 M07)
```

- `FUZZ_ITERATIONS` sets the number of iterations per fuzz loop (default 200). `FUZZ_SEED` sets the seed (default 20261230). Every fuzz failure message starts with `FUZZ_SEED=<n> iteration=<i>: <case>`. Each test salts its own PRNG, so adding a test does not reshuffle the others. The checks that a loop "reached both outcomes" are only applied at 50 or more iterations.
- The mutation harness does the following:
  - It refuses to start if any target file has uncommitted changes.
  - It first checks that each selected test set passes on the unmutated tree.
  - It applies one mutant at a time, runs only that mutant's tests (with `FUZZ_ITERATIONS=100`), and restores the original bytes and mtime in a `finally`.
  - At the end it asserts that the tree is clean. Its exit status is 0 only if every mutant is killed.

## Baseline vs after

| | passed | failed | skipped | xfailed (strict) |
|---|---|---|---|---|
| baseline (`master` 8ae8bbe) | 334 | 1 | 1 | 0 |
| after | 365 | 0 | 1 | 19 |
| after `fix/hardening-findings` | 386 | 0 | 0 | 0 |

- **Skipped and not run:** `test_repair_classifier_refs.py::test_a_real_catalog_read_does_not_block_schema_ddl`. It needs the dev Postgres on :5434. That port was not listening in this session; the containers that were running belong to another project and use other ports. The skip reason it prints (`no database: connection failed: ... 127.0.0.1:5434 ... refused`) is accurate.
- The pyproject declares a `live` marker, but no test in this repo uses it. There are no other live-only gates.

## Short-circuit findings

| file:line | problem | fix |
|---|---|---|
| `src/tests/test_extraction_rules.py:180` `test_first_versus_all_and_conditions` | **Time bomb (the baseline failure).** `ExtractionRulesAction.execute` reads the real `date.today()`. `DATA`'s expiry is a fixed 2026-12-15, so the `within_days 36500` rule stopped holding from 2026-12-16 onwards. The other condition tests already passed a pinned `TODAY`; this action-level path did not. | An autouse fixture pins the module's `_dt.date.today()` to `TODAY`. I checked that the test can fail: pinning to 2027-01-01 fails it. |
| `src/tests/test_form_config_shapes.py:65` `test_every_plugin_accepts_what_its_own_form_saves` | The test had no assert: it was a loop over `registry()`, so an empty or partly loaded registry passed without checking anything. | It now asserts that all 7 built-in plug-ins are registered and that each one was actually validated. |
| `src/tests/test_ldap_filter_escaping.py:86` | A bare `except Exception: pass` around `_authenticate_against`. | Reviewed and left as is. The real check comes after the `except`: `_assert_escaped(seen)` requires at least one search to have happened. |
| `src/tests/test_notify_recipient_access.py:178` | An `assert` inside a fake that the product's fail-closed `except` would swallow. | Reviewed and left as is. The positive test (`is True`) would fail if that assert ever fired. |
| `src/tests/test_reconcile.py:346` `test_coverage_query_excludes_deferred_and_failed_runs` | It greps the source text of `run_covers_file`, so it cannot catch a wrong parameter value. | Left as is and recorded as a gap. The fuzz store fake now models the same rule, and `test_a_failed_run_does_not_cover_the_file` pins that rule. |

## Mutation results (final: 25/25 killed)

| id | file | mutation | killing tests | result |
|---|---|---|---|---|
| M01 | matching.py | a disabled binding still fires | test_matching | killed |
| M02 | matching.py | on_events no longer filters event types | test_matching | killed |
| M03 | matching.py | anchored events trust the envelope's parent_uid instead of the core | test_fuzz_events | killed (**survived** the old suite) |
| M04 | matching.py | recursive ancestry test inverted | test_matching | killed |
| M05 | events.py | str-keyed (decode_responses) payloads dropped | test_fuzz_events | killed (**survived**) |
| M06 | consumer.py | (event_id, binding_id) dedupe dropped | test_hardening_gaps | killed (**survived**) |
| M07 | consumer.py | reconcile content collapse dropped | test_reconcile_collapse, test_fuzz_reconcile | killed |
| M08 | consumer.py | auto-mover self-move guard inverted | test_hardening_gaps | killed (**survived**) |
| M09 | consumer.py | MIME filter fails OPEN when the type is unresolvable | test_hardening_gaps | killed (**survived**) |
| M10 | consumer.py | retryable failure recorded as terminal | test_retries | killed |
| M11 | consumer.py | off-by-one: one retry too many | test_retries | killed |
| M12 | reconcile.py | window not clamped to the lookback | test_reconcile | killed |
| M13 | reconcile.py | window edge inverted | test_reconcile, test_fuzz_reconcile | killed |
| M14 | reconcile.py | file budget never spent | test_reconcile, test_fuzz_reconcile | killed |
| M15 | reconcile.py | watermark advanced past a truncated sweep | test_reconcile | killed |
| M16 | reconcile.py | synthetic event id ignores the version | test_reconcile | killed |
| M17 | reconcile.py | sweep dispatch skips the idempotency guard | test_reconcile, test_fuzz_reconcile | killed |
| M18 | api.py | folder ACL check fails open on a missing uid | test_hardening_gaps | killed (**survived**: `_authorize_folder` had no test at all) |
| M19 | api.py | binding accepts events its action never handles | test_extraction_actions | killed |
| M20 | tenant_access.py | token for one tenant accepted in another | test_tenant_membership_invariant | killed |
| M21 | tenant_access.py | reserved role names in a token honoured | test_reserved_role_policy | killed |
| M22 | extraction_rules.py | empty condition value accepted | test_hardening_gaps | killed (**survived**) |
| M23 | extraction_rules.py | within_days matches past dates | test_hardening_gaps | killed (**survived**) |
| M24 | extraction_rules.py | a not-found value satisfies not_equals | test_hardening_gaps | killed (**survived**) |
| M25 | extraction_rules.py | off-by-one in the sub-folder depth cap | test_extraction_rules | killed |

- **Survivors on the original suite:** 9 of 25 (M03, M05, M06, M08, M09, M18, M22, M23, M24). New tests now kill all nine. I measured this by re-running those 9 mutants against only the pre-existing test files; all 9 survived. Of the other 4 mutants I re-ran the same way (M07, M13, M14, M17), all were killed.
- **New tests:**
  - `src/tests/test_hardening_gaps.py` covers: the folder ACL check (grant, refusal, missing folder, error → 403), redelivery dedupe, the auto-mover self-move guard, the MIME filter failing closed, and three condition edge cases.
  - The anchored-event and payload-key mutants (M03, M05) are killed by the fuzz tests.
- **Harness trap found while building it:** when a mutant has the same byte length as the original (M04, `==` → `!=`) and is written and restored within the same second, it leaves a `.pyc` of the mutant behind. Python validates `.pyc` files by mtime and size, so it kept loading that file, and two `test_matching` tests "failed" on a clean tree. The harness now:
  - runs tests with `PYTHONDONTWRITEBYTECODE=1`,
  - gives each mutant a distinct mtime,
  - restores the original mtime afterwards,
  - deletes the target's `.pyc` files at the end.

  (I also deleted the stale `src/folder_actions/__pycache__`; it is git-ignored.)

## Fuzz targets

| target (test) | iterations | out-of-range classes mixed in | result |
|---|---|---|---|
| `_parse_payload` round trip and junk (`test_fuzz_events`) | 200 | invalid UTF-8, lone surrogates, NUL, 100k-character strings, truncated JSON, wrong types (int/list/None), bytes- vs str-keyed fields, NaN | pass; 2 bugs pinned |
| anchored events vs a forged `parent_uid` | 200 | forged or out-of-range parent values | pass |
| `binding_matches` | 200 | homoglyph event types, empty strings, wrong-typed `enabled`/folder values, traversal strings, 2**63/2**64 | pass (wrong-typed uids are fuzzed at `handle()`, the layer that guards them) |
| `EventConsumer.handle` | 200 | every envelope key drawn from the full pool, including lists, dicts, deep nesting, NaN and huge ints | pass: never raises, returns a bool, runs only on an event type it listens for |
| `validate_binding_config` for all 7 plug-ins plus bogus types | 200 | every key out of range; plug-in names `""`, `../notify`, `NOTIFY` and a homoglyph | pass, tolerating only the pinned 500s |
| `check_condition` → `condition_holds` | 400 | huge ints, `today+2**63`, NaN, empty, 100k-character, list-typed field/op | pass, tolerating only the pinned crashes |
| `render` (names and sub-folders) | 200 | `../`, absolute paths, `%2e%2e`, `\\`, control characters, NUL, deep lists | pass; dot-segment bug pinned |
| reconcile idempotency through the real consumer (`test_fuzz_reconcile`) | 200 | cycles, duplicate uids, None/naive/year-1/year-9999 timestamps, max_files/depth of 0, −1 and 2**63, negative or huge lookback and overlap, NUL, 10k-character versions, traversal uids | pass: at most one run per (binding, file); second sweep runs nothing; live run never repeated; budget and count invariants hold |
| `sweep_once` with out-of-range configuration | 50 | lookback and overlap of ±2**63 and 2**64 | pass (never raises) |

I also ran every fuzz test with seeds 1 to 13 at 1,000 to 2,000 iterations: all pass.

## Product bugs found (were pinned as strict xfail; all fixed, see Resolved below)

1. **Deeply nested payload kills the consumer** (`events._parse_payload`). `json.loads` raises `RecursionError`, which the function does not catch. `RedisEventSource.read()` calls it outside `run_forever`'s per-entry `try`, so a single hostile entry stops the consumer. After a restart, the same entry is still pending and poisons `read_pending`/`claim_stale`. Pin: `test_a_deeply_nested_payload_is_rejected_not_raised`.
2. **Non-object JSON payload** (minor). `[1]`, `5`, `null` and `"s"` come back as that value, not as a dict. `handle()` then raises `AttributeError`; the loop catches it, logs it as a crash and acks the entry. Pin: `test_a_non_object_payload_is_an_empty_event` (×4).
3. **500 on malformed extraction rules.** Save-time validation raises `TypeError` or `OverflowError` for:
   - a list-typed condition `field`
   - a list-typed `op`
   - `today+<huge>`
   - numeric `conditions`, `reviewers` or `subfolder`

   `_run_prepare` maps only `ValueError` to 422, so the binding POST/PUT answers 500. Pin: `test_malformed_extraction_rules_are_refused_with_422` (×6).
4. **`within_days` beyond timedelta's range is accepted at save time**, because the check is only `isdigit()`. Every document then raises `OverflowError`, recorded as `exception`. Pin: `test_an_out_of_range_within_days_is_refused_at_save`.
5. **Dot sub-folder segments.** `render()` strips dots only from the ends of the whole output. So a `..` or `.` value between two template `/` separators survives, and the move/copy action calls `ensure_folder(dest, "..")`. Pin: `test_a_value_never_renders_a_dot_segment` (×3).
6. **500 on a non-dict webhook `auth`.** `_flat_auth` calls `dict(5)` or `dict([1])`, which raises `TypeError`; a `before` validator's `TypeError` is not turned into a ValidationError. Pin: `test_a_non_dict_webhook_auth_is_refused_with_422` (×3).
7. **Unencodable uid or version aborts a tenant's sweep** (low; protobuf cannot deliver one). `_dispatch` calls `_event_id()` outside its `try`. `sweep_tenant` therefore raises before `_advance`, and that tenant's watermark never moves again. Pin: `test_an_unencodable_version_is_an_error_count_not_an_aborted_sweep`.

Observed but not pinned: a listing entry with an empty uid would be dispatched, and an empty `file_uid` skips the consumer's content collapse, so it runs once per event type. The core never lists such an entry, so the fuzz excludes it.

## Remaining gaps and recommendations

- The Postgres-backed `Store` SQL (`run_covers_file`, `run_exists`, watermarks) is only grep-tested. The one real-DB test was not run here because Postgres :5434 was down. It needs a scratch-schema DB test against :5434.
- `RedisEventSource` (XREADGROUP, XAUTOCLAIM, ack) has no test against Redis, only fakes.
- Config value bounds (`timeout_s`, `max_retries`, `FA_RECONCILE_*`) have no documented range, so the fuzz checks only that out-of-range values do not crash. They are not checked for being refused.
- After the bug fixes above, delete the matching tolerances in `_crash_is_known` (test_fuzz_config) and the input filters in test_fuzz_reconcile; the strict xfails will flip and flag it.

## Resolved (fix/hardening-findings)

All 19 strict xfails flipped to XPASS after the fixes and are now normal tests asserting the correct behaviour. The fuzz tolerances for these crash classes (`_crash_is_known`, the `TypeError`/`OverflowError` skips in the condition fuzz, and the lone-surrogate filter in the reconcile fuzz) are removed.

| bug | fix |
|---|---|
| 1 deep nesting kills the consumer | `src/folder_actions/events.py` `_parse_payload`: `RecursionError` is caught per entry and the entry is an empty event (skipped and acked), so `read`/`read_pending`/`claim_stale` cannot raise on it |
| 2 non-object payload | `events.py` `_parse_payload`: only a JSON object is returned; a list/number/null/string gives `{}` |
| 3 500 on malformed extraction rules | `plugins/extraction_rules.py`: `check_condition` refuses a non-text field/op; the `rules` validator refuses non-list `rules`/`conditions`/`reviewers`/`recipients` (ValidationError → 422); `prepare_config` refuses non-text `action`/`destination`/`subfolder`/`name_template`/`metadata_prefix`/`template`; `_date` turns an out-of-calendar `today+N` into `RuleError` |
| 4 within_days unbounded | `extraction_rules.py`: refused at save above `_MAX_WITHIN_DAYS` (366000 days, about 1000 years); `condition_holds` also catches `OverflowError`, so a rule saved before the bound evaluates to False instead of failing every document |
| 5 dot sub-folder segments | `extraction_rules.py` `render`: a segment consisting only of dots/spaces renders empty (empty segments are skipped by move/copy); the move/copy loop also skips dot-only parts |
| 6 500 on non-dict webhook auth | `plugins/webhook.py` `_flat_auth`: a `dict()` failure is raised as `ValueError`, which pydantic turns into a 422 |
| 7 unencodable id aborts the sweep | `reconcile.py` `_dispatch`: building the event (incl. `_event_id`) is inside the per-entry `try`; it counts one error and the sweep reaches `_advance` |

New tests: `test_within_days_at_the_bound_is_accepted_and_evaluates` (bound edge). New mutants M26 to M36 (one per fix); mutation result **36/36 killed**. Fuzz: default seed plus seeds 3 and 41 at `FUZZ_ITERATIONS=1000` all pass (37 tests each).

### Integration (dev infra up, 2026-12-30)

The dev Postgres on :5434 was up for this run, so `test_repair_classifier_refs.py::test_a_real_catalog_read_does_not_block_schema_ddl` ran and passed (it creates and drops its own `tenant_zzlock<random>` schema). Whole suite: 386 passed, 0 skipped. No test in this repo targets Redis, LDAP or MinIO for real (all fakes), so there were no further live suites to run.

### Decision 1: the tenant name rule (2026-12-30)

A tenant name taken from a request is a tenant only if it FULLY matches `[a-z0-9_]+` after lower-casing (the console's `TENANT_ID` rule, as webdav_bridge's `extractTenantFromHostname` applies it). Before this, an `X-Tenant` was passed through verbatim and `schema_name` sanitised whatever it was given.

| change | fix |
|---|---|
| shared rule | `src/folder_actions/tenant_access.py`: `TENANT_NAME` + `valid_tenant_name` (ASCII only, since `str.lower` folds KELVIN SIGN onto `k`; `fullmatch`). The block is byte-identical in every Python door's copy. |
| `X-Tenant` | `http_auth.py` `extract_tenant`: only HTTP whitespace (space/tab) is trimmed; an unusable non-reserved value gives `""` (never the raw value, never the Host's tenant). Reserved names keep their handling. |
| request fail-closed | `deps.py` `identity`: `""` is a 400 `invalid X-Tenant` before any credential is resolved. |
| Host label | `http_auth.py`: an unusable label (after the `-` split and lower-casing) is no tenant, i.e. the configured default. |
| schema name | `schema.py` `schema_name`: lower-cases and requires the rule, else `ValueError`; empty is still `tenant_default`. `a-b`, `a.b` and `a_b` no longer share ONE schema. `db.connect_for_tenant` computes it before opening a connection (no leak). |
| event tenants | `consumer.py` `handle`: an event whose tenant is not a tenant name is logged (warning) and acked, not dispatched. The reconcile sweep already isolates a per-tenant failure, and the slugs it reads back from `tenant_*` schemas always satisfy the rule. |

Tests: `src/tests/test_tenant_name_rule.py` (61 cases), `src/tests/test_fuzz_tenant_name.py` (3 targets against an independent oracle, with wrong types, NUL, newlines, DN specials, homoglyphs, KELVIN SIGN/dotted I, 5000 chars). New mutants M37 to M43: **43/43 killed**. Whole suite: **450 passed**, 0 skipped (the :5434 DB test ran). Fuzz: 40 passed at the default seed and at `FUZZ_ITERATIONS=1000` with seeds 3 and 41.

## Decisions needed

None.

## Still open

- The "observed but not pinned" empty-uid listing entry (see above) is unchanged: the core never lists one.
- The remaining gaps listed above (Postgres `Store` SQL only grep-tested, no real-Redis test of `RedisEventSource`, undocumented config bounds) are unchanged.

## Deploy notes

- Saving an `extraction_rules` binding with `within_days` above 366000 is now refused with 422. An already-saved binding with such a value keeps loading; that condition now evaluates to False instead of recording an `exception` for every document. Nothing to check in env config.
- No env keys changed.
- Tenant name rule (decision 1): a request whose `X-Tenant` is not `[a-z0-9_]+` (after lower-casing) now gets 400 `invalid X-Tenant`; it used to be used verbatim. A case variant (`ACME`) now acts as `acme`.
- `schema_name` now refuses a tenant it used to sanitise (e.g. `acme-drive` used to become `tenant_acme_drive`); core events for such a tenant are skipped with a warning. Before deploying, check production for schemas created under the old mapping that the new one no longer reaches: `SELECT schema_name FROM information_schema.schemata WHERE schema_name LIKE 'tenant\_%' AND schema_name !~ '^tenant_[a-z0-9_]+$'` in the folder_actions database (upper-case letters would be the case). None on dev.

## Follow-up (2026-12-30): Host label validated before lower-casing

Aligned with discussion_threaded_communication so every door behaves identically.
`http_auth.extract_tenant` lower-cased the first Host label and THEN applied the
tenant-name rule; `str.lower` folds some non-ASCII letters onto ASCII (KELVIN
SIGN U+212A becomes `k`), so a label `\u212acme` resolved to tenant `kcme`. The
raw label segment is now validated (`valid_tenant_name(raw)`, which refuses
non-ASCII) and only the reserved-label check uses the lower-cased form. A real
HTTP Host header is latin-1 decoded, so U+212A cannot arrive as that character
over the wire; the fix makes the function correct for every caller anyway.

Tests (`test_tenant_name_rule.py`): KELVIN SIGN, fullwidth, dotted capital I, long
s, sharp s and accented labels (plain and `-iface`) are the default, not a
tenant; a seeded fuzz over labels mixing ASCII with those letters against an
oracle that validates the raw segment. Mutant M40b (validate the lower-cased
label again); M40 re-pointed at the changed source line.

Results: full suite 458 passed; tenant-rule and fuzz tests at FUZZ_ITERATIONS=1000,
seeds 1 and 99: green; mutation harness **44/44 killed**.

### Deploy note

- A Host label containing non-ASCII letters that lower-case to ASCII now resolves
  to the default tenant instead of the folded name. No env key changed.
