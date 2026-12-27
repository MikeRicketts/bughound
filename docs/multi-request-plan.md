# Authenticated and multi-request proofs

**Finished on 2026-12-24. Kept as a record; `docs/work-split.md` has the current state.**

Operator-approved scope: Stages 3.1 through 3.6 run in order without approval
stops between them. Follow `AGENTS.md` for design discussions, reviews, tests,
commits and early-stop conditions. Never push.

## Progress checklist

- [x] Stage 3.1 — Frozen execution contract
- [x] Stage 3.2 — Complete, sequential, sealed evidence
- [x] Stage 3.3 — Form, JSON and URL-path payloads
- [x] Stage 3.4 — Bounded ordered sequences
- [x] Stage 3.5 — Verifier-owned login and exact state bindings
- [x] Stage 3.6 — Owned end-to-end pair and regression
- [x] Final reviewer pass over the whole Stage 3.1–3.6 commit range

### Round-three fixes awaiting reviewer verification

These five items were added after the third plan-review round and were initially
**NOT YET REVIEWED**. Each applicable stage explicitly asks the reviewer to check
them; checked items below now have that review.

- [x] R3-1 — Compare parsed binding hashes with all run secrets and case-owned
  encodings; reject secret contamination without giving secrets to the witness.
  Reviewed in Stage 3.5.
- [x] R3-2 — Require an exact case-owned attacker-own-object control response
  schema/content template, not marker presence alone. Reviewed in Stage 3.5.
- [x] R3-3 — Add verifier-owned attacker-credential slots at exact login
  locations; reject missing, extra, misplaced, cross-round or victim credentials.
  Reviewed in Stage 3.5.
- [x] R3-4 — Serialize and quiesce canary evidence across sealing; concurrent or
  post-seal requests must fail closed rather than disappear. Reviewed in Stage 3.2.
- [x] R3-5 — Keep seal/ack and token provisioning inside existing fixed manager
  actions, with immutable manager-validated configuration unreachable by app/probe.
  Reviewed in Stage 3.2.

## Fixed guarantees

- Preserve Section 4: verifier-owned verdicts/controls, frozen scripts and
  payloads, secrets generated after freezing, fresh targets, and drafts never
  counting as proof.
- Retain four fresh final executions with unique secrets/nonces, stopped
  witnesses, complete evidence, silent controls and fixed-version failure.
- Preserve otherwise-matching requests and structural IDOR controls; only
  explicitly defined payload, credential and session bindings may differ.
- Keep all 19 existing test files; add or strengthen coverage without skipping or
  weakening tests.
- Preserve citations, draft budgets, isolation, resource limits, redaction and
  legacy single-request behavior.
- No hunter, real targets, SQL/deserialization work, reports, third-party
  downloads, real API keys or real model calls.

## Stage 3.1 — Frozen execution contract

- Freeze the Python request executor with a versioned manifest containing ordered
  steps, methods, route templates, expected responses and exactly one payload
  selector across the sequence.
- Reject payload literals or nonce placeholders outside that selector at freeze
  time. The verifier separately supplies the case-owned harmless control.
- Verifier and manager independently validate canonical content, hashes, exact
  fields, limits, selectors and control templates; actual traffic must match the
  manifest and selector.
- Test malformed plans, agent-supplied controls, duplicate/misplaced payloads and
  legacy bundles.

## Stage 3.2 — Complete, sequential, sealed evidence

- Add manager-only fixed-command seal/ack operations under existing manager
  actions; no new actions, caller-supplied commands or app/probe control endpoint.
- Seal the witness after exit, timeout or crash and before stopping it. Missing or
  failed acknowledgement is `LEAD`.
- Serialize canary requests. Record app-running and perform app-side checks, stop
  the app, then atomically drain/seal the still-running canary; post-seal attempts
  are errors.
- Retrieve complete bounded logs with seals, counts and overflow markers. Reject
  truncation, tail loss, malformed records and request IDs other than `1..N`.
- Enforce one in-flight witness request and strict received/completed ordering.
- Record capped, parsed path/form/JSON, cookie, Set-Cookie and response-selector
  hashes; duplicates or ambiguity fail closed. Log no plaintext secrets.
- Keep witness token configuration manager-validated, immutable after execution
  begins and unreachable from app/probe. Test unknown actions/fields and tampering.

## Stage 3.3 — Form, JSON and URL-path payloads

- Substitute the verifier value at exactly one declared query, form, JSON Pointer
  or path-segment selector.
- Compare routes, methods, query encoding/order and every non-payload component
  and header.
- Validate `Content-Length` against actual body bytes but exclude its derived
  value from attack/control equality; every other non-binding header is strict.
- Test unequal-length payloads, encoding differences, duplicate keys, misplaced
  values and vulnerable/fixed single-request fixtures.

## Stage 3.4 — Bounded ordered sequences

- Require exactly the frozen completed sequence within request, time, body,
  response, output and log caps; extra, missing, concurrent or reordered steps are
  `LEAD`.
- Keep evidence execution-scoped rather than claiming an unattributable
  evidence-producing step; controls remain silent throughout.
- Supply the witness with payload/nonce bytes and verifier-enumerated encodings,
  never planted secrets. It returns boolean equality/containment facts; occurrences
  outside the selector fail.
- Require current-nonce canary/file evidence to have the declared payload-bearing
  request. Test setup replay, encoded occurrences, stale evidence and partial
  sequences.

## Stage 3.5 — Verifier-owned login and exact state bindings

- Generate one fake attacker/victim credential pair per round after freezing and
  reuse it for that round's attack/control executions. The probe receives only
  attacker B's login.
- Add distinct verifier-owned attacker-credential slots at exact login locations;
  missing, extra, misplaced, cross-round or victim credentials fail.
- Require a witness-observed, case-owned assertion that the session belongs to B.
- Allow only case-owned exact cookie/CSRF bindings with fixed grammar/length and
  parsed source/destination hash equality; transformed or substring bindings are
  unsupported.
- The verifier compares binding hashes against all run secrets and case-owned
  encodings, rejecting secret contamination without disclosing secrets to the
  witness.
- Replace marker-only IDOR checks: each control must exactly match a case-owned
  attacker-own-object response schema/content template after approved bindings;
  extra fields or secret matches fail.
- Test fixation, duplicate cookies, `base64(payload)`, nonce-plus-suffix,
  secret-bearing bindings/responses, wrong users and absent victim credentials.

## Stage 3.6 — Owned end-to-end pair and regression

- Add one owned vulnerable/fixed workflow pair using a supported bug type,
  combining login, bodies/path values and several requests; no third-party code.
- Run vulnerable/fixed finals and negative matrices covering all 16 container IDs
  and at least the existing 59 assertions.
- Run all legacy/new tests and complete isolation checks with valid denial
  controls.
- Update documentation only from observed results and show full real test output.

## Completion

Every stage: write tests first, pass focused tests, commit locally, complete the
review loop, run the full suite after the last fix, update `docs/review-log.md`,
tick this checklist and commit. After Stage 3.6, review the whole commit range,
resolve findings and rerun the full suite if code changes.
