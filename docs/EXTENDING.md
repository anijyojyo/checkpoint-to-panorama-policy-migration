# Adapting the toolkit to another environment

Start by getting the unmodified example to pass the runbook. Keep that example unchanged. Make one change at a time in private fixtures, so that a wrong target setting can be distinguished from a wrong translation.

## What to edit

| Desired change | Where it belongs | How to prove it |
|---|---|---|
| A different existing device group, zones, profile name, naming prefix or target allowlist | A private copy of `examples/config.json`. See [SUPPORT.md](SUPPORT.md) for the actual keys and default behaviour. | Rebuild the same layer and review the target and **every** affected rule in the plan. Compare old/new plans and confirm no unexpected zone or name changes. |
| A different export layout or management API response wrapper | An input adapter. Follow [EXPORT.md](EXPORT.md); preserve UID references and the observed rule sequence. Keep transport separate from translation. | Two differently packaged copies of the same source revision must produce the same rules, definitions and order. Missing pages and mismatched revisions must fail. |
| A new object/service type or rule-match condition | `cp2pan/convert.py`, followed by output and verification support if the emitted model changes. | Add representative, invalid and ambiguous fixtures. Show that the target admits only the agreed traffic. |
| New target XML element or semantic comparison rule | `cp2pan/output.py`. Extend output generation and verification together; do not teach the verifier to ignore a mismatch just to get a pass. | Encode an expected value and an adverse mutation; verify the first and reject the second. |
| A new rule-placement contract | Define the anchor, scope and supported target snapshot, then adapt the offline staging module and tests. | Verify preservation of surrounding rules, no unintended reorder and a hard failure when the anchor is absent. |
| A live deployment integration | Separate adapter/branch with its own credentials, tests and deployment controls. No live connector is supplied. | Review staging, approval, conflict handling, per-device results and recovery separately from successful translation. |
| Evidence or reporting columns | Extend the CLI's report writer only if translation need not change. | Confirm the same input yields the same effective XML and that sensitive source content stays out of public examples. |

## Mapping example: why explicit service semantics matter

Suppose a source team uses TCP destination port 8443 for a reporting application. The port identifies a transport constraint; by itself it does not prove the traffic is any particular application. Preserve that transport constraint when translating the supported service. Record special service options that are not represented and stop if they affect matching.

If the policy owner wants App-ID enforcement, treat it as a **separate semantic change**. Collect representative traffic, record old and intended conditions, validate dependencies and design a staged test. An observed application on one flow does not establish that every consumer has the same application. Include a positive example and a deliberately different flow that should not match. Avoid mechanically changing a custom port to `application-default`; the effect on this flow could be material.

A rule splitting a mixed service group into multiple adjacent target rules is another extension requiring explicit mapping. Preserve source priority relative to the next rule and copy disabled state to **all** children. Give each child its own deterministic name and traceable source UID plus variant. Update the comparison, reporting and rollback tests as well as translation. This example describes an extension; the reference compiler does not automatically infer such a split.

## Contract for any source adapter

1. Accept one named layer/domain/revision at a time. Accumulate complete pagination before producing a combined input. Never sort by rule name, recalculate a rule number as an identity or merge layers just because their names match.
2. Preserve source UID, ordered sections/rules, references, action, state, install scope and all semantic qualifiers. If data is unavailable, flag the field instead of fabricating a safe-looking default.
3. Build a UID-keyed object catalog and follow groups recursively. Detect missing definitions, conflicting duplicate UIDs and cycles. Resolve the source-defined direction of every service port; source and destination ports are not interchangeable.
4. Emit the two JSON structures documented in [SUPPORT.md](SUPPORT.md). Treat the normalizer as data preparation: it should not decide whether access may be widened or a rule retired. Keep the original source alongside the generated files privately.
5. Define what is unsupported in the adapter and downstream compiler. A successful parse establishes readability only. Normalize a new source construct only after its effect is understood and representable.

## Common parent versus separate device groups

Start with one child or site. Before promoting rules to a parent, compare each site's effective ordered rules, expanded address/service values, zones, application/service constraints, logging and security profiles. Same-name objects can have different values. Confirm that each existing and future child of the parent is intended to receive the rules. Record any site exception and keep it out of a common block unless the review explicitly designs another placement.

A common-parent move is not implemented by setting a different `device_group` and rerunning the compiler. That produces a different proposed placement; it does not retire the old child rules, re-home dependent objects or prove equivalent first-match behaviour. Plan those actions separately: collect the complete blocks at all sites; identify consumers; simulate final placement and anchors; validate representative overlapping rules; stage and inspect both hierarchy levels; remove only the reviewed legacy copies; retain a scoped backout. Do not assume a reviewed block can be removed while other sites still depend on it.

## Regression tests before distributing an extension

Use hand-created data from documentation IP ranges and reserved example domains. Do not derive public samples by simply changing the company name in a raw export. Give fixtures stable, artificial UIDs. For each new translation path, include:

- A supported case that preserves the intended access and an inverted case that must fail. For a group change, verify both a terminal object's value and its nested reference.
- Two intentionally overlapping rules and one disabled rule. Move or enable one and prove that verification detects it; matching counts are not enough.
- A bad reference, unsupported option and duplicate or colliding name. The compiler must not emit a permissive fallback.
- A comparison against a target export altered after the baseline. Catch a changed member, broadened application/service or misplaced rule without deleting unrelated entries.
- A repeat build from the same data that gives deterministic names, stable mapping and equivalent policy. Do not include timestamps or random identifiers in policy identities.
- A positive and negative real-world use case approved for a private lab. A file-based unit test proves the conversion function; application and firewall behaviour require independent validation.

Record an architectural decision when an extension intentionally changes semantics: input type and source UID; previous and intended match; alternative rejected; owner; positive and negative test evidence; affected sites; rollback; version where support was introduced. Keep private decision records out of public Git; publish a synthetic version only if it helps other adopters.
