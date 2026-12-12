# Glossary

Terms used across the README, runbook and code.

| Term | Meaning in this toolkit |
|---|---|
| Access layer | One ordered Check Point access-control rulebase, identified by its layer UID. A policy package can contain several layers; this toolkit converts one at a time. |
| Access section | A display heading inside a layer. The converter walks into sections in order; sections are not enforcement stages. |
| UID | The identifier Check Point gives every rule and object. All matching between exports, plans and reports uses UIDs, never display names or rule numbers. |
| Objects dictionary | The `objects-dictionary` array that the Management API returns with a rulebase page. It describes the objects that page refers to, sometimes only in summary. |
| Catalog | The combined object definitions (dictionary plus object queries) that intake writes to `objects.json`. |
| Manifest | The JSON file that tells intake exactly which page files belong to the rulebase query and to each object query. `tools/make_manifest.py` writes one for the folder layout in [EXPORT.md](EXPORT.md). |
| T0 | The accepted baseline: the source capture, its plan, the target snapshot and the approvals for the first migration. |
| T1 | A fresh source capture taken later, typically just before cutover, compared with T0 by UID. |
| Plan | `plan.json`: the ordered target rules and objects that `build` proposes, with source UIDs. It is the input to every later step. |
| Rule map | `rule-map.csv`: one row per target rule, with position, source UID, target name, state and action. Use it to explain any difference between source and target counts. |
| Device group (DG) | The Panorama container for policy and objects that is pushed to a set of firewalls. The target must already exist. |
| Template / template stack | The Panorama container for network and device settings: interfaces, zones, routing, HA. Out of scope for this toolkit. |
| Pre-rule | A security rule in a device group's pre-rulebase. Pre-rules are evaluated before the firewall's local rules and before post-rules. The toolkit generates only pre-rules. |
| Anchor | An existing local pre-rule that the new block is placed immediately before (`--before-rule`). Use `--empty-rulebase` only when the target pre-rulebase really is empty. |
| Candidate / running | Panorama's uncommitted configuration and its last committed configuration. Export both before a change; verify against the one you mean. |
| Preflight | The name-collision check against a full Panorama export, run before first staging. |
| Verify | The comparison of the plan with a freshly exported Panorama configuration: definitions, members, rule fields, state and contiguous order. |
| Job sheet | The ordered list of XML API parameter sets written by `cp2pan.requests`. It is reviewed and submitted by an operator with an approved client; this repository has no transport. |
| Protocol handler | The Check Point `protocol` setting on a service (for example `HTTP` or `ENC-HTTP`) that enables protocol parsing. The target matches the port only, so each handler must be accepted explicitly in the config. |
| Cutover | Redirecting traffic to the new firewalls. A separate network change, owned outside this toolkit. |
