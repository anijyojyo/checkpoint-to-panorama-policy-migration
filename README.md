# Check Point to Panorama Policy Migration

Convert one Check Point access layer into a **proposed security policy for an existing Palo Alto Networks Panorama device group**. The toolkit generates reusable address and service objects, ordered security pre-rules, an XML preview and a CSV that maps each target rule to its Check Point UID. Compare two source exports before cutover, or check a separately exported Panorama candidate against the plan.

Conversion, comparison and verification run offline against files you supply. The optional source collector invokes fixed `mgmt_cli show` commands through an existing read-only Check Point session; it does not log in or change the source. Nothing in the toolkit sends configuration to Panorama. Python 3.10+ and its standard library are sufficient for the offline workflow; the worked example needs no credentials.

## Try it in two minutes

From the repository root, run the synthetic example with Python 3.10 or later:

```sh
python tools/demo.py --out work/demo
```

On Windows you can use `py -3` and on macOS or Linux `python3` instead of `python`. The output directory must be new. Open [the example walkthrough](examples/README.md) and compare:

| Generated file | What to look for |
| --- | --- |
| `work/demo/t0/rule-map.csv` | Four source rules, including one disabled rule. |
| `work/demo/preview.xml` | The staged policy **simulation** in the example device group. |
| `work/demo/delta.json` | A fifth rule, an enabled maintenance rule and a change in rule order. |

For your own migration, read the [support matrix](docs/SUPPORT.md) and [operator runbook](docs/OPERATOR-RUNBOOK.md) first. Keep real exports outside the repository. **This tool does not configure interfaces, routing or templates, and it never commits or pushes to Panorama.**

## Scope: device-group policy only

This toolkit migrates **policy**, meaning the content of a Panorama device group. It does not migrate the **network**, meaning the content of templates and template stacks.

| Migrated (device-group content) | Not migrated (build and validate separately) |
|---|---|
| Address objects: IPv4 host, network, range, exact FQDN | Templates and template stacks |
| Static address groups, including nested groups | Interfaces, subinterfaces, aggregate Ethernet, VLANs |
| TCP/UDP service objects and service groups | Zones (rules only *reference* existing zone names) |
| Security **pre-rules** in source order, each with its source enabled/disabled state | Virtual and logical routers, static routes, BGP/OSPF, policy-based forwarding |
| References, by name, to an existing log forwarding profile and an optional security profile group | HA, device settings, management access, licences, content updates |
| | NAT, decryption, application override, QoS, VPN, User-ID, GlobalProtect |
| | Security profiles, log forwarding profiles, EDLs and custom App-IDs (these must already exist) |
| | Post-rules, Shared objects and changes to the device-group hierarchy |
| | Commit, push and traffic redirection (cutover) |

**Why the boundary sits here.** Templates carry the network design: interfaces, zones, routing and HA. That design differs by platform and site, and it belongs to the infrastructure owner. Device groups carry policy, and policy can be translated rule by rule from the source export. Keeping the two apart has three benefits. Policy can be staged and verified in Panorama before the new firewalls are racked. Policy reviewers and network owners each sign off on their own part. Each plan targets one existing device group. If it is a parent, its security pre-rules can affect firewalls in child groups; review their effective policies before a push. A successful run does not create a forwarding path or deploy anything to a firewall. The [support matrix](docs/SUPPORT.md) lists exactly which source constructs convert and which stop the run so that an engineer can decide.

## How it works

```mermaid
flowchart TD
    A["Check Point export (T0)"] --> B["intake: check completeness"]
    B --> C["build: plan, rule map, XML"]
    C --> D["preflight: name collisions"]
    D --> E["stagefile / requests: offline preview and job sheet"]
    E --> F["Operator stages approved changes in Panorama"]
    F --> G["verify: exported candidate"]
    H["Fresh export before cutover (T1)"] --> I["build T1"]
    I --> J["diff: compare T0 and T1 by source UID"]
    C --> J
```

After source collection, the workflow reads and writes local files. No requests are sent to Panorama. Terms such as T0, T1, anchor and pre-rule are defined in the [glossary](docs/GLOSSARY.md).

## Run the example step by step

Use Python 3.10+ from the extracted repository root. No packages, API keys or virtual appliance are required. On Windows, substitute `py -3` for `python` if needed. Use new output names on subsequent runs.

The quick start above also simulates [paginated exports](docs/EXPORT.md), assembles the input and prepares a candidate operation list. To try the conversion and verification steps separately, use the prepared inputs below.

```text
python -m unittest discover -s tests -v
python -m cp2pan build --layer examples/layer.json --objects examples/objects.json --config examples/config.json --out work/t0
python -m cp2pan preflight --plan work/t0/plan.json --xml examples/empty-panorama.xml
python -m cp2pan.stagefile --plan work/t0/plan.json --xml examples/empty-panorama.xml --out work/demo-candidate.xml --empty-rulebase
python -m cp2pan verify --plan work/t0/plan.json --xml work/demo-candidate.xml
python -m cp2pan build --layer examples/layer-t1.json --objects examples/objects.json --config examples/config.json --out work/t1
python -m cp2pan diff --before work/t0/plan.json --after work/t1/plan.json
```

T0 yields **four ordered rules (three enabled, one disabled) and eleven referenced objects**. Open `work/t0/rule-map.csv` to find the target name for the first rule. In `device-group.xml`, follow that rule's source group and service group to their definitions. The T1 comparison finds a new rule, a previously disabled rule now enabled, and a swap in the relative order of two retained rules. The empty sample target is useful for testing XML structure; it contains no live devices or policy profiles.

**Try a failure:** run `verify` against `examples/empty-panorama.xml` instead of the preview. It must return nonzero and list missing entries. In a separate copy of the input, make a source group refer to an unknown UID: conversion must stop rather than substitute `any`.

## Where each file belongs

| Path | Put this here | Keep out |
|---|---|---|
| `cp2pan/` | Reusable Python: export intake, translation, XML rendering, comparison, local staging and candidate operation generation | Credentials, organization-specific mappings, customer SDK wrappers |
| `examples/` | Invented fixtures only; the [example walkthrough](examples/README.md) explains every file | Renamed, redacted or truncated live configurations |
| `tests/` | Automated checks for a supported mapping, a rejection case and an unchanged-scope assertion | Tests that require corporate network access |
| `docs/` | Instructions, support boundaries, change and rollback examples using generic roles | Internal runbooks, screenshots, diagrams and ticket links |
| `tools/`, `.github/` | Export helpers, public hygiene checks, CI and contribution templates | Site-specific CI settings and secrets |
| **Outside the checkout:** `private-case/source/`, `private-case/target/`, `private-case/decisions/`, `private-case/evidence/` | Respectively: real exports and revisions; pre/post Panorama snapshots; exceptions and approvals; hashes, logs and test results | All four directories must stay out of GitHub, even for a private first push |
| `work/` | Ignored disposable output from the example. Use a controlled private location for actual runs | Never use this folder as the only copy of evidence |

The [repository guide](docs/REPOSITORY-GUIDE.md) explains the private workspace and contribution process. The repository's `.gitignore` lists the intended public files by name. It cannot protect an existing file you edit, a forced addition or a browser upload. Review the staged diff and run `python tools/check_public.py` before committing.

A real migration starts with **one layer, one target group, one placement decision**. For another site or zone pair, create a separate private configuration and plan, then evaluate the effective order on every affected firewall.

## From a real export to an approved deployment

1. [Collect and assemble the source](docs/EXPORT.md). Use an authorised, read-only Management API export of the access layer and the referenced object details; the optional `python -m cp2pan.collect` command writes the pages and a validated manifest. For independently collected pages, use `tools/make_manifest.py`. Check the revision, page offsets and UID coverage. A GUI rule list can corroborate names and states but cannot reconstruct nested objects.
2. [Review translation decisions](docs/SUPPORT.md). Confirm the zone scope and the target logging and inspection choices. Protocol-only rules, negation and identity-based rules do not have a safe universal translation. Record an exception or extend the translator and test it; never omit a rejected rule and continue as though it migrated.
3. [Follow the operator runbook](docs/OPERATOR-RUNBOOK.md). Build the baseline, compare a fresh source capture, reconcile any simultaneous target changes, and retain the source-to-target rule map. Use [the staging guide](docs/STAGING-FILE.md) to model exactly where the block will go.
4. [Review the candidate operation list](docs/CANDIDATE-OPERATIONS.md) or [stage entries with an approved procedure](docs/ADOPTION.md). Inspect object ownership, parent/child inheritance and neighbouring rules, especially an existing cleanup rule. No requests are sent to Panorama. An authorised operator controls live staging, commit and push.
5. Verify an independently exported candidate, then the committed configuration and device deployment. Record both allowed and denied test flows and obtain application-owner results. The runbook includes stop conditions and a scoped backout.
6. [Extend the toolkit](docs/EXTENDING.md) if a missing policy construct is common in your environment. The [contribution guide](CONTRIBUTING.md) explains the tests expected for any change.

## CLI and evidence

| Command | Reads | Output or exit behaviour |
|---|---|---|
| `python -m cp2pan.collect` | Existing read-only source session, layer name and authorized local `mgmt_cli` | Raw pages and validated `manifest.json` in a new private directory; never contacts Panorama |
| `python tools/make_manifest.py` | An export folder laid out as in [EXPORT.md](docs/EXPORT.md) | `manifest.json` listing the page files; it does not open or change them. Refuses to replace an existing manifest |
| `python -m cp2pan.intake` | Manifest and local paginated source JSON | A normalized source layer and deduplicated object dictionary in a new directory |
| `python -m cp2pan build` | Layer, objects and mapping config | `plan.json`, `device-group.xml`, `rule-map.csv`, `manifest.json` (input/output SHA-256); refuses to replace a run |
| `python -m cp2pan preflight` | Plan + full Panorama XML | Potential name conflicts. A pass does not prove effective placement or profile availability |
| `python -m cp2pan.stagefile` | Plan + snapshot + explicit placement | A **new local XML copy** showing the proposed insertions; never restore it wholesale to a live system |
| `python -m cp2pan.requests` | Same plan, snapshot and placement | Ordered, reviewable candidate XML API parameter sets; no endpoint, secrets, commit or delivery |
| `python -m cp2pan verify` | Plan + independently exported full snapshot | Compares planned local definitions and relative rule order; nonzero on mismatch |
| `python -m cp2pan diff` | T0 + T1 plans for the same source layer UID and target group | UID-based JSON report of additions, removals, field edits and retained-rule order; `--fail-on-change` returns 2 for changes |

Use `--help` on any command. The full snapshot and generated XML may contain sensitive information: keep them on your private workstation. Remember that a rule whose name has not changed can still change behaviour when a nested address-group member changes, so review the **objects** part of the delta as carefully as the rules.

## Is this tool a fit for my policy?

Start with one complete access layer and its referenced objects. Read the [support matrix](docs/SUPPORT.md) before changing any source data. The default workflow accepts only constructs it knows how to represent. A successful intake confirms that pages and references can be assembled; only a successful build produces a policy proposal. A proposal is not a deployment or evidence of equivalent application behaviour. Coverage is defined by the exported fields and match conditions, not by a blanket claim about a management release.

For example, logging two services on the same port does not make their protocol handlers interchangeable. A reviewed handler opt-in accepts a port-only translation; it does not create an App-ID. Likewise, a source rule that allows all IPv4 ICMP cannot be represented by silently changing it to ping. If a rule needs a mapping the toolkit does not implement, keep that rule intact in the private source and track the exception separately. Publish a small invented fixture when proposing a reusable extension.

## Known limitations and roadmap

The converter is deliberately strict: when it cannot prove an equivalent translation, it stops and names the rule and field. Expect your first real export to stop somewhere. Each stop is either a correct refusal or a gap to close with a tested extension ([EXTENDING.md](docs/EXTENDING.md)).

- **ICMP and other non-TCP/UDP services stop the run.** On the target, ICMP needs an App-ID such as `ping` or `icmp`, and choosing `ping` can narrow access. Planned: a reviewed decisions file that records, for each source rule UID, whether such a service replaces the rule's match or moves into an adjacent split rule, together with the approver. The tool will apply decisions; it will never infer them.
- **Negated cells, inline layers, identity and time conditions, Reject actions and NAT** stop the run or are out of scope (see [SUPPORT.md](docs/SUPPORT.md)).
- **One zone pair per layer**, IPv4 only.
- **First-time staging only.** `diff` reports what changed between T0 and T1, but it does not generate update operations. Updates to an existing block are staged from that report under the runbook's update procedure.
- The fixtures are hand-written to follow the Management API's documented JSON shape. Validate the toolkit against your own export privately before relying on it.

## Project scope and licensing

This independent project is available under the [MIT License](LICENSE). The examples and tests use synthetic data. See [vendor references](docs/REFERENCES.md) for the underlying API terminology.

Author: Rajeev Ranjan
