# Preparing an access-layer export

Start with a read-only export from the correct Check Point management domain, package, published revision and ordered access layer. If you only want to try the tool, the synthetic layer and catalog under `examples/` are already in build input format. No server, credentials or collection tools are needed for that path.

## Collect and keep a private snapshot

1. Record the management domain, package, layer UID, snapshot/revision and collection time in a **private** job folder. Use one manifest per layer. Your package may contain multiple ordered layers, implicit rules or inline layers: selecting one layer does not reproduce the complete package. Inventory these and establish the target design separately.
2. Via your approved read-only API/export process, request the complete access rulebase for the selected layer. Include full details and object dictionaries where supported. Keep the original JSON replies including the wrapper: `uid`, `name`, `from`, `to`, `total`, `rulebase`, and where available `objects-dictionary`. Preserve source rule UIDs, rule numbers and disabled entries. Do not use a filtered/collapsed GUI view, or search terms that omit disabled rules.
3. Start at source offset zero, record every page and use the API's returned range to request the next offset. For example, a reply covering items 1–100 is followed by an offset of 100. Stop only on the total for that query. An API error response, blank output or unexplained short page is not an empty-success page. Collect object catalog pages in the **same revision and domain**. Gather the referenced hosts, networks, ranges, groups, service definitions, nested members, policy actions, track and built-in objects. A group name alone is insufficient.
4. Store each endpoint's pages separately, e.g. a host collection, a network collection, a service collection. Object list pages are expected to have an `objects` array plus their own `from`, `to`, `total`. The layer's embedded dictionary often supplies actions, Any, tracks and other system records. Where an embedded object is only a reference, supply its full details in another page. If an object cannot be resolved, stop rather than substituting an address, port or `any` manually.
5. Keep NAT, VPN, time-based rules, application control, identity, topology and additional source layers in the private scope inventory. Their presence is a review item, never permission to emit network-wide placeholders. A rule CSV is useful for a last-minute inventory check; it does not supply the full object definitions or prove their contents have stayed unchanged.

Extract or transfer JSON using your organisation's normal secure procedure. The intake command **does not open or extract archives**, run scripts found in them, authenticate to management, or discover your private folders.

## Optional source collector using mgmt_cli

On a machine with Python 3.10+ and the Check Point `mgmt_cli` executable in PATH, use your normal procedure to obtain a read-only API session for the correct management domain. Keep the session response file **outside the export** in private storage. The collector uses the existing session; it does not log in, ask for credentials, log out, use a local superuser login, or include a SID file in the output. The public demo, converter and target verification need no network connection.

From the repository root:

```text
python -m cp2pan.collect --session-file /private/session/id.txt --layer "Example Network" --out /private/case/source/t0
```

On Windows, use the local installation's executable on PATH and your own private paths. For a remote manager, supply `--management <management-host>` when required by your CLI environment; it must be the same server/domain as the session. Use `--limit 100` and `--timeout 120` to control page size and timeout. Use your organisation's normal certificate trust procedure. The program executes a fixed set of **show** operations only, asks for full details, and collects one access layer plus eight supporting object sets. It never configures Panorama.

On success it writes private JSON pages, validates them locally and creates `manifest.json` in the new output directory. Use that manifest directly with intake; do **not** recreate it. On an error or interrupted collection, do not process a folder containing `.incomplete`, even if some files look valid. Keep or remove it according to your local retention policy and retry in a **new** directory. Close the read-only API session yourself and remove or secure its session file. Manage access to exports using your OS controls; on Windows use a restricted folder with appropriate ACLs.

If a referenced object is unavailable (for example a Global object), export its details through your authorised read-only source process, then assemble a new complete capture with those additional object pages. The collector does not assert that all pages come from an immutable revision: maintain a source freeze or separately verify the revision before and after. It cannot reconstruct matching semantics for unsupported services or NAT.

See the [Check Point Management API reference](https://sc1.checkpoint.com/documents/latest/APIs/) for the command syntax supported by your management version.

## Describe the files with a manifest

For exports made by another process, place the pages in a private working folder with this layout:

```text
cp2pan_export_<stamp>/
  access/page-000000.json            one access layer, every page
  access/page-000500.json
  inventory/hosts/page-000000.json   one folder per object query
  inventory/hosts/page-000500.json
  inventory/services-tcp/page-000000.json
  ...
```

When you do not already have the collector-generated manifest, generate one from the repository root, then read it before you use it:

```shell
python tools/make_manifest.py --export-dir private/cp2pan_export_<stamp>
```

The result looks like this:

```json
{
  "rule_pages": ["access/page-000000.json", "access/page-000500.json"],
  "object_sets": [
    ["inventory/hosts/page-000000.json", "inventory/hosts/page-000500.json"],
    ["inventory/services-tcp/page-000000.json"]
  ]
}
```

You can also write the manifest by hand. One inner list represents **one complete query's pages**, not all pages from different endpoints sorted together. If the access layer's embedded dictionaries already contain every required object and nested dependency, omit `object_sets`. The manifest must name only files underneath its own directory. It accepts neither wildcard patterns nor parent paths. The filenames are arbitrary; the code orders pages by the API's numeric `from` field.

Run intake and build from the repository root:

```shell
python -m cp2pan.intake --manifest private/cp2pan_export_<stamp>/manifest.json --out private/t0-input
python -m cp2pan build --layer private/t0-input/layer.json --objects private/t0-input/objects.json --config private/site-config.json --out private/t0-plan
```

Start `private/site-config.json` from a copy of `examples/config.json` and replace every value with your reviewed target settings ([SUPPORT.md](SUPPORT.md) explains each key). Intake refuses to overwrite an existing output directory. Choose a fresh snapshot path for T1. The output contains:

| File | What is inside | How to use it |
|---|---|---|
| `layer.json` | One layer's rule tree in source order, including sections, disabled rules and original fields. | Source of `build --layer`. |
| `objects.json` | Catalog keyed during processing by UID, exported as a list ordered by UID. | Source of `build --objects`. It can include unused private objects. |
| `intake-receipt.json` | SHA-256 of manifest and each page, layer UID, rule count and distinct object count. | Retain privately with baseline approval. File hashes identify the bytes processed; they do not authenticate the management server or prove a shared revision. |

## What intake verifies

- Every selected rule page reports the same layer UID, layer name and total. Ranges start at one and cover the total without gaps or overlaps. Reported size matches the count of access rules, including access rules nested in sections. Rule UIDs are unique and rule numbers are contiguous. An empty layer is rejected.
- Object pages are checked for bounds, size and total **within each set**. An object UID cannot repeat inside a single catalog query's pages. Across catalog queries and embedded dictionaries, identical definitions or additive top-level details can merge; contradictory fields stop intake. Different metadata for the same UID also stops intake: recollect from one consistent revision. A repeated JSON key or a vendor error response is rejected.
- Only `access-rule` and `access-section` records are accepted in the rule tree. Inline or advanced conditions may still be present on rules; intake preserves them for `build` to evaluate. Intake does not flatten a separate inline layer or process NAT.
- Inputs that omit API pagination metadata are not accepted by this adapter. Use the direct, documented build input format only if your collector independently proves completeness. Do not invent totals, renumber live rules to conceal a gap, or strip fields to get a plan.
- A complete response can still be for the wrong package, a filtered query, mismatched domain or a snapshot that changed during collection. The operator must validate those against the source system and document them. No converter can infer missing source rules from a self-consistent but incomplete query.

## Export the target snapshot from Panorama

`preflight`, `stagefile`, `requests` and `verify` read a **full Panorama configuration file**: the XML whose root element is `<config>`. To get one from the web interface:

1. **Panorama > Setup > Operations > Save named Panorama configuration snapshot.** This saves the current *candidate*, including other administrators' uncommitted changes, under a name you choose, for example `pre-change-<date>.xml`.
2. **Export named Panorama configuration snapshot.** Select that name to download the candidate, or `running-config.xml` to download the last committed configuration.

Keep both files in the private case, outside Git, and label which is which. A response from the XML API is wrapped in `<response>` and is not accepted; export the file instead. Repeat the export after staging and after commit, and verify against each.

## Troubleshooting

| Error | Next step |
|---|---|
| Missing/overlapping page, inconsistent total, or repeated rule UID | Confirm the file list, filters, offsets and frozen source revision. Re-export the whole affected query rather than splicing unrelated pages. |
| Same UID with conflicting definitions | For a repeated top-level catalog UID, intake keeps the first display icon and audit metadata (`icon` and `meta-info`). Conflicts in name, type, domain and match fields still stop intake. Compare the named field privately. Capture consistent detail level from one source revision; do not discard the conflicting field as a workaround. |
| Unresolved or unsupported object during build | Locate the source UID, check nested group membership and collect the required details. For unsupported semantics, document a design decision and implement/test an adapter or handle the rule manually. |
| File outside manifest root | Move a **copy** of the required JSON into the private collection directory and reference it relative to the manifest. |
| Success but the sample has many more objects than rules | This is normal for a full object catalog. Intake reports all ingested UIDs; the conversion stage selects the dependencies of the rules being translated. Do not publish these intermediate files. |

See [the support matrix](SUPPORT.md) before extending conversion coverage, then follow [the operator runbook](OPERATOR-RUNBOOK.md) for staging and validation.
