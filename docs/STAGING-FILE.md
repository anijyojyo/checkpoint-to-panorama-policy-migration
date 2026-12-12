# Rehearse a first import against an offline Panorama snapshot

The image you want to review is “the same device group, plus these new entries in this exact position.” The stagefile tool builds that image locally. It has no Panorama credentials, network client, commit or push command. A **preview contains the entire private source configuration** and belongs in your private work directory. Never upload it to a public repository or use it as a full configuration restore.

## First exercise: a new, empty demo rulebase

From the repository root, build the plan, then generate a new preview from the synthetic example. The build command creates the output directory:

```sh
python -m cp2pan build --layer examples/layer.json --objects examples/objects.json --config examples/config.json --out work/t0
python -m cp2pan.stagefile --plan work/t0/plan.json --xml examples/empty-panorama.xml --out work/t0/demo-preview.xml --empty-rulebase
python -m cp2pan verify --plan work/t0/plan.json --xml work/t0/demo-preview.xml
```

Open the plan beside the preview. Under the target device group, look for new entries under address/service families and the security pre-rule block. Check the first and last rule, routing-independent names of both zones, action, services, addresses, disabled flags and logging. The preview contains the plan’s intended rule states; it is never automatically made effective. A second run with the same output pathname refuses to replace that file. Use a new filename for a second review.

## Existing pre-rules: choose an explicit insertion point

Suppose a local device group has rules `site-admin` and `local-cleanup`, in that order. After confirming that the incoming block belongs between them, specify `--before-rule local-cleanup` **instead of** `--empty-rulebase`. For instance, on a synthetic or private full snapshot containing that anchor:

```sh
python -m cp2pan.stagefile --plan work/t0/plan.json --xml private/before.xml --out work/t0/preview-before-cleanup.xml --before-rule "local-cleanup"
```

The resulting local order is `site-admin`, the original ordered plan block, then `local-cleanup`. If the anchor is misspelled, duplicates another rule name, or belongs to an ancestor or post-rulebase, the tool stops. It does not accept “append at the bottom of a nonempty rulebase” as a default. If an explicitly approved placement needs a different policy model, handle it manually and document the decision.

## What gets written

1. A stable private copy of the input is checked for name collisions. Existing entries are never adopted, edited or deleted. A repeat import of an already staged plan is not a delta update.
2. The tool locates the exact named group in a full UTF-8 Panorama XML export. It inserts new address, address-group, service and service-group entries as needed. It inserts the ordered block into that group’s security **pre-rules**. Missing containers under the existing group may be created. It cannot create device groups, zones, network templates or shared objects.
3. The implementation splices XML at verified insertion points. Existing unrelated sections, comments, processing instructions and formatting are preserved. A self-closing container receiving children must become an open/close pair. The full modified copy must also pass the verifier before the final output is created.
4. The named output must not exist, including as a symbolic link. Its parent must already exist. On POSIX systems the output is created owner-readable and owner-writable. On Windows, choose an access-controlled private folder.

The checks do not prove effective behaviour on a firewall. A broader inherited rule may still shadow the whole approved local block. Review the effective policy per target virtual system, its parent chain, object overrides and the intended anchor. The method intentionally does not implement a live partial load, object reuse, incremental updates or a full configuration restore. Use [the adoption guide](ADOPTION.md) to place only the reviewed additions through your normal candidate configuration process, then verify a newly exported candidate and validate on the intended devices. If a live snapshot has changed since review, repeat preflight and compare against that new snapshot.
