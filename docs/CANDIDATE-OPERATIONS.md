# From the reviewed plan to candidate XML API operations

Use this optional workflow if your team already has an approved Panorama XML API client. The generator writes **an ordered JSON job sheet**, not a shell script or a network request. It never logs in, commits, pushes, deletes or changes templates. The local file contains proposed policy and object details and is private material.

1. Build the first-migration plan in a new directory and review its rule map. Keep the generated `plan.json` beside its unmodified `manifest.json`. The manifest digest protects against an accidental edit; it is not a signature or a substitute for approval.
2. Export a current **candidate** configuration from the Panorama you actually intend to change. A running export may not contain another operator’s pending changes. For an offline rehearsal use `examples/empty-panorama.xml`. Choose an existing local pre-rule as an anchor or explicitly confirm that the local pre-rulebase is empty.
3. Generate the job sheet. The command runs the same preflight, ordered preview and bounded verification as [the offline staging exercise](STAGING-FILE.md) before writing the job sheet.

```sh
python -m cp2pan build --layer examples/layer.json --objects examples/objects.json --config examples/config.json --out work/demo-api
python -m cp2pan.requests --plan work/demo-api/plan.json --xml examples/empty-panorama.xml --out work/demo-api/candidate-operations.json --empty-rulebase
```

For an existing local pre-rulebase replace the final option with, for example, `--before-rule "local-cleanup"`, and use a private snapshot that contains that exact rule. An unsafe identifier, ambiguous target, occupied name, missing anchor, group cycle, modified plan, or existing output pathname stops generation. This conservative implementation accepts only letters, digits, spaces, dots, hyphens and underscores in names used by this generator. It never tries to escape arbitrary XPath expressions.

## How to review and hand off

- Check the source candidate and plan SHA-256 values against the approved input files. Open the private job sheet as JSON. Each row has a sequence, purpose and a `params` object. Only the **parameters inside** `params` belong in the XML API request body. No URL, key or authorization decision is included.
- Every set request points at **one** device group and one address/service family or its security pre-rule container. The element is exactly one named entry. Members of nested groups are created before the groups; objects precede their referencing rules.
- With an anchor, the new rules are first created in source order. The final move requests are also ordered: each moves one of those new rules immediately before the **same** reviewed anchor. Moving rules A then B before cleanup produces A, B, cleanup. With an empty rulebase there are no moves.
- Have the platform owner confirm inherited rules, target devices, zones and profile references, the insertion point and the live candidate baseline. Reserve the candidate through the team’s normal lock/change process. Re-export inside that window. If the reviewed candidate has changed, regenerate and review a new job sheet instead of replaying the old one.
- If an approved client is used, its operator must submit **one request at a time**, using HTTPS and verified server identity, the scoped operator’s API key in its authentication header, and proper form encoding for each parameter. An XML `element` is a single form field, not a raw URL or executable command. Do not put credentials in the JSON. Confirm both transport success and the Panorama XML response status for every operation. Stop immediately on an ambiguous timeout, permission error or failed operation: a prefix of the sequence may have modified the candidate. Do not blindly retry the batch; inspect the candidate and reconcile the exact entries created.
- Once all candidate operations are complete, export the candidate under a new private filename, run `python -m cp2pan verify --plan work/demo-api/plan.json --xml private/after.xml`, and check the **actual named neighbors** around the new block as well. Passing verification checks object/rule equivalence and block order; it does not prove the intended adjacent anchor, effective inherited policy, live deployment or application health.
- Commit, scoped push, operational validation and rollback remain under the operator runbook. The generator does not provide an unattended transport. Lab-test the submitted parameters on your own Panorama release before using a locally approved transport in production.

Vendor references: [Configuration actions and move parameters](https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/configuration-api) and [XML API authentication and security](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-panorama-api/about-the-pan-os-xml-api/structure-of-a-pan-os-xml-api-request/api-authentication-and-security).
