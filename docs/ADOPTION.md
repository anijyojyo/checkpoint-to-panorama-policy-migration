# Staging a policy block in Panorama

Use a disposable device group and a test firewall for your first rehearsal. The XML produced by this toolkit is a **single device-group entry for review**. It is not a loadable replacement for a Panorama configuration. Never load it as a complete snapshot, replace an existing device-group entry with it, or copy its contents into a template. This page describes manual staging using the plan and the XML fragment as a field-by-field reference. Your organisation can substitute its reviewed deployment process, scoped to the same object families and security pre-rules.

## 1. Establish the target

1. Record the source management domain, policy package, layer and export time in your private change record. Confirm the ordered source layer, the assigned gateways and the traffic that the new rules must represent. A rule targeting one gateway must not become active on additional firewalls through inheritance.
2. Record the exact destination device group, its parents and children, and the managed serials and virtual systems to which a push will apply. A parent DG is appropriate only if its child sites require the same rule, objects, order and match behaviour. Use separate child plans for differences; do not indiscriminately move two similar site blocks to a parent.
3. Confirm the named source/destination zones exist on every intended firewall and virtual system. Verify the log forwarding profile reaches the required destination. For protected allow rules, verify the intended profile group and its component profiles. The renderer emits references to these existing controls. It does not create them.
4. Identify **adjacent rule names** above and below the proposed block in each device's effective policy. Record the action, source, destination, applications and services of any earlier rules that overlap. A syntactically exact rule can still be shadowed.
5. Export a fresh full Panorama running configuration and baseline the candidate separately. Store both locally in access-controlled storage outside Git. Reconcile unrelated pending changes with their owners before any commit.

## 2. Preflight the target namespace

Run the repository's `preflight` command against the baseline configuration (see [the main guide](../README.md) for syntax). Expect zero findings for a new, uniquely named block. This is an **initial insertion** check, so it will flag exact names that are already staged. Use `verify` instead of repeatedly importing a staged block.

| Finding | Why it matters | Resolution |
|---|---|---|
| Expected target DG missing or appears twice | The snapshot or destination is ambiguous. | Take a full Panorama config export and confirm the target device group; never create a DG just to satisfy a check. |
| A generated object name already exists | An address/group or service/group could be overwritten or resolved differently. | Inspect type, value, membership, inheritance, overrides and other consumers. Prefer a new prefix and rebuild. Reusing an existing object requires a reviewed ownership model; automatic adoption is not implemented. |
| A rule name already exists in another block or DG | An operator could edit the wrong rule or push it to unintended devices. | Compare local pre/post rules, Shared, the ancestor chain and child overrides; adopt unique migration names. |
| Name conflict in a peer DG | The checker deliberately scans all DGs; it does not assume the hierarchy in a snapshot is complete. | Determine whether the DG is related or merely a sibling. Use unique names for an unambiguous clean check. |
| Preflight passes but a broader rule already allows the traffic | Name uniqueness cannot detect shadowing or a too-broad outcome. | Review the actual effective policy and the chosen block anchors, then check representative flows in the lab. |

## 3. Stage only the generated entries

1. In Panorama, select the **destination device group**. Confirm the scope shown in the policy/object view before creating an entry. Open the plan and XML fragment side by side.
2. For each individual address entry, use **Objects → Addresses**. Copy the exact target name, type (`ip-netmask`, `ip-range`, or `fqdn`) and value. Create individual service entries in **Objects → Services** with the specified TCP/UDP protocol and destination port/range. Do not substitute `application-default` for an explicit service.
3. Create the address groups and service groups with the exact members in the plan. Create dependencies first: leaves, then nested groups, then referring groups. If a dependency cannot be found, stop and check spelling, ownership and DG visibility; substituting `any` changes access.
4. Create rules in **Policies → Security → Pre Rules** in that DG. Copy each generated name and the entire rule: From/To zones, Source/Destination addresses, Application, Service, Action, disabled state, Log at Session End, Log Forwarding and the security profile group when present. Confirm the standard source-user and category values in the fragment. A generated `drop` action is deliberate; do not silently substitute an allow, reset or different action. Do not add device targeting, schedules, negation, filtering by user or extra match criteria outside the reviewed plan.
5. Move the rules as an ordered block between the approved anchors. Avoid sorting by name or rule UID. Retain disabled rules at their original relative positions: they may later be restored, and removing them hides source intent. Validate inherited policy ordering at every intended site, including any existing default rules.
6. Export the staged **candidate** and run `verify`. If local operating practice stages all rules disabled initially, record that as a temporary, separately controlled state. Verification against the final plan should then report disabled-state differences; do not report a final-state pass until the agreed states have been restored. The toolkit itself does not enable or disable anything on a firewall.

## 4. Understand the verification result

Verification compares each generated object's local kind and definition, group membership, and the generated rule members, order, action, state, source-user/category, logging and profile assignments. Rules must be contiguous in their original sequence. Unknown extra rule settings, including target selectors and schedules, produce differences rather than being ignored. Some explicit default values and descriptive rule metadata do not affect this comparison.

The check is intentionally conservative. A difference may be a harmless representation choice or a material change. Inspect it before changing code or accepting an exception. For example, adding `any` to service membership, dropping the security profile group, or replacing an exact host with a subnet is material. A generated block moved intact above a different existing rule can pass the contiguous-order check: always compare the captured surrounding anchors. Objects or rules outside the generated name set are not an inventory/drift audit. Profile contents, external target object data, DNS answers, device-local overrides, final inherited rule evaluation, NAT and traffic paths require separate evidence.

## 5. Deploy and validate under your change process

Export and archive the candidate diff with the expected changed names. The reviewer should be able to pair each target rule with its source UID and see every name, state and match decision. Use the organisation's standard commit validation and obtain the required approval. Scope the push to the agreed devices and virtual systems, check job results and verify deployed state separately for each site. A local XML comparison cannot establish any of these.

Before an independently authorised network cutover, identify positive, negative and out-of-scope tests, expected matched rules, support owners and rollback triggers. After the switch, start **fresh** sessions; confirm the observed rule, application, port, action, bidirectional byte counts (where appropriate) and central log delivery. Have the application owner verify its actual transaction or job. Log application, timestamp with timezone, site, device, source/destination and rule name privately. An allow entry does not by itself prove a transaction completed. Interface, routing, template, HA and traffic-redirection changes belong to their respective infrastructure owners, outside this toolkit.

## 6. Rollback without undoing someone else's work

- **Before commit:** identify the precise newly staged rules/objects in the candidate diff. Revert only your authorised change set. Never discard another operator's pending candidate edits.
- **After deployment and before traffic redirection:** restore recorded rule states/placement only where needed. Delete only entries newly created by this change and not required by other consumers; use referring rules first, then parent groups, nested groups and finally leaves. Revalidate the scoped reversal and push it through the same approval process.
- **After live cutover:** contact the change owner. The infrastructure owner restores the previously recorded traffic path if the rollback decision is made. Separately verify the original policy is still available, confirm new sessions and application recovery at each affected site, then reverse policy-only changes when safe. Do not restore an entire Panorama snapshot over intervening approved work.
- Preserve both before/after evidence, decision time, affected workflows and the test that confirmed recovery. Do not publish real exports, secret-bearing configs, traffic logs or change records as example fixtures.
