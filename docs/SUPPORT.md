# Conversion contract and supported policy

Use this page to decide whether a source layer can be proposed as Panorama device-group policy. One source rule produces one target rule. The public converter handles a deliberately small set of network rules. It does not reproduce an entire Check Point package or translate its implicit rules, NAT, Threat Prevention, authentication, gateways or network configuration. A completed build means the input met these checks, not that a cutover has been validated.

## Files the converter reads

| Input | Required shape | Why |
| --- | --- | --- |
| Access layer | A full management API JSON response (or reviewed, assembled equivalent) with a source layer `uid` and an ordered `rulebase`. A display section has `type: access-section` and a nested `rulebase`; a real rule has `type: access-rule`. | An access section is a display container. An inline layer is an action with its own control flow; it cannot be flattened by treating it as a section. |
| Catalog | JSON array of object definitions with nonempty `uid`, `type` and `name`. Definitions may also come from the layer's `objects-dictionary`. A rule or member may refer to an entry by its UID string or by an object with a `uid` key. When a richer inline reference includes name/type or semantic fields, they must agree with the catalog. | References are resolved by UID, not by the displayed object name. Supplement terse dictionaries with complete object definitions. The converter stops on conflicting semantic definitions for one UID. |
| Config | JSON object containing the destination device group, explicit source and destination zones, and a log forwarding profile. See below. | These are deployment decisions the source export cannot make for you. The planner references existing resources; it does not create zones, profiles or device groups. |

Use the intake workflow in [EXPORT.md](EXPORT.md) for paged vendor responses. A direct build that contains any layer paging markers must contain all three: `from=1` and `to=total=<number of access rules>`. If rule numbers exist, every rule must have its sequential number, starting at one. A file without pagination metadata cannot prove that upstream collection was complete. The caller must identify the selected package, domain, layer and source revision.

Management metadata such as `domain`, `meta-info`, `tags`, `color`, `icon`, `comments`, `read-only` and `available-actions` is never translated and never treated as a match condition. Intake still compares it between pages, because a changed modification time for one UID means the snapshot changed during collection.

Each rule must explicitly identify `uid`, `type`, boolean `enabled`, `source`, `destination`, `service`, `action`, `vpn`, `content`, `time`, `track`, `install-on`, and the four boolean flags `source-negate`, `destination-negate`, `service-negate` and `content-negate`. Empty address/service lists, mixed Any and named values, and unknown references are errors. Export full access-rule details: a GUI CSV and a brief field projection are insufficient. If a management version returns different fields, retain the original file privately and extend the adapter with a synthetic regression test. Do not remove an unknown field merely to get a build.

## Destination configuration

| Key | What to supply |
| --- | --- |
| `device_group` | An existing Panorama device group. Choose its real deployment scope before preparing the plan. Moving an identical rule up the hierarchy can expose it to additional children. |
| `from_zones`, `to_zones` | Nonempty arrays of existing zone **names**. The same direction pair applies to every rule in this layer. The wildcard zone is not accepted. Where rules require different zone bindings, use a separately reviewed per-rule adapter, not a wider global zone list. |
| `log_profile` | Existing log forwarding profile to reference on **every** rule. |
| `profile_group` | Optional existing security profile group to reference on allow rules. Omit only if the intended target standard allows it. The planner cannot verify profile existence or inspection behaviour. |
| `rule_prefix`, `object_prefix` | Optional, default `MIG`. Up to 24 characters each. Give distinct managed blocks consistent prefixes; record any rename as a migration decision. |
| `policy_targets` | Optional complete list of **source target UIDs** corresponding to the full device group. Global `Policy Targets` is supported. For a list of explicit targets, only `simple-gateway` and `simple-cluster` objects are supported. An explicitly targeted rule must match the entire supplied set; a subset requires separate design. Do not list additional firewall UIDs to make validation pass. |
| `accepted_service_protocols` | Optional list of Check Point protocol handler names (the service's `protocol` field, for example `HTTP` or `ENC-HTTP`) that a reviewer has accepted. A TCP/UDP service with a handler that is not listed stops the build. Listing a handler means: "match the port only, without the source's protocol parsing". It never turns the service into an App-ID. An opt-in applies to every service with that exact handler in this build, including services newly added at T1. Use separate case configurations or a more granular adapter if approval is per service. Review every affected UID, including new ones, and record who accepted the difference and why. |

Example private config:

```json
{
  "device_group": "dg-site-a",
  "from_zones": ["zone-tenant-a"],
  "to_zones": ["zone-tenant-a"],
  "log_profile": "log-to-central",
  "profile_group": "default-protection",
  "rule_prefix": "MIG",
  "object_prefix": "MIG",
  "accepted_service_protocols": ["HTTP", "ENC-HTTP"]
}
```

Names in the config use a conservative ASCII subset: letters, digits, underscores, dots and hyphens, starting with a letter or digit. For generated names the converter combines a prefix, a sanitized human label, and a 12-hex-character digest of the source UID. Renumbering alone leaves the name unchanged; renaming the source object or changing the prefix can change the target name. The plan retains original UIDs, including `source_layer_uid` for T0/T1 baseline identity. An existing unrelated object or rule with a matching name still requires reconciliation; a name is not proof of identical content.

## Translation matrix

| Check Point input | Panorama proposal | Boundaries to review |
| --- | --- | --- |
| IPv4 host (`host.ipv4-address`) | Address, `ip-netmask`, single host /32 | Only a host with no explicit interfaces. Gateways, clusters, gateways used as addresses and IPv6/dual-stack objects need review. |
| IPv4 network (`subnet4`, `mask-length4`) | Address, canonical network/prefix | Host bits in the network address, conflicting dotted masks or nondefault broadcast treatment are rejected. |
| Address range (`ipv4-address-first`, `ipv4-address-last`) | Address, inclusive `ip-range` | Both ends must be IPv4 and ordered. |
| `dns-domain` with `is-sub-domain: false` | Address, `fqdn` | A leading display dot is removed. Exact DNS names only. Validate resolution on the target; TTL, caching and vendor matching need not be identical. |
| `group` / `service-group` | Static address group / service group | Child objects/groups are emitted before parents. Empty groups, cycles, wrong-family objects, unresolved UIDs and embedded Any are errors. Only referenced objects are generated. |
| `service-tcp` / `service-udp` | Protocol and explicit destination port/range; rule application `any` | Only a numeric port or a closed range, inclusive, 1–65535. No source-port restriction or signature matching. A protocol handler (`protocol`) is accepted only when listed in `accepted_service_protocols`. Only the documented supported values for session, aging, cluster-sync, delayed-sync and TCP-resource settings are accepted. A true `override-default-settings` identifies an override; it does not establish equivalent policy behaviour. The build requires effective signature, persistence, timeout, match-for-any, synchronization and aging settings (and accept-replies for UDP) on overridden services. Supply a full-detail object with its actual values, not a summary with assumed defaults. Multiple services are separate references. |
| Builtin `Any` | Literal `any` in the appropriate address/service field | Resolved by both object type and name; a named address called “Any” is not the builtin. The effective treatment of control/implicit traffic still needs comparison between platforms. |
| `Accept` / `Drop` | `allow` / `drop` | Drop is kept as silent drop. A Check Point Reject may send a response; it is not silently changed into Drop. |
| Rule sequence and enabled flag | Preserve source evaluation order and intended disabled state | Staging/release is a separate decision. A disabled source rule with unsupported semantics also stops the build so it cannot be enabled later with an unintended translation. A source cleanup rule is translated by the same rules; no catch-all rule is added automatically. |
| Log / None tracking | Target logs at session end with the configured forwarding profile | This is an intentional target logging standard, including for a source rule with None. It does not reproduce specific source alerting, accounting or every source log event. Record the decision if visibility or retention changes. |
| Ordinary access section | Traverse the contained rules in listed order | Sections are not separate target enforcement stages. Section comments, hit counters, administrators, tags, folder labels and management metadata are not copied. |

The converter accepts default service runtime fields found in full exports (for example, use of the default session timeout). It does not install session timeouts, HA state parameters, or platform-wide service settings. A layer that depends on vendor-specific default behaviour needs testing under its target settings. The source rule table is not a complete description of the gateway's implied or global policy.

## Cases that should stop the run

- An inline layer, unknown action, user/identity requirement, scheduled match, content inspection match, special VPN community, negated match, service resource, or installation on only part of a device group.
- An unsupported protocol or service property: ICMP, protocol signatures, a protocol handler not listed in `accepted_service_protocols`, a port expression such as `>1024`, a source-port restriction, a TCP resource, delayed cluster sync, or a service relying on a nondefault timeout. Never turn an unsupported service into `any`.
- A field the converter does not know. Exports differ between management versions; the error names the object and the field. Look up its meaning in the vendor reference, then either add it to the metadata list (if it never affects matching) or handle it with a tested rule. Do not delete the field from the export.
- Wildcard DNS, dynamic members, a group with exclusions, missing dependencies, or an object with automatic NAT enabled. NAT is a separate migration decision. This guard does not inventory manual NAT rules: review the separate source NAT rulebase even when this tool reports no error.
- Conflicting semantic definitions for one UID, unknown rule/object security fields, or a partial export. The converter raises an error with a rule position and UID when possible; it produces no partial successful plan.

**Example decision:** a source rule permits generic ICMP. Translating it to App-ID `ping` would exclude other ICMP types that might be required. First establish the intended types with the policy owner; record the difference, create a focused adapter and test positive and negative flows. If splitting a mixed-service rule, carry the source UID and state to each child, preserve adjacency and test order against overlapping rules. The supplied converter does not automatically split rules or infer App-ID from a port number.

## Extending the code without losing the source contract

1. Record the smallest synthetic input that currently fails, the expected match on each platform, and the expected verdict. Include a negative flow that must remain blocked.
2. In `cp2pan/convert.py`, add a narrowly defined handler in `OBJECT_KEYS`, `materialize`, `address_value`, `service_value` or rule validation, as appropriate. Check field presence and accepted values first. Do not whitelist a new key without checking its semantics.
3. When adding an output object kind or rule field, change the renderer **and** the independent verification logic in `cp2pan/output.py`. An input rule is not supported merely because its JSON can be parsed.
4. Test lookup by UID, enabled and disabled cases, order relative to neighbouring rules, nested references, conflicting definitions and rejection of unsafe alternatives. Add any new synthetic fixture under `tests/` or `examples/`.
5. Rebuild the bundled example and run the operational workflow in an isolated device group. Have the policy owner review changes in effective behaviour before using the new mapping on a real migration.
