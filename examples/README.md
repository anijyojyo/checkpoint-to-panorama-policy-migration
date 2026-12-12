# The training policy

All names, identifiers and data in this folder were invented for this example. The addresses are from ranges reserved for documentation. No live configuration or credentials are needed.

| File | What it represents |
| --- | --- |
| `objects.json` | A small Check Point object dictionary: action, logging and targeting objects plus reusable addresses, a nested client group and a group of TCP services. Its UIDs are what the rules refer to. |
| `layer.json` | The initial access layer (T0). Four ordered rules in two sections: application TLS, metrics, disabled maintenance SSH and a final catch-all drop. |
| `config.json` | Placement choices for the exercise. The device group, zone, log forwarding profile and security profile group are invented names. Real dependencies must exist in the target environment. |
| `layer-t1.json` | A later export of the same layer. The first two rules trade places, maintenance SSH is enabled and a new rule permits worker metrics. The catch-all remains last. This demonstrates a reviewable change, not a recommendation to enable SSH. |
| `empty-panorama.xml` | An offline, empty target device group with the XML shape used by the verifier. It has no interfaces, devices, logs or profiles; it is not a deployable Panorama backup. |

**Trace one rule.** Open the first section in `layer.json`. Find “Allow application TLS”. Look up its source UID in `objects.json`: `permitted-clients` contains `interactive-clients` and `job-runners`. The inner group contains both a network and an individual host. Follow the service UID to `api-ports`: its members correspond to TCP 443 and TCP 8443. This rule permits those ports from the allowed clients to the application host. Its name does not justify silently substituting an application signature.

**What to expect.** T0 should yield four policy rows (three enabled, one disabled); T1 should yield five (all enabled). Compare source rule UIDs across both builds: moving a rule changes its position, not its identity. A catch-all must stay below the permits. The verification tests assemble a simulated after-staging export in memory and then alter a rule to demonstrate a failed check. That simulation is not evidence of a real commit or deployed policy.
