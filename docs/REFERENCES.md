# Vendor references

These references describe the underlying platforms. The supported input subset, validation and output contract for this independent toolkit are documented in [SUPPORT.md](SUPPORT.md).

- [Check Point Management API reference](https://sc1.checkpoint.com/documents/latest/APIs/) – look up `show-access-rulebase` and `show-objects` for the version in use; check paging and object detail options.
- [Palo Alto Networks XML API request types and actions](https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions) – candidate versus active configuration, set and move operations.
- [Palo Alto Networks XML and XPath](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-panorama-api/about-the-pan-os-xml-api/structure-of-a-pan-os-xml-api-request/xml-and-xpath) – how the API identifies the intended configuration node.
- [Save candidate configurations](https://docs.paloaltonetworks.com/ngfw/help/11-1/web-interface-basics/save-candidate-configurations) – operational context for retaining independent snapshots.
- [Save and export Panorama and firewall configurations](https://docs.paloaltonetworks.com/panorama/administration/administer-panorama/manage-panorama-and-firewall-configuration-backups/save-and-export-panorama-and-firewall-configurations) – the named-snapshot save and export used to produce the target file for preflight and verify.

- [Check Point TCP service fields](https://registry.terraform.io/providers/CheckPointSW/checkpoint/latest/docs/data-sources/checkpoint_management_data_service_tcp) – the override flag and protocol handler are distinct properties. The code requires the effective fields it needs for a supported translation.
