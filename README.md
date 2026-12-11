# Service Port Conflict Auditor

Created and owned by Shoukhin.

Detect overlapping declared TCP and UDP listener port ranges within the same modeled host and binding scope.

## Usage

Python 3.10+; standard library only. Save this synthetic input as input.json:

```json
{
  "listeners": [
    {
      "id": "app-a",
      "host": "node-a",
      "protocol": "tcp",
      "family": 4,
      "address": "*",
      "first": 8000,
      "last": 8010
    },
    {
      "id": "app-b",
      "host": "node-a",
      "protocol": "tcp",
      "family": 4,
      "address": "interface-a",
      "first": 8005,
      "last": 8005
    }
  ]
}
```

```sh
python tool.py input.json
python -m unittest -v
```

Exit 0 means the modeled gate passed, 1 means findings or insufficient evidence, and 2 means invalid input.

## AI and automation integration

| Field | Details |
| --- | --- |
| Interface | CLI |
| Runtime | Python 3.10+ |
| Input | Listener IDs, host labels, protocol, IPv4 or IPv6 family, wildcard or explicit symbolic address label and inclusive port range. |
| Output | Pairs with overlapping port ranges and binding scopes, protocol, family and intersection; overall conflict flag. |
| Limitations | Conservative symbolic model only. Addresses are caller-normalized labels, not actual IP parsing. IPv4 and IPv6 are independent; dual-stack wildcard interaction, socket reuse, namespaces and OS-specific bind semantics are outside scope. No listening sockets or port scans. |

Use synthetic or authorized inputs; review source and examples before integration. No execution permission or external search ranking is implied.

Machine-readable discovery: [project-metadata.json](project-metadata.json), [llms.txt](llms.txt).

## Search topics

#Networking #PortManagement #ServiceManagement #ConfigurationAudit #Devops #Python #UnlimitedbdLabs #Automation #OpenSource #OfflineTools

## License
MIT. See LICENSE.
