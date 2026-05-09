# WAF Evaluation Payloads

A collection of 10,000 HTTP attack payloads for testing and benchmarking Web Application Firewalls (WAFs). Use this dataset to validate WAF detection coverage, test bypass resilience, and measure how well your security layer normalizes obfuscated input.

## Overview

The `targets.http` file contains 10,000 HTTP GET requests, each embedding a different attack payload in the `test=` query parameter. Payloads are sourced from the community-curated [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) repository and cover a broad range of evasion techniques.

### Evasion Techniques Covered

| Technique                    | Description                                             |
| :--------------------------- | :------------------------------------------------------ |
| Double / triple URL encoding | Nested percent-encoding to bypass simple decoders       |
| Unicode / overlong encodings | Variations like `%u2215`, `%c0%ae`, `%f0%80%80%ae`      |
| Null-byte injection          | Embedded `%00` to truncate filters                      |
| Mixed path separators        | Alternating `/` and `\` to evade path-based rules       |
| Excessive path traversal     | Deeply nested `../` sequences and long dot chains       |
| Case and format mutation     | Mixed-case tags, unexpected whitespace, encoding splits |

These techniques test whether a WAF correctly normalizes input before applying rules and whether structural anomalies are scored appropriately.

## Attack Categories

Distribution of the 10,000 payloads by category:

| Attack Category                     | Share | Description                                                                                          |
| :---------------------------------- | :---- | :--------------------------------------------------------------------------------------------------- |
| **Directory Traversal / LFI / RFI** | ~66%  | File access attempts (`/etc/passwd`, `boot.ini`, `system32/drivers/etc/hosts`) with varied encodings |
| **Cross-Site Scripting (XSS)**      | ~5%   | Reflected vectors including `<script>`, event handlers (`onerror`, `onload`), and `javascript:` URIs |
| **SQL Injection (SQLi)**            | ~2%   | Time-based delays, tautologies (`OR 1=1`), and `UNION SELECT` patterns                               |
| **Command Injection / RCE**         | <1%   | OS command patterns using separators (`;`, `\|`) and execution functions                             |
| **Other / Unclassified**            | ~26%  | Parameter pollution, mixed vectors, and obscure probe techniques                                     |

## Requirements

- [vegeta](https://github.com/tsenart/vegeta) — HTTP load testing tool
- `bash`, `sed`, `grep`, `xargs`
- `jq` or `python3` (for report formatting)

## Execution & Testing

1. **Clone this repository**

   ```bash
   git clone <repo-url>
   cd waf
   ```

2. **Configure the target domain**
   Edit the `host` file and replace the example with your target domain:

   ```
   example.com
   ```

3. **Configure subdomains / paths**
   Edit the `slugs` file and add one subdomain or path slug per line:

   ```
   api
   admin
   app
   ```

4. **Run the attack script**

   ```bash
   ./run_attack.sh
   ```

   Or pass a custom slug file:

   ```bash
   ./run_attack.sh my_slugs
   ```

   The script generates per-host target files, runs `vegeta` at 1,000 RPS for 10 seconds per slug, and stores binary results in `results/`.

### Viewing Results

```bash
# Text report for a single run
vegeta report results/<slug>.bin

# JSON with latency percentiles
vegeta report -type=json results/<slug>.bin | jq
```

A properly tuned WAF should identify and block the majority of these requests via managed rulesets, custom signatures, or anomaly scoring.
