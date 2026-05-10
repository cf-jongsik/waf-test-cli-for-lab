# WAF Evaluation Payloads

A collection of 10,000 HTTP attack payloads for testing and benchmarking Web Application Firewalls (WAFs). Use this dataset to validate WAF detection coverage, test bypass resilience, and measure how well your security layer normalizes obfuscated input.

## Overview

The `targets.http` file contains 10,000 attack payloads sourced from the community-curated [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) repository. A sophisticated generator (`generate_targets_json.py`) remixes each payload into multiple delivery vectors with realistic headers, POST bodies, header injection, and interleaved benign baseline traffic. Output is in vegeta's JSON target format for reliable header and body support.

### Evasion Techniques Covered

| Technique                    | Description                                                     |
| :--------------------------- | :-------------------------------------------------------------- |
| Double / triple URL encoding | Nested percent-encoding to bypass simple decoders               |
| Unicode / overlong encodings | Variations like `%u2215`, `%c0%ae`, `%f0%80%80%ae`              |
| Null-byte injection          | Embedded `%00` to truncate filters                              |
| Mixed path separators        | Alternating `/` and `\` to evade path-based rules               |
| Excessive path traversal     | Deeply nested `../` sequences and long dot chains               |
| Case and format mutation     | Mixed-case tags, unexpected whitespace, encoding splits         |
| **Multi-vector delivery**    | Payloads delivered via query, path, body, headers, cookies      |
| **Payload obfuscation**      | Double encoding, case mixing, space obfuscation, null injection |
| **Realistic traffic mix**    | Benign requests interleaved with attack traffic (~25%)          |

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
- `bash`, `python3`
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

   The script generates per-host JSON target files, runs `vegeta` at 1,000 RPS for 20 seconds per slug by default, and stores binary results in `results/`.

### Tunables

Set these environment variables to customize the test:

| Variable               | Default | Description                                      |
| :--------------------- | :------ | :----------------------------------------------- |
| `RATE`                 | `1000`  | Requests per second                              |
| `DURATION`             | `20s`   | Attack duration per slug                         |
| `MAX_PAYLOADS`         | `3000`  | How many of the 10k payloads to sample (0 = all) |
| `VARIANTS_PER_PAYLOAD` | `6`     | Delivery vectors per sampled payload (max 10)    |
| `BENIGN_RATIO`         | `0.25`  | Benign traffic ratio relative to attack volume   |

Example:

```bash
RATE=500 DURATION=60s MAX_PAYLOADS=5000 VARIANTS_PER_PAYLOAD=8 BENIGN_RATIO=0.3 ./run_attack.sh
```

### Delivery Vectors

Each sampled payload is obfuscated and delivered through multiple vectors:

| Vector                    | Method | Description                                                   |
| :------------------------ | :----- | :------------------------------------------------------------ |
| Query parameter           | `GET`  | Payload in `?test=` with realistic browser/API/mobile headers |
| Path traversal            | `GET`  | Payload embedded in URL path                                  |
| Form body                 | `POST` | `application/x-www-form-urlencoded` body                      |
| JSON body                 | `POST` | `application/json` body with escaped payload                  |
| Multipart upload          | `POST` | `multipart/form-data` with payload in text field              |
| Chunked transfer          | `POST` | `Transfer-Encoding: chunked` body                             |
| User-Agent injection      | `GET`  | Payload in `User-Agent` header                                |
| Referer injection         | `GET`  | Payload in `Referer` header                                   |
| X-Forwarded-For injection | `GET`  | Payload in `X-Forwarded-For` header                           |
| Cookie injection          | `GET`  | Payload in `Cookie` header                                    |

Benign baseline traffic includes realistic browser requests to common paths (`/`, `/home`, `/api/v1/health`, `/css/main.css`, etc.) mixed randomly throughout the attack stream.

### Viewing Results

```bash
# Text report for a single run
vegeta report results/<slug>.bin

# JSON with latency percentiles
vegeta report -type=json results/<slug>.bin | jq
```

A properly tuned WAF should identify and block the majority of attack requests while allowing benign traffic to pass. The multi-vector delivery tests whether your WAF inspects headers, cookies, POST bodies, and path segments — not just query parameters.
