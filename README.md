# Firebreak

Stop a build when it would ship a vulnerability that attackers are already exploiting.

Most scanners list every CVE they find, and a list of hundreds gets ignored. Firebreak fails the
step only for the CVEs that CISA has confirmed are exploited in the wild: the
[Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
(KEV), about 1,800 of the more than 440,000 CVEs in NVD. Everything else passes.

```yaml
      - name: Firebreak
        uses: mabel-dev/firebreak@v1.2.0
        with:
          target: dir:.
```

No token, no account, no API key.

## How it works

1. [Grype](https://github.com/anchore/grype) scans your target and lists every known
   vulnerability in it.
2. Firebreak fetches the CVEs the rules block from a public copy of NVD
   (`public.security.nvd_vulnerabilities` on [Opteryx](https://opteryx.app)), over OData with no
   sign-in.
3. Every Grype finding is checked under its own id and each related id, so a GitHub advisory
   (`GHSA-…`) is judged by the CVE it refers to.
4. If any finding is blocked, the step fails, each blocked finding becomes an error annotation,
   and the job summary lists them with the versions that fix them:

   | CVE | Package | Version | Fixed in | Rule |
   | --- | --- | --- | --- | --- |
   | CVE-2021-44228 | log4j-core | 2.14.1 | 2.15.0 | CISA KEV |
   | CVE-2021-45046 | log4j-core | 2.14.1 | 2.16.0 | CISA KEV |

   That is the summary for [`test/fixtures/vulnerable`](test/fixtures/vulnerable), a `pom.xml`
   on log4j-core 2.14.1 (Log4Shell). Grype finds 8 vulnerabilities in it; 2 are in KEV. The
   [patched fixture](test/fixtures/patched), on 2.24.3, still has 5 Grype findings, none in KEV,
   so it passes.

**It fails closed.** If the CVE data can't be fetched or comes back empty, or Grype can't scan
the target, the step fails and the job summary says why. A broken gate never waves a build
through.

## What it can scan

`target` takes Grype's source syntax:

| `target` | Scans |
| --- | --- |
| `dir:.` | a source tree: lockfiles and manifests such as `package-lock.json`, `requirements.txt`, `go.mod`, `pom.xml` |
| `docker:IMAGE:TAG` | an image in the runner's Docker daemon, such as one you just built |
| `registry:IMAGE:TAG` | an image pulled straight from a registry |
| `sbom:FILE` | a CycloneDX or SPDX SBOM |

## Examples

### Gate an image between build and push

An image that carries a blocked CVE never reaches the registry.

```yaml
name: deploy

on:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Build
        run: docker build -t "my-app:${GITHUB_SHA}" .

      - name: Firebreak
        uses: mabel-dev/firebreak@v1.2.0
        with:
          target: docker:my-app:${{ github.sha }}

      - name: Push
        run: docker push "my-app:${GITHUB_SHA}"
```

### Check a pull request's dependencies

```yaml
name: firebreak

on: pull_request

permissions:
  contents: read

jobs:
  firebreak:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: mabel-dev/firebreak@v1.2.0
        with:
          target: dir:.
```

## Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `target` | (required) | What to scan; see above. |
| `rules` | `kev` | Which rules block, separated by commas. An unknown rule name fails the step. |
| `signals-url` | Opteryx's public NVD table | The OData entity set the CVE records are read from, one row per CVE. |

### Rules

| Rule | Blocks a CVE when |
| --- | --- |
| `kev` | it is listed in CISA's Known Exploited Vulnerabilities catalog (1,815 CVEs in December 2026) |
| `kev-remote` | it is in KEV, and its CVSS v3 score says an attacker can reach it over the network with no user interaction (1,061 of those 1,815). A KEV CVE with no CVSS v3 score is blocked too. |

`kev-remote` is the narrower gate: it lets through KEV CVEs that need local access, physical
access or a user to click something. Choose it with `rules: kev-remote`:

```yaml
      - uses: mabel-dev/firebreak@v1.2.0
        with:
          target: docker:my-app:${{ github.sha }}
          rules: kev-remote
```

Rules are declared in [`rules.json`](rules.json): each is a comparison on one column of the NVD
table, or an `all` / `any` group of them. The same declaration builds the query and judges the
findings, so the two can't disagree. The table also carries CVSS scores and vectors, CISA's SSVC exploitation
status and whether NVD lists an exploit reference, which is where further rules will come from.

## Outputs

| Output | Meaning |
| --- | --- |
| `blocked-count` | The number of blocked findings; `0` when the step passes. |
| `report` | Path to a JSON array of the blocked findings, each with `cves`, `rules`, `id`, `package`, `version`, `type`, `fixed_in` and `location`. |

## Runners

Linux (x64 and Arm64) and macOS runners. Scanning a `docker:` image needs a Docker daemon on the
runner. Windows runners are not supported; the step fails and says so.

## The data

The table holds one row per CVE from NVD, including the CISA KEV fields NVD carries: `kev` blocks a
CVE when `cisa_exploit_added` is set, which flags the same CVEs as CISA's own catalog.
Opteryx publishes it as public, anonymous data, so you can query the same table yourself. For
example, every KEV CVE:

```sh
curl -G https://odata.opteryx.app/api/v4/public/security/nvd_vulnerabilities \
  --data-urlencode '$filter=cisa_exploit_added ne null' \
  --data-urlencode '$select=cve_id,cisa_exploit_added,cisa_vulnerability_name'
```

The response comes in pages of 100; follow `@odata.nextLink`, or set `$top` (up to 100,000).

## Credits

Scanning is done by [Grype](https://github.com/anchore/grype) from Anchore, Apache-2.0. Firebreak
downloads a pinned Grype release at run time and checks it against its published SHA-256; Grype
then downloads its own vulnerability database.

## License

Apache-2.0; see [LICENSE](LICENSE).
