# Changelog

## Unreleased

### Added
- `patchfirst import <scanfile>`: stores a scan in a local SQLite history (hosts, aliases and one observation
  per host and vulnerability, with the EPSS/KEV values of the import day). Importing the same file twice
  changes nothing (SHA-256). `--incomplete` marks a cut-short scan. Warns when the scan is much older than the
  feeds or has clearly fewer hosts than the previous complete scan.
- `patchfirst scans`: lists the imported scans; `--mark-incomplete ID` and `--mark-complete ID` change the flag.
- `patchfirst info` shows where the history is and how many scans it holds.
- `patchfirst diff`: compares two imported scans (new / returned / probably fixed / not confirmed / still open,
  plus an alert when an old finding became urgent). A finding missing from a scan that is incomplete, lacks the
  host, comes from another scanner or whose host reported far fewer results is "not confirmed", never fixed.
  Tier changes show their reason; exposure-only changes are hidden when only one scan had `--exposed`.
- The history lives in the OS user-data directory; `PATCHFIRST_DATA_DIR` overrides it.

## 0.2.0 - 2026-12-21

### Added
- `patchfirst analyze --group-by-fix`: one row per fix instead of per finding. Findings are grouped by the
  scanner's remediation text (Nessus `solution`, OpenVAS `nvt/solution`), compared after ignoring case,
  extra spaces and a final full stop. Rows are ordered by their most urgent finding and `--top` counts
  fixes. Findings without remediation text are never merged. Each row says how many findings and hosts
  the fix closes (table columns *Findings* and *Hosts*; CSV `finding_count` and `host_count`; JSON the same
  names). Works with table, CSV and JSON output. With the flag, JSON has `fixes` instead of `results`.

### Changed
- JSON output without `--group-by-fix` has a new `solution` field in every result (the scanner's
  remediation text, or `null`). Nothing else in that output changes, but a consumer that rejects unknown
  fields needs to allow it.

## 0.1.0 - 2026-12-16

First public release.

### What it does
- `patchfirst analyze <scan>` reads a Nessus v2 (`.nessus`) or OpenVAS/Greenbone XML report (format detected
  from the file content, not the extension) and ranks the findings by real-world exploitation risk.
- Ranking is tier-based and every result carries a human-readable reason:
  1. in CISA KEV and the host is marked internet-facing,
  2. in CISA KEV,
  3. EPSS >= 0.10 and CVSS >= 4.0 (or no CVE, but the scanner rates it critical),
  4. everything else.
  Inside a tier the order is EPSS, then CVSS, then exposure, then scanner severity. In tier 3 the EPSS is
  first rounded down to a 10-point bucket, so the CVSS decides inside a bucket.
- If a report contains no CVE references at all, PatchFirst says so and ranks by scanner severity only.
- Findings without a CVE are kept and ranked by scanner severity. The same CVE on the same host reported by
  several plugins is merged. A finding with several CVEs is ranked by its worst one.
- `--exposed hosts.txt` marks internet-facing hosts (names, IPs or CIDR networks).
- Output as a `rich` table, CSV or JSON (`--format`, `--output`), with `--top`, `--include-info` and
  `--min-severity`.
- `patchfirst update` refreshes the EPSS and CISA KEV cache (24 h TTL); `patchfirst info` shows the cache
  status and feed dates; `--offline` uses the cache only.
- Freshness lines under the table (Scan / EPSS / KEV) with warnings: feeds are checked by download date
  (more than 2 days old warns), a scan older than 7 days warns and older than 30 days says a rescan is
  recommended. Also in the JSON output as `summary.freshness`.

### Safety and privacy
- The tool never scans anything. It only parses files and downloads the public EPSS and KEV feeds.
- Scan files are treated as untrusted: parsed with `defusedxml` (no XXE, no entity expansion), streamed,
  malformed files fail with a clean error, nothing from a file is evaluated. CSV cells that a spreadsheet
  could read as a formula are neutralised.
- No telemetry. Nothing leaves the machine except the two public feed downloads.

### Known limitations
- Ranking by EPSS can place a protocol weakness (old SSL/TLS) above a remote-code-execution flaw with a
  slightly lower EPSS.
- An empty report is not an error (exit code 0).
- Every finding is kept in memory while ranking (illustration: 473 MB `.nessus`, 600,000 findings, about
  20 s and 380 MB RAM).

### Data sources
CISA Known Exploited Vulnerabilities catalog (CC0 1.0) and EPSS by FIRST.org. See the README for terms and
attribution.
