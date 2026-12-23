# PatchFirst documentation

The full guide: install options, every command-line option, how the ranking works, data freshness,
limitations, security notes, data sources and attribution. The short version is in the
[README](https://github.com/debasjan/patchfirst#readme).

**Which 10 things should I patch this week?**

PatchFirst reads a vulnerability scanner export (Nessus or OpenVAS/Greenbone) and ranks the findings by
*real-world exploitation risk*, not just by severity. It answers with a short, explained list instead of
a 3,000-row spreadsheet sorted by CVSS.

- Reads `.nessus` (v2) and OpenVAS/Greenbone XML reports, detected from the file content.
- Ranks with [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (known exploited in the wild),
  [EPSS](https://www.first.org/epss/) (probability of exploitation in the next 30 days), CVSS, and which hosts
  you tell it are internet-facing.
- Every result carries a plain-English reason, so you can defend the order to your boss or your change board.
- **It never scans anything.** It only parses files you give it and downloads two public feeds. No telemetry;
  your scan data never leaves your machine.

> Status: early MVP. Interfaces may change.

## Why EPSS + KEV instead of CVSS alone?

CVSS describes how bad a vulnerability *could* be. It says nothing about whether anyone is actually
exploiting it. In a typical scan, a large share of findings are "High" or "Critical" by CVSS, and patching
all of them first is not realistic.

Two public signals answer the question CVSS does not:

- **CISA KEV** is a curated list of vulnerabilities with confirmed exploitation in the wild. It is far
  smaller than the set of all CVEs, so a hit on it is a strong, low-noise signal.
- **EPSS** is a daily-updated model that estimates the probability a CVE will be exploited in the next 30
  days. It helps rank the large middle ground that is not (yet) in KEV.

PatchFirst puts KEV hits first (internet-facing ones before the rest), then everything with a high EPSS,
and sorts inside each group by EPSS, CVSS and exposure. CVSS is still shown and used as a tie-breaker.

## Install

Requires Python 3.12 or newer.

**From PyPI** (installs the `patchfirst` command in its own environment, no activation needed):

```
pipx install patchfirst
```

If pipx warns that its bin directory is not on your PATH, run `pipx ensurepath` once and open a new
terminal window. Without pipx, use `pip install patchfirst` inside a virtual environment.

**From source** (also needs `git`), for development or to try the latest commit:

**Windows (PowerShell):**

```powershell
git clone https://github.com/debasjan/patchfirst.git
cd patchfirst
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e .
```

If PowerShell refuses to run `Activate.ps1` ("running scripts is disabled on this system"), either allow
scripts for the current window only with `Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned`,
or skip activation and call the tool directly: `.\.venv\Scripts\patchfirst.exe --help`.

**Linux / macOS:** the command is usually `python3`, not `python`:

```bash
git clone https://github.com/debasjan/patchfirst.git
cd patchfirst
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

**With pipx** (installs the `patchfirst` command in its own environment, no activation needed), from the
checkout: `pipx install .`. If pipx warns that its bin directory is not on your PATH, run
`pipx ensurepath` once and open a new terminal window so that `patchfirst` is found.

For development (tests and linting): `pip install -e ".[dev]"`.

## Usage

```
patchfirst analyze <scanfile> [--top 10] [--exposed hosts.txt] [--include-info]
                              [--min-severity low|medium|high|critical]
                              [--group-by-fix]
                              [--format table|csv|json] [--output FILE] [--offline]
patchfirst update      # refresh the EPSS + KEV cache
patchfirst info        # show cache status, feed dates and the scan history
patchfirst import <scanfile> [--exposed hosts.txt] [--incomplete] [--offline]   # not in the PyPI release yet
patchfirst scans [--mark-incomplete ID | --mark-complete ID]                      # not in the PyPI release yet
patchfirst diff [--old ID] [--new ID] [--all] [--format table|csv|json] [--output FILE]   # not in the PyPI release yet
```

```powershell
# The 10 most urgent findings, as a table
patchfirst analyze scan.nessus

# Tell it which hosts are internet-facing (host names, IPs or CIDR networks, one per line)
patchfirst analyze scan.nessus --exposed internet-facing.txt

# Hide the low-rated noise too (findings in tiers 1-3 are never hidden)
patchfirst analyze scan.nessus --min-severity medium

# Informational findings are hidden by default; bring them back
patchfirst analyze scan.nessus --include-info

# Everything, as CSV, to a file
patchfirst analyze scan.nessus --top 100000 --format csv --output ranked.csv

# Machine-readable; data goes to stdout, warnings to stderr, so piping is safe
patchfirst analyze scan.nessus --format json | jq '.results[0]'
```

`jq` is not installed by default on Windows. In PowerShell the same thing needs no extra tool:

```powershell
(patchfirst analyze scan.nessus --format json | ConvertFrom-Json).results[0]
```

**The first run needs internet.** Feeds (about 5 MB: EPSS and CISA KEV) are downloaded on first use and
cached for 24 hours; PatchFirst says so on stderr (`Downloading EPSS and KEV feeds (~5 MB)...`), which never
mixes into CSV or JSON on stdout. `--offline` uses only the cache and warns if it
is stale. If a refresh fails, PatchFirst falls back to the cached copy and says so. `patchfirst update`,
by contrast, exits with an error when the refresh fails.

The cache lives in your OS cache directory (`patchfirst info` shows where). Set the environment variable
`PATCHFIRST_CACHE_DIR` to use another folder, for example on a server or in a container.

**Terminal width.** On a terminal of 100 columns or more you get the table below. On a narrower one
(an 80-column window, say) PatchFirst switches to a list with two lines per finding: first the rank, tier,
CVE, host, CVSS, EPSS, KEV and the title (cut with `…` if it does not fit), then the *Why* text, indented
underneath. An address is never broken in the middle in either layout. `--format csv` and `--format json`
always have the full text, and `--output FILE` writes the table.

### Marking internet-facing hosts (`--exposed`)

The file has one entry per line; `#` starts a comment. An entry can be a host name or FQDN, a single IP
address, or a network in CIDR notation, IPv4 or IPv6:

```
# internet-facing.txt
203.0.113.0/24          # DMZ
198.51.100.17           # one address
2001:db8:10::/48        # IPv6 network
www.example.org         # host name / FQDN
```

A host matches by any name the scan reports for it: the report's host name plus, for Nessus, the `host-ip`
and `host-fqdn` properties and, for OpenVAS, the address and the resolved `hostname`. A host whose address
lies inside a listed network matches too. Matching ignores case and a trailing dot; IPv6 addresses match
whatever their spelling. NetBIOS names are not supported.

PatchFirst never stops over this file. A line that is not a valid address, network or host name produces a
warning with its line number and is skipped; entries that match no scanned host are reported as a warning.

### One row per fix (`--group-by-fix`)

"Which 10 things should I patch" is often fewer fixes than findings: one upgrade closes the same flaw on
many hosts. With `--group-by-fix` findings that share the scanner's remediation text (Nessus `solution`,
OpenVAS `nvt/solution`) become one row, ordered by the most urgent finding in the group. `--top` then
counts fixes, and the summary line says how many there are:

```
19 findings → 18 unique → 14 fixes → 3 in KEV → top 2 shown

 #  Tier  Fix                    Findings  Hosts  CVEs  KEV  EPSS  Worst finding
 1     2  Upgrade PHP or stop           2      2     2    2  100%  CVE-2012-1823 (+1): PHP running as CGI ...
          running it through
          CGI.
 2     2  Upgrade Tomcat or             1      1     1    1   99%  CVE-2020-1938: Tomcat AJP connector ...
          disable the AJP connector.
```

*Findings* and *Hosts* say how many findings and hosts the one fix closes.

- Matching is strict on purpose: the texts are compared after ignoring case, extra spaces and a final full
  stop, nothing more. Two plugins that word the same fix differently give two rows; different fixes are
  never merged.
- A finding with no remediation text (empty, or "n/a") is never merged with anything. It is a row of its own
  and the table shows its title after `(no remediation text)`.
- The tier of a row is the best tier in it. The *Worst finding* column is that finding.
- CSV has one row per fix (`rank, tier, fix, has_solution, host_count, hosts, finding_count, cves, ...`; `finding_count` and `host_count` are the same numbers as the table's *Findings* and *Hosts*).
  JSON has `fixes` instead of `results`; each fix lists its `findings` in full, and `summary.fix_groups` gives
  the count. Without the flag, JSON results gain a `solution` field and nothing else changes.
- The remediation text comes from the scan file, which is untrusted: it is cut at 1,000 characters, control
  characters are replaced, and spreadsheet formulas in CSV are neutralised.

### Keeping a history (`import`, `scans`)

> **Not in the PyPI release yet.** `import`, `scans`, `diff` and the history line of `info` are on the
> `main` branch and will ship in 0.3.0; `pip install patchfirst` (0.2.0) does not have them.

`patchfirst import <scanfile>` stores a scan in a local SQLite file, so that later scans can be compared
with it. Nothing is shown or ranked; `analyze` works as before and does not touch the history.

```powershell
patchfirst import scan.nessus --exposed internet-facing.txt
patchfirst scans
```

- **What is stored.** Per host and per vulnerability: what the scanner reported (title, ports, CVSS,
  severity, remediation text) and what the feeds said *on the day of the import* (EPSS, KEV, tier, reason,
  whether the host was in your `--exposed` file). The feeds cannot be asked what they said on the scan day,
  so the import date is the only honest date; the scan carries both dates. A scanner result with several
  CVEs is stored once per CVE, because the "worst" CVE can change as EPSS moves.
- **Importing twice is harmless.** A file is recognised by its SHA-256, not by its name: the same file
  again, or renamed, changes nothing. A re-exported report is a different file and a new scan.
- **Hosts** are identified by the host name or IP the scan uses, in lower case without a trailing dot. Other
  names the scan gives the host (IP address, FQDN) are stored as aliases, but hosts are never merged
  automatically: the same machine named by IP in one scan and by name in another counts as two hosts.
- **`--incomplete`** marks a scan that was cut short or covered only part of the network, so that it is never
  used to conclude that a finding was fixed. Forgot it? `patchfirst scans --mark-incomplete ID` (and
  `--mark-complete ID` undoes it). `patchfirst scans` lists the scans with their ids.
- **Warnings** on import: the feeds are older than two days; the scan is more than 14 days older than the
  feed data; the scan has clearly fewer hosts (under 70%) than the previous complete scan, which is how a
  cut-short scan usually looks. Nothing is ever refused because of a warning.
- **Where the file is.** In your OS user-data directory (`patchfirst info` shows the exact path), or in the
  folder named by the environment variable `PATCHFIRST_DATA_DIR`. It holds the host names and findings of
  your network, so it stays on your machine; `*.db` files are git-ignored. Only the scan file's base name is
  stored, never its path. The schema is versioned: a database written by a newer patchfirst is refused.

### Comparing two scans (`diff`)

`patchfirst diff` compares two imported scans (by default the latest and the one before it). It reads only
the local history: nothing is downloaded and nothing is written.

```powershell
patchfirst diff
patchfirst diff --old 3 --new 5 --all
```

Findings are matched by host and CVE (a finding without a CVE by scanner plugin and port). Each one gets a status:

- **new**: in the newer scan only, and never seen on that host before. On a host that was not in the older scan
  at all it says "new host".
- **returned**: in the newer scan only, but it was in a scan before the older one.
- **probably fixed**: in the older scan only, and the newer scan could have seen it: the host is in it, the
  scan is complete, both come from the same scanner, and the host did not report less than half its old results.
  It is "probably" because a missing finding is indirect evidence (a changed login or plugin set does the same).
- **not confirmed**: in the older scan only, but one of those conditions fails; the reason is on the line. Never
  read it as fixed.
- **still open**: in both scans, so it was not fixed. Only counted, unless it changed tier or you pass `--all`.

**Became urgent** is an alert on findings in both scans whose tier got better: typically added to CISA KEV, or
EPSS rising over the 0.10 threshold. Every tier change shows why (KEV, EPSS, CVSS, exposure). The tiers are those
stored on each import day, so a change means "between the two imports", not "between the two scan dates"; the
header shows both import and feed dates.

If only one of the scans was imported with `--exposed`, exposure means different things in the two, so changes
caused only by exposure are not shown (their number is) and a warning says so.

Tier 4 and plain "still open" findings are listed only with `--all`. `--format csv|json` and `--output FILE`
work as in `analyze`; warnings go to stderr for csv and json (and to `warnings` in the JSON).

### Hiding noise: informational findings and `--min-severity`

Scanners report a lot of informational items ("Nessus Scan Information", "OS Identification", OpenVAS `Log`
results). They are **hidden by default** so that they do not fill the top 10; the summary says how many were
hidden:

```
12 findings → 11 unique → 4 in KEV → top 8 shown
3 informational findings hidden (use --include-info)
```

- `--include-info` shows them again.
- `--min-severity low|medium|high|critical` also hides findings the scanner rates below that level.
- Findings in tiers 1-3 are never hidden by `--min-severity` or the default info filter: that is anything
  in CISA KEV, anything with EPSS >= 10% and CVSS >= 4.0, and critical findings without a CVE. Filters only
  affect tier 4. A high EPSS on something the scanner rates low is tier 4 and is hidden like any other.
- In the JSON output, `summary.hidden_info` counts the informational findings hidden by default and
  `summary.hidden_below_min_severity` counts those hidden by `--min-severity`.
- With `--min-severity`, informational findings are hidden even if `--include-info` is given.

![PatchFirst with --group-by-fix on a synthetic scan: one row per fix, KEV findings first, then the highest-EPSS findings](https://raw.githubusercontent.com/debasjan/patchfirst/main/docs/example-output.png)

*`patchfirst analyze synthetic_ms2_like.nessus --exposed exposed.txt --group-by-fix --top 5` at 100 columns. The data is synthetic; the Scan, EPSS and KEV dates depend on the day you run it.*

### Example

Output on `tests/fixtures/synthetic_ms2_like.nessus` (a synthetic scan: invented hosts from the
documentation range, real public CVE IDs), run on 2026-12-14 with that day's public KEV and EPSS
feeds, with `192.0.2.50` marked as internet-facing (`--exposed`) and `--top 8`. EPSS values change daily,
so your numbers will differ. Ranks 1 and 2 are KEV findings on an exposed host (tier 1) and rank 3 is the
same flaw on a host that is not marked exposed (tier 2). In tier 3 the FTP backdoor (CVSS 9.8, EPSS 98%)
stays above three TLS findings with a CVSS of 4.3 to 5.9, although their EPSS is higher: inside tier 3
the EPSS is first rounded down to a 10-point bucket, and within a bucket the CVSS decides:

```
19 findings → 18 unique → 3 in KEV → top 8 shown
2 informational findings hidden (use --include-info)

 #  Tier  CVE                 Title                                           Host             CVSS  EPSS  KEV  Why
 ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
 1     1  CVE-2012-1823 (+1)  PHP running as CGI passes query-string options  192.0.2.50:80     7.5  100%  yes  In CISA KEV since 2022-03-25, EPSS 100%, host
                              to the interpreter                                                                marked internet-facing. Worst of 2 CVEs
                                                                                                                (CVE-2012-1823).
 2     1  CVE-2020-1938       Tomcat AJP connector exposes files and accepts  192.0.2.50:8009   9.8   99%  yes  In CISA KEV since 2022-03-03, EPSS 99%, host
                              injected requests (Ghostcat)                                                      marked internet-facing.
 3     2  CVE-2012-1823       PHP running as CGI passes query-string options  192.0.2.60:80     7.5  100%  yes  In CISA KEV since 2022-03-25, EPSS 100%.
                              to the interpreter
 4     3  CVE-2011-2523       FTP daemon 2.3.4 ships with a backdoor (remote  192.0.2.50:21     9.8   98%  -    Not in CISA KEV, EPSS 98% (at or above the 10%
                              command execution)                                                                threshold), host marked internet-facing.
 5     3  CVE-2011-3192       Apache 2.2.x range header handling can exhaust  192.0.2.50:80     7.8   92%  -    Not in CISA KEV, EPSS 92% (at or above the 10%
                              memory (denial of service)                                                        threshold), host marked internet-facing.
 6     3  CVE-2014-3566       Web server still accepts the obsolete SSL 3.0   192.0.2.50:443    5.9  100%  -    Not in CISA KEV, EPSS 100% (at or above the 10%
                              protocol (downgrade attack)                                                       threshold), host marked internet-facing.
 7     3  CVE-2015-4000       Mail server offers export-grade cipher suites   192.0.2.50:25     5.9  100%  -    Not in CISA KEV, EPSS 100% (at or above the 10%
                                                                                                                threshold), host marked internet-facing.
 8     3  CVE-2015-0204       Web server still negotiates TLS 1.0 and TLS     192.0.2.50:443    4.3   94%  -    Not in CISA KEV, EPSS 94% (at or above the 10%
                              1.1                                                                               threshold), host marked internet-facing.

Scan: 2026-12-07 (7 days ago)
EPSS: fetched 2026-12-14 (today), scores for 2026-12-13
KEV:  fetched 2026-12-14 (today), catalog released 2026-12-11
Data: CISA KEV (2026-12-11), EPSS by FIRST.org (2026-12-13) – see https://www.first.org/epss
```

### How fresh is the data? (the Scan / EPSS / KEV lines)

A ranking is only as current as the scan and the two feeds behind it, so the table ends with three lines:

```
Scan: 2026-12-07 (5 days ago)
EPSS: fetched 2026-12-14 (today), scores for 2026-12-13
KEV:  fetched 2026-12-14 (today), catalog released 2026-12-11
```

- **Scan date.** OpenVAS/Greenbone: the end of the scan (`scan_end`, or the report timestamp if that is
  missing). Nessus: the oldest `HOST_END` of any host, so the line describes the stalest part of the scan.
  Only the calendar date is used and no time zone is applied, because scanners write local time without a
  zone. A file without a date shows `Scan: unknown`; that is never an error.
- **Warnings** appear in colour under the three lines, also with `--offline`:
  - scan older than 7 days: yellow, "consider rescanning";
  - scan older than 30 days: red, "rescan recommended";
  - EPSS or KEV data downloaded more than 2 days ago: yellow, "run `patchfirst update` to refresh it".
    The age counts from the download into the cache, not from the feed's own date: CISA publishes the
    KEV catalog on weekdays only, so a copy fetched on Monday morning still says "released Friday" and is
    not stale. The feed's own date is shown for information;
  - scan date more than a day in the future: yellow, "check the scanner's clock".
- **CSV and JSON.** With `--format csv` or `--format json` the warnings go to stderr (`Warning: ...`), so
  stdout stays clean. JSON carries the dates and the warning texts in
  `summary.freshness` (`scan_date`, `epss_date`, `kev_date`, `epss_fetched`, `kev_fetched`, `warnings`);
  the CSV columns are unchanged.

The thresholds (2, 7 and 30 days) are constants at the top of `freshness.py`.

### Reports without CVE references

KEV and EPSS are looked up by CVE id. Some scanner exports carry none: a Greenbone installation can produce
reports that hold only CERT-Bund or DFN-CERT references, for example. When a report has no CVE at all,
PatchFirst still runs but says so (under the table, and on stderr or in `summary.warnings` for CSV and JSON):

```
No CVE references found in this report. EPSS/KEV prioritization is not possible; results are ordered by scanner severity only.
```

Everything then ranks by the scanner's own severity, which is exactly what PatchFirst exists to avoid, so treat
that output as a plain list, not as a prioritisation. To check a file before you run anything:

```bash
grep -c 'type="cve"' report.xml     # OpenVAS/Greenbone: 0 means no CVE references
grep -c '<cve>' scan.nessus         # Nessus
```

`grep -c` counts matching *lines*; on a report written as one long line, use
`grep -o 'type="cve"' report.xml | wc -l` instead. In PowerShell:
`([regex]::Matches((Get-Content report.xml -Raw), 'type="cve"')).Count`. If the count is 0, export the scan
again from a scanner or setup whose reports include CVE ids; PatchFirst does not guess CVEs from titles or
descriptions.

## How findings are ranked

| Tier | Rule |
|---|---|
| 1 | In CISA KEV **and** the host is marked internet-facing |
| 2 | In CISA KEV |
| 3 | EPSS ≥ 0.10 **and** CVSS ≥ 4.0 (without a CVSS score: scanner severity at least medium), **or** no CVE but the scanner rates it critical |
| 4 | Everything else |

The thresholds (0.10, 4.0, medium) are configurable in `scoring.Thresholds`.

- **KEV is never gated.** A finding in CISA KEV is tier 1 or 2 whatever the scanner calls it. EPSS is different:
  generic CVEs (an ICMP timestamp reply, for example) can carry a high EPSS while the scanner rates them
  low, and they should not push real problems out of a top 10. A finding with EPSS ≥ 0.10 but a CVSS below
  4.0 (or, without a CVSS score, a scanner severity of low or info) is tier 4, and its *Why* column says so:
  `EPSS 29%, but the scanner rates it low (often a generic CVE).`
- Inside a tier: EPSS, then CVSS, then exposure, then scanner severity. In tier 3 the EPSS is first rounded
  down to a 10-point bucket (97.7% and 92% are both "90%+"), so within a bucket the higher CVSS comes first
  and a 99.9% finding with CVSS 5.9 no longer outranks a 97.7% backdoor with CVSS 9.8.
- A finding with several CVEs is ranked by its **worst** CVE (KEV first, then highest EPSS); all of its CVEs
  are listed.
- Findings on the same host with the same worst CVE are merged (for example the same flaw reported by two
  scanner plugins). The summary line shows how many were merged. If the merged findings sit on several
  ports, the table and CSV show the first two and a count (`80, 443 (+2)`). TCP is the default and shown
  bare; other protocols are spelled out and listed after the TCP ports (`80, 443, 53/udp`), so 53/tcp and
  53/udp never blur together. JSON has the full list as `"ports": [{"port": 53, "protocol": "udp"}, ...]`.
- Findings **without a CVE** are kept, not dropped. Some of the worst problems (unsupported OS, default
  credentials, open shares) never get a CVE, so a no-CVE finding that the scanner rates **critical** goes to
  tier 3, after the CVEs that have a real EPSS score. The rest are tier 4 and rank by scanner severity,
  after the tier-4 findings that do have a CVE, so they rarely reach a top 10; use `--top` or the CSV
  export to review them. Scanner severity is the scanner's own opinion, not exploitation data, which is why
  it never lifts a finding above KEV.
- Exposure only promotes findings that are already in KEV. An internet-facing host with a low-EPSS CVE stays
  in tier 4.

The CSV and JSON outputs contain every field (all CVEs, KEV date, ransomware flag, EPSS percentile,
scanner IDs, number of merged findings, ...). Text taken from the scan is sanitised: control characters are
stripped and CSV cells that a spreadsheet could read as a formula are prefixed with `'`.

## Known limitations

- **An empty report is not an error.** A scan file that parses but contains no findings prints
  `Note: No findings found in <file>.` and exits with code 0. In a script, check the output as well as the
  exit code. A file that is not a supported scan at all exits with code 1.
- **EPSS ordering can favour protocol weaknesses.** The ranking follows EPSS (in 10-point buckets), so a
  weakness in an old protocol (SSL 3.0, say) can be placed above a remote-code-execution flaw with a
  slightly lower EPSS.
- **Grouping by fix is only as good as the scanner's text.** `--group-by-fix` compares remediation texts,
  so a fix worded two ways shows up as two rows, and a scanner that gives no text gives no grouping.
- **Network error messages come from your operating system** and appear in its language (for example a
  refused connection on a localised Windows).
- **Large files.** Scans are read as a stream, but every finding is kept in memory while ranking. One
  measurement (Windows, Python 3.12, a single run): a 473 MB `.nessus` file with 600,000 findings took about
  20 seconds and peaked at about 380 MB of RAM, against about 95 MB for a tiny file. Treat it as an
  illustration, not a guarantee; your numbers will differ.

## Security notes

Scanner exports are untrusted input. They are parsed with `defusedxml`: DTDs and entity declarations are
rejected (no XXE or entity-expansion attacks), files are streamed, and malformed files produce a clean
error. Nothing from an input file is ever evaluated or executed.

## Data sources

| Feed | Source | Terms |
|---|---|---|
| CISA Known Exploited Vulnerabilities catalog | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | Distributed under CC0 1.0. Use of the data does not imply endorsement by CISA or DHS. |
| EPSS daily scores | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` | Published free of charge by FIRST.org; attribution requested. See <https://www.first.org/epss/data>. |

PatchFirst uses the EPSS daily bulk file rather than the per-CVE API, so a whole scan costs one download
instead of thousands of requests. `analyze` and `info` print one line crediting both sources, with the date of
each feed, and the JSON output lists them under `summary.sources` (name, date, URL). It identifies itself as `patchfirst/<version>` and sends no other information.

### Attribution

PatchFirst is an independent project. It is not affiliated with, or endorsed by, CISA, DHS or FIRST.

- **CISA Known Exploited Vulnerabilities (KEV) catalog.** Published by the U.S. Cybersecurity and
  Infrastructure Security Agency (CISA) and released under
  [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/). No attribution is required; it is given as a
  courtesy. Catalog: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>.
- **Exploit Prediction Scoring System (EPSS).** EPSS scores by FIRST.org, generated by Empirical Security
  and published free of charge. FIRST asks for attribution when EPSS data is used in a product, which is why
  PatchFirst prints "EPSS by FIRST.org" with the date of the data and a link to
  <https://www.first.org/epss>. The EPSS pages (checked 2026-12-12) give no licence text, and this
  repository claims no licence for the data beyond that request; read FIRST's current terms before you
  redistribute EPSS data.

## Development

```powershell
pip install -e ".[dev]"
pytest
ruff check .
ruff format .
```

Tests never touch the network. All test data under `tests/fixtures/` is synthetic (see its README);
real scan files must never be committed (`*.nessus` and `*.xml` are git-ignored outside `tests/fixtures/`).

## License

[MIT](https://github.com/debasjan/patchfirst/blob/main/LICENSE).
