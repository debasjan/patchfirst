# PatchFirst

**Which 10 things should I patch this week?**

PatchFirst reads a Nessus (`.nessus`) or OpenVAS/Greenbone (XML) report and puts the findings in patching order. It looks at what is actually being exploited, not only at CVSS.

It never scans anything. It reads your file and downloads two public feeds. No telemetry, your scan data stays on your machine.

![PatchFirst with --group-by-fix on a synthetic scan: one row per fix, KEV findings first, then the highest-EPSS findings](https://raw.githubusercontent.com/debasjan/patchfirst/main/docs/example-output.png)

*`patchfirst analyze synthetic_ms2_like.nessus --exposed exposed.txt --group-by-fix --top 5` at 100 columns. The data is synthetic; the Scan, EPSS and KEV dates depend on the day you run it.*

## Quick start

Requires Python 3.12 or newer.

```
pipx install patchfirst
patchfirst update
patchfirst analyze scan.nessus
```

## Useful options

```
# Mark internet-facing hosts (one name, IP or CIDR per line)
patchfirst analyze scan.nessus --exposed internet-facing.txt

# One row per fix instead of one row per finding
patchfirst analyze scan.nessus --group-by-fix

# Export all ranked findings to CSV (add --include-info for informational ones too)
patchfirst analyze scan.nessus --top 100000 --format csv --output ranked.csv
```

Run `patchfirst analyze --help` for the rest.

## How it ranks

| Tier | What goes in it |
|---|---|
| 1 | In CISA KEV (known exploited) and the host is marked internet-facing |
| 2 | In CISA KEV |
| 3 | EPSS 10% or higher with CVSS 4.0 or higher (without a CVSS score: scanner severity at least medium), or critical without a CVE |
| 4 | Everything else |

Every row says why it is where it is.

## Good to know

- Early version, interfaces may change.
- Ranking needs CVE references. If your report has none, PatchFirst warns you and falls back to scanner severity.
- Grouping by fix is only as good as the scanner's remediation text.

[Full documentation](https://github.com/debasjan/patchfirst/blob/main/docs/usage.md)

## Data sources

- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), released under CC0 1.0.
- [EPSS](https://www.first.org/epss) by FIRST.org.

PatchFirst is not affiliated with or endorsed by CISA, DHS or FIRST. Feed URLs and attribution details are in the [documentation](https://github.com/debasjan/patchfirst/blob/main/docs/usage.md#data-sources).

## License

[MIT](https://github.com/debasjan/patchfirst/blob/main/LICENSE)
