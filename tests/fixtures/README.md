# Test fixtures

Everything here is **synthetic**. No real scan data, ever.

- Hosts use RFC 5737 documentation addresses (`192.0.2.0/24`) and `*.lab.example` names.
- Plugin IDs / NVT OIDs are made up; they do not correspond to real scanner plugins.
- CVE IDs are real public ones (Log4Shell, EternalBlue, BlueKeep, Shellshock, ...), so lookups behave realistically.
- `epss_sample.csv` scores are invented. `kev_sample.json` is KEV-shaped test data, not a copy of the catalog.
  Both formats were checked against the real feeds when the feed code was written (milestones 5-6).

The *structure* of `sample.nessus` and `sample_openvas.xml` (element names, nesting, extra
per-item elements, `<ports>` summary, `severities` layout) was checked against publicly available
sample exports from the DefectDojo test suite. No content, hostnames, addresses or text from
those files was copied; they are kept outside this repository.

| File | Purpose |
|---|---|
| `sample.nessus` | Nessus v2: multi-CVE item, no-CVE items (medium, critical "unsupported OS"), informational item, same CVE on one host from two plugins |
| `sample_openvas.xml` | OpenVAS/Greenbone report: multi-CVE result, results with no CVE (low, critical "default credentials"), `general/tcp` port |
| `synthetic_ms2_like.nessus` | The scan behind the README example: an old, deliberately vulnerable Linux server (two hosts), backdoor-style findings, three TLS-style findings, a no-CVE critical and informational items. Hand-written; the header says "SYNTHETIC SAMPLE, NOT A REAL SCAN". Not modelled on any real report |
| `kev_sample.json` | Small KEV-shaped feed (4 entries) |
| `epss_sample.csv` | Small EPSS bulk-file-shaped CSV (comment line, header, 7 rows); tests gzip it on the fly |
