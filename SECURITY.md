# Security policy

## Supported versions

PatchFirst is early software (0.x). Only the latest release receives security fixes.

## Reporting a vulnerability

Please report suspected vulnerabilities **privately**, not in a public issue.

Use GitHub's private reporting: on the repository page open **Security -> Report a vulnerability**.

Please include:

- the PatchFirst version (`patchfirst --version`) and your Python version and operating system;
- what you did, what you expected and what happened;
- a minimal input file that reproduces it. **Do not attach real scan data.** Remove or replace host
  names, addresses and anything else from a real network; a hand-made or heavily trimmed file is enough.

You can expect an acknowledgement within about a week. This is a side project maintained by one person, so
there is no guaranteed fix time, but reports are taken seriously and credited if you wish.

## What is in scope

PatchFirst reads scanner exports, which are untrusted files from other people's systems, and downloads two
public feeds. The interesting problems are therefore:

- parsing flaws: XML external entities, entity expansion, resource exhaustion on crafted files, crashes
  that leak a traceback instead of a clean error;
- anything in the output that could be abused when a result is opened elsewhere (for example a spreadsheet
  formula in CSV, or terminal escape sequences in a table);
- any behaviour that sends data off the machine. PatchFirst should contact only the EPSS and CISA KEV feed
  URLs, and send nothing but a `patchfirst/<version>` User-Agent.

## Out of scope

- Wrong or surprising rankings (open a normal issue instead).
- Weaknesses in the scanners, or in the EPSS and KEV data themselves.
- Problems that need an attacker who can already run code as the user or edit the local cache directory.

## What PatchFirst never does

It never scans, probes or exploits anything, and it has no telemetry. If you find that it does, that is a
vulnerability: please report it.
