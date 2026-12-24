# Changelog

All notable changes to `mlab`. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased

### Added

- **Usage stats on requests to `vuln.mlab.sh`**, on by default: an `X-Mlab-Client` header with a random install id (stored in `~/.mlab/telemetry_id`, never created in CI), the operating system and what started the command (`manual`, `ci` or `hook`). No other host gets it. Turn it off with `mlab config set telemetry off` or `MLAB_TELEMETRY=0`. See [Hosts](https://github.com/mlab-sh/mlab-cli/wiki/Hosts#usage-stats).
- `telemetry` key in the config file and in profiles.

### Changed

- While the stats are on, a redirect from `vuln.mlab.sh` to another host is no longer followed.

### Security

- `serde_json` 1.0.157: fixes RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659. `serde` and `pin-project-lite` move off yanked releases.

## 1.3.0 - 2026-11-05

Domain scan v2.

### Changed

- **`scan domain` and `results domain` print the v2 report** (`GET /api/v1/scan/domain/report`, `schema: "domain-report/2"`) instead of the v1 results: score and grade, findings sorted by severity, then registration, DNS, mail, web, certificates and attack surface.
- **`--json` now outputs the raw v2 report.** Scripts that parse the v1 shape (`results.subdomains`, `results.dns`…) need `--legacy`.
- `search <domain>` reads the v2 report too. Like before, it never launches a scan.

### Added

- `--legacy` on `scan domain` and `results domain`: the v1 payload from `GET /api/v1/scan/domain/results`. The server keeps it frozen and no longer extends it.
- The latest certificates show in the v2 render, in the same table as `mlab ssl`.

### Fixed

- A scan that ends `failed` now exits `1` with an error. The status route answers `success` for failed scans too, so the report's own status is what gets checked. With `--json`, the report is still printed before the error.
- A `partial` or still-running report shows a warning instead of passing for a complete one.
