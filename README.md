# Veracode scan-to-scan comparison (SAST + SCA)

Compare each Veracode application's **two most recent published policy scans** and report the change in Critical and High findings for Static Analysis (SAST) and the SCA Upload and Scan results.

The script writes one row per application. 

The primary columns are:

| Application Name | Previous Scan Date | Previous SCA Critical / High | Previous SAST Critical / High | Latest Scan Date | Latest SCA Critical / High | Latest SAST Critical / High |
|---|---|---|---|---|---|---|

These are followed by four `Change` columns (latest minus previous), an overall `Trend`, the previous and latest build IDs, and `Notes`. The CSV is the primary output; Excel and JSON outputs are optional.

## Requirements

- Python 3.9 or newer
- Veracode API credentials
- An account with the required Veracode permissions

Install dependencies:

```bash
python --version
pip install -r requirements.txt
```

## Authentication and permissions

The script uses Veracode HMAC API authentication. Configure credentials in `~/.veracode/credentials`:

```ini
[default]
veracode_api_key_id = YOUR_ID
veracode_api_key_secret = YOUR_SECRET
```

Alternatively, set these environment variables:

- `VERACODE_API_KEY_ID`
- `VERACODE_API_KEY_SECRET`

The account must be an API service account with the **Results API** role, or a user account with **Reviewer** or **Security Lead** permissions. If the account is team-restricted, only applications visible to its teams are returned.

## Usage

Run commands from the repository directory.

```bash
# Compare every application; write the default CSV file
python veracode_scan_compare.py

# Pilot one application and save source XML plus an audit JSON file
python veracode_scan_compare.py --app "Payments API" --save-xml xml_audit --json audit.json

# Export the whole portfolio to CSV and Excel
python veracode_scan_compare.py --output comparison.csv --xlsx comparison.xlsx

# Select applications by exact name or wildcard (repeat --app as needed)
python veracode_scan_compare.py --app "payments-*" --app "billing-*"

# Read application names / wildcard patterns from a text file
python veracode_scan_compare.py --app-file apps.txt

# Use the Veracode EU region
python veracode_scan_compare.py --app-file apps.txt --region eu

# Include findings with accepted mitigations
python veracode_scan_compare.py --include-mitigated

# Limit the run to a small number of matching applications
python veracode_scan_compare.py --limit 3

# Run more workers while keeping API traffic at 60% of each endpoint ceiling
python veracode_scan_compare.py --workers 8 --rate-budget 60

# Configure retries for transient network errors and HTTP 5xx responses
python veracode_scan_compare.py --max-retries 8
```

An `apps.txt` file contains one application name or wildcard pattern per line. Blank lines are ignored. Matching is case-insensitive; names without wildcard characters are exact matches.

## Command-line options

| Flag / command | Default | Description |
|---|---|---|
| `python veracode_scan_compare.py` | — | Run the comparison. With no application filter, all applications visible to the account are processed. |
| `--region {us,eu,fed}` | `us` | Select the Veracode region: US, EU, or FedRAMP. |
| `--app NAME` | All apps | Select an application by exact name or wildcard. Repeat the flag to include multiple patterns. |
| `--app-file PATH` | — | Read application names or wildcard patterns from a text file, one per line. Can be combined with `--app`. |
| `-o PATH`, `--output PATH` | `veracode_scan_comparison.csv` | CSV output path. |
| `--xlsx PATH` | — | Also write an Excel workbook. Positive changes are highlighted red; negative changes are highlighted green. |
| `--json PATH` | — | Also write raw per-build counts and status breakdowns as JSON for auditing. |
| `--include-mitigated` | Off | Include findings with accepted mitigations in SAST and mitigated vulnerabilities in SCA. |
| `--max-builds N` | `20` | Maximum number of newest policy builds to inspect per application while looking for two published Static Analysis results. |
| `--workers N` | `4` | Number of applications processed concurrently. All workers share the same rate limiter, so adding workers does not increase the configured request rate. |
| `--rate-budget PCT` | `70` | Percentage (1–100) of each endpoint-class rate ceiling to use. Lower this value to be more conservative. |
| `--max-retries N` | `5` | Additional retries for transient network errors and HTTP 5xx responses. HTTP 429 responses use adaptive throttling and are retried after the affected bucket's cooldown. |
| `--limit N` | — | Process only the first N matching applications. Useful for pilot runs and testing. |
| `--save-xml DIR` | — | Save the detailed XML reports used for the comparison into this directory. |
| `-v`, `--verbose` | Off | Enable verbose/debug logging. |
| `-h`, `--help` | — | Display the command-line help and exit. |

For the complete live option list, run:

```bash
python veracode_scan_compare.py --help
```

## Rate limiting

All application worker threads share one limiter, with independent buckets so a busy endpoint class does not unnecessarily slow unrelated API calls:

| Endpoint class | Calls in this script | Reference ceiling | Default pacing at `--rate-budget 70` |
|---|---|---:|---:|
| Report | `detailedreport.do` | 80 requests/min | 56 requests/min |
| XML | `getbuildlist.do` and other non-report Results XML calls | 250 requests/min | 175 requests/min |
| REST | `/appsec/v1/applications` | 500 requests/min | 350 requests/min |

The ceilings and endpoint classes follow the reference repository's documented Veracode rate-limit model. `--rate-budget` controls the percentage of each ceiling the script targets; it defaults to `70` to leave headroom. The pacing is shared across this script's threads, so increasing `--workers` improves overlap of slow responses without multiplying the permitted request rate.

## How it works

1. `GET /appsec/v1/applications` retrieves application names and numeric application IDs.
2. `getbuildlist.do?app_id=` retrieves the application's policy builds. Sandbox builds are not included.
3. `detailedreport.do?build_id=` retrieves detailed reports, newest build first, until two builds with a published Static Analysis result are found. Builds that are in progress, failed, or contain only DAST/MPT results are skipped. If multiple builds refer to the same Static Analysis result, that result is counted once.
4. SAST and SCA counts are calculated from each selected build's detailed report.
5. The output includes the two scan dates, finding counts, deltas, trend, build IDs, and any validation or processing notes.

## Counting rules

| Area | Rule |
|---|---|
| Critical | Severity 5 (Very High). Veracode does not define a separate "Critical" severity level. For SCA using CVSS v3, this corresponds to CVSS 9.0–10.0. |
| High | Severity 4. |
| SAST | Static flaws in the build, excluding `remediation_status="Fixed"`. Accepted mitigations are excluded unless `--include-mitigated` is enabled. |
| SCA | One finding per component + CVE in that build's SCA section. Mitigated vulnerabilities are excluded unless `--include-mitigated` is enabled. |
| Blank vs. zero | SCA cells are blank when the build has no SCA results; they are `0` when SCA ran and found no findings in that severity. |
| Scan date | `static-analysis/@published_date`, represented in UTC. |
| Change | Latest count minus previous count. A positive value means more findings; a negative value means fewer findings. |
| Trend | `Increased`, `Decreased`, `Mixed`, `No change`, `Single scan`, or `No scan`, based on the comparison available for that application. |

**Self-check:** for each build, the script compares its open and not-mitigated SAST flaw totals with the detailed report's `total_flaws` and `flaws_not_mitigated` attributes. Any mismatch is recorded in `Notes`.

## Verify before sharing

1. Run a pilot against two or three applications whose results you know.
2. In the Veracode Platform, open each application's latest policy scan and go to **Triage Flaws**. Filter for Static, Very High / High, open, and not mitigated. Compare those totals with the Latest SAST columns.
3. Open the SCA Results page for the same scan and compare it with the Latest SCA columns.
4. If a count differs, inspect `audit.json` for the per-build status breakdown. Use the saved XML reports from `--save-xml` to trace the source data.

## Known limits and operational notes

- **Policy scans only:** sandbox scans are not compared.
- **SCA source:** SCA counts come from the SCA section of the detailed report (the SCA Upload and Scan result for that build). Agent-based SCA results are not included.
- **Historical mitigation state:** for the previous scan, mitigation status may reflect the current state rather than the state at the time that scan was published.
- **Build search depth:** `--max-builds` defaults to `20`. Applications with more than 20 consecutive non-static builds (for example, frequent DAST scans) may need a higher value.
- **API usage and runtime:** each application requires at least three API calls, and detailed reports can be large. Start with `--workers 4`; the shared limiter controls request pacing independently from concurrency. A large portfolio may still take time. The limiter is process-local and does not coordinate other scripts or processes sharing the same egress IP.
- **Visibility:** results are limited to applications the configured Veracode account is permitted to view.
