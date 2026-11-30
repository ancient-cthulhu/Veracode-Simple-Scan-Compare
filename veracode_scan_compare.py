#!/usr/bin/env python3

from __future__ import annotations

import argparse
import csv
from email.utils import parsedate_to_datetime
import fnmatch
import gzip
import json
import logging
import sys
import threading
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

log = logging.getLogger("scan_compare")

REGIONS = {
    "us": ("https://api.veracode.com", "https://analysiscenter.veracode.com"),
    "eu": ("https://api.veracode.eu", "https://analysiscenter.veracode.eu"),
    "fed": ("https://api.veracode.us", "https://analysiscenter.veracode.us"),
}

NS = {"x": "https://www.veracode.com/schema/reports/export/1.0"}

CRITICAL, HIGH = 5, 4
RETRY_STATUS = {500, 502, 503, 504}

COLUMNS = [
    "Application Name",
    "Previous Scan Date",
    "Previous SCA Critical Findings Count",
    "Previous SCA High Findings Count",
    "Previous SAST Critical Findings Count",
    "Previous SAST High Findings Count",
    "Latest Scan Date",
    "Latest SCA Critical Findings Count",
    "Latest SCA High Findings Count",
    "Latest SAST Critical Findings Count",
    "Latest SAST High Findings Count",
    "Change SCA Critical",
    "Change SCA High",
    "Change SAST Critical",
    "Change SAST High",
    "Trend",
    "Previous Build ID",
    "Latest Build ID",
    "Notes",
]


# --------------------------------------------------------------------------- #
# Shared, per-endpoint rate limiting and HTTP client
# --------------------------------------------------------------------------- #
def _parse_retry_after(value: str | None) -> float | None:
    """Parse Retry-After as delta seconds or an HTTP date (capped at 5 minutes)."""
    if not value:
        return None
    raw = value.strip()
    try:
        return max(0.0, min(float(raw), 300.0))
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(raw)
        if dt is None:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        seconds = (dt - datetime.now(timezone.utc)).total_seconds()
        return max(0.0, min(seconds, 300.0))
    except (TypeError, ValueError, OverflowError):
        return None


class _RateBucket:
    """Pacing state for one Veracode API endpoint class."""

    def __init__(self, name: str, limit_rpm: int, budget_pct: float):
        self.name = name
        self.limit_rpm = float(limit_rpm)
        self.target_rpm = max(1.0, self.limit_rpm * budget_pct / 100.0)
        self.rpm = self.target_rpm
        self.next_slot = 0.0
        self.cooldown_until = 0.0
        self.throttles = 0
        self.requests = 0
        self.last_change = 0.0


class RateLimiter:
    """Thread-safe pacing with independent REST, XML, and report buckets.

    The ceilings mirror the endpoint classes used by bulk-scan-health-py:
    detailed/results reports (80/min), other Results XML APIs (250/min),
    and REST APIs (500/min). A single instance is shared by all workers.
    """

    LIMITS = {"report": 80, "xml": 250, "rest": 500}
    REPORT_ENDPOINTS = frozenset({"detailedreport.do"})
    RECOVERY_INTERVAL = 30.0

    def __init__(self, budget_pct: float = 70.0):
        self.budget_pct = max(1.0, min(100.0, float(budget_pct)))
        self._lock = threading.Lock()
        self.buckets = {
            name: _RateBucket(name, limit, self.budget_pct)
            for name, limit in self.LIMITS.items()
        }
        self.started = time.monotonic()

    @classmethod
    def classify(cls, endpoint: str) -> str:
        name = endpoint.rsplit("/", 1)[-1].lower()
        return "report" if name in cls.REPORT_ENDPOINTS else "xml"

    def _recover(self, bucket: _RateBucket, now: float) -> None:
        """Slowly restore a throttled bucket toward its configured budget."""
        if (bucket.rpm >= bucket.target_rpm
                or now - bucket.last_change < self.RECOVERY_INTERVAL):
            return
        bucket.rpm = min(bucket.target_rpm, bucket.rpm + max(1.0, bucket.target_rpm * 0.1))
        bucket.last_change = now
        log.debug("Rate bucket '%s' recovering to %.1f requests/min", bucket.name, bucket.rpm)

    def acquire(self, cls_name: str) -> None:
        """Wait for a request slot without holding the lock while sleeping."""
        bucket = self.buckets[cls_name]
        while True:
            with self._lock:
                now = time.monotonic()
                self._recover(bucket, now)
                ready_at = max(bucket.next_slot, bucket.cooldown_until)
                if now >= ready_at:
                    bucket.next_slot = now + 60.0 / bucket.rpm
                    bucket.requests += 1
                    return
                wait = ready_at - now
            time.sleep(wait)

    def throttled(self, cls_name: str, retry_after: float | None) -> None:
        """Pause and reduce only the bucket that received HTTP 429."""
        bucket = self.buckets[cls_name]
        with self._lock:
            now = time.monotonic()
            bucket.throttles += 1
            cooldown = retry_after if retry_after is not None else min(60.0, 5.0 * bucket.throttles)
            bucket.cooldown_until = max(bucket.cooldown_until, now + cooldown)
            bucket.rpm = max(self.LIMITS[cls_name] * 0.05, bucket.rpm * 0.5)
            bucket.last_change = now
            new_rpm = bucket.rpm
        log.warning(
            "Rate limited on '%s'%s; cooling down %.1fs and reducing pacing to %.1f/min "
            "(ceiling %d/min). Other endpoint classes are unaffected.",
            cls_name,
            f" (Retry-After {retry_after:g}s)" if retry_after is not None else "",
            cooldown,
            new_rpm,
            self.LIMITS[cls_name],
        )

    def report(self) -> list[str]:
        elapsed_min = max((time.monotonic() - self.started) / 60.0, 1e-6)
        lines = []
        with self._lock:
            snapshots = [(name, b.requests, b.throttles, b.limit_rpm)
                         for name, b in self.buckets.items() if b.requests]
        for name, requests, throttles, limit in snapshots:
            observed = requests / elapsed_min
            lines.append(
                f"{name}: {requests:,} requests, {observed:.1f}/min observed "
                f"vs {limit:.0f}/min ceiling, {throttles} throttle event(s)"
            )
        return lines


class VeracodeClient:
    def __init__(self, region: str = "us", timeout: int = 300, retries: int = 5,
                 rate_budget: float = 70.0):
        self.api_base, self.xml_base = REGIONS[region]
        self.timeout = timeout
        self.retries = max(0, retries)
        self._local = threading.local()
        self.limiter = RateLimiter(rate_budget)
        self._stats_lock = threading.Lock()
        self.request_count = 0

    def _session(self):
        s = getattr(self._local, "session", None)
        if s is None:
            import requests
            from veracode_api_signing.plugin_requests import RequestsAuthPluginVeracodeHMAC

            s = requests.Session()
            s.auth = RequestsAuthPluginVeracodeHMAC()
            s.headers["User-Agent"] = "veracode-scan-compare/1.1"
            # Retries are performed here, not by urllib3: each request must receive
            # a fresh HMAC signature (timestamp + nonce) to avoid replay rejection.
            self._local.session = s
        return s

    def _get(self, url: str, params: dict | None = None, bucket: str = "rest") -> bytes:
        import requests

        network_retries = 0
        status_retries = 0
        while True:
            self.limiter.acquire(bucket)
            try:
                r = self._session().get(url, params=params, timeout=self.timeout)
            except requests.RequestException as e:
                network_retries += 1
                if network_retries > self.retries:
                    raise
                wait = min(60.0, 2.0 ** network_retries)
                log.warning(
                    "GET %s failed (%s: %s), retry %d/%d in %.1fs",
                    url, type(e).__name__, e, network_retries, self.retries, wait,
                )
                time.sleep(wait)
                continue

            with self._stats_lock:
                self.request_count += 1

            if r.status_code == 429:
                self.limiter.throttled(bucket, _parse_retry_after(r.headers.get("Retry-After")))
                continue

            if r.status_code in RETRY_STATUS:
                status_retries += 1
                if status_retries <= self.retries:
                    wait = min(120.0, 2.0 ** status_retries)
                    retry_after = _parse_retry_after(r.headers.get("Retry-After"))
                    if retry_after is not None:
                        wait = min(300.0, max(wait, retry_after))
                    log.warning(
                        "GET %s -> HTTP %s, retry %d/%d in %.1fs",
                        url, r.status_code, status_retries, self.retries, wait,
                    )
                    time.sleep(wait)
                    continue

            if r.status_code in (401, 403):
                raise PermissionError(
                    f"{r.status_code} on {url}. Check API credentials and the "
                    "Results API role (or Reviewer / Security Lead for user accounts)."
                )

            r.raise_for_status()
            body = r.content
            # detailedreport.do may return a raw gzip body; requests usually decodes it.
            if body[:2] == b"\x1f\x8b":
                body = gzip.decompress(body)
            return body

    def get_json(self, path: str, params: dict | None = None) -> dict:
        return json.loads(self._get(self.api_base + path, params, "rest"))

    def get_xml(self, call: str, params: dict) -> bytes:
        bucket = RateLimiter.classify(call)
        return self._get(f"{self.xml_base}/api/5.0/{call}", params, bucket)

    def rate_report(self) -> list[str]:
        return self.limiter.report()


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #
@dataclass
class ScanCounts:
    build_id: int
    static_unit_id: str
    published: datetime
    version: str
    sast: dict[int, int]
    sca: dict[int, int] | None  # None = no SCA results in this build
    sast_status_breakdown: dict[str, int] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


@dataclass
class AppResult:
    name: str
    app_id: int
    latest: ScanCounts | None = None
    previous: ScanCounts | None = None
    notes: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #
def _parse_date(s: str | None) -> datetime | None:
    if not s:
        return None
    s = s.strip()
    try:  # Veracode XML format: "2019-08-13 18:08:35 UTC"
        return datetime.strptime(s.removesuffix(" UTC"), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _int(v: str | None, default: int = -1) -> int:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return default


def parse_build_list(xml_bytes: bytes) -> list[int]:
    root = ET.fromstring(xml_bytes)
    if _local(root.tag) == "error":
        raise RuntimeError(f"getbuildlist error: {(root.text or '').strip()}")
    ids = {_int(b.get("build_id")) for b in root.iter() if _local(b.tag) == "build"}
    ids.discard(-1)
    return sorted(ids, reverse=True)  # newest first


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_detailed_report(
    xml_bytes: bytes, build_id: int, include_mitigated: bool
) -> ScanCounts | None:
    """Return counts for a published static build, or None if the report has no
    published static analysis (error, in progress, DAST/MPT-only build)."""
    root = ET.fromstring(xml_bytes)
    if _local(root.tag) != "detailedreport":
        log.debug("build %s: no report (%s)", build_id, (root.text or "").strip()[:120])
        return None

    sa = root.find("x:static-analysis", NS)
    published = _parse_date(sa.get("published_date")) if sa is not None else None
    if sa is None or published is None:
        return None

    warnings: list[str] = []

    # ---- SAST -----------------------------------------------------------------
    sast = {CRITICAL: 0, HIGH: 0}
    breakdown: dict[str, int] = {}
    seen: set[str] = set()
    open_all = open_not_mitigated = 0
    for flaw in root.findall("x:severity/x:category/x:cwe/x:staticflaws/x:flaw", NS):
        issue = flaw.get("issueid") or ""
        if issue in seen:
            continue
        seen.add(issue)
        rem = (flaw.get("remediation_status") or "").strip()
        mit = (flaw.get("mitigation_status") or "").strip().lower()
        breakdown[f"{rem or 'blank'}/{mit or 'blank'}"] = (
            breakdown.get(f"{rem or 'blank'}/{mit or 'blank'}", 0) + 1
        )
        if rem.lower() == "fixed":
            continue
        open_all += 1
        if mit != "accepted":
            open_not_mitigated += 1
        if mit == "accepted" and not include_mitigated:
            continue
        sev = _int(flaw.get("severity"))
        if sev in sast:
            sast[sev] += 1

    # Self-check against the report's own totals (static + dynamic in this report).
    dyn_open = dyn_open_nm = 0
    for flaw in root.findall("x:severity/x:category/x:cwe/x:dynamicflaws/x:flaw", NS):
        if (flaw.get("remediation_status") or "").lower() == "fixed":
            continue
        dyn_open += 1
        if (flaw.get("mitigation_status") or "").lower() != "accepted":
            dyn_open_nm += 1
    tf, tnm = root.get("total_flaws"), root.get("flaws_not_mitigated")
    if tf is not None and _int(tf) != open_all + dyn_open:
        warnings.append(f"build {build_id}: counted {open_all + dyn_open} open flaws, report total_flaws={tf}")
    if tnm is not None and _int(tnm) != open_not_mitigated + dyn_open_nm:
        warnings.append(
            f"build {build_id}: counted {open_not_mitigated + dyn_open_nm} not-mitigated, "
            f"report flaws_not_mitigated={tnm}"
        )

    # ---- SCA ------------------------------------------------------------------
    sca: dict[int, int] | None = None
    sca_node = root.find("x:software_composition_analysis", NS)
    if sca_node is not None:
        if (sca_node.get("sca_service_available") or "true").lower() == "false":
            warnings.append(f"build {build_id}: SCA service unavailable at scan time")
        else:
            sca = {CRITICAL: 0, HIGH: 0}
            seen_v: set[tuple[str, str]] = set()
            for comp in sca_node.findall("x:vulnerable_components/x:component", NS):
                cid = comp.get("component_id") or comp.get("file_name") or ""
                for v in comp.findall("x:vulnerabilities/x:vulnerability", NS):
                    key = (cid, v.get("cve_id") or "")
                    if key in seen_v:
                        continue
                    seen_v.add(key)
                    if (v.get("mitigation") or "").lower() == "true" and not include_mitigated:
                        continue
                    sev = _int(v.get("severity"))
                    if sev in sca:
                        sca[sev] += 1

    return ScanCounts(
        build_id=build_id,
        static_unit_id=root.get("static_analysis_unit_id") or "",
        published=published,
        version=sa.get("version") or "",
        sast=sast,
        sca=sca,
        sast_status_breakdown=breakdown,
        warnings=warnings,
    )


# --------------------------------------------------------------------------- #
# Collection
# --------------------------------------------------------------------------- #
def list_applications(client: VeracodeClient, page_size: int = 100) -> list[tuple[str, int]]:
    apps: list[tuple[str, int]] = []
    page = 0
    while True:
        data = client.get_json("/appsec/v1/applications", {"page": page, "size": page_size})
        for a in (data.get("_embedded") or {}).get("applications", []):
            name = (a.get("profile") or {}).get("name") or ""
            if a.get("id") is not None:
                apps.append((name, int(a["id"])))
        total_pages = (data.get("page") or {}).get("total_pages", 1)
        page += 1
        if page >= total_pages:
            break
    return apps


def collect_app(
    client: VeracodeClient,
    name: str,
    app_id: int,
    include_mitigated: bool,
    max_builds: int,
    save_xml: Path | None,
) -> AppResult:
    res = AppResult(name=name, app_id=app_id)
    try:
        builds = parse_build_list(client.get_xml("getbuildlist.do", {"app_id": app_id}))
    except Exception as e:
        res.notes.append(f"build list failed: {e}")
        return res
    if not builds:
        res.notes.append("no policy builds")
        return res

    found: list[ScanCounts] = []
    seen_units: set[str] = set()
    for build_id in builds[:max_builds]:
        try:
            body = client.get_xml("detailedreport.do", {"build_id": build_id})
        except Exception as e:  # incl. 403 on a team-restricted app: note it, keep going
            res.notes.append(f"build {build_id}: report failed ({e})")
            continue
        sc = parse_detailed_report(body, build_id, include_mitigated)
        if sc is None:
            continue
        key = sc.static_unit_id or f"{sc.published.isoformat()}|{sc.version}"
        if key in seen_units:  # same static analysis surfaced via another build
            continue
        seen_units.add(key)
        if save_xml:
            save_xml.mkdir(parents=True, exist_ok=True)
            (save_xml / f"{app_id}_{build_id}.xml").write_bytes(body)
        found.append(sc)
        if len(found) == 2:
            break

    found.sort(key=lambda s: s.published, reverse=True)
    if found:
        res.latest = found[0]
    if len(found) > 1:
        res.previous = found[1]
    if not found:
        res.notes.append(f"no published static policy scan in last {min(len(builds), max_builds)} builds")
    elif len(found) == 1:
        res.notes.append("only one published static policy scan")
    for s in found:
        res.notes.extend(s.warnings)
    return res


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #
def _delta(prev: int | None, latest: int | None) -> int | None:
    if prev is None or latest is None:
        return None
    return latest - prev


def to_row(r: AppResult) -> dict:
    def vals(s: ScanCounts | None):
        if s is None:
            return ["", None, None, None, None]
        sca = s.sca or {}
        return [
            s.published.strftime("%Y-%m-%d"),
            sca.get(CRITICAL) if s.sca is not None else None,
            sca.get(HIGH) if s.sca is not None else None,
            s.sast[CRITICAL],
            s.sast[HIGH],
        ]

    p, l = vals(r.previous), vals(r.latest)
    deltas = [_delta(p[i], l[i]) for i in (1, 2, 3, 4)]
    known = [d for d in deltas if d is not None]
    if r.latest is None:
        trend = "No scan"
    elif r.previous is None:
        trend = "Single scan"
    elif any(d > 0 for d in known) and any(d < 0 for d in known):
        trend = "Mixed"
    elif any(d > 0 for d in known):
        trend = "Increased"
    elif any(d < 0 for d in known):
        trend = "Decreased"
    else:
        trend = "No change"

    values = [r.name, *p, *l, *deltas, trend,
              r.previous.build_id if r.previous else "",
              r.latest.build_id if r.latest else "",
              "; ".join(r.notes)]
    return {c: ("" if v is None else v) for c, v in zip(COLUMNS, values)}


def write_csv(rows: list[dict], path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(rows)


def write_xlsx(rows: list[dict], path: Path) -> None:
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    ws = wb.active
    ws.title = "Scan Comparison"
    ws.append(COLUMNS)
    for r in rows:
        ws.append([r[c] for c in COLUMNS])
    for c in ws[1]:
        c.font = Font(bold=True)
        c.alignment = Alignment(wrap_text=True, vertical="top")
    red = PatternFill("solid", fgColor="F8CBAD")
    green = PatternFill("solid", fgColor="C6EFCE")
    delta_cols = [COLUMNS.index(c) + 1 for c in COLUMNS if c.startswith("Change ")]
    for row in ws.iter_rows(min_row=2):
        for idx in delta_cols:
            cell = row[idx - 1]
            if isinstance(cell.value, int):
                if cell.value > 0:
                    cell.fill = red
                elif cell.value < 0:
                    cell.fill = green
    for i, col in enumerate(COLUMNS, 1):
        ws.column_dimensions[get_column_letter(i)].width = 40 if col in ("Application Name", "Notes") else 16
    ws.freeze_panes = "B2"
    ws.auto_filter.ref = ws.dimensions
    wb.save(path)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def select_apps(apps: Iterable[tuple[str, int]], patterns: list[str]) -> list[tuple[str, int]]:
    if not patterns:
        return list(apps)
    pats = [p.lower() for p in patterns]
    out = []
    for name, aid in apps:
        n = name.lower()
        if any(fnmatch.fnmatch(n, p) if any(ch in p for ch in "*?[") else n == p for p in pats):
            out.append((name, aid))
    return out


def run(args, client: VeracodeClient) -> list[AppResult]:
    apps = select_apps(list_applications(client), args.app + _read_lines(args.app_file))
    if args.limit:
        apps = apps[: args.limit]
    log.info("processing %d applications", len(apps))
    results: list[AppResult] = []
    save = Path(args.save_xml) if args.save_xml else None
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futs = {
            pool.submit(collect_app, client, n, a, args.include_mitigated, args.max_builds, save): n
            for n, a in apps
        }
        for i, fut in enumerate(as_completed(futs), 1):
            name = futs[fut]
            try:
                results.append(fut.result())
            except Exception as e:
                log.error("%s: %s", name, e)
                results.append(AppResult(name=name, app_id=-1, notes=[f"error: {e}"]))
            if i % 25 == 0:
                log.info("%d/%d done", i, len(apps))
    results.sort(key=lambda r: r.name.lower())
    return results


def _read_lines(path: str | None) -> list[str]:
    if not path:
        return []
    return [l.strip() for l in Path(path).read_text(encoding="utf-8").splitlines() if l.strip()]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Compare SAST/SCA Critical and High counts between the two latest policy scans.")
    p.add_argument("--region", choices=REGIONS, default="us")
    p.add_argument("--app", action="append", default=[], help="Application name or wildcard (repeatable). Default: all.")
    p.add_argument("--app-file", help="File with one application name or wildcard per line.")
    p.add_argument("-o", "--output", default="veracode_scan_comparison.csv")
    p.add_argument("--xlsx", help="Also write an Excel file with increases in red and decreases in green.")
    p.add_argument("--json", help="Also write raw per-build counts and status breakdown as JSON (for auditing).")
    p.add_argument("--include-mitigated", action="store_true", help="Count findings with accepted mitigations.")
    p.add_argument("--max-builds", type=int, default=20, help="Newest policy builds to inspect per app (default 20).")
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--rate-budget", type=float, default=70.0, metavar="PCT",
                   help="Use this percentage of each Veracode endpoint rate ceiling (default 70).")
    p.add_argument("--max-retries", type=int, default=5, metavar="N",
                   help="Retries for transient network and HTTP 5xx errors (default 5; 429 uses adaptive throttling).")
    p.add_argument("--limit", type=int, help="Only the first N matching apps (for testing).")
    p.add_argument("--save-xml", help="Folder to save each detailed report used, for verification.")
    p.add_argument("-v", "--verbose", action="store_true")
    return p


def main(argv: list[str] | None = None, client: VeracodeClient | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    if not 1.0 <= args.rate_budget <= 100.0:
        raise SystemExit("--rate-budget must be between 1 and 100")
    if args.max_retries < 0:
        raise SystemExit("--max-retries must be 0 or greater")
    client = client or VeracodeClient(args.region, retries=args.max_retries, rate_budget=args.rate_budget)
    try:
        results = run(args, client)
        if hasattr(client, "rate_report"):
            for line in client.rate_report():
                log.info("API rate: %s", line)
    except PermissionError as e:
        log.error("%s", e)
        return 2
    rows = [to_row(r) for r in results]
    write_csv(rows, Path(args.output))
    log.info("wrote %s (%d rows)", args.output, len(rows))
    if args.xlsx:
        write_xlsx(rows, Path(args.xlsx))
        log.info("wrote %s", args.xlsx)
    if args.json:
        def enc(o):
            if isinstance(o, datetime):
                return o.isoformat()
            raise TypeError
        Path(args.json).write_text(json.dumps([asdict(r) for r in results], default=enc, indent=2))
        log.info("wrote %s", args.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
