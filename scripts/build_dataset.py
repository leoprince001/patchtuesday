#!/usr/bin/env python3
"""Build an open Patch Tuesday dataset (2021 -> present) from Microsoft's MSRC CVRF API.

Outputs (stdlib only, no pip install needed):
  data/patch_tuesday_cves.csv   one row per CVE per monthly release
  data/summary.json             aggregates used by the dashboard
  site/data/*                   copies of the above for GitHub Pages

Optional enrichment (fail-soft): CISA KEV catalog and FIRST EPSS scores.

Usage:
  python scripts/build_dataset.py                     # live, from the MSRC API
  python scripts/build_dataset.py --from-dir tests/sample --no-enrich   # offline test
"""
import argparse
import collections
import csv
import datetime as dt
import json
import pathlib
import re
import shutil
import statistics
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.msrc.microsoft.com/cvrf/v3.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
UA = "patch-tuesday-data/1.0 (open dataset; https://github.com/)"
MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}
SEV_RANK = {"Critical": 4, "Important": 3, "Moderate": 2, "Low": 1}
IMPACT_WORDS = [
    "Elevation of Privilege", "Remote Code Execution", "Information Disclosure",
    "Denial of Service", "Spoofing", "Security Feature Bypass", "Tampering",
    "Cross-site Scripting", "Memory Corruption", "Edge (Chromium-based) Remote Code Execution",
]
COLUMNS = [
    "release_id", "release_date", "cve", "title", "component", "family", "impact",
    "severity", "cvss", "cwe", "exploited_at_release", "publicly_disclosed",
    "exploitability_latest", "n_products", "kbs", "in_kev", "kev_date_added",
    "days_to_kev", "epss_current",
]


def get_json(url, retries=4):
    last = None
    for i in range(retries):
        try:
            req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": UA})
            with urllib.request.urlopen(req, timeout=120) as r:
                return json.load(r)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
            last = e
            time.sleep(2 * (i + 1))
    raise RuntimeError(f"failed to fetch {url}: {last}")


def val(x):
    """CVRF wraps most strings as {"Value": "..."}."""
    if isinstance(x, dict):
        return x.get("Value", "") or ""
    return x or ""


def parse_doc(doc, release_id, release_date):
    pmap = {p["ProductID"]: p.get("Value", "") for p in doc.get("ProductTree", {}).get("FullProductName", [])}
    rows = []
    for v in doc.get("Vulnerability", []) or []:
        cve = v.get("CVE")
        if not cve:
            continue
        title = val(v.get("Title"))
        impacts, sev, exploited, disclosed, ei = [], "", False, False, ""
        prods = set()
        for t in v.get("Threats", []) or []:
            d = val(t.get("Description"))
            prods.update(t.get("ProductID", []) or [])
            if t.get("Type") == 0 and d and d not in impacts:
                impacts.append(d)
            elif t.get("Type") == 3 and d:
                if SEV_RANK.get(d, 0) > SEV_RANK.get(sev, 0):
                    sev = d
            elif t.get("Type") == 1 and d:
                if "Exploited:Yes" in d:
                    exploited = True
                if "Publicly Disclosed:Yes" in d:
                    disclosed = True
                m = re.search(r"Latest Software Release:([^;]+)", d)
                if m and not ei:
                    ei = m.group(1).strip()
                elif m and "Detected" in m.group(1):
                    ei = m.group(1).strip()
        cvss = [s.get("BaseScore") for s in v.get("CVSSScoreSets", []) or [] if s.get("BaseScore") is not None]
        cwes = sorted({c.get("ID", "") for c in v.get("CWE", []) or [] if c.get("ID")})
        kbs = sorted({val(r.get("Description")) for r in v.get("Remediations", []) or []
                      if r.get("Type") == 2 and re.fullmatch(r"\d{6,8}", val(r.get("Description")) or "")})
        names = [pmap.get(p, "") for p in prods]
        names_l = [n.lower() for n in names if n]
        if title.startswith("Chromium") or (names_l and all("edge" in n for n in names_l)):
            family = "Edge (Chromium)"
        elif names_l and all(("mariner" in n or "azure linux" in n or "cbl" in n) for n in names_l):
            family = "Azure Linux"
        else:
            family = "Microsoft"
        comp = re.sub(r"\s+Vulnerability$", "", title).strip()
        for w in IMPACT_WORDS:
            comp = re.sub(r"\s+" + re.escape(w) + r"$", "", comp, flags=re.I).strip()
        rows.append({
            "release_id": release_id, "release_date": release_date, "cve": cve, "title": title,
            "component": comp or title, "family": family, "impact": "; ".join(impacts),
            "severity": sev, "cvss": max(cvss) if cvss else "", "cwe": ";".join(cwes),
            "exploited_at_release": int(exploited), "publicly_disclosed": int(disclosed),
            "exploitability_latest": ei, "n_products": len(prods), "kbs": ";".join(kbs),
            "in_kev": 0, "kev_date_added": "", "days_to_kev": "", "epss_current": "",
        })
    return rows


def list_releases(min_year, from_dir):
    if from_dir:
        items = json.loads((pathlib.Path(from_dir) / "updates.json").read_text())["value"]
    else:
        items = get_json(f"{API}/updates")["value"]
    out = []
    today = dt.date.today().isoformat()
    for it in items:
        m = re.fullmatch(r"(\d{4})-([A-Z][a-z]{2})", it.get("ID", ""))
        if not m or int(m.group(1)) < min_year:
            continue
        date = (it.get("InitialReleaseDate") or "")[:10]
        if date and date > today:
            continue
        out.append((it["ID"], date, it.get("CvrfUrl", f"{API}/cvrf/{it['ID']}")))
    out.sort(key=lambda x: (int(x[0][:4]), MONTHS[x[0][5:8]]))
    return out


def enrich_kev(rows):
    try:
        kev = get_json(KEV_URL)["vulnerabilities"]
    except Exception as e:  # fail-soft
        print(f"[warn] KEV unavailable: {e}", file=sys.stderr)
        return False
    added = {k["cveID"]: k["dateAdded"] for k in kev}
    for r in rows:
        d = added.get(r["cve"])
        if d:
            r["in_kev"], r["kev_date_added"] = 1, d
            try:
                r["days_to_kev"] = (dt.date.fromisoformat(d) - dt.date.fromisoformat(r["release_date"])).days
            except ValueError:
                pass
    return True


def enrich_epss(rows):
    cves = sorted({r["cve"] for r in rows if r["family"] == "Microsoft"})
    scores = {}
    try:
        for i in range(0, len(cves), 80):
            q = urllib.parse.urlencode({"cve": ",".join(cves[i:i + 80])}, safe=",")
            for d in get_json(f"{EPSS_URL}?{q}").get("data", []):
                scores[d["cve"]] = d["epss"]
            time.sleep(0.3)
    except Exception as e:  # fail-soft
        print(f"[warn] EPSS unavailable: {e}", file=sys.stderr)
    for r in rows:
        r["epss_current"] = scores.get(r["cve"], "")


def top(counter, n=10):
    return [[k, c] for k, c in counter.most_common(n)]


def summarize(rows):
    rs = [r for r in rows if r["family"] == "Microsoft"]
    months = []
    for rid in sorted({r["release_id"] for r in rs}, key=lambda x: (int(x[:4]), MONTHS[x[5:8]])):
        mr = [r for r in rs if r["release_id"] == rid]
        impact = collections.Counter(i.split("; ")[0] for i in (r["impact"] for r in mr) if i)
        months.append({
            "id": rid, "date": mr[0]["release_date"], "total": len(mr),
            "severity": dict(collections.Counter(r["severity"] or "Unrated" for r in mr)),
            "impact": dict(impact),
            "exploited": sum(r["exploited_at_release"] for r in mr),
            "disclosed": sum(r["publicly_disclosed"] for r in mr),
            "kev": sum(r["in_kev"] for r in mr),
        })
    years = {}
    for y in sorted({r["release_id"][:4] for r in rs}):
        yr = [r for r in rs if r["release_id"][:4] == y]
        years[y] = {
            "total": len(yr),
            "critical": sum(r["severity"] == "Critical" for r in yr),
            "exploited": sum(r["exploited_at_release"] for r in yr),
            "kev": sum(r["in_kev"] for r in yr),
            "impact": dict(collections.Counter(r["impact"].split("; ")[0] for r in yr if r["impact"])),
            "top_components": top(collections.Counter(r["component"] for r in yr)),
            "top_cwe": top(collections.Counter(c for r in yr for c in r["cwe"].split(";") if c)),
        }
    days = [r["days_to_kev"] for r in rs if r["days_to_kev"] != ""]
    buckets = collections.OrderedDict([("before patch", 0), ("0-7 days", 0), ("8-30 days", 0),
                                       ("31-90 days", 0), ("91+ days", 0)])
    for d in days:
        k = ("before patch" if d < 0 else "0-7 days" if d <= 7 else "8-30 days" if d <= 30
             else "31-90 days" if d <= 90 else "91+ days")
        buckets[k] += 1
    ei = collections.defaultdict(lambda: {"n": 0, "exploited_at_release": 0, "kev": 0})
    for r in rs:
        e = ei[r["exploitability_latest"] or "Not rated"]
        e["n"] += 1
        e["exploited_at_release"] += r["exploited_at_release"]
        e["kev"] += r["in_kev"]
    return {
        "generated": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "scope": "Microsoft CVEs only (Edge/Chromium and Azure Linux entries excluded)",
        "total_cves": len(rs), "excluded": len(rows) - len(rs),
        "months": months, "years": years,
        "kev": {"n": len(days), "median_days": statistics.median(days) if days else None,
                "buckets": buckets},
        "exploitability": [{"label": k, **v} for k, v in sorted(ei.items(), key=lambda kv: -kv[1]["n"])],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--min-year", type=int, default=2021)
    ap.add_argument("--from-dir", help="read <ID>.json files from a folder instead of the API (testing)")
    ap.add_argument("--no-enrich", action="store_true", help="skip KEV/EPSS lookups")
    ap.add_argument("--out", default="data")
    ap.add_argument("--site", default="site/data")
    a = ap.parse_args()

    rows = []
    rels = list_releases(a.min_year, a.from_dir)
    if not rels:
        sys.exit("no releases found")
    for rid, date, url in rels:
        print(f"{rid} ({date})", file=sys.stderr)
        doc = (json.loads((pathlib.Path(a.from_dir) / f"{rid}.json").read_text())
               if a.from_dir else get_json(url))
        got = parse_doc(doc, rid, date)
        print(f"  {len(got)} CVEs", file=sys.stderr)
        rows.extend(got)
    if not a.no_enrich:
        enrich_kev(rows)
        enrich_epss(rows)

    out = pathlib.Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "patch_tuesday_cves.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(rows)
    (out / "summary.json").write_text(json.dumps(summarize(rows), indent=1))
    site = pathlib.Path(a.site)
    site.mkdir(parents=True, exist_ok=True)
    for name in ("patch_tuesday_cves.csv", "summary.json"):
        shutil.copy(out / name, site / name)
    print(f"done: {len(rows)} rows", file=sys.stderr)


if __name__ == "__main__":
    main()
