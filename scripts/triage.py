#!/usr/bin/env python3
"""Sort Trivy and Prowler results by what to fix first.

Image CVEs are checked against CISA KEV and EPSS. No third-party packages needed.
"""
import argparse
import csv
import datetime
import json
import re
import sys
import urllib.request

KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
]
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
ORDER = ["P1", "P2", "P3", "P4"]
MEANING = {"P1": "Fix now", "P2": "Fix this week", "P3": "Fix within 30 days", "P4": "Backlog"}


def get_json(url):
    with urllib.request.urlopen(url, timeout=30) as response:
        return json.load(response)


def load_kev(path=None):
    """CVE IDs on the KEV list. Exits if it can't be loaded."""
    if path:
        with open(path) as f:
            return {v["cveID"] for v in json.load(f)["vulnerabilities"]}
    for url in KEV_URLS:
        try:
            return {v["cveID"] for v in get_json(url)["vulnerabilities"]}
        except (OSError, ValueError, KeyError) as error:
            print(f"warning: KEV download failed from {url}: {error}", file=sys.stderr)
    sys.exit("error: couldn't load the KEV list, stopping")


def load_epss(cves):
    """{cve: score}, or None if the EPSS API is down."""
    scores, cves = {}, sorted(cves)
    try:
        for start in range(0, len(cves), 80):
            data = get_json(EPSS_URL + ",".join(cves[start:start + 80]))["data"]
            scores.update({row["cve"]: float(row["epss"]) for row in data})
    except (OSError, ValueError, KeyError) as error:
        print(f"warning: EPSS unavailable: {error}", file=sys.stderr)
        return None
    return scores


def read_trivy(path):
    with open(path) as f:
        report = json.load(f)
    findings = {}
    for result in report.get("Results", []):
        for v in result.get("Vulnerabilities") or []:
            key = (v["VulnerabilityID"], v["PkgName"])
            findings[key] = {
                "source": "image",
                "id": v["VulnerabilityID"],
                "resource": v["PkgName"],
                "severity": v.get("Severity", "UNKNOWN").upper(),
                "fix": f"Upgrade to {v['FixedVersion']}" if v.get("FixedVersion") else "No fixed version yet",
            }
    return list(findings.values())


def read_prowler(path):
    csv.field_size_limit(10_000_000)
    findings, seen = [], set()
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f, delimiter=";"):
            if row["STATUS"] != "FAIL" or row.get("MUTED", "").lower() == "true":
                continue
            key = (row["CHECK_ID"], row.get("RESOURCE_UID", ""), row.get("REGION", ""))
            if key in seen:
                continue
            seen.add(key)
            findings.append({
                "source": "cloud",
                "id": row["CHECK_ID"],
                "resource": row.get("RESOURCE_NAME") or row.get("RESOURCE_UID", ""),
                "severity": row["SEVERITY"].upper(),
                "fix": row.get("REMEDIATION_RECOMMENDATION_TEXT", "")[:120],
            })
    return findings


def prioritise(finding, context, kev, epss):
    """Return (priority, reason)."""
    if finding["source"] == "image":
        exposed = context.get("image_internet_facing", False)
        score = (epss or {}).get(finding["id"], 0.0)
        if finding["id"] in kev and exposed:
            return "P1", "On the KEV list and internet-facing"
        if finding["id"] in kev:
            return "P2", "On the KEV list"
        if exposed and score >= 0.10:
            return "P2", f"Internet-facing, EPSS {score:.0%}"
        if finding["severity"] in ("CRITICAL", "HIGH"):
            return "P3", f"{finding['severity'].title()} severity, not on KEV"
        return "P4", "Low risk"

    rule = context.get("check_priorities", {}).get(finding["id"])
    if rule:
        return rule["priority"], rule["reason"]
    if finding["severity"] == "CRITICAL":
        return "P2", "Prowler rates it critical"
    if finding["severity"] == "HIGH":
        return "P3", "Prowler rates it high"
    return "P4", "Hardening item"


def find_exception(finding, exceptions):
    for item in exceptions:
        if item["id"] == finding["id"] and item.get("resource", "") in finding["resource"]:
            return item
    return None


def triage(findings, context, exceptions, kev, epss, today):
    open_items, accepted = [], []
    for finding in findings:
        priority, reason = prioritise(finding, context, kev, epss)
        item = dict(finding, priority=priority, reason=reason)
        exception = find_exception(finding, exceptions)
        if exception and datetime.date.fromisoformat(exception["expires"]) >= today:
            accepted.append(dict(item, exception=exception))
            continue
        if exception:
            item["reason"] += f" (exception EXPIRED {exception['expires']})"
        open_items.append(item)
    open_items.sort(key=lambda i: (ORDER.index(i["priority"]), i["id"], i["resource"]))
    return open_items, accepted


def redact(text):
    """Hide AWS account IDs before publishing."""
    return re.sub(r"(?<!\d)\d{12}(?!\d)", "XXXXXXXXXXXX", text)


def cell(text):
    return str(text).replace("|", "/").replace("\n", " ")


def make_report(open_items, accepted, total, epss_ok, today):
    urgent = [i for i in open_items if i["priority"] in ("P1", "P2")]
    lines = [
        "# Triage report",
        "",
        f"Generated {today}. {total} findings, {len(urgent)} to fix this week.",
        "",
        "| Priority | Meaning | Open |",
        "| --- | --- | --- |",
    ]
    for p in ORDER:
        lines.append(f"| {p} | {MEANING[p]} | {sum(i['priority'] == p for i in open_items)} |")
    if not epss_ok:
        lines += ["", "EPSS scores weren't available for this run."]
    lines += ["", "## Fix these first", ""]
    if urgent:
        lines += ["| Priority | Finding | Resource | Why | Fix |", "| --- | --- | --- | --- | --- |"]
        for i in urgent:
            lines.append("| " + " | ".join(cell(i[k]) for k in ("priority", "id", "resource", "reason", "fix")) + " |")
    else:
        lines.append("Nothing urgent left.")
    lines += ["", "## Accepted risks", ""]
    if accepted:
        lines += ["| Finding | Resource | Reason | Owner | Expires |", "| --- | --- | --- | --- | --- |"]
        for i in accepted:
            e = i["exception"]
            lines.append("| " + " | ".join(cell(x) for x in (i["id"], i["resource"], e["reason"], e["owner"], e["expires"])) + " |")
    else:
        lines.append("None.")
    return redact("\n".join(lines) + "\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trivy")
    parser.add_argument("--prowler")
    parser.add_argument("--context", default="context.json")
    parser.add_argument("--exceptions", default="exceptions.json")
    parser.add_argument("--kev-file", help="use a saved KEV file instead of downloading")
    parser.add_argument("--no-epss", action="store_true")
    parser.add_argument("--out", default="report.md")
    parser.add_argument("--fail-on", choices=ORDER, help="exit 1 if anything this urgent is open")
    args = parser.parse_args(argv)
    if not (args.trivy or args.prowler):
        parser.error("give --trivy and/or --prowler")

    findings = (read_trivy(args.trivy) if args.trivy else []) + (read_prowler(args.prowler) if args.prowler else [])
    with open(args.context) as f:
        context = json.load(f)
    with open(args.exceptions) as f:
        exceptions = json.load(f)
    cves = {f["id"] for f in findings if f["id"].startswith("CVE-")}
    kev = load_kev(args.kev_file) if cves else set()
    epss = {} if args.no_epss or not cves else load_epss(cves)
    today = datetime.date.today()

    open_items, accepted = triage(findings, context, exceptions, kev, epss, today)
    with open(args.out, "w") as f:
        f.write(make_report(open_items, accepted, len(findings), epss is not None and not args.no_epss, today))
    print(f"{len(findings)} findings, {len(open_items)} open, {len(accepted)} accepted -> {args.out}")

    if args.fail_on:
        limit = ORDER.index(args.fail_on)
        if any(ORDER.index(i["priority"]) <= limit for i in open_items):
            sys.exit(1)


if __name__ == "__main__":
    main()
