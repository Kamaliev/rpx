#!/usr/bin/env python3
"""Discovery agent. Runs on a PC, never on the router.

Opens a page in a real browser (Playwright) or reads a HAR file, collects the host names that were
requested and reports them to the router (POST /api/v1/discovery/{id}/observations) using the agent token
returned when the discovery was created. The token can only submit domains to that one discovery.

  agent.py --api http://192.168.1.1:9090 --discovery 1 --token TOKEN --har session.har
  agent.py --api ... --discovery 1 --token TOKEN --url https://example.org   (needs `pip install playwright`)
"""
import argparse
import json
import sys
import urllib.request
from urllib.parse import urlsplit


def hosts_from_har(path):
    with open(path, encoding="utf-8") as handle:
        har = json.load(handle)
    return hosts(entry["request"]["url"] for entry in har["log"]["entries"])


def hosts(urls):
    found = set()
    for url in urls:
        host = urlsplit(url).hostname
        if host and url.split(":", 1)[0] in ("http", "https", "ws", "wss"):
            found.add(host.lower())
    return sorted(found)


def hosts_from_browser(url, wait_seconds):
    from playwright.sync_api import sync_playwright  # imported lazily: optional dependency

    seen = []
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page()
        page.on("request", lambda request: seen.append(request.url))
        page.goto(url, wait_until="networkidle")
        page.wait_for_timeout(wait_seconds * 1000)
        browser.close()
    return hosts(seen)


def submit(api, discovery, token, domains):
    request = urllib.request.Request(
        f"{api.rstrip('/')}/api/v1/discovery/{discovery}/observations",
        data=json.dumps({"domains": domains}).encode(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=15) as response:
        return json.load(response)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--api", required=True, help="router admin API base URL")
    parser.add_argument("--discovery", required=True, type=int)
    parser.add_argument("--token", required=True, help="agent token of the discovery")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--har", help="HAR file exported from browser dev tools")
    source.add_argument("--url", help="page to open with Playwright")
    parser.add_argument("--wait", type=int, default=5, help="extra seconds to observe after load")
    parser.add_argument("--dry-run", action="store_true", help="print domains, do not submit")
    args = parser.parse_args()
    domains = hosts_from_har(args.har) if args.har else hosts_from_browser(args.url, args.wait)
    if args.dry_run:
        print("\n".join(domains))
        return 0
    print(json.dumps(submit(args.api, args.discovery, args.token, domains)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
