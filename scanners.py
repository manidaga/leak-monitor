"""
LeakMonitor scanners - all the actual data-fetching / detection logic lives here.
"""

import re
import time
import requests

# =====================================================================
# Internet Crawler - source 1: GitHub (public code)
# =====================================================================

CRED_KEYWORDS = ["password", "secret", "api_key", "credentials"]

CRED_PATTERN = re.compile(
    r'(?i)\b(password|passwd|pwd|secret|api[_-]?key|apikey|token|'
    r'access[_-]?key|auth[_-]?key|credentials?)\b'
    r'\s*[:=]\s*'
    r"[\'\"`]?"
    r'([^\s\'"`,;)\]}]{3,})'
)

PLACEHOLDER_VALUES = {
    "password", "yourpassword", "your_password", "changeme", "change_me",
    "placeholder", "example", "dummy", "redacted", "null", "none", "n/a",
    "todo", "secret", "yoursecret", "your_secret", "apikey", "yourapikey",
    "your_api_key", "token", "yourtoken", "your_token", "key", "value",
    "string", "username", "user", "credentials", "true", "false",
}


def _extract_credential_hits(text):
    """Looks for genuine key:value credential pairs in raw text, excluding
    bare keywords and obvious placeholder/template values."""
    hits = []
    if not text:
        return hits
    for m in CRED_PATTERN.finditer(text):
        key, value = m.group(1), m.group(2).strip().strip("'\"`")
        if not value or value.lower() in PLACEHOLDER_VALUES:
            continue
        if re.fullmatch(r'[<{$].*', value):
            continue
        if re.fullmatch(r'[x*#]{3,}', value, re.I):
            continue
        hits.append(f"{key}:{value}")
    return hits


def _fetch_raw_content(contents_url, token):
    try:
        headers = {
            "Authorization": f"token {token}",
            "Accept": "application/vnd.github.raw+json",
        }
        resp = requests.get(contents_url, headers=headers, timeout=15)
        if resp.status_code == 200:
            return resp.text
    except Exception:
        pass
    return None


def scan_github(domain, token, keywords=None):
    """Searches public GitHub code, then verifies each candidate file's raw
    content for a genuine key:value credential pattern (not just a bare
    keyword). Returns: (results, errors, raw_hit_count)."""
    if keywords is None:
        keywords = CRED_KEYWORDS

    search_url = "https://api.github.com/search/code"
    headers = {
        "Authorization": f"token {token}",
        "Accept": "application/vnd.github+json",
    }

    candidates = {}
    errors = []
    raw_hit_count = 0

    for kw in keywords:
        query = f'"{domain}" {kw}'
        params = {"q": query, "sort": "indexed", "order": "desc"}
        resp = requests.get(search_url, headers=headers, params=params, timeout=15)

        if resp.status_code != 200:
            errors.append(f"GitHub '{kw}': {resp.status_code} - {resp.text[:150]}")
            time.sleep(3)
            continue

        items = resp.json().get("items", [])[:5]
        raw_hit_count += len(items)
        for item in items:
            candidates[item["html_url"]] = item
        time.sleep(3)  # GitHub search API rate limit

    results = []
    for html_url, item in candidates.items():
        content = _fetch_raw_content(item["url"], token)
        cred_hits = _extract_credential_hits(content)
        if not cred_hits:
            continue
        results.append({
            "Source": "GitHub",
            "Location": item["repository"]["full_name"] + " / " + item["path"],
            "Detected": ", ".join(cred_hits[:3]),
            "Link": html_url,
        })

    return results, errors, raw_hit_count


# =====================================================================
# Internet Crawler - source 2: urlscan.io (scanned web pages, phishing, etc.)
# =====================================================================

def scan_urlscan(domain, api_key, limit=15):
    """Searches urlscan.io's index of scanned web pages for any mention of
    the domain - catches phishing pages, brand impersonation, and exposed
    pages well beyond GitHub. Requires a free urlscan.io account + API key
    (mandatory since May 2026)."""
    if not api_key:
        return [], None

    try:
        url = "https://urlscan.io/api/v1/search/"
        headers = {"api-key": api_key}
        params = {"q": f'domain:"{domain}"', "size": limit}
        resp = requests.get(url, headers=headers, params=params, timeout=20)

        if resp.status_code != 200:
            return [], f"urlscan.io error: {resp.status_code} - {resp.text[:150]}"

        items = resp.json().get("results", [])
        results = []
        for item in items:
            page = item.get("page", {})
            scan_id = item.get("_id", "")
            results.append({
                "Source": "urlscan.io",
                "Location": page.get("url", page.get("domain", "unknown")),
                "Detected": f"scanned {item.get('task', {}).get('time', 'unknown date')}",
                "Link": f"https://urlscan.io/result/{scan_id}/" if scan_id else "",
            })
        return results, None
    except Exception as e:
        return [], str(e)


# =====================================================================
# Dark Web Search - DarkSearch.io (native API results, built for this use case)
# =====================================================================

def scan_darksearch(domain, limit=10):
    """Searches DarkSearch.io's index of Tor (.onion) pages. DarkSearch
    publishes this API specifically for security teams to automate dark-web
    monitoring, so results are shown natively rather than via an embed/link.
    Note: result links are .onion addresses and only open via Tor Browser."""
    try:
        url = "https://darksearch.io/api/search"
        params = {"query": domain, "page": 1}
        resp = requests.get(url, params=params, timeout=20)

        if resp.status_code == 429:
            return [], "Rate limited by DarkSearch.io (max 30 requests/min) - try again shortly."
        if resp.status_code != 200:
            return [], f"DarkSearch.io error: {resp.status_code}"

        items = resp.json().get("data", [])[:limit]
        results = []
        for item in items:
            snippet = re.sub(r"<[^>]+>", "", item.get("description", "") or "")
            results.append({
                "Title": item.get("title") or "(untitled)",
                "Snippet": snippet[:220],
                "Link": item.get("link", ""),
            })
        return results, None
    except Exception as e:
        return [], str(e)


def get_ahmia_search_url(domain):
    """Manual cross-reference link to Ahmia (a second, independent dark-web
    index). Ahmia's terms of service prohibit automated scraping, so this is
    offered as an optional manual link only - not auto-queried."""
    return f"https://ahmia.fi/search/?q={domain}"


# =====================================================================
# Public Forums - Hacker News (free, no auth required)
# =====================================================================

def scan_hackernews(domain, limit=10):
    """Searches Hacker News (stories + comments) via the free Algolia-backed
    HN Search API."""
    try:
        url = "https://hn.algolia.com/api/v1/search"
        params = {"query": domain, "tags": "story,comment", "hitsPerPage": limit}
        resp = requests.get(url, params=params, timeout=15)
        if resp.status_code != 200:
            return [], f"Hacker News API error: {resp.status_code}"

        hits = resp.json().get("hits", [])
        results = []
        for h in hits:
            is_story = bool(h.get("title"))
            title = h.get("title") or (h.get("comment_text") or "")[:90]
            results.append({
                "Type": "Story" if is_story else "Comment",
                "Title": title,
                "Link": f"https://news.ycombinator.com/item?id={h.get('objectID')}",
            })
        return results, None
    except Exception as e:
        return [], str(e)


# =====================================================================
# Email Breach Check - XposedOrNot (free, HaveIBeenPwned-style lookup)
# =====================================================================

def _flatten(obj):
    flat = []
    if isinstance(obj, list):
        for x in obj:
            flat.extend(_flatten(x))
    elif obj is not None:
        flat.append(str(obj))
    return flat


def check_email_breach(email):
    """Checks a single email address against XposedOrNot's free breach
    database - no API key required for this endpoint. Returns
    (breach_names, error)."""
    try:
        url = f"https://api.xposedornot.com/v1/check-email/{email}"
        resp = requests.get(url, timeout=15)

        if resp.status_code == 404:
            return [], None  # not found = clean, not an error

        if resp.status_code != 200:
            return None, f"XposedOrNot API error: {resp.status_code}"

        data = resp.json()
        breaches = _flatten(data.get("breaches", data.get("Error", [])))
        # If the API returned an "Error" key meaning "not found", treat as clean
        if len(breaches) == 1 and "not found" in breaches[0].lower():
            return [], None
        return breaches, None
    except Exception as e:
        return None, str(e)
