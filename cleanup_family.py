#!/usr/bin/env python3
"""Monthly clean-up of Family Guardian records left on the server (decision 0019 in the app repo).

A link (links/{protectedId}) normally goes away when either phone taps "Stop". If BOTH phones uninstall
PhoneGuard, nobody is left to delete it. This job removes:
  - pairCodes older than 1 day (a code lives 10 minutes; an unused one is never needed again);
  - links still "asked" (never confirmed) after 1 day;
  - links where BOTH phones' anonymous sign-ins have been silent for DEAD_DAYS (no token refresh), or
    where a phone's sign-in no longer exists. A phone with PhoneGuard on refreshes its sign-in every hour
    it talks to Firebase (Family checks run every 15 minutes on the Guardian, every 6 hours on the
    Protected phone), so DEAD_DAYS of silence on both sides means both apps are gone.
It reads only ids and times. It never prints an id (this repository is public): only how many records
it found and removed. Set DRY_RUN=1 to count without deleting.

Uses the existing FIREBASE_SA secret (service account JSON). No new data is collected anywhere.
"""
import datetime as dt
import json, os, sys, urllib.request

PROJECT = os.environ.get("FIREBASE_PROJECT", "phoneguard-2489a")
DEAD_DAYS = 60
CODE_DAYS = 1
ASKED_DAYS = 1
BASE = f"https://firestore.googleapis.com/v1/projects/{PROJECT}/databases/(default)/documents"


def ts(s):
    """RFC 3339 time (Firestore or Identity Toolkit) to a UTC datetime; None when missing."""
    if not s:
        return None
    s = s.replace("Z", "+00:00")
    if "." in s:  # Firestore gives up to 9 decimals, Python reads 6
        head, rest = s.split(".", 1)
        frac, tz = rest[:rest.index("+")] if "+" in rest else rest, rest[rest.index("+"):] if "+" in rest else ""
        s = head + "." + frac[:6].ljust(6, "0") + tz
    return dt.datetime.fromisoformat(s)


def plan(links, codes, seen, now):
    """Pure decision, tested without a network.
    links: [(id, {"g": guardianId, "state": str, "made": datetime})]
    codes: [(code, made datetime)]
    seen:  {uid: last token refresh datetime} for every sign-in that still exists
    Returns (link ids to delete, codes to delete)."""
    dead = dt.timedelta(days=DEAD_DAYS)
    gone_links = []
    for lid, f in links:
        made = f.get("made") or now
        if f.get("state") == "asked":
            if now - made > dt.timedelta(days=ASKED_DAYS):
                gone_links.append(lid)
            continue
        p_last, g_last = seen.get(lid), seen.get(f.get("g"))
        p_dead = p_last is None or now - p_last > dead
        g_dead = g_last is None or now - g_last > dead
        if p_dead and g_dead and now - made > dead:
            gone_links.append(lid)
    gone_codes = [c for c, made in codes if made is None or now - made > dt.timedelta(days=CODE_DAYS)]
    return gone_links, gone_codes


def token():
    from google.oauth2 import service_account
    from google.auth.transport.requests import Request
    cred = service_account.Credentials.from_service_account_info(
        json.loads(os.environ["FIREBASE_SA"]), scopes=["https://www.googleapis.com/auth/cloud-platform"])
    cred.refresh(Request())
    return cred.token


def call(tok, url, body=None, method=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method or ("POST" if data else "GET"),
                                 headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        text = r.read().decode()
        return json.loads(text) if text else {}


def listing(tok, collection):
    out, page = [], ""
    while True:
        o = call(tok, f"{BASE}/{collection}?pageSize=300" + (f"&pageToken={page}" if page else ""))
        out.extend(o.get("documents", []))
        page = o.get("nextPageToken", "")
        if not page:
            return out


def last_refresh(tok, uids):
    """{uid: last token refresh} for sign-ins that still exist (Identity Toolkit admin lookup)."""
    seen, uids = {}, list(uids)
    for i in range(0, len(uids), 100):
        o = call(tok, f"https://identitytoolkit.googleapis.com/v1/projects/{PROJECT}/accounts:lookup",
                 {"localId": uids[i:i + 100]})
        for u in o.get("users", []):
            t = ts(u.get("lastRefreshAt"))
            if t is None and u.get("lastLoginAt"):
                t = dt.datetime.fromtimestamp(int(u["lastLoginAt"]) / 1000, dt.timezone.utc)
            seen[u["localId"]] = t or dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
    return seen


def main():
    if not os.environ.get("FIREBASE_SA", "").strip():
        print("no FIREBASE_SA secret: skipped")
        return
    dry = os.environ.get("DRY_RUN", "") == "1"
    tok = token()
    now = dt.datetime.now(dt.timezone.utc)
    links = []
    for d in listing(tok, "links"):
        f = d.get("fields", {})
        links.append((d["name"].rsplit("/", 1)[1], {
            "g": f.get("g", {}).get("stringValue"),
            "state": f.get("state", {}).get("stringValue"),
            "made": ts(f.get("made", {}).get("timestampValue")),
        }))
    codes = [(d["name"].rsplit("/", 1)[1], ts(d.get("fields", {}).get("made", {}).get("timestampValue")))
             for d in listing(tok, "pairCodes")]
    uids = {lid for lid, _ in links} | {f["g"] for _, f in links if f.get("g")}
    seen = last_refresh(tok, uids) if uids else {}
    gone_links, gone_codes = plan(links, codes, seen, now)
    if not dry:
        for lid in gone_links:
            call(tok, f"{BASE}/links/{lid}", method="DELETE")
        for c in gone_codes:
            call(tok, f"{BASE}/pairCodes/{c}", method="DELETE")
    word = "would remove" if dry else "removed"
    print(f"links {len(links)}, pair codes {len(codes)}; {word}: links {len(gone_links)}, codes {len(gone_codes)}")


if __name__ == "__main__":
    try:
        main()
    except urllib.error.HTTPError as e:  # never print the body: it can hold ids
        sys.exit(f"Firebase call failed: HTTP {e.code}")
