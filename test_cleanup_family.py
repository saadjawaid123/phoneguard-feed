"""Checks the Family Guardian clean-up decisions without a network. Runs before every clean-up."""
import datetime as dt
import cleanup_family as c

now = dt.datetime(2026, 12, 6, tzinfo=dt.timezone.utc)
day = dt.timedelta(days=1)
old = now - 100 * day

assert c.ts("2026-12-06T10:00:00.123456789Z") == dt.datetime(2026, 12, 6, 10, 0, 0, 123456, tzinfo=dt.timezone.utc)
assert c.ts("2026-12-06T10:00:00Z") == dt.datetime(2026, 12, 6, 10, tzinfo=dt.timezone.utc)
assert c.ts(None) is None

links = [
    ("active", {"g": "g1", "state": "on", "made": old}),            # both phones refresh: keep
    ("one-left", {"g": "g2", "state": "on", "made": old}),          # Guardian still there: keep
    ("both-gone", {"g": "g3", "state": "on", "made": old}),         # both silent 100 days: remove
    ("deleted-users", {"g": "g4", "state": "on", "made": old}),     # sign-ins no longer exist: remove
    ("new-pair", {"g": "g5", "state": "on", "made": now - 2 * day}),  # just made: keep, whatever the sign-ins say
    ("asked-old", {"g": "g6", "state": "asked", "made": now - 2 * day}),  # never confirmed: remove
    ("asked-new", {"g": "g7", "state": "asked", "made": now - dt.timedelta(minutes=5)}),  # pairing now: keep
]
seen = {
    "active": now - day, "g1": now,
    "one-left": old, "g2": now - 3 * day,
    "both-gone": old, "g3": old,
}
codes = [("OLDCODE1", now - 2 * day), ("NEWCODE1", now - dt.timedelta(minutes=3))]
gone_links, gone_codes = c.plan(links, codes, seen, now)
assert sorted(gone_links) == ["asked-old", "both-gone", "deleted-users"], gone_links
assert gone_codes == ["OLDCODE1"], gone_codes
print("cleanup_family tests passed")
