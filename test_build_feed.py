"""Checks the parts of build_feed.py the phones depend on. Runs before every build."""
import json, random, struct
import build_feed as b

# fnv must match Intel.fnv in the app (value checked against the Kotlin engine).
assert b.fnv("") == -3750763034362895579
r = lambda n: {random.randint(-2**63, 2**63 - 1) for _ in range(n)}
old = sorted(r(2000))
new = sorted(set(old[300:]) | r(500))
d = b.make_delta(123, old, new)
assert struct.unpack(">q", d[:8])[0] == 123
assert b.apply_delta(old, d) == new
assert b.unpack(b.pack(new)) == new
b.check_apps(open("apps.json", "rb").read())
try:
    b.check_apps(json.dumps({"v": 1, "apps": [{"pkg": "x", "names": ["X"], "certs": ["nothex"]}]}).encode())
    raise SystemExit("bad cert was accepted")
except AssertionError:
    pass
# spy.txt: stalkerware only, package ids and SHA-1 only, in the format SpyList.load reads.
ioc = """- name: Bad Spy
  type: stalkerware
  packages:
  - com.bad.spy
  - not a package
  certificates:
  - 002DD372C94E80600C7C60192CBD701A3C3B87EE
  websites:
  - bad.example
- name: Some Tool
  type: watchware
  packages:
  - com.some.tool
"""
n, data = b.parse_spy(ioc)
lines = [l for l in data.decode().splitlines() if not l.startswith("//")]
assert n == 2 and lines == ["c 002dd372c94e80600c7c60192cbd701a3c3b87ee Bad_Spy", "p com.bad.spy Bad_Spy"], lines
assert b.REFRESH_SECONDS < 30 * 24 * 3600  # phones refuse notes older than 30 days
# Phishing.Database is split into parts named by a manifest (since 21 Dec 2026). The manifest can repeat a name.
web = {"https://x.example/d/m.txt": "a1.txt\na1.txt\na2.txt\n", "https://x.example/d/a1.txt": "one.example",
       "https://x.example/d/a2.txt": "two.example\n"}
real_fetch, b.fetch = b.fetch, lambda url, key=None: web[url]
assert list(b.lines_of(b.fetch_parts("https://x.example/d/m.txt"))) == ["one.example", "two.example"]
del web["https://x.example/d/a2.txt"]  # a missing part must fail, never publish half a list
for bad in (None, "", "../a1.txt\n", "https://evil.example/a1.txt\n"):
    if bad is not None:
        web["https://x.example/d/m.txt"] = bad
    try:
        b.fetch_parts("https://x.example/d/m.txt")
    except (KeyError, ValueError):
        continue
    raise SystemExit("bad manifest was accepted: %r" % bad)
b.fetch = real_fetch

# ---- Quality gate ----
def refused(f, *a):
    try:
        f(*a)
    except b.BadList as e:
        return str(e)
    raise SystemExit("a bad list was accepted: %s" % (a[:1],))


gate = b.Gate.load({"digitas.com"})  # the real safety files
b.MIN_SOURCE = {"t": 1000}
scams = ["scam-%d.example-bad.xyz" % i for i in range(2000)]
# qrco.de (a QR link service in the genuine test messages) was on Destroylist: it must never be signed.
# So must a checked website, famous and popular ones, and a shared storage address.
named = ["qrco.de", "digitas.com", "google.com", "microsoft.design", "s3.us-east-1.amazonaws.com"]
keep = b.read_source("t", "\n".join(scams + named), gate)
assert keep == set(scams), sorted(keep - set(scams))
assert b.fnv("qrco.de") in gate.genuine and gate.why_not("qrco.de") == "genuine"
assert gate.why_not("digitas.com") == "allow" and gate.why_not("s3.us-east-1.amazonaws.com") == "shared"
assert gate.why_not("microsoft.design") == "popular" and gate.why_not("scam-1.example-bad.xyz") is None
# One scam page on a shared service still counts, the service itself does not.
assert gate.why_not("fake-bank-login-test.pages.dev") is None and gate.why_not("pages.dev")
# Empty, too short, or not a list of websites.
assert "only 0" in refused(b.read_source, "t", "", gate)
assert "only 0" in refused(b.read_source, "t", "# only a note\n", gate)
assert "only 10 " in refused(b.read_source, "t", "\n".join(scams[:10]), gate)
assert "not a list" in refused(b.read_source, "t", "\n".join(scams) + "\n<p>error</p>" * 500, gate)
# A source that lost more than 30 percent, or jumped more than 50 percent.
assert "shrank" in refused(b.read_source, "t", "\n".join(scams), gate, 2900)
assert len(b.read_source("t", "\n".join(scams), gate, 2800)) == 2000
assert "grew" in refused(b.read_source, "t", "\n".join(scams), gate, 1300)
# A list full of genuine or popular websites is a bad list, not one to clean up.
top = [l.strip() for l in open("never-block.txt")][:300]
assert "popular" in refused(b.read_source, "t", "\n".join(scams + [h for h in top if gate.why_not(h) == "popular"]), gate)
b.MAX_GENUINE = 0
assert "genuine" in refused(b.read_source, "t", "\n".join(scams + ["qrco.de"]), gate)
# The last check looks at the exact fingerprints about to be signed.
ok = list(range(60_000))
b.check_final(ok, 80_000, gate)
assert "genuine" in refused(b.check_final, ok + [b.fnv("qrco.de")], 60_000, gate)
assert "genuine" in refused(b.check_final, ok + [b.fnv("digitas.com")], 60_000, gate)
assert "shrank" in refused(b.check_final, ok, 90_000, gate)
assert "outside" in refused(b.check_final, ok[:100], 0, gate)
# The list that is live now, when it is there: qrco.de must not be on it.
live = b.read("block.bin")
if live:
    assert b.fnv("qrco.de") not in b.unpack(live)
# Never the Destroylist community list: it copies OpenPhish (non-commercial) and GPL lists.
urls = [u for _, u, _, _ in b.SOURCES]
assert not any("community" in u or "openphish" in u for u in urls)
print("build_feed tests passed")
