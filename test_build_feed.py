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
print("build_feed tests passed")
