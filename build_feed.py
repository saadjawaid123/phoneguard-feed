#!/usr/bin/env python3
"""Builds and signs the PhoneGuard scam website list.

Output (all in this folder):
  block.bin       4-byte count, then sorted 64-bit FNV-1a fingerprints of website names (big-endian)
  delta.bin       the change since the previous list: 8-byte previous seq, 4-byte added count, added
                  fingerprints, 4-byte removed count, removed fingerprints (all big-endian). Phones that
                  have the previous list download this small file instead of the whole block.bin.
  allow.bin       same format as block.bin: websites that are never called a scam (own-allow.txt)
  apps.out.json   the official apps list for App Authenticity Check (checked copy of apps.json)
  spy.txt         known spy (stalkerware) apps for Device Check: "p <package> <brand>" and
                  "c <certificate SHA-1> <brand>" lines, from Echap stalkerware-indicators (CC BY 4.0)
  feed.json       the note: version, sequence number, time made, SHA-256 and size of every file above
  feed.json.sig   Ed25519 signature of feed.json (base64). The app checks it with its public key.

Because the note names the SHA-256 of every file, one valid signature proves every file. The app also
checks that block.bin rebuilt from delta.bin has exactly the SHA-256 the note names.

Sources:
  own-block.txt                     our own reviewed list
  Phishing.Database ACTIVE domains  MIT licence
  Destroylist "Primary Live"        MIT licence (github.com/phishdestroy/destroylist). Only their own reviewed
                                    list. NEVER their "community" list: it copies OpenPhish (non-commercial)
                                    and GPL lists.
  URLhaus host file (abuse.ch)      CC0, used only when the URLHAUS_KEY secret is set
  Echap stalkerware-indicators      CC BY 4.0 (github.com/AssoEchap/stalkerware-indicators), spy.txt only
Quality gate. A website on this list is the only proof the app needs to say "Dangerous", so a wrong entry is
worse than a missing one. Removed from every source:
  never-block.txt    the 10,000 most visited websites
  own-allow.txt      websites we checked ourselves
  popular.bin        the 1,000,000 most visited websites (make_popular.py)
  psl.txt            shared endings such as s3.amazonaws.com, where one bad page is not the whole service
  genuine-hosts.txt  fingerprints of every website in the app's genuine test messages (made by
                     tools/genuine_hosts.py in the app repository)
Nothing is signed, and the last good list stays live, when a source is empty, is not a list of websites, loses more
than 30 percent or grows more than 50 percent since the last list, or names too many genuine or popular
websites at once.

The signing key comes from the environment (FEED_SIGNING_KEY, base64 of the 32-byte seed).
It is a GitHub Actions secret and is never written to disk or printed.
"""
import base64, hashlib, json, os, re, struct, sys, time, urllib.request
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
SPY_SRC = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/ioc.yaml"
SPY_MIN = 100
# A note older than this is signed again even when nothing changed, so phones never see it as too
# old (they refuse notes older than 30 days) while a public source is quiet.
REFRESH_SECONDS = 7 * 24 * 3600
SOURCES = [
    # (name, url, required, secret holding an auth key or None)
    ("phishing-database", "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE/phishing-domains-ACTIVE.manifest.txt", True, None),
    ("destroylist", "https://raw.githubusercontent.com/phishdestroy/destroylist/main/dns/active_domains.txt", True, None),
    ("urlhaus", "https://urlhaus.abuse.ch/downloads/hostfile/", False, "URLHAUS_KEY"),
]
MIN_TOTAL = 50_000      # fewer than this means a source broke: do not publish
MAX_TOTAL = 2_500_000   # keeps block.bin under the app's 24 MB limit
MIN_KEEP = 0.7          # refuse a list, or one source, that lost more than 30 percent since the last one
MAX_GROW = 1.5          # refuse one source that grew more than 50 percent since the last one
MIN_SOURCE = {"phishing-database": 100_000, "destroylist": 50_000}  # fewer websites means the source broke
MIN_VALID = 0.95        # at least this share of a source's lines must be website names
MAX_GENUINE = 10        # one source naming more genuine test websites than this is a bad list
MAX_POPULAR = 0.02      # so is one where more than 2 percent are popular websites
MIN_POPULAR = 900_000
MIN_GENUINE = 300
MAX_ALLOW = 200_000
MASK = (1 << 64) - 1


def fnv(s):
    """64-bit FNV-1a as a signed number. Must match Intel.fnv in the app."""
    h = 0xcbf29ce484222325
    for b in s.encode("utf-8"):
        h ^= b
        h = (h * 0x100000001b3) & MASK
    return h - (1 << 64) if h >= (1 << 63) else h


def short(host):
    """The first 5 bytes of the fingerprint, as stored in popular.bin."""
    return struct.pack(">q", fnv(host))[:5]


_HOST = re.compile(r"([a-z0-9_-]+\.)+[a-z][a-z0-9-]+|\d{1,3}(\.\d{1,3}){3}")


def clean(host):
    host = host.strip().lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    if len(host) > 253 or not _HOST.fullmatch(host):
        return None
    return host


def lines_of(text):
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # Host files look like "127.0.0.1 bad.example"; links look like "http://bad.example/x".
        part = line.split()[-1]
        if "://" in part:
            part = urlsplit(part).hostname or ""
        yield part


def fetch(url, key=None):
    headers = {"User-Agent": "phoneguard-feed"}
    if key:
        headers["Auth-Key"] = key
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read().decode("utf-8", errors="ignore")


def fetch_parts(url, key=None):
    """A list split into files: the manifest at url names the parts, which sit next to it.
    Any missing part raises, so half a list is never published."""
    names = list(dict.fromkeys(fetch(url, key).split()))  # the manifest can repeat a name
    if not names or len(names) > 50 or not all(re.fullmatch(r"[A-Za-z0-9_-]+\.txt", n) for n in names):
        raise ValueError("unexpected manifest")
    base = url.rsplit("/", 1)[0] + "/"
    return "\n".join(fetch(base + n, key) for n in names)


class BadList(Exception):
    """A source or the finished list failed the quality gate. Nothing is published."""


class Gate:
    """Everything that must never be on the scam list."""

    def __init__(self, never, allow, popular, suffixes, genuine):
        self.never, self.allow, self.popular = never, allow, popular
        self.suffixes, self.genuine = suffixes, genuine

    @staticmethod
    def load(allow):
        never = {l.strip().lower() for l in open(os.path.join(HERE, "never-block.txt")) if l.strip()}
        raw = open(os.path.join(HERE, "popular.bin"), "rb").read()
        popular = {raw[i:i + 5] for i in range(0, len(raw), 5)}
        suffixes = {l.strip() for l in open(os.path.join(HERE, "psl.txt"), encoding="utf-8")
                    if l.strip() and l[0] not in "/*!"}
        genuine = {int(l, 16) - (1 << 64 if int(l, 16) >> 63 else 0)
                   for l in open(os.path.join(HERE, "genuine-hosts.txt")) if l.strip() and l[0] != "#"}
        # An empty safety file would switch the gate off without anyone noticing.
        if len(popular) < MIN_POPULAR or len(suffixes) < 5000 or len(genuine) < MIN_GENUINE or len(never) < 9000:
            raise BadList(f"a safety file is broken: popular {len(popular)}, suffixes {len(suffixes)}, "
                          f"genuine {len(genuine)}, never {len(never)}")
        return Gate(never, allow, popular, suffixes, genuine)

    def why_not(self, h):
        """The reason this website must stay off the list, or None."""
        if h in self.allow:
            return "allow"
        if fnv(h) in self.genuine:
            return "genuine"
        if h in self.suffixes:
            return "shared"
        if h in self.never or short(h) in self.popular:
            return "popular"
        return None


def read_source(name, text, gate, last=None):
    """The websites of one public source that may go on the list. Raises BadList when the source looks broken.
    last is how many websites this source gave the last published list."""
    lines = list(lines_of(text))
    hosts = {h for h in map(clean, lines) if h}
    if not hosts or len(hosts) < MIN_SOURCE.get(name, 1):
        raise BadList(f"source {name} has only {len(hosts)} websites")
    valid = sum(1 for l in lines if clean(l)) / len(lines)
    if valid < MIN_VALID:
        raise BadList(f"source {name} is not a list of websites: only {valid:.0%} of its lines are")
    keep, out = set(), {}
    for h in hosts:
        why = gate.why_not(h)
        if why:
            out.setdefault(why, []).append(h)
        else:
            keep.add(h)
    print(f"source {name}: {len(hosts)} websites, kept {len(keep)}, removed",
          {k: len(v) for k, v in sorted(out.items())})
    genuine = sorted(out.get("genuine", []))
    if genuine:
        print("  genuine websites it named:", " ".join(genuine[:50]))
    if len(genuine) > MAX_GENUINE:
        raise BadList(f"source {name} names {len(genuine)} genuine test websites")
    if len(out.get("popular", [])) > len(hosts) * MAX_POPULAR:
        raise BadList(f"source {name} names {len(out['popular'])} popular websites")
    if last and len(keep) < last * MIN_KEEP:
        raise BadList(f"source {name} shrank from {last} to {len(keep)}")
    if last and len(keep) > last * MAX_GROW:
        raise BadList(f"source {name} grew from {last} to {len(keep)}")
    return keep


def check_final(hashes, old_count, gate):
    """Last check on the exact fingerprints about to be signed, whatever source they came from."""
    if not MIN_TOTAL <= len(hashes) <= MAX_TOTAL:
        raise BadList(f"list size {len(hashes)} is outside {MIN_TOTAL}..{MAX_TOTAL}")
    if old_count and len(hashes) < old_count * MIN_KEEP:
        raise BadList(f"list shrank from {old_count} to {len(hashes)}")
    bad = gate.genuine.intersection(hashes) | {fnv(h) for h in gate.allow}.intersection(hashes)
    if bad:
        raise BadList(f"{len(bad)} genuine websites would be called Dangerous")


def pack(hashes):
    return struct.pack(">i", len(hashes)) + b"".join(struct.pack(">q", h) for h in hashes)


def unpack(data):
    n = struct.unpack(">i", data[:4])[0]
    return list(struct.unpack(">%dq" % n, data[4:4 + 8 * n]))


def make_delta(prev_seq, old, new):
    old_s, new_s = set(old), set(new)
    added, removed = sorted(new_s - old_s), sorted(old_s - new_s)
    return (struct.pack(">q", prev_seq)
            + struct.pack(">i", len(added)) + b"".join(struct.pack(">q", h) for h in added)
            + struct.pack(">i", len(removed)) + b"".join(struct.pack(">q", h) for h in removed))


def apply_delta(old, delta):
    """Same steps as the app, used here to prove the delta before it is published."""
    i = 8
    na = struct.unpack(">i", delta[i:i + 4])[0]; i += 4
    added = struct.unpack(">%dq" % na, delta[i:i + 8 * na]); i += 8 * na
    nr = struct.unpack(">i", delta[i:i + 4])[0]; i += 4
    removed = set(struct.unpack(">%dq" % nr, delta[i:i + 8 * nr]))
    return sorted((set(old) - removed) | set(added))


def read(name):
    p = os.path.join(HERE, name)
    return open(p, "rb").read() if os.path.exists(p) else None


def file_entry(data):
    return {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}


def check_apps(data):
    """apps.json must be valid before it is signed, or every phone keeps its built-in list."""
    o = json.loads(data)
    assert o["v"] == 1 and isinstance(o["apps"], list) and o["apps"], "apps.json: bad format"
    seen = set()
    for a in o["apps"]:
        assert a["pkg"] and a["pkg"] not in seen, "apps.json: empty or repeated pkg"
        seen.add(a["pkg"])
        assert a["names"] and all(isinstance(n, str) and n for n in a["names"]), "apps.json: names"
        for c in a.get("certs", []):
            assert len(c) == 64 and all(ch in "0123456789abcdef" for ch in c), "apps.json: cert " + a["pkg"]


_PKG = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
_SHA1 = re.compile(r"^[0-9A-Fa-f]{40}$")


def parse_spy(text):
    """Echap ioc.yaml (simple layout, no YAML library) to the spy.txt bytes. Same rules as
    tools/build_spy_list.py in the app repo: stalkerware entries only, package ids and cert SHA-1 only."""
    apps, cur, key = [], None, None
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if raw.startswith("- name:"):
            cur = {"name": raw.split(":", 1)[1].strip().strip("'\""), "type": "", "packages": [], "certificates": []}
            apps.append(cur)
            key = None
        elif cur is None:
            continue
        elif re.match(r"^  [a-z_]+:", raw):
            k, v = raw.strip().split(":", 1)
            key = k
            if k == "type":
                cur["type"] = v.strip()
        elif raw.startswith("  - ") and key in ("packages", "certificates"):
            cur[key].append(raw[4:].strip().strip("'\""))
    lines = set()
    for a in apps:
        if a["type"] != "stalkerware":
            continue
        brand = re.sub(r"\s+", "_", a["name"])
        lines.update("p %s %s" % (x, brand) for x in a["packages"] if _PKG.match(x))
        lines.update("c %s %s" % (x.lower(), brand) for x in a["certificates"] if _SHA1.match(x))
    head = [
        "// Known spy (stalkerware) apps, from the signed PhoneGuard feed.",
        "// Source: Echap stalkerware-indicators (github.com/AssoEchap/stalkerware-indicators), CC BY 4.0.",
        "// Changed: only stalkerware package ids and certificate SHA-1 are kept.",
    ]
    return len(lines), ("\n".join(head + sorted(lines)) + "\n").encode("utf-8")


def spy_list():
    """The new spy.txt, or the last published one when the source fails or looks broken."""
    try:
        n, data = parse_spy(fetch(SPY_SRC, None))
        if n >= SPY_MIN:
            print("spy entries", n)
            return data
        print(f"spy source has only {n} entries, keeping the last list")
    except Exception as e:
        print(f"spy source failed: {e}, keeping the last list")
    return read("spy.txt")


def main():
    allow = set()
    for h in lines_of(open(os.path.join(HERE, "own-allow.txt")).read()):
        h = clean(h)
        if h:
            allow.add(h)
    old_block = read("block.bin")
    old_note = json.loads(read("feed.json")) if read("feed.json") else None
    old_hashes = unpack(old_block) if old_block else []
    last = (old_note or {}).get("sources", {})

    try:
        gate = Gate.load(allow)
        # Our own list is reviewed by hand, so a genuine website in it is a mistake to fix, not to skip.
        own = {h for h in map(clean, lines_of(open(os.path.join(HERE, "own-block.txt")).read())) if h}
        wrong = sorted(h for h in own if gate.why_not(h) in ("allow", "genuine"))
        if wrong:
            raise BadList("own-block.txt names genuine websites: " + " ".join(wrong))
        block = {h for h in own if h not in gate.never}
        counts = {"own": len(block)}
        for name, url, required, secret in SOURCES:
            key = os.environ.get(secret, "").strip() if secret else None
            if secret and not key:
                print(f"source {name} skipped: no {secret} set")
                continue
            try:
                text = (fetch_parts if url.endswith(".manifest.txt") else fetch)(url, key)
                keep = read_source(name, text, gate, last.get(name))
            except Exception as e:
                if required:
                    raise BadList(f"required source {name} failed: {e}")
                print(f"source {name} failed: {e}")  # an optional source must not stop the others
                continue
            counts[name] = len(keep)
            block |= keep
        hashes = sorted({fnv(h) for h in block})
        print("counts", counts, "total", len(hashes), "before", len(old_hashes), "allow", len(allow))
        check_final(hashes, len(old_hashes), gate)
    except BadList as e:
        sys.exit(f"{e}, not publishing")
    if len(allow) > MAX_ALLOW:
        sys.exit("allow list too large, not publishing")

    data = pack(hashes)
    allow_data = pack(sorted({fnv(h) for h in allow}))
    apps_data = open(os.path.join(HERE, "apps.json"), "rb").read()
    check_apps(apps_data)
    spy_data = spy_list()

    fresh = old_note and time.time() - old_note.get("made", 0) < REFRESH_SECONDS
    if (old_block == data and read("allow.bin") == allow_data and read("apps.out.json") == apps_data
            and read("spy.txt") == spy_data and old_note and "allow" in old_note and fresh):
        print("no change")
        return

    seq = max(int(time.time()), (old_note["seq"] + 1) if old_note else 0)
    note = {
        "v": 1,
        "seq": seq,
        "made": int(time.time()),
        "block": file_entry(data),
        "allow": file_entry(allow_data),
        "apps": file_entry(apps_data),
        "sources": counts,
    }
    if spy_data:
        note["spy"] = file_entry(spy_data)
    delta = None
    if old_block and old_note:
        delta = make_delta(old_note["seq"], old_hashes, hashes)
        if apply_delta(old_hashes, delta) != hashes:
            sys.exit("delta does not rebuild the list, not publishing")
        note["delta"] = dict(file_entry(delta), **{"from": old_note["seq"]})
    note_bytes = json.dumps(note, separators=(",", ":")).encode()

    seed = base64.b64decode(os.environ["FEED_SIGNING_KEY"].strip())
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = Ed25519PrivateKey.from_private_bytes(seed)
    sig = key.sign(note_bytes)
    key.public_key().verify(sig, note_bytes)  # fail loudly here rather than on phones

    open(os.path.join(HERE, "block.bin"), "wb").write(data)
    open(os.path.join(HERE, "allow.bin"), "wb").write(allow_data)
    open(os.path.join(HERE, "apps.out.json"), "wb").write(apps_data)
    if spy_data:
        open(os.path.join(HERE, "spy.txt"), "wb").write(spy_data)
    if delta is not None:
        open(os.path.join(HERE, "delta.bin"), "wb").write(delta)
    elif os.path.exists(os.path.join(HERE, "delta.bin")):
        os.remove(os.path.join(HERE, "delta.bin"))
    open(os.path.join(HERE, "feed.json"), "wb").write(note_bytes)
    open(os.path.join(HERE, "feed.json.sig"), "wb").write(base64.b64encode(sig))
    print("published seq", seq, "delta", len(delta) if delta else 0, "bytes")


if __name__ == "__main__":
    main()
