#!/usr/bin/env python3
"""Rebuilds popular.bin from the Tranco list of the 1,000,000 most visited websites (tranco-list.eu).

Run it by hand every few months, look at the change in a pull request, then merge:
  python3 make_popular.py            downloads the list
  python3 make_popular.py list.csv   uses a file ("rank,website" lines)

popular.bin is the first 5 bytes of each website's fingerprint, sorted. The builder removes every website in it
from the public scam lists. Two different names share 5 bytes about once in this whole list, and then one
scam is left out, so a short fingerprint can never cause a wrong warning. A committed file (not a daily
download) means the daily build does not depend on one more website.
"""
import io, os, sys, urllib.request, zipfile
import build_feed as b

URL = "https://tranco-list.eu/top-1m.csv.zip"


def main():
    if len(sys.argv) > 1:
        text = open(sys.argv[1], encoding="utf-8").read()
    else:
        with urllib.request.urlopen(URL, timeout=180) as r:
            z = zipfile.ZipFile(io.BytesIO(r.read()))
        text = z.read(z.namelist()[0]).decode("utf-8")
    hosts = {b.clean(l.split(",", 1)[1]) for l in text.splitlines() if "," in l} - {None}
    if len(hosts) < b.MIN_POPULAR:
        sys.exit(f"only {len(hosts)} websites, not saving")
    data = b"".join(sorted({b.short(h) for h in hosts}))
    open(os.path.join(b.HERE, "popular.bin"), "wb").write(data)
    print("websites", len(hosts), "bytes", len(data))


if __name__ == "__main__":
    main()
