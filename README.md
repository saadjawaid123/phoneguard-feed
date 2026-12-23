# phoneguard-feed

The signed list of known scam and malware websites that the PhoneGuard app downloads once a day.

- `block.bin` holds fingerprints (hashes) of website names. No user data, no messages, no phone details.
- `feed.json` describes the list. `feed.json.sig` is its Ed25519 signature. The app uses a list only
  when the signature matches the public key built into the app and the file matches the note.
- `build_feed.py` builds and signs it every day in GitHub Actions. The signing key is a repository
  secret. It is not in this repository.

## Sources and licences

- Phishing.Database (github.com/Phishing-Database/Phishing.Database), MIT licence, Copyright (c) 2018-2025
  Mitchell Krog, Nissar Chababy and Phishing.Database Contributors.
- Destroylist (github.com/phishdestroy/destroylist), MIT licence, Copyright (c) 2019 PhishDestroy. Only the
  "Primary Live" list. Never the "community" list: it copies OpenPhish (non-commercial) and GPL lists.
- URLhaus by abuse.ch (CC0), only when a key is set.
- Our own reviewed list (`own-block.txt`).

Changed: websites are cleaned, merged, filtered by the quality gate and stored as fingerprints.

## Quality gate

A website on this list makes the app say "Dangerous", so a wrong entry is worse than a missing one.
Removed from every source: the 10,000 most visited websites (`never-block.txt`) and the 1,000,000 most
visited (`popular.bin`), both from the Tranco list (tranco-list.eu), websites we checked (`own-allow.txt`),
websites in the app's genuine test messages (`genuine-hosts.txt`), and shared endings such as
s3.amazonaws.com (`psl.txt`, from publicsuffix.org, MPL 2.0, mozilla.org/MPL/2.0).

The build stops, nothing is signed and phones keep the last good list when a source is empty, is not a list
of websites, lost more than 30 percent or grew more than 50 percent since the last list, or names too many
genuine or popular websites. If a source really changed that much, check it by hand first, then change the
limit in a pull request.

- `python3 make_popular.py` rebuilds `popular.bin` (every few months).
- `tools/genuine_hosts.py` in the app repository rebuilds `genuine-hosts.txt` (after new genuine rows).

`spy.txt` (known spy apps for Device Check) comes from Echap stalkerware-indicators
(github.com/AssoEchap/stalkerware-indicators), licensed CC BY 4.0
(creativecommons.org/licenses/by/4.0). Changed: only stalkerware package ids and certificate SHA-1 are kept.

A note older than 7 days is signed again even when no list changed, so phones (which refuse notes
older than 30 days) keep accepting it while a source is quiet. Note: Phishing.Database was
quiet from 2 Oct to early Dec 2026 and adds only a few websites a day since then (checked 23 Dec 2026).

Other files:
- `delta.bin` is the change since the previous list, so phones download a few bytes instead of 3 MB.
- `allow.bin` is built from `own-allow.txt`: websites PhoneGuard never calls a scam.
- `apps.out.json` is the checked copy of `apps.json`: official apps and their signing keys for App
  Authenticity Check. Add a key only after reading it from a real install from Google Play.
- `import_reports.py` (weekly) turns user reports into a pull request. Merging it is the review.

Found a wrong entry? Open an issue with the website name.

- `cleanup_family.py` (monthly, workflow "Family Guardian clean-up") removes Family Guardian records left
  when both phones uninstalled PhoneGuard, unused pairing codes and never-confirmed requests. It prints
  only counts, never an id. Run it by hand with "dry run" to only count.
