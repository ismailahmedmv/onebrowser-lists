# One Browser lists

The ad, tracker and phishing lists that the One Browser apps download once a
week. Rebuilt every Monday by a GitHub Action from their public sources; the
apps fetch `v1/manifest.json` and then only the files that changed.

Nothing here is personal: these are public lists, converted for the apps. The
apps send no data with the request beyond what any download sends.

| File | Built from | Licence of the source |
| --- | --- | --- |
| `v1/ios/rules-*.json`, `v1/ios/*.txt`, `v1/android/*.txt` | [EasyList and EasyPrivacy](https://easylist.to) | GPLv3 or CC BY-SA 3.0, at your option |
| `v1/common/phishing.bin` | [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) active domains, as SHA-256 prefixes | MIT |

The converted EasyList files are shared under the same licence as EasyList
(CC BY-SA 3.0). Credit: The EasyList authors (https://easylist.to/).

## Layout

- `tools/build_blocklists.py` converts EasyList and EasyPrivacy for WebKit (iOS) and the Android filter engine.
- `tools/build_phishing.py` makes `phishing.bin`: sorted, big-endian 8-byte prefixes of SHA-256 of each lowercased host (without `www.`).
- `tools/publish.py` runs both and writes `v1/` with a manifest of SHA-256 sums.
- `.github/workflows/lists.yml` runs it weekly and force-pushes a single commit, so the repo stays small.

To rebuild by hand: `python3 tools/publish.py` (Python 3.10 or later, no packages needed).

If a source breaks, the build stops and the last good lists stay published.
