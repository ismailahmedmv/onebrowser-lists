# One Browser lists

The ad, tracker and phishing lists that the One Browser apps download, plus
remote switches that can turn a fragile feature, such as the video ad script,
off for everyone without a new release.

GitHub rebuilds the lists from their public sources every week, signs them and
publishes them, for free. The apps check one small signed file once a day and
fetch only the lists that changed.

Nothing here is personal: these are public lists, converted for the apps. The
apps send no data with the request beyond what any download sends.

## Where things are

- **`main`** (this branch): the tools, the switches, and the public keys. No
  script ever changes it.
- **`published`**: what the apps download, from
  `https://raw.githubusercontent.com/ismailahmedmv/onebrowser-lists/published/v1/`.
  Every publish replaces it with one fresh commit, so the repo stays small.

| File on `published` | Built from | Licence of the source |
| --- | --- | --- |
| `v1/ios/*.json`, `v1/ios/*.txt`, `v1/android/*.txt` | [EasyList and EasyPrivacy](https://easylist.to) | GPLv3 or CC BY-SA 3.0, at your option |
| `v1/common/phishing.bin` | [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) active domains, from its download site phish.co.za, as SHA-256 prefixes | MIT |
| `v1/manifest.signed`, `v1/manifest.json` | the size and SHA-256 of every list, and the switches | |

The apps read `published` without signing in, so this repo has to be public.

## The weekly run

`.github/workflows/lists.yml` runs every Monday, and when it's started by hand
(Actions tab > Rebuild lists > Run workflow). It costs nothing: GitHub Actions
is free for public repos, and while the repo is private the weekly run is
skipped.

- **If EasyList or EasyPrivacy is down**, or a list comes out broken or more
  than 30% smaller than the published one, the run fails and the published
  lists stay as they are.
- **If only the phishing source is down**, the published phishing list is kept
  and everything else is updated. Once that list is more than 30 days old, the
  run still publishes the rest but counts as failed.
- **If a weekly run fails**, it opens an issue here that names the owner, so
  GitHub sends an e-mail. The next run that works closes the issue.
- **If a list really did get much smaller**, start a run by hand and tick
  "Publish even if a list is much smaller than the last one".
- **Without the signing key**, the run builds and checks but publishes nothing,
  and says so.

GitHub switches off schedules in public repos after 60 days without activity.
The weekly publish is activity, and every weekly run also switches its own
schedule on again.

## Signing

`v1/manifest.signed` is one line with a signature, then the exact bytes of
`v1/manifest.json`. The signature is ECDSA P-256 with SHA-256, in DER, as
base64. The apps read only this file. They accept it only if one of the keys
they came with signed it, and if its `built` time isn't older than one they
have had. Every list is then checked against the SHA-256 in it.

There are two keys, a main one and a spare. The apps know the public half of
both (`lists/list-keys.txt`, the same here and in the app repo). The private
halves are never in a repo:

- the **main key** is in this repo's Actions secret `LISTS_SIGNING_KEY`, and on
  the owner's Mac for `tools/publish_lists.sh`;
- the **spare key** is offline. If the main key is lost or gets out, put the
  spare in the secret instead. The apps accept it straight away. Then make a
  new pair and ship its public half with the next app versions.

`tools/make_keys.sh` makes both, once, and says where each one goes.

## Switches

`switches.json` on `main` holds the remote switches. `videoAds` is the general
video ad script, `youtube` the rules made for YouTube. To turn one off for
everyone, either:

- edit `switches.json` here on GitHub, commit it to `main`, and start the
  workflow by hand; or
- on the Mac: `python3 tools/switch.py youtube off`, commit and push that, then
  `tools/publish_lists.sh --switches-only`, which needs no rebuild.

## Tools

- `tools/build_blocklists.py` converts EasyList and EasyPrivacy for WebKit (iPhone, iPad, Mac) and the filter engine of the Android and Windows apps. It and `tools/blocklists/` are copies: edit them in the app repo, then run `python3 tools/sync_from_app.py` here. A build on the Mac stops if the two differ.
- `tools/build_phishing.py` makes `phishing.bin`: sorted, big-endian 8-byte prefixes of SHA-256 of each lowercased host (without `www.`). It leaves out hosts that many people share, such as link shorteners and hosting companies: `tools/shared-hosts.txt` and everything on the [Public Suffix List](https://publicsuffix.org).
- `tools/publish.py` runs both and writes `v1/` with a manifest. It pushes nothing.
- `tools/push.py` signs what's in `v1/`, checks the signature and the files, and publishes them.
- `tools/publish_lists.sh` does all of it on the Mac, for when something can't wait for GitHub.
- `tools/check_lists.py` checks that a set is complete, signed, matches its manifest and reads the way the apps read it. With `--live` it checks what phones get.
- `tools/test_publish.py` tests signing and publishing with throwaway keys and a throwaway repo, without the internet.

To rebuild without publishing: `tools/publish_lists.sh --build-only`. It needs
Python 3.10 or later, Node with Playwright's Chromium (`npm install -g
playwright && npx playwright install chromium`), and a checkout of the app
repo next to this one (or its folder in `ONEBROWSER_APP`).

## Licences

The tools in this repo are under the [MIT License](LICENSE).

The lists keep the licences of their sources. The converted EasyList files are
shared under [CC BY-SA 3.0](https://creativecommons.org/licenses/by-sa/3.0/),
like EasyList. Credit: The EasyList authors (https://easylist.to/). The full
credits and licence texts are in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md),
which is published with the lists.
