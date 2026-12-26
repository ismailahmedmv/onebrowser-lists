# One Browser lists, as published

This branch holds the lists that the One Browser apps download. It is written
by a script: every publish replaces it with one fresh commit, so changes made
here are lost. The tools that make the lists, and how it all works, are on the
[main branch](https://github.com/ismailahmedmv/onebrowser-lists/tree/main).

- `v1/manifest.signed` is what the apps read first: one line with a signature,
  then the manifest with the size and SHA-256 of every list. An app takes it
  only if the signature is from a key it knows.
- `v1/manifest.json` is the same manifest without the signature.
- The lists are made from EasyList, EasyPrivacy and Phishing.Database, and keep
  the licences of those lists. Credits and licences:
  [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
