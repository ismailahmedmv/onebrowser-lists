#!/bin/bash
# Makes the two keys that sign the lists. Run it once, on the Mac:
#
#   tools/make_keys.sh            puts them in ~/OneBrowser-keys
#   tools/make_keys.sh FOLDER     puts them in FOLDER
#
# The main key signs every publish. The spare is for when the main one is lost
# or gets out: the apps know both, so changing over needs no new app version.
# Existing keys are never overwritten. Works with the openssl of macOS.
set -euo pipefail
umask 077
[[ $# -le 1 && ${1:-} != -* ]] || { sed -n '2,9p' "$0"; exit 1; }

FOLDER=${1:-$HOME/OneBrowser-keys}
mkdir -p "$FOLDER"
FOLDER=$(cd "$FOLDER" && pwd -P)
chmod 700 "$FOLDER"

# A key in a repo ends up on GitHub sooner or later.
above=$FOLDER
while :; do
  if [[ -e $above/.git ]]; then
    echo "$FOLDER is inside a git repo ($above). Choose a folder outside of it. No keys were made."
    exit 1
  fi
  [[ $above != / ]] || break
  above=$(dirname "$above")
done

for name in main-key.pem spare-key.pem public-keys.txt; do
  if [[ -e $FOLDER/$name ]]; then
    echo "$FOLDER/$name is already there and stays as it is. No keys were made."
    exit 1
  fi
done

# The keys get their names only once both are made and tried out.
NEW=$(mktemp -d "$FOLDER/new.XXXXXX")
trap 'rm -rf "$NEW"' EXIT

public_line() {
  openssl ec -in "$1" -pubout -outform DER 2>/dev/null | openssl base64 -A
}

echo "Made with tools/make_keys.sh" > "$NEW/sample"
for name in main spare; do
  key=$NEW/$name-key.pem
  openssl ecparam -name prime256v1 -genkey -noout -out "$key"
  openssl ec -in "$key" -pubout -out "$NEW/public.pem" 2>/dev/null
  openssl dgst -sha256 -sign "$key" -out "$NEW/signature" "$NEW/sample"
  openssl dgst -sha256 -verify "$NEW/public.pem" -signature "$NEW/signature" "$NEW/sample" >/dev/null
  line=$(public_line "$key")
  if [[ ${#line} != 124 ]]; then
    echo "openssl made something unexpected ($(openssl version)). No keys were made."
    exit 1
  fi
  printf '# %s key, made %s\n%s\n' "$name" "$(date +%Y-%m-%d)" "$line" >> "$NEW/public-keys.txt"
done
for name in main-key.pem spare-key.pem public-keys.txt; do
  mv "$NEW/$name" "$FOLDER/$name"
done

cat <<TEXT
Two keys are now in $FOLDER. Three things to do:

1. Tell the apps which keys to trust. Add these lines at the end of
   lists/list-keys.txt, in both repos (onebrowser and onebrowser-lists). They
   are public: anyone may see them. (They are also in public-keys.txt.)

$(cat "$FOLDER/public-keys.txt")

2. Give GitHub the main key. With GitHub's gh tool, this is all:

     gh secret set LISTS_SIGNING_KEY --repo ismailahmedmv/onebrowser-lists < "$FOLDER/main-key.pem"

   Without it, copy the key:

     pbcopy < "$FOLDER/main-key.pem"

   Then on github.com open onebrowser-lists > Settings > Secrets and variables >
   Actions > New repository secret. Name: LISTS_SIGNING_KEY. Secret: paste.
   Press "Add secret". GitHub never shows it again. Then empty the clipboard:

     pbcopy < /dev/null

3. Put the spare key somewhere safe and offline. Copy spare-key.pem to a USB
   stick, check that it's there, keep the stick in a safe place, and then
   delete spare-key.pem from this Mac and empty the Bin.

The two .pem files are secret. Never put them in a repo, a chat, an e-mail or a
cloud folder. Whoever has one can sign lists that the apps accept.
TEXT
