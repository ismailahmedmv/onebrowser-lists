"""Hosts that must never be on the phishing list as a whole (see shared-hosts.txt)."""
import re
import urllib.request
from pathlib import Path

LIST = Path(__file__).resolve().parent / "shared-hosts.txt"
# Mozilla's Public Suffix List. Its private section names the hosts under
# which hosting companies give their customers sites. Read during the build,
# never published with the lists.
SUFFIXES = "https://raw.githubusercontent.com/publicsuffix/list/master/public_suffix_list.dat"
HOST = re.compile(r"^[a-z0-9_-]+(\.[a-z0-9_-]+)+$")


def shared_hosts() -> set[str]:
    out = set()
    for number, raw in enumerate(LIST.read_text(encoding="utf-8").splitlines(), 1):
        host = raw.split("#", 1)[0].strip()
        if not host:
            continue
        if not HOST.match(host):
            raise SystemExit(f"{LIST.name}:{number}: not a host name: {host!r}")
        out.add(host)
    return out


def parse_suffixes(text: str) -> set[str]:
    """The names on the list. "*.example.com" counts as example.com: what the star
    covers is one customer's host, which may well be a phishing site."""
    out = set()
    for raw in text.splitlines():
        rule = (raw.split() or [""])[0]
        if not rule or rule.startswith(("//", "!")):
            continue
        try:
            out.add(rule.removeprefix("*.").lower().encode("idna").decode("ascii"))
        except UnicodeError:
            continue
    if len(out) < 5_000 or "github.io" not in out:
        raise SystemExit("The Public Suffix List looks broken.")
    return out


def public_suffixes() -> set[str]:
    print(f"downloading {SUFFIXES}", flush=True)
    try:
        with urllib.request.urlopen(SUFFIXES, timeout=60) as response:
            return parse_suffixes(response.read().decode("utf-8"))
    except OSError as e:
        raise SystemExit(f"{SUFFIXES}: {e}") from e


def never_phishing() -> set[str]:
    return shared_hosts() | public_suffixes()
