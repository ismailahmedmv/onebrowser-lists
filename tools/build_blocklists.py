#!/usr/bin/env python3
"""Build One Browser's bundled blocklists from EasyList and EasyPrivacy.

Reads the hand-written starter domain list and any Adblock Plus style lists
(EasyList, EasyPrivacy, ...) and writes:

  ios/PrivacyBrowser/Resources/rules-manifest.json      which WebKit lists to load, in order
  ios/PrivacyBrowser/Resources/rules-network-N.json     WebKit rules that block requests
  ios/PrivacyBrowser/Resources/rules-cosmetic-N.json    WebKit rules that hide ad elements
  ios/PrivacyBrowser/Resources/blocklist-domains.txt    ad and tracker domains, for the shield count
  ios/PrivacyBrowser/Resources/popup-domains.txt        domains that pop-unders open
  android/app/src/main/assets/filters.txt              network rules for the Android filter engine
  android/app/src/main/assets/cosmetic.txt             element hiding rules for Android

What is converted:
  network rules   ||host^, |https://..., /path/*, with $third-party, $first-party,
                  $script, $image, $stylesheet, $font, $media, $subdocument,
                  $xmlhttprequest, $websocket, $ping, $object, $other, $popup,
                  $domain=, $match-case, $important, $all, and @@ exceptions,
                  including @@...$document, $elemhide and $generichide
  element hiding  ##selector, domain.com##selector, domain.com#@#selector
Left out (logged with --stats): regular expression rules, scriptlets (##+js),
extended CSS (#?#, :has-text, :xpath, ...), $csp, $redirect, $removeparam
and other options neither engine can apply.

Usage:
  python3 tools/build_blocklists.py --fetch          download EasyList and EasyPrivacy, then build
  python3 tools/build_blocklists.py                  build from the copies in tools/blocklists/cache
  python3 tools/build_blocklists.py --abp list.txt   build from your own list files

This file is the original. The onebrowser-lists repo holds a copy of it and of
tools/blocklists/, made by its tools/sync_from_app.py; edit here, then run that.
"""
import argparse
import hashlib
import json
import re
import sys
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STARTER = ROOT / "tools" / "blocklists" / "starter-domains.txt"
EXTRA = ROOT / "tools" / "blocklists" / "extra-rules.txt"
CACHE = ROOT / "tools" / "blocklists" / "cache"
IOS_RES = ROOT / "ios" / "PrivacyBrowser" / "Resources"
ANDROID_ASSETS = ROOT / "android" / "app" / "src" / "main" / "assets"

SOURCES = {
    "easylist.txt": "https://raw.githubusercontent.com/easylist/easylist/gh-pages/easylist.txt",
    "easyprivacy.txt": "https://raw.githubusercontent.com/easylist/easylist/gh-pages/easyprivacy.txt",
}

MIN_SOURCE_BYTES = 500_000

# WebKit refuses a list with more than 150,000 rules; smaller lists compile
# faster and a failure only loses one of them.
WEBKIT_LIST_SIZE = 40_000
SELECTORS_PER_RULE = 250

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
SIMPLE_DOMAIN_RULE = re.compile(r"^\|\|([a-z0-9.-]+)\^$")

# ABP type option -> (bit for Android, WebKit resource types)
TYPES = {
    "script": (1 << 0, ["script"]),
    "image": (1 << 1, ["image"]),
    "stylesheet": (1 << 2, ["style-sheet"]),
    "font": (1 << 3, ["font"]),
    "media": (1 << 4, ["media"]),
    # Pages you open yourself are let through by a rule at the end of each list.
    "subdocument": (1 << 5, ["document"]),
    "xmlhttprequest": (1 << 6, ["fetch"]),
    "websocket": (1 << 7, ["websocket"]),
    "ping": (1 << 8, ["ping"]),
    "object": (1 << 9, ["other"]),
    "other": (1 << 10, ["other", "svg-document"]),
    "popup": (1 << 11, ["popup"]),
    "document": (1 << 12, None),
}
TYPE_ALIASES = {
    "css": "stylesheet", "frame": "subdocument", "xhr": "xmlhttprequest",
    "doc": "document", "object-subrequest": "object", "webrtc": None,
}
DEFAULT_TYPES = sum(bit for name, (bit, _) in TYPES.items() if name not in ("popup", "document"))
FRAME_BIT = TYPES["subdocument"][0]
POPUP_BIT = TYPES["popup"][0]
DOCUMENT_BIT = TYPES["document"][0]

# Options that change what a rule does in ways neither engine supports:
# rules that carry them are left out rather than applied wrongly.
UNSUPPORTED = {
    "csp", "redirect", "redirect-rule", "removeparam", "queryprune", "rewrite",
    "replace", "header", "permissions", "denyallow", "to", "method", "cname",
    "genericblock", "sitekey", "strict1p", "strict3p", "urltransform", "uritransform",
    "inline-script", "inline-font", "empty", "mp4", "popunder", "ipaddress",
    "reason", "urlskip", "badfilter", "webrtc", "specifichide", "shide",
}
# Extended CSS that browsers can't apply as a plain selector.
PROCEDURAL = re.compile(
    r":(-abp-[a-z-]+|has-text|contains|matches-css[a-z-]*|matches-attr|matches-path|"
    r"matches-prop|min-text-length|nth-ancestor|upward|xpath|remove|remove-attr|"
    r"remove-class|style|watch-attr|others|if|if-not|properties|matches-media|is-empty)\("
    r"|:(remove|others)\(\)|\{|\}|^\+js\(|\\"
)


TOP_FRAME_ALLOWED = {"trigger": {"url-filter": ".*", "resource-type": ["document"], "load-context": ["top-frame"]},
                     "action": {"type": "ignore-previous-rules"}}


class Stats(Counter):
    pass


STATS = Stats()


def ascii_domain(domain):
    domain = domain.strip().lower().strip(".")
    if not domain:
        return None
    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    return domain


def parse_domains(value, sep):
    include, exclude = [], []
    for part in value.split(sep):
        part = part.strip()
        if not part:
            continue
        negated = part.startswith("~")
        name = part[1:] if negated else part
        if name.endswith(".*"):
            STATS["skipped: domain wildcard"] += 1
            return None
        name = ascii_domain(name)
        if not name or not (DOMAIN_RE.match(name) or re.match(r"^[a-z0-9-]+$", name)):
            return None
        (exclude if negated else include).append(name)
    return include, exclude


class NetworkRule:
    __slots__ = ("allow", "important", "pattern", "types", "party", "include", "exclude",
                 "match_case", "page_options")

    def key(self):
        return (self.allow, self.important, self.pattern, self.types, self.party,
                tuple(self.include), tuple(self.exclude), self.match_case, self.page_options)


def parse_network(line):
    """Parses one ABP network rule. Returns a NetworkRule, or None to leave it out."""
    rule = NetworkRule()
    rule.allow = line.startswith("@@")
    if rule.allow:
        line = line[2:]
    options = ""
    dollar = line.rfind("$")
    # A $ inside a regular expression or a URL isn't the options separator.
    if dollar >= 0 and re.match(r"^[~a-z0-9_-]+(=|,|$)", line[dollar + 1:], re.I):
        line, options = line[:dollar], line[dollar + 1:]
    pattern = line
    if len(pattern) > 1 and pattern.startswith("/") and pattern.endswith("/"):
        STATS["skipped: regular expression"] += 1
        return None
    rule.important = False
    rule.match_case = False
    rule.party = 0  # 0 any, 1 third party only, 2 first party only
    rule.include, rule.exclude = [], []
    rule.page_options = ""
    types, not_types = 0, 0
    for raw in filter(None, options.split(",")):
        opt = raw.strip()
        lower = opt.lower()
        neg = lower.startswith("~")
        name = lower[1:] if neg else lower
        value = None
        if "=" in name:
            name, value = name.split("=", 1)
            value = opt.split("=", 1)[1]
        if name in ("third-party", "3p"):
            rule.party = 2 if neg else 1
        elif name in ("first-party", "1p"):
            rule.party = 1 if neg else 2
        elif name in ("domain", "from") and value is not None:
            parsed = parse_domains(value, "|")
            if parsed is None:
                STATS["skipped: bad domain option"] += 1
                return None
            rule.include, rule.exclude = parsed
        elif name == "match-case":
            rule.match_case = True
        elif name == "important":
            rule.important = True
        elif name == "all":
            types |= DEFAULT_TYPES | POPUP_BIT | DOCUMENT_BIT
        elif name in ("elemhide", "ehide", "generichide", "ghide") and rule.allow:
            rule.page_options = "generichide" if name in ("generichide", "ghide") else "elemhide"
        elif name in TYPES or name in TYPE_ALIASES:
            canonical = TYPE_ALIASES.get(name, name)
            if canonical is None:
                STATS[f"skipped: ${name}"] += 1
                return None
            bit = TYPES[canonical][0]
            if neg:
                not_types |= bit
            else:
                types |= bit
        else:
            STATS[f"skipped: ${name}"] += 1
            return None
    if not types and not_types:
        types = DEFAULT_TYPES & ~not_types
    elif not_types:
        types &= ~not_types
    if rule.page_options:
        if types:
            STATS["skipped: mixed hide exception"] += 1
            return None
    elif not types:
        types = DEFAULT_TYPES
    rule.types = types
    if (types & DOCUMENT_BIT) and not rule.allow:
        # Blocking whole pages needs a warning screen; leave that for later.
        types &= ~DOCUMENT_BIT
        rule.types = types
        if not types:
            STATS["skipped: $document block"] += 1
            return None
    if not rule.match_case:
        pattern = pattern.lower()
    if any(ord(c) > 127 for c in pattern):
        STATS["skipped: non-ASCII pattern"] += 1
        return None
    if pattern.startswith("||"):
        host = re.match(r"^\|\|([^/^:*?|]*)", pattern).group(1)
        idna = ascii_domain(host) if host else host
        if idna is None:
            return None
    pattern = re.sub(r"\*+", "*", pattern)
    rule.pattern = pattern
    if not pattern.replace("*", "") and not rule.include and not rule.page_options \
            and types != POPUP_BIT and not (rule.allow and types & DOCUMENT_BIT):
        STATS["skipped: matches everything"] += 1
        return None
    return rule


def to_webkit_regexes(pattern):
    """Converts an ABP pattern to WebKit url-filters (WebKit has no "|", so a
    trailing separator that may also be the end of the address needs two)."""
    out = []
    p = pattern
    if p.startswith("||"):
        out.append(r"^[^:]+://+([^:/]+\.)?")
        p = p[2:]
    elif p.startswith("|"):
        out.append("^")
        p = p[1:]
    end = ""
    if p.endswith("|"):
        end = "$"
        p = p[:-1]
    p = p.rstrip("*") if out else p.strip("*")
    trailing_separator = p.endswith("^") and not end
    if trailing_separator:
        p = p[:-1]
    for c in p:
        if c == "*":
            out.append(".*")
        elif c == "^":
            out.append("[/:?=&]")
        elif c in ".+?{}()[]\\$|":
            out.append("\\" + c)
        else:
            out.append(c)
    regex = "".join(out)
    if not trailing_separator:
        regex += end
        return [regex if regex not in ("", "^") else ".*"]
    if pattern.startswith("||") and re.fullmatch(r"\|\|[a-z0-9.-]+\^", pattern):
        # An address always has a "/" after the host.
        return [regex + "[/:?=&]"]
    return [regex + "[/:?=&]", regex + "$"]


def webkit_domains(domains):
    return ["*" + d for d in domains]


def webkit_network_rules(rule):
    """One ABP network rule becomes one or two WebKit rules."""
    action = {"type": "ignore-previous-rules" if rule.allow else "block"}
    if rule.allow and rule.types & DOCUMENT_BIT:
        # @@||example.com^$document turns blocking off for that site.
        m = SIMPLE_DOMAIN_RULE.match(rule.pattern)
        if not m:
            STATS["skipped: $document exception without a domain"] += 1
            return []
        return [{"trigger": {"url-filter": ".*", "if-domain": ["*" + ascii_domain(m.group(1))]}, "action": action}]
    out = []
    for url_filter in to_webkit_regexes(rule.pattern):
        out += webkit_rules_for_filter(rule, url_filter, action)
    return out


def webkit_rules_for_filter(rule, url_filter, action):
    base = {"url-filter": url_filter}
    if rule.match_case:
        base["url-filter-is-case-sensitive"] = True
    if rule.party == 1:
        base["load-type"] = ["third-party"]
    elif rule.party == 2:
        base["load-type"] = ["first-party"]
    if rule.include:
        # WebKit can't mix if-domain and unless-domain; the exclusions are
        # almost always subdomains of an included site, so keep the inclusions.
        base["if-domain"] = webkit_domains(rule.include)
    elif rule.exclude:
        base["unless-domain"] = webkit_domains(rule.exclude)
    out = []
    resource = []
    for name, (bit, kinds) in TYPES.items():
        if rule.types & bit and kinds:
            resource += kinds
    if rule.types == DEFAULT_TYPES | FRAME_BIT or rule.types == DEFAULT_TYPES:
        # Every kind of request (the page itself is let through at the end of the list).
        out.append({"trigger": base, "action": action})
    elif resource:
        out.append({"trigger": {**base, "resource-type": sorted(set(resource))}, "action": action})
    return out


def android_network_line(rule):
    kind = "A" if rule.allow else ("I" if rule.important else "B")
    domains = ",".join(rule.include + ["~" + d for d in rule.exclude])
    flags = ("c" if rule.match_case else "") + {"elemhide": "e", "generichide": "g"}.get(rule.page_options, "")
    return f"{kind}\t{rule.types}\t{rule.party}\t{domains}\t{flags}\t{rule.pattern}"


def parse_cosmetic(line):
    """Returns (is_exception, include_domains, exclude_domains, selector) or None."""
    m = re.match(r"^([^#]*)(##|#@#)(.+)$", line)
    if not m:
        return None
    domains, sep, selector = m.group(1), m.group(2), m.group(3).strip()
    if PROCEDURAL.search(selector) or selector.startswith("+js") or "#" in m.group(1):
        STATS["skipped: extended CSS or scriptlet"] += 1
        return None
    if any(ord(c) > 127 for c in selector):
        STATS["skipped: non-ASCII selector"] += 1
        return None
    include, exclude = [], []
    if domains:
        parsed = parse_domains(domains, ",")
        if parsed is None:
            STATS["skipped: bad cosmetic domain"] += 1
            return None
        include, exclude = parsed
    return sep == "#@#", include, exclude, selector


def read_starter(path):
    out = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip().lower()
        if not line:
            continue
        if not DOMAIN_RE.match(line):
            sys.exit(f"{path}: not a domain: {raw!r}")
        out.add(line)
    return out


def read_lines(path):
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("!") or line.startswith("["):
            continue
        yield line


def valid_selector_check(selectors, checker):
    """Drops selectors a browser engine rejects, using the checker command if given."""
    if not checker:
        return selectors
    import subprocess
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
        json.dump(sorted(selectors), handle)
        name = handle.name
    result = subprocess.run(checker + [name], capture_output=True, text=True, check=True)
    bad = set(json.loads(result.stdout))
    STATS["skipped: invalid selector"] += len(bad)
    return selectors - bad


def chunks(items, size):
    for i in range(0, len(items), size):
        yield items[i:i + size]


def minimise(domains):
    """Drops subdomains whose parent is already listed."""
    keep = set()
    for d in domains:
        parts = d.split(".")
        if any(".".join(parts[i:]) in domains for i in range(1, len(parts) - 1)):
            continue
        keep.add(d)
    return keep


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--abp", action="append", default=[], type=Path, help="Adblock Plus list (repeatable)")
    ap.add_argument("--fetch", action="store_true", help="download EasyList and EasyPrivacy into the cache first")
    ap.add_argument("--no-starter", action="store_true", help="leave out the hand-written starter list")
    ap.add_argument("--check-selectors", nargs="+", metavar="CMD",
                    help="command that reads a JSON list of selectors from a file and prints the invalid ones")
    ap.add_argument("--stats", action="store_true", help="print what was converted and left out")
    args = ap.parse_args()

    if args.fetch:
        CACHE.mkdir(parents=True, exist_ok=True)
        for name, url in SOURCES.items():
            print(f"downloading {url}")
            with urllib.request.urlopen(url, timeout=60) as response:
                data = response.read()
            # An error page or a cut-off download must not become an empty blocklist.
            if not data.startswith(b"[Adblock") or len(data) < MIN_SOURCE_BYTES:
                sys.exit(f"{url}: got {len(data)} bytes that don't look like a filter list")
            (CACHE / name).write_bytes(data)
    lists = args.abp or [CACHE / name for name in SOURCES if (CACHE / name).exists()]
    if not lists:
        sys.exit("No filter lists. Run with --fetch, or pass --abp list.txt.")
    if EXTRA.exists():
        lists.append(EXTRA)

    network, seen = [], set()
    any_party_domains, third_party_domains, popup_domains = set(), set(), set()
    generic, specific, generic_exceptions, specific_exceptions = set(), defaultdict(set), defaultdict(set), set()
    starter = set() if args.no_starter else read_starter(STARTER)
    third_party_domains |= starter

    for path in lists:
        for line in read_lines(path):
            if "##" in line or "#@#" in line or "#?#" in line or "#$#" in line or "#%#" in line:
                if "#?#" in line or "#$#" in line or "#%#" in line or "#@?#" in line or "#@$#" in line:
                    STATS["skipped: extended CSS or scriptlet"] += 1
                    continue
                parsed = parse_cosmetic(line)
                if not parsed:
                    continue
                is_exception, include, exclude, selector = parsed
                if is_exception:
                    if include:
                        for d in include:
                            generic_exceptions[selector].add(d)
                    else:
                        specific_exceptions.add(selector)
                elif include:
                    specific[selector].update(include)
                    if exclude:
                        STATS["cosmetic exclusions dropped"] += 1
                elif exclude:
                    # ~example.com##.ad: generic, except on those sites.
                    generic.add(selector)
                    for d in exclude:
                        generic_exceptions[selector].add(d)
                else:
                    generic.add(selector)
                STATS["cosmetic rules"] += 1
                continue
            rule = parse_network(line)
            if rule is None:
                continue
            key = rule.key()
            if key in seen:
                continue
            seen.add(key)
            m = SIMPLE_DOMAIN_RULE.match(rule.pattern)
            plain = not rule.allow and not rule.important and not rule.include and not rule.exclude \
                and not rule.match_case and rule.party in (0, 1) and m
            if plain and rule.types == DEFAULT_TYPES and DOMAIN_RE.match(m.group(1)):
                (third_party_domains if rule.party == 1 else any_party_domains).add(m.group(1))
                continue
            if plain and rule.types == POPUP_BIT and DOMAIN_RE.match(m.group(1)):
                popup_domains.add(m.group(1))
            network.append(rule)
            STATS["network rules"] += 1

    # Exceptions can cancel a domain rule only when the domain rule is a pattern rule,
    # so drop domains that a plain domain exception unlists.
    for rule in network:
        if rule.allow and not rule.include and not rule.exclude and not rule.page_options \
                and rule.types & DEFAULT_TYPES == DEFAULT_TYPES:
            m = SIMPLE_DOMAIN_RULE.match(rule.pattern)
            if m:
                any_party_domains.discard(m.group(1))
                third_party_domains.discard(m.group(1))
    any_party_domains = minimise(any_party_domains)
    third_party_domains = minimise(third_party_domains - any_party_domains)
    third_party_domains = {d for d in third_party_domains
                           if not any(".".join(d.split(".")[i:]) in any_party_domains for i in range(1, d.count(".")))}

    for selector in specific_exceptions:
        generic.discard(selector)
    all_selectors = generic | set(specific)
    valid = valid_selector_check(all_selectors, args.check_selectors)
    generic = sorted(s for s in generic if s in valid)
    specific = {s: d for s, d in specific.items() if s in valid}

    # ---- WebKit (iOS) ----
    # A domain rule blocks every kind of request to that domain; the rule at
    # the end of each list lets pages you open yourself load (ABP never blocks
    # the page itself unless a rule says $document).
    def domain_rule(d, load):
        return {"trigger": {"url-filter": "^[^:]+://+([^:/]+\\.)?" + d.replace(".", "\\.") + "[:/]", **load},
                "action": {"type": "block"}}

    blocks, exceptions, importants = [], [], []
    for d in sorted(any_party_domains):
        blocks.append(domain_rule(d, {}))
    for d in sorted(third_party_domains):
        blocks.append(domain_rule(d, {"load-type": ["third-party"]}))
    hide_exceptions = []
    for rule in network:
        if rule.page_options:
            m = SIMPLE_DOMAIN_RULE.match(rule.pattern)
            if m:
                hide_exceptions.append((rule.page_options, ascii_domain(m.group(1))))
            continue
        converted = webkit_network_rules(rule)
        (exceptions if rule.allow else importants if rule.important else blocks).extend(converted)
    network_lists = []
    per_list = WEBKIT_LIST_SIZE - len(exceptions) - len(importants)
    if per_list < 1000:
        sys.exit("too many exception rules for WebKit's list size")
    for part in chunks(blocks, per_list):
        network_lists.append(part + [TOP_FRAME_ALLOWED] + exceptions + importants)

    cosmetic = []
    plain_generic = [s for s in generic if s not in generic_exceptions]
    for part in chunks(plain_generic, SELECTORS_PER_RULE):
        cosmetic.append({"trigger": {"url-filter": "^https?://"},
                         "action": {"type": "css-display-none", "selector": ", ".join(part)}})
    for selector in generic:
        if selector in generic_exceptions:
            cosmetic.append({"trigger": {"url-filter": "^https?://",
                                         "unless-domain": webkit_domains(sorted(generic_exceptions[selector]))},
                             "action": {"type": "css-display-none", "selector": selector}})
    for kind, d in sorted(hide_exceptions):
        if kind == "generichide":
            cosmetic.append({"trigger": {"url-filter": ".*", "if-domain": ["*" + d]},
                             "action": {"type": "ignore-previous-rules"}})
    by_domains = defaultdict(list)
    for selector, domains in specific.items():
        kept = sorted(d for d in domains if selector not in generic_exceptions or d not in generic_exceptions[selector])
        if kept:
            by_domains[tuple(kept)].append(selector)
    for domains, selectors in sorted(by_domains.items()):
        for part in chunks(sorted(selectors), SELECTORS_PER_RULE):
            cosmetic.append({"trigger": {"url-filter": "^https?://", "if-domain": webkit_domains(domains)},
                             "action": {"type": "css-display-none", "selector": ", ".join(part)}})
    for kind, d in sorted(hide_exceptions):
        if kind == "elemhide":
            cosmetic.append({"trigger": {"url-filter": ".*", "if-domain": ["*" + d]},
                             "action": {"type": "ignore-previous-rules"}})
    cosmetic_lists = list(chunks(cosmetic, WEBKIT_LIST_SIZE))

    IOS_RES.mkdir(parents=True, exist_ok=True)
    for old in list(IOS_RES.glob("rules-*.json")) + [IOS_RES / "blocklist-webkit.json"]:
        old.unlink(missing_ok=True)
    manifest = []
    for prefix, lists_out in (("network", network_lists), ("cosmetic", cosmetic_lists)):
        for i, rules in enumerate(lists_out, 1):
            name = f"rules-{prefix}-{i}"
            text = json.dumps(rules, separators=(",", ":")) + "\n"
            (IOS_RES / f"{name}.json").write_text(text, encoding="utf-8")
            # The app compiles a list again only when its contents change.
            digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
            manifest.append({"name": name, "rules": len(rules), "sha": digest})
    (IOS_RES / "rules-manifest.json").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    all_domains = sorted(any_party_domains | third_party_domains)
    (IOS_RES / "blocklist-domains.txt").write_text("\n".join(all_domains) + "\n", encoding="utf-8")
    (IOS_RES / "popup-domains.txt").write_text("\n".join(sorted(minimise(popup_domains))) + "\n", encoding="utf-8")

    # ---- Android ----
    ANDROID_ASSETS.mkdir(parents=True, exist_ok=True)
    (ANDROID_ASSETS / "blocklist-domains.txt").unlink(missing_ok=True)
    lines = ["# One Browser network filters, made by tools/build_blocklists.py. Do not edit.",
             "# D<tab>domain: any party. T<tab>domain: third party only.",
             "# B|A|I<tab>types<tab>party<tab>domains<tab>flags<tab>pattern: block, allow, important."]
    lines += [f"D\t{d}" for d in sorted(any_party_domains)]
    lines += [f"T\t{d}" for d in sorted(third_party_domains)]
    lines += [android_network_line(r) for r in network]
    (ANDROID_ASSETS / "filters.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    cos = ["# One Browser element hiding, made by tools/build_blocklists.py. Do not edit.",
           "# G<tab>selector: every site. S<tab>domains<tab>selector: those sites.",
           "# X<tab>domains<tab>selector: don't apply that generic selector on those sites."]
    cos += [f"G\t{s}" for s in generic]
    cos += [f"S\t{','.join(sorted(d))}\t{s}" for s, d in sorted(specific.items())]
    cos += [f"X\t{','.join(sorted(d))}\t{s}" for s, d in sorted(generic_exceptions.items()) if s in generic]
    (ANDROID_ASSETS / "cosmetic.txt").write_text("\n".join(cos) + "\n", encoding="utf-8")

    total_webkit = sum(len(x) for x in network_lists) + len(cosmetic)
    print(f"{len(all_domains)} domains, {len(network)} pattern rules, {len(generic)} generic and "
          f"{len(specific)} site-specific hiding selectors; {len(manifest)} WebKit lists, {total_webkit} WebKit rules")
    if args.stats:
        for key, value in sorted(STATS.items()):
            print(f"  {key}: {value}")


if __name__ == "__main__":
    main()
