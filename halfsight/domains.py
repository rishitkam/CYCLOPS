"""
Registrable-domain (eTLD+1) logic, shared by the pipeline and the DNS detectors.

"The last two labels" is wrong for every country that registers names at the
third level: it folds uidai.gov.in and incometax.gov.in into one fake domain
"gov.in". This is a mini public-suffix list: compact and built in, because the
sensor sits behind a data diode and cannot download the real one. Suffixes not
listed here fall back to the bare TLD.
"""
from __future__ import annotations

import ipaddress

# ccTLD -> second-level labels under which the public registers names.
_CC_SECOND_LEVEL = {
    "in": "co gov nic ac edu res org net mil gen firm ind com bank ernet",
    "uk": "co org me ltd plc net ac gov sch nhs police mod",
    "au": "com net org edu gov asn id",
    "jp": "co or ne ac ad ed go gr lg",
    "br": "com net org gov edu mil art blog eco ind inf adv eng jus leg tv",
    "nz": "co net org govt ac school geek gen maori iwi mil cri health",
    "za": "co org net web gov ac edu law mil nom school",
    "kr": "co or ne re pe go ac hs ms es sc kg mil",
    "cn": "com net org gov edu ac mil",
    "tw": "com net org gov edu idv mil game ebiz club",
    "hk": "com net org gov edu idv",
    "sg": "com net org gov edu per",
    "my": "com net org gov edu mil name",
    "id": "co or go ac sch net web mil my biz desa",
    "th": "co or go ac in net mi",
    "tr": "com net org gov edu bel k12 av dr gen web biz info name tv pol mil",
    "mx": "com net org gob edu",
    "ar": "com net org gob gov edu int mil tur",
    "il": "co org net ac gov muni k12 idf",
    "ua": "com net org gov edu in kiev kyiv lviv kharkov odessa dp",
    "ru": "com net org pp msk spb ac edu gov int mil",
    # The rest of the corpus' third-level registries.
    "es": "com nom org gob edu", "pl": "com net org edu gov info waw biz",
    "co": "com net org gov edu nom mil", "ng": "com net org gov edu",
    "ve": "com co net org gob gov edu", "pe": "com net org gob edu nom",
    "vn": "com net org gov edu", "ke": "co or go ac ne sc",
    "do": "com net org gob gov edu", "pt": "com org edu gov",
    "pa": "com net org gob edu", "gt": "com net org gob edu",
    "uy": "com net org gub edu", "gh": "com org gov edu",
    "hn": "com net org gob edu", "mt": "com net org edu",
    "cr": "co or go ac ed fi sa", "sv": "com org gob edu",
    "pk": "com net org gov edu", "bd": "com net org gov edu ac",
    "lk": "com net org gov edu ac", "np": "com net org gov edu",
    "ph": "com net org gov edu", "eg": "com net org gov edu",
    "sa": "com net org gov edu", "ec": "com net org gob gov edu fin",
    "bo": "com net org gob edu", "py": "com net org gov edu",
}

# These mean the same thing under practically every ccTLD, so they count under
# all of them: otherwise <dga>.com.fj would be scored as "com" and slip through.
_ANY_CC_SECOND_LEVEL = frozenset("com co net org gov edu ac".split())

# Dynamic-DNS zones: each customer (or implant) owns the label below them, so
# they behave like public suffixes. Several DGA families live entirely here.
_DYNAMIC_DNS = (
    "ddns.net dyndns.org dyndns.biz dyndns.info dyndns.tv dyndns-home.com "
    "dyndns-ip.com dyndns-office.com dyndns-remote.com dyndns-server.com "
    "dyndns-web.com dyndns-work.com no-ip.com no-ip.org no-ip.biz no-ip.info "
    "noip.me duckdns.org hopto.org zapto.org sytes.net myftp.org myftp.biz "
    "myvnc.com serveftp.com servebeer.com servehttp.com redirectme.net "
    "bounceme.net dynserv.com yi.org mooo.com dynu.net dnsalias.com "
    "homeip.net changeip.com 3322.org afraid.org"
)

_SUFFIXES = frozenset(
    f"{sld}.{cc}" for cc, slds in _CC_SECOND_LEVEL.items() for sld in slds.split()
) | frozenset(_DYNAMIC_DNS.split())


def _clean(name: str) -> str:
    return (name or "").strip().strip(".").lower()


def _is_ip(name: str) -> bool:
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


# Names that never leave the building (RFC 6761/6762/8375 and common local suffixes).
_LOCAL_SUFFIXES = frozenset("local localdomain localhost lan home internal intranet corp private "
                            "test example invalid onion arpa workgroup domain".split())


def is_local_name(name: str) -> bool:
    """True when nobody outside could have registered this name, so malware cannot
    use it to find its server. Chrome looks up three random names at every start to
    detect DNS hijacking; on a local suffix they look exactly like a DGA."""
    d = _clean(name)
    return "." not in d or d.rsplit(".", 1)[-1] in _LOCAL_SUFFIXES


def public_suffix(name: str) -> str:
    """The part nobody owns: 'co.in' for www.sbi.co.in, 'com' for google.com."""
    d = _clean(name)
    if not d or _is_ip(d):
        return ""
    parts = d.split(".")
    two = ".".join(parts[-2:])
    generic_cc = (len(parts) >= 2 and len(parts[-1]) == 2
                  and parts[-2] in _ANY_CC_SECOND_LEVEL)
    return two if generic_cc or two in _SUFFIXES else parts[-1]


def registrable_domain(name: str) -> str:
    """eTLD+1. Bare suffixes, single labels, IPs and '' come back just cleaned."""
    d = _clean(name)
    suffix = public_suffix(d)
    if not suffix or d == suffix:
        return d
    return f"{d[:-len(suffix) - 1].rsplit('.', 1)[-1]}.{suffix}"


def registrable_label(name: str) -> str:
    """The label its owner chose, directly left of the suffix (first label if none)."""
    d = _clean(name)
    return d if _is_ip(d) else registrable_domain(d).split(".")[0]


def subdomain(name: str) -> str:
    """Everything left of the registrable domain, '' when there is nothing."""
    d = _clean(name)
    return d[:-len(registrable_domain(d))].strip(".") if d else ""
