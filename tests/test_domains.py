"""Registrable-domain logic and the DNS detectors that depend on it."""
import pytest

from halfsight.detectors.dga import DGAClassifier
from halfsight.detectors.dns_tunnel import DNSTunnelDetector
from halfsight.dga_model import registrable_label as model_label
from halfsight.domains import (public_suffix, registrable_domain,
                               registrable_label, subdomain)

DGA = "xk4mz9qp2vw7"


@pytest.mark.parametrize("name,suffix,domain,label,sub", [
    ("www.sbi.co.in", "co.in", "sbi.co.in", "sbi", "www"),
    ("UIDAI.gov.in.", "gov.in", "uidai.gov.in", "uidai", ""),
    ("a.news.bbc.co.uk", "co.uk", "bbc.co.uk", "bbc", "a.news"),
    ("x.bot.ddns.net", "ddns.net", "bot.ddns.net", "bot", "x"),
    ("static-cdn-1234.google.com", "com", "google.com", "google", "static-cdn-1234"),
    ("gov.in", "gov.in", "gov.in", "gov", ""),
    ("localhost", "localhost", "localhost", "localhost", ""),
    ("10.0.0.1", "", "10.0.0.1", "10.0.0.1", ""),
    ("", "", "", "", ""),
])
def test_domain_parts(name, suffix, domain, label, sub):
    assert (public_suffix(name), registrable_domain(name),
            registrable_label(name), subdomain(name)) == (suffix, domain, label, sub)
    assert model_label(name) == DGAClassifier._registrable_label(name) == label


@pytest.mark.parametrize("use_model", [True, False])
def test_prefix_or_country_suffix_does_not_evade_dga(use_model):
    clf = DGAClassifier(use_model=use_model)
    base = clf.score(DGA + ".com")
    assert base.is_dga
    for q in (f"www.{DGA}.com", f"{DGA}.co.in", f"www.{DGA}.co.uk", f"{DGA}.ddns.net",
              f"{DGA}.com.fj"):
        r = clf.score(q)
        assert r.is_dga and r.prob_dga == base.prob_dga, q


@pytest.mark.parametrize("use_model", [True, False])
@pytest.mark.parametrize("q", ["www.sbi.co.in", "uidai.gov.in", "mail.nic.in",
                               "news.bbc.co.uk", "static-cdn-1234.google.com"])
def test_benign_names_not_flagged(q, use_model):
    assert not DGAClassifier(use_model=use_model).score(q).is_dga


def test_tunnel_subdomain_needs_label_boundary():
    sub = DNSTunnelDetector._subdomain
    assert sub("notevil.com", "evil.com") == ""
    assert sub("a.b.evil.com", "evil.com") == "a.b"
    assert sub("evil.com", "evil.com") == ""


@pytest.mark.parametrize("qtype,exotic", [
    ("10", 1.0), ("65399", 1.0), ("TYPE65399", 1.0), ("TXT", 1.0),
    ("65", 0.0), ("12", 0.0), ("AAAA", 0.0), ("AAAA?", 0.0), ("A", 0.0),
])
def test_exotic_qtypes(qtype, exotic):
    qn = [f"h{i}.x.net" for i in range(20)]
    r = DNSTunnelDetector().analyze("x.net", qn, [qtype] * 20, 30.0)
    assert r.features["exotic_qtype_ratio"] == exotic


def test_an_afternoon_of_browsing_is_not_an_infection():
    """One real name in a hundred looks machine-made. Visiting many sites must not add up to an alarm."""
    from eval.name_rarity import machine
    plain = [f"{a}{b}.com" for a in ("green", "river", "happy", "metro", "royal", "sunny", "delhi", "north", "smart", "urban")
             for b in ("travels", "kitchen", "motors", "books", "clinic", "garden", "school", "sports", "bakery", "studio")]
    assert machine(plain + ["semnicneposilejte.cz", "crwdcntrl.net"]) == "nothing"


def test_a_burst_of_machine_made_names_is_loud_even_between_real_ones():
    from eval.name_rarity import machine
    made = ["hldorpxdaaxshby.com", "jfknphnhvuswl.net", "ycmrkcplnxrabu.org", "tvrstrynyvwstrtve.com", "wqerveybrstyhcerveantbe.com",
            "xk4mz9qp2vw7bnrt.co.in"]
    assert machine(made + [f"ministry{i}.gov.in" for i in range(10)]) == "loud"
