"""--exposed entries: host names, single addresses and CIDR networks.

Only documentation address ranges are used: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
and 2001:db8::/32.
"""

import pytest

from patchfirst.exposure import ExposedHosts, parse_exposed_text


def _hosts(text):
    hosts, invalid = parse_exposed_text(text)
    assert invalid == []
    return hosts


# --- networks -------------------------------------------------------------------------------


def test_ipv4_cidr_matches_addresses_inside_only():
    hosts = _hosts("203.0.113.0/24\n")
    assert hosts.matches({"203.0.113.7"})
    assert hosts.matches({"203.0.113.255"})
    assert not hosts.matches({"203.0.114.1"})
    assert not hosts.matches({"198.51.100.7"})


def test_ipv6_cidr_matches_addresses_inside_only():
    hosts = _hosts("2001:db8::/32\n")
    assert hosts.matches({"2001:db8:abcd::1"})
    assert hosts.matches({"2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"})
    assert not hosts.matches({"2001:db9::1"})


def test_ipv4_network_never_matches_ipv6_and_vice_versa():
    assert not _hosts("192.0.2.0/24\n").matches({"2001:db8::1"})
    assert not _hosts("2001:db8::/32\n").matches({"192.0.2.1"})


def test_host_bits_in_a_network_are_tolerated():
    hosts = _hosts("203.0.113.5/24\n")  # means the network that address sits in
    assert hosts.matches({"203.0.113.200"})


def test_single_host_networks():
    assert _hosts("192.0.2.9/32\n").matches({"192.0.2.9"})
    assert not _hosts("192.0.2.9/32\n").matches({"192.0.2.10"})
    assert _hosts("2001:db8::9/128\n").matches({"2001:db8::9"})


# --- single addresses and names -------------------------------------------------------------


@pytest.mark.parametrize("scan_name", ["2001:db8::1", "2001:db8:0:0:0:0:0:1", "2001:0DB8::0001"])
def test_ipv6_addresses_match_whatever_their_spelling(scan_name):
    # the scan host names are normalised to lower case by Finding.host_names(); the address
    # comparison itself does not depend on text form
    assert _hosts("2001:DB8:0::1\n").matches({scan_name.lower()})


def test_single_ipv4_address_and_names_still_work():
    hosts = _hosts("192.0.2.10\nApp01.Lab.Example.\n")
    assert hosts.matches({"192.0.2.10"})
    assert hosts.matches({"app01.lab.example"})
    assert not hosts.matches({"192.0.2.11", "app02.lab.example"})


def test_a_host_matches_through_any_of_its_names():
    hosts = _hosts("198.51.100.0/24\n")
    assert hosts.matches({"web01.lab.example", "198.51.100.20"})  # FQDN host, IP alias
    assert not hosts.matches({"web01.lab.example"})


def test_empty_hosts_match_nothing():
    assert not ExposedHosts().matches({"192.0.2.10"})
    assert not ExposedHosts()


# --- mixed file, comments, bad lines --------------------------------------------------------


def test_mixed_file():
    hosts = _hosts(
        "# internet-facing\n"
        "192.0.2.0/24   # dmz\n"
        "\n"
        "198.51.100.77\n"
        "2001:db8:1::/48\n"
        "www.lab.example\n"
    )
    assert hosts.matches({"192.0.2.99"})
    assert hosts.matches({"198.51.100.77"})
    assert not hosts.matches({"198.51.100.78"})
    assert hosts.matches({"2001:db8:1:5::1"})
    assert hosts.matches({"www.lab.example"})


def test_invalid_lines_are_reported_with_their_line_number_and_skipped():
    text = (
        "192.0.2.0/24\n"  # 1 fine
        "203.0.113.0/33\n"  # 2 bad prefix length
        "999.0.0.1\n"  # 3 not an address
        "\n"  # 4
        "2001:db8::zz\n"  # 5 not an address
        "198.51.100.0/24/8\n"  # 6 two slashes
        "192.0.2\n"  # 7 truncated address
        "# just a comment\n"  # 8
        "ok.lab.example\n"  # 9 fine
        "203.0.113.0/abc  # why\n"  # 10 bad prefix
        "bogus 999.1.1.1\n"  # 11 spaces: not a host name either
        "web 01.lab.example\n"  # 12
    )
    hosts, invalid = parse_exposed_text(text)
    assert invalid == [
        (2, "203.0.113.0/33"),
        (3, "999.0.0.1"),
        (5, "2001:db8::zz"),
        (6, "198.51.100.0/24/8"),
        (7, "192.0.2"),
        (10, "203.0.113.0/abc"),
        (11, "bogus 999.1.1.1"),
        (12, "web 01.lab.example"),
    ]
    assert hosts.matches({"192.0.2.5"})  # the good lines still count
    assert hosts.matches({"ok.lab.example"})


def test_duplicate_entries_are_harmless():
    hosts, invalid = parse_exposed_text("192.0.2.0/24\n192.0.2.0/24\n192.0.2.9\n192.0.2.9\n")
    assert invalid == []
    assert len(hosts.networks) == 1 and len(hosts.addresses) == 1


# --- unmatched entries ----------------------------------------------------------------------


def test_unmatched_reports_networks_addresses_and_names():
    hosts = _hosts("192.0.2.0/24\n198.51.100.0/24\n203.0.113.5\nweb.lab.example\ndb.lab.example\n")
    scanned = {"192.0.2.10", "web.lab.example"}
    assert hosts.unmatched(scanned) == ["198.51.100.0/24", "203.0.113.5", "db.lab.example"]


def test_from_entries_accepts_plain_strings():
    hosts = ExposedHosts.from_entries(["192.0.2.0/24", " APP01 ", "", "2001:db8::/32"])
    assert hosts.matches({"192.0.2.3"})
    assert hosts.matches({"app01"})
    assert hosts.matches({"2001:db8::5"})
