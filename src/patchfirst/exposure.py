"""The set of internet-facing hosts the user supplies with --exposed.

An entry is a host name / FQDN, a single IP address (IPv4 or IPv6) or a network in CIDR
notation. Addresses are compared as `ipaddress` objects, not as text, so IPv6 spellings
(`2001:DB8::1`, `2001:db8:0:0:0:0:0:1`) match each other.
"""

import ipaddress
import re
from collections.abc import Collection, Iterable
from dataclasses import dataclass
from functools import lru_cache

from patchfirst.models import normalize_host

type IpAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
type IpNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# Something that is clearly meant as an address (digits and dots, or containing a colon) but
# does not parse is reported as a typo instead of being silently treated as a host name.
_LOOKS_LIKE_ADDRESS = re.compile(r"[\d.]+|.*:.*")


_WHITESPACE = re.compile(r"\s")


@lru_cache(maxsize=8192)
def _as_ip(text: str) -> IpAddress | None:
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


@dataclass(frozen=True, slots=True)
class ExposedHosts:
    names: frozenset[str] = frozenset()
    addresses: frozenset[IpAddress] = frozenset()
    networks: tuple[IpNetwork, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.names or self.addresses or self.networks)

    @classmethod
    def from_entries(cls, entries: Iterable[str]) -> "ExposedHosts":
        """Build from plain strings; anything that is not a valid address or network is a name."""
        names: set[str] = set()
        addresses: set[IpAddress] = set()
        networks: list[IpNetwork] = []
        for raw in entries:
            entry = normalize_host(raw)
            if not entry:
                continue
            parsed = _parse_entry(entry)
            if isinstance(parsed, str):
                names.add(parsed)
            elif isinstance(parsed, ipaddress.IPv4Network | ipaddress.IPv6Network):
                networks.append(parsed)
            elif parsed is not None:
                addresses.add(parsed)
            else:
                names.add(entry)
        return cls(frozenset(names), frozenset(addresses), tuple(dict.fromkeys(networks)))

    def matches(self, host_names: Collection[str]) -> bool:
        """True if any of the (normalised) names or addresses of one host is listed."""
        if not self:
            return False
        for name in host_names:
            if name in self.names:
                return True
            ip = _as_ip(name)
            if ip is not None and (
                ip in self.addresses or any(ip in network for network in self.networks)
            ):
                return True
        return False

    def unmatched(self, scanned_names: Collection[str]) -> list[str]:
        """Entries that match none of the scanned hosts, as text, for the user's warning."""
        scanned = set(scanned_names)
        scanned_ips = [ip for ip in map(_as_ip, scanned) if ip is not None]
        missing = [name for name in self.names if name not in scanned]
        missing += [str(ip) for ip in self.addresses if ip not in scanned_ips]
        missing += [str(net) for net in self.networks if not any(ip in net for ip in scanned_ips)]
        return sorted(missing)


def parse_exposed_text(text: str) -> tuple[ExposedHosts, list[tuple[int, str]]]:
    """Parse the contents of an --exposed file.

    One entry per line; `#` starts a comment. Returns the hosts plus (line number, entry) for
    every line that was not usable, so the caller can warn without stopping.
    """
    names: set[str] = set()
    addresses: set[IpAddress] = set()
    networks: list[IpNetwork] = []
    invalid: list[tuple[int, str]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        entry = normalize_host(line.split("#", 1)[0])
        if not entry:
            continue
        parsed = _parse_entry(entry)
        if parsed is None:
            invalid.append((number, line.split("#", 1)[0].strip()))
        elif isinstance(parsed, str):
            names.add(parsed)
        elif isinstance(parsed, ipaddress.IPv4Network | ipaddress.IPv6Network):
            networks.append(parsed)
        else:
            addresses.add(parsed)
    return ExposedHosts(frozenset(names), frozenset(addresses), tuple(dict.fromkeys(networks))), (
        invalid
    )


def _parse_entry(entry: str) -> IpAddress | IpNetwork | str | None:
    """A network, an address, a host name (str), or None if the entry is unusable."""
    if "/" in entry:
        try:
            # strict=False: `203.0.113.5/24` means the network that address sits in.
            return ipaddress.ip_network(entry, strict=False)
        except ValueError:
            return None
    ip = _as_ip(entry)
    if ip is not None:
        return ip
    if _LOOKS_LIKE_ADDRESS.fullmatch(entry) or _WHITESPACE.search(entry):
        return None  # a host name has no spaces
    return entry
