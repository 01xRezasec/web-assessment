import ipaddress
import socket
from urllib.parse import urlsplit, urlunsplit


class ScopeError(ValueError):
    """Raised when a target is outside the supported assessment scope."""


def normalize_target(raw: str) -> str:
    value = raw.strip()
    if not value:
        raise ScopeError("Enter a hostname or HTTP(S) URL.")

    value = value if "://" in value else "https://" + value
    parsed = urlsplit(value)

    if parsed.scheme.lower() not in ("http", "https"):
        raise ScopeError("Only HTTP and HTTPS URLs are supported.")
    if not parsed.hostname or parsed.username or parsed.password:
        raise ScopeError("Enter a valid hostname without embedded credentials.")
    if parsed.fragment:
        raise ScopeError("URL fragments are not supported.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ScopeError("Invalid port.") from exc

    if port not in (None, 80, 443):
        raise ScopeError("Only standard ports 80 and 443 are supported.")

    hostname = parsed.hostname.rstrip(".")
    try:
        address = ipaddress.ip_address(hostname)
        host = address.compressed
        netloc = f"[{host}]" if address.version == 6 else host
    except ValueError:
        try:
            host = hostname.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ScopeError("Invalid internationalized hostname.") from exc
        if host == "localhost" or host.endswith(".localhost") or "." not in host:
            raise ScopeError("A public fully qualified hostname is required.")
        netloc = host

    return urlunsplit(("https", netloc, parsed.path or "/", parsed.query, ""))


def validate_public_target(url: str) -> tuple[str, ...]:
    """Resolve once, reject mixed/private answers, and return pinned public IPs."""
    hostname = urlsplit(url).hostname
    if not hostname:
        raise ScopeError("Target hostname is missing.")

    try:
        literal = ipaddress.ip_address(hostname)
        addresses = {literal.compressed}
    except ValueError:
        try:
            records = socket.getaddrinfo(
                hostname, 443, type=socket.SOCK_STREAM
            )
        except socket.gaierror as exc:
            raise ScopeError(f"DNS resolution failed: {exc}") from exc
        addresses = {record[4][0].split("%", 1)[0] for record in records}

    if not addresses:
        raise ScopeError("Target did not resolve to an IP address.")

    parsed_addresses = []
    for value in addresses:
        try:
            address = ipaddress.ip_address(value)
        except ValueError as exc:
            raise ScopeError("DNS returned an invalid IP address.") from exc
        if not address.is_global:
            raise ScopeError("Target resolves to a non-public IP address.")
        parsed_addresses.append(address.compressed)

    return tuple(sorted(parsed_addresses))
