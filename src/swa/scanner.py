import http.client
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

from swa.checks import Finding, evaluate_cookies, evaluate_headers
from swa.policy import evaluate_http_policy


USER_AGENT = "ScaryNet-Web-Assessment/1.1.0-dev"
REQUEST_TIMEOUT = 10
MAX_REDIRECTS = 3


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Use a validated IP while retaining hostname-based TLS verification."""

    def __init__(self, hostname, pinned_ip, context, timeout=REQUEST_TIMEOUT):
        super().__init__(hostname, 443, timeout=timeout, context=context)
        self.pinned_ip = pinned_ip

    def connect(self):
        raw_socket = socket.create_connection(
            (self.pinned_ip, self.port), self.timeout, self.source_address
        )
        self.sock = self._context.wrap_socket(
            raw_socket, server_hostname=self.host
        )


def _tls_findings(cert, protocol):
    findings = []
    expiry = cert.get("notAfter")
    if expiry:
        expires_at = datetime.strptime(
            expiry, "%b %d %H:%M:%S %Y %Z"
        ).replace(tzinfo=timezone.utc)
        days = (expires_at - datetime.now(timezone.utc)).days
        status = "PASS" if days > 30 else "WARN" if days >= 0 else "FAIL"
        findings.append(Finding(
            "tls.expiry", "Certificate expiry", status,
            "INFO" if status == "PASS" else "MEDIUM",
            f"Certificate expires in {days} days.",
            "Renew the certificate before it expires.", expiry
        ))

    secure_protocol = protocol in ("TLSv1.2", "TLSv1.3")
    findings.append(Finding(
        "tls.protocol", "TLS protocol",
        "PASS" if secure_protocol else "WARN",
        "INFO" if secure_protocol else "HIGH",
        f"Negotiated {protocol}.",
        "Configure TLS 1.2 or TLS 1.3.", protocol or "Unknown"
    ))
    return findings


def _https_request(url, hostname, pinned_ip):
    context = ssl.create_default_context()
    current_url = url

    for redirect_count in range(MAX_REDIRECTS + 1):
        parsed = urlsplit(current_url)
        if (
            parsed.scheme != "https"
            or parsed.hostname != hostname
            or parsed.port not in (None, 443)
            or parsed.username
            or parsed.password
        ):
            raise ValueError("Out-of-scope redirect blocked.")

        connection = PinnedHTTPSConnection(
            hostname, pinned_ip, context, timeout=REQUEST_TIMEOUT
        )
        try:
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            connection.request(
                "GET", path,
                headers={"User-Agent": USER_AGENT, "Connection": "close"}
            )
            # Capture negotiated TLS details before getresponse() can close
            # the socket for a Connection: close response.
            tls_socket = connection.sock
            cert = tls_socket.getpeercert()
            protocol = tls_socket.version()
            response = connection.getresponse()

            if response.status in (301, 302, 303, 307, 308):
                location = response.getheader("Location")
                if not location:
                    return response.status, response.headers, cert, protocol
                if redirect_count >= MAX_REDIRECTS:
                    raise ValueError("Redirect limit exceeded.")

                next_url = urljoin(current_url, location)
                next_parts = urlsplit(next_url)
                if (
                    next_parts.scheme != "https"
                    or next_parts.hostname != hostname
                    or next_parts.port not in (None, 443)
                    or next_parts.username
                    or next_parts.password
                ):
                    raise ValueError("Out-of-scope redirect blocked.")
                current_url = next_url
                continue

            return response.status, response.headers, cert, protocol
        finally:
            connection.close()

    raise ValueError("Redirect limit exceeded.")


def assess(url, pinned_ips):
    hostname = urlsplit(url).hostname

    if not pinned_ips:
        return [Finding(
            "scope.address", "Validated destination", "FAIL", "HIGH",
            "No validated public IP address was supplied.",
            "Resolve and validate the target before assessment."
        )]

    # All connections use the validated IP. TLS SNI and certificate hostname
    # validation continue to use the original hostname.
    pinned_ip = pinned_ips[0]
    try:
        status, headers, cert, protocol = _https_request(
            url, hostname, pinned_ip
        )
        findings = [Finding(
            "https.response", "HTTPS availability",
            "PASS" if 200 <= status < 400 else "WARN", "INFO",
            f"HTTPS returned HTTP {status}.",
            "Investigate unexpected status codes.", str(status)
        )]
        findings.extend(
            item for item in evaluate_headers(headers)
            if item.check_id not in {
                "header.strict-transport-security",
                "header.content-security-policy",
            }
        )
        findings.extend(evaluate_http_policy(headers))
        findings.extend(evaluate_cookies(headers.get_all("Set-Cookie") or []))
        findings.extend(_tls_findings(cert, protocol))
        return findings
    except (OSError, ssl.SSLError, http.client.HTTPException, ValueError) as exc:
        return [Finding(
            "https.response", "HTTPS availability", "FAIL", "HIGH",
            f"HTTPS request failed: {type(exc).__name__}.",
            "Check DNS, network, certificate and HTTPS listener.",
            str(exc)[:160]
        )]
