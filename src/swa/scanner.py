import http.client
import socket
import ssl
from urllib.parse import urljoin, urlsplit

from swa.checks import Finding, evaluate_cookies, evaluate_headers
from swa.cors import PROBE_ORIGIN, evaluate_cors
from swa.policy import evaluate_http_policy
from swa.tls import evaluate_tls_certificate
from swa.securitytxt import MAX_SECURITY_TXT_BYTES, evaluate_security_txt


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


def _tls_findings(cert, protocol, hostname):
    return evaluate_tls_certificate(cert, protocol, hostname)

def _https_request(url, hostname, pinned_ip, request_headers=None, body_limit=None):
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
            request_headers_out = {"User-Agent": USER_AGENT, "Connection": "close"}
            if request_headers:
                request_headers_out.update(request_headers)
            connection.request("GET", path, headers=request_headers_out)
            # Capture negotiated TLS details before getresponse() can close
            # the socket for a Connection: close response.
            tls_socket = connection.sock
            cert = tls_socket.getpeercert()
            protocol = tls_socket.version()
            response = connection.getresponse()

            if response.status in (301, 302, 303, 307, 308):
                location = response.getheader("Location")
                if not location:
                    if body_limit is not None:
                        body = response.read(body_limit + 1)
                        if body_limit is not None:
                body = response.read(body_limit + 1)
                return response.status, response.headers, cert, protocol, body[:body_limit], len(body) > body_limit
            return response.status, response.headers, cert, protocol, body[:body_limit], len(body) > body_limit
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
        findings.extend(_tls_findings(cert, protocol, hostname))
        try:
            _, cors_headers, _, _ = _https_request(
                url, hostname, pinned_ip,
                {"Origin": PROBE_ORIGIN},
            )
            findings.extend(evaluate_cors(cors_headers))
        except (OSError, ssl.SSLError, http.client.HTTPException, ValueError) as exc:
            findings.append(Finding(
                "cors.probe", "CORS probe", "WARN", "LOW",
                f"The controlled CORS request could not be completed: {type(exc).__name__}.",
                "Review CORS manually or retry when the target is available.",
                "Probe failed; no CORS conclusion drawn.",
            ))
        try:
            security_status, security_headers, _, _, security_body, truncated = _https_request(
                f"https://{hostname}/.well-known/security.txt",
                hostname, pinned_ip, body_limit=MAX_SECURITY_TXT_BYTES,
            )
            findings.extend(evaluate_security_txt(
                security_status, security_headers, security_body, truncated=truncated
            ))
        except (OSError, ssl.SSLError, http.client.HTTPException, ValueError) as exc:
            findings.append(Finding(
                "securitytxt.probe", "security.txt probe", "WARN", "LOW",
                f"The well-known security.txt request could not be completed: {type(exc).__name__}.",
                "Review the well-known security.txt resource manually or retry when the target is available.",
                "Probe failed; no document conclusion drawn.",
            ))
        return findings
    except (OSError, ssl.SSLError, http.client.HTTPException, ValueError) as exc:
        return [Finding(
            "https.response", "HTTPS availability", "FAIL", "HIGH",
            f"HTTPS request failed: {type(exc).__name__}.",
            "Check DNS, network, certificate and HTTPS listener.",
            str(exc)[:160]
        )]
