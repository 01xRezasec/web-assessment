"""TLS peer-certificate and negotiated-protocol analysis.

The HTTPS client performs chain and hostname verification during the TLS
handshake. This module reports the peer metadata exposed by Python's stdlib;
it does not claim to inspect every certificate-chain or cryptographic detail.
"""
from datetime import datetime, timezone

from swa.checks import Finding


def _certificate_time(value):
    if not value:
        return None
    return datetime.strptime(
        value, "%b %d %H:%M:%S %Y %Z"
    ).replace(tzinfo=timezone.utc)


def _distinguished_name(parts):
    values = []
    for rdn in parts or ():
        for key, value in rdn:
            if key in {"commonName", "organizationName"}:
                values.append(f"{key}={value}")
    return ", ".join(values[:4])


def evaluate_tls_certificate(cert, protocol, hostname, now=None):
    now = now or datetime.now(timezone.utc)
    findings = []

    not_before = _certificate_time(cert.get("notBefore"))
    not_after = _certificate_time(cert.get("notAfter"))
    if not_before:
        valid_now = not_before <= now
        findings.append(Finding(
            "tls.certificate.not-before", "Certificate validity start",
            "PASS" if valid_now else "FAIL",
            "INFO" if valid_now else "HIGH",
            "Certificate is within its validity start date."
            if valid_now else "Certificate is not yet valid.",
            "Check system time and replace certificates whose validity has not started.",
            cert.get("notBefore", ""),
        ))

    if not_after:
        days = (not_after - now).days
        status = "PASS" if days > 30 else "WARN" if days >= 0 else "FAIL"
        findings.append(Finding(
            "tls.certificate.expiry", "Certificate expiry", status,
            "INFO" if status == "PASS" else "MEDIUM" if status == "WARN" else "HIGH",
            f"Certificate expires in {days} days.",
            "Renew the certificate before it expires.",
            cert.get("notAfter", ""),
        ))
    else:
        findings.append(Finding(
            "tls.certificate.expiry", "Certificate expiry", "WARN", "MEDIUM",
            "The peer certificate validity end date was unavailable.",
            "Inspect the certificate with a trusted TLS diagnostic.",
            "notAfter unavailable",
        ))

    sans = cert.get("subjectAltName", ())
    dns_names = [value for kind, value in sans if kind == "DNS"]
    ip_names = [value for kind, value in sans if kind == "IP Address"]
    findings.append(Finding(
        "tls.certificate.san", "Subject Alternative Name",
        "PASS" if sans else "WARN", "INFO" if sans else "MEDIUM",
        f"Peer certificate exposes {len(dns_names)} DNS and {len(ip_names)} IP SAN entries."
        if sans else "No Subject Alternative Name entries were exposed by the TLS runtime.",
        "Use SAN entries for every intended DNS name or IP identity.",
        f"DNS SANs: {len(dns_names)}; IP SANs: {len(ip_names)}",
    ))

    issuer = _distinguished_name(cert.get("issuer"))
    findings.append(Finding(
        "tls.certificate.issuer", "Certificate issuer metadata",
        "PASS" if issuer else "WARN", "INFO" if issuer else "LOW",
        "Issuer distinguished-name metadata was available."
        if issuer else "Issuer metadata was unavailable.",
        "Confirm the certificate is issued by the expected public or organizational CA.",
        issuer or "Issuer unavailable",
    ))

    secure_protocol = protocol in ("TLSv1.2", "TLSv1.3")
    findings.append(Finding(
        "tls.protocol", "TLS protocol",
        "PASS" if secure_protocol else "WARN",
        "INFO" if secure_protocol else "HIGH",
        f"Negotiated {protocol or 'unknown'}.",
        "Configure TLS 1.2 or TLS 1.3.",
        protocol or "Unknown",
    ))
    findings.append(Finding(
        "tls.hostname-verification", "TLS hostname verification",
        "PASS", "INFO",
        f"TLS handshake completed with certificate verification for {hostname}.",
        "Keep certificate verification enabled for all assessment connections.",
        f"Verified hostname: {hostname}",
    ))
    return findings
