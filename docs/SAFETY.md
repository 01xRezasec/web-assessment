# Safety and Scope

Use this tool only against systems you own or are explicitly authorized to assess.

Version 1.0 performs low-impact HTTPS GET requests to the supplied path, follows at most three redirects, and inspects the TLS session used for the HTTP request. Redirects must remain on HTTPS, the original hostname, and standard port 443.

The tool resolves the target before connecting, rejects the target if any returned address is not globally routable, and pins every connection to a validated IP address. TLS SNI and certificate hostname verification continue to use the original hostname. This reduces DNS-rebinding and time-of-check/time-of-use exposure.

Only standard ports 80 and 443 are accepted as input; all assessment traffic uses HTTPS on port 443. Localhost, single-label hostnames, and non-global IP destinations are rejected. Cookie values are never included in findings or reports.

The tool does not crawl pages, scan ports, brute-force credentials, exploit vulnerabilities, fuzz inputs, submit forms, or issue state-changing requests. It is not a substitute for a full security assessment. Network infrastructure and remote services may still behave unexpectedly; use only with explicit authorization.
