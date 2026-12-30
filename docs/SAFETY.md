# Safety and Scope

Use only against systems you own or are explicitly authorized to assess. Version 1.0 performs one HTTPS GET to the supplied path and a TLS handshake. Redirects are restricted to HTTPS on the original hostname. Only standard ports are supported; localhost and non-global IP destinations are rejected. Cookie values are redacted. No crawling, port scanning, brute force, exploitation, fuzzing or state-changing requests are implemented.

DNS can change between validation and connection. This tool is not a substitute for a full security assessment.
