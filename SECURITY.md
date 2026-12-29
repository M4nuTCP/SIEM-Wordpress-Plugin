# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub: open the **Security** tab of this repository and choose **Report a vulnerability** (private security advisories). Do not open a public issue or pull request for a vulnerability.

Include the plugin version, the WordPress and PHP versions, the steps to reproduce, and the impact you observed. Use a test site; do not access data that is not yours.

This is a community-maintained project, so response times are best effort. We will acknowledge the report, work on a fix with you and credit you in the advisory if you wish.

## Scope

In scope: the plugin code in this repository (firewall, hardening, pairing, delegated login, REST endpoints, credential handling) and its contract with the backend. Issues in the panel or the Edge Functions belong in [M4nuTCP/SIEM-Wordpress-Core](https://github.com/M4nuTCP/SIEM-Wordpress-Core).

Out of scope: misconfiguration of your own site or server, and findings that need administrator access to WordPress that the product already grants.
