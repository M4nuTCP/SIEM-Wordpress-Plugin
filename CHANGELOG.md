# Changelog

## 1.4.7 - First open-source release

SIEM WordPress is a security plugin that reports to a panel you host yourself, [SIEM WordPress Core](https://github.com/M4nuTCP/SIEM-Wordpress-Core).

- **Alerts**: brute-force logins, suspicious queries, scanners, PHP files in uploads, edits in the file editor, new administrators, permission changes, and plugin, theme and core changes.
- **Firewall**: blocks IPv4 and IPv6 addresses and CIDR ranges, with exact durations or permanently, before WordPress loads.
- **Hardening**: renamed login URL, login attempt limit, XML-RPC and REST API restrictions, protection against user enumeration and protected common paths.
- **Real visitor IP** behind Cloudflare and trusted proxies.
- **Connection to your own Core**: by pairing code, by assisted connection or in bulk with `wp siem-wordpress connect`. There is no default backend.
- **Central management** from the panel: block rules, whitelists, inventory, updates and delegated login to wp-admin.
- **Delivery**: failed alerts are retried with increasing waits, and calls pause when the Core does not answer.
- **Credential rotation** signed with your own Ed25519 key.
