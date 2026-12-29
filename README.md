<p align="center">
  <img src="assets/logo.svg" alt="" width="84" height="84">
</p>

<h1 align="center">SIEM WordPress Plugin</h1>

<p align="center">
  Detects attacks on your WordPress site, blocks them and reports to your own panel.
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: GPL-2.0-or-later" src="https://img.shields.io/badge/license-GPL--2.0--or--later-0f766e"></a>
  <img alt="WordPress 6.2 or later" src="https://img.shields.io/badge/WordPress-6.2%2B-334155">
  <img alt="PHP 7.4 or later" src="https://img.shields.io/badge/PHP-7.4%2B-334155">
</p>

<p align="center">
  <a href="https://github.com/M4nuTCP/SIEM-Wordpress-Plugin/releases/latest">Download</a> ·
  <a href="https://github.com/M4nuTCP/SIEM-Wordpress-Core">Panel</a> ·
  <a href="https://m4nutcp.github.io/SIEM-Wordpress-DOCS/">Documentation</a>
</p>

![Plugin dashboard inside wp-admin](docs/screenshots/dashboard.webp)

## What it does

- **Detects** brute-force logins, SQL injection attempts, scanners, uploaded PHP files, edited files and new administrators.
- **Blocks** IP addresses and ranges with a firewall that runs before WordPress loads.
- **Hardens** the site: hidden login URL, XML-RPC and REST API limits, login attempt limits.
- **Reports** every event to your [SIEM WordPress Core](https://github.com/M4nuTCP/SIEM-Wordpress-Core) panel, and to nobody else. Until you connect it, it makes no remote calls.

| Alerts | Mitigation |
|---|---|
| ![Alerts screen](docs/screenshots/alerts.webp) | ![Blocked IP addresses](docs/screenshots/mitigation.webp) |
| **Hardening** | **Connection** |
| ![Hardening options](docs/screenshots/hardening.webp) | ![Connection screen](docs/screenshots/connect.webp) |

## Install it

**You need**

- WordPress 6.2 or later (single site, not Multisite) and PHP 7.4 or later
- HTTPS on the site
- Your own [SIEM WordPress Core](https://github.com/M4nuTCP/SIEM-Wordpress-Core) panel

**Steps**

1. Download [`siem-wordpress.zip`](https://github.com/M4nuTCP/SIEM-Wordpress-Plugin/releases/latest/download/siem-wordpress.zip).
2. In WordPress, open **Plugins > Add New Plugin > Upload Plugin**, choose the file and activate it.
3. Open **SIEM WordPress** and enter the address of your backend, or set it in `wp-config.php`:

   ```php
   define( 'SIEMWP_BASE_URL', 'https://YOUR-PROJECT.supabase.co/functions/v1' );
   ```

4. Add the site in your panel and enter the Site ID and pairing code it gives you.

Have many sites? Connect them from the command line:

```bash
wp siem-wordpress connect --pairing-key=<key-from-your-panel>
```

All the options are in [docs/CONFIGURATION.md](docs/CONFIGURATION.md). To update, download the new ZIP and upload it the same way: the plugin is not in the WordPress.org directory.

## Development

```bash
sh tests/run-ipv6-tests.sh   # full PHP suite, no WordPress needed
bin/build-release.sh         # builds siem-wordpress.zip (Linux)
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Report vulnerabilities privately, as explained in [SECURITY.md](SECURITY.md).

## License

[GPL-2.0-or-later](LICENSE)

WordPress is a registered trademark of the WordPress Foundation. This project is not affiliated with it or endorsed by it.
