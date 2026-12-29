=== SIEM WordPress ===
Contributors: siemwordpress
Tags: security, siem, firewall, monitoring, intrusion-detection
Requires at least: 6.2
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 1.4.7
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Detects attacks on your WordPress site, blocks them and reports to your own self-hosted SIEM WordPress Core panel.

== Description ==
SIEM WordPress watches what happens on your site, blocks attackers with its own firewall and sends every security event to a panel that you host: [SIEM WordPress Core](https://github.com/M4nuTCP/SIEM-Wordpress-Core).

There is no hosted service and no account to create. The plugin has no default backend: until you configure the URL of your Core it makes no remote calls to any backend.

= Features =
* **Alerts** for brute-force logins, suspicious queries (SQL injection and similar), vulnerability scanners, PHP files in uploads, edits in the file editor, new administrators, permission changes, and plugin, theme and core changes.
* **Firewall** that blocks IPv4 and IPv6 addresses and CIDR ranges, with exact durations or permanently, and that also runs before WordPress loads.
* **Hardening**: renamed login URL, login attempt limit, XML-RPC and REST API restrictions, protection against user enumeration, protected common paths, hidden WordPress version and login errors.
* **Central management** from your Core panel: rules, whitelists, inventory of plugins and themes, updates and one-click delegated login to wp-admin.
* **Delivery you can rely on**: failed alerts are queued and retried with increasing waits, and calls pause for a while when the Core does not answer.

= Requirements =
* WordPress 6.2 or later and PHP 7.4 or later. On older WordPress versions the plugin stays inactive.
* A single-site installation. WordPress Multisite is not supported, and activation is blocked there.
* Your own SIEM WordPress Core, reachable from the web server over HTTPS.

= External Services =
The plugin talks only to the SIEM WordPress Core whose URL you configure, for example `https://<project-ref>.supabase.co/functions/v1` on your own Supabase project. Nothing is sent to the authors of the plugin or to any other third party. Apart from that, it makes requests to your own site (to start WP-Cron and to check that PHP does not run in uploads) and a DNS lookup of your own host name to detect Cloudflare.

* **What the service is used for:** pairing and unpairing, heartbeats, connection tests, security alerts, inventory sync and mitigation policies.
* **Endpoints used, relative to the URL you configure:**
  * `/pair-plugin`, `/unpair-plugin` (connect and disconnect the site).
  * `/heartbeat` (periodic health check).
  * `/connection-test` (manual connection test).
  * `/scan-site-info` (inventory sync).
  * `/generic-alert`, `/brute-force-alert`, `/file-security-alert`, `/manage-user`, `/user-management-alert`, `/permission-change-alert`, `/file-editor-alert`, `/plugin-change-alert`, `/theme-change-alert`, `/core-update-alert`, `/suspicious-query-alert`, `/scanner-detected-alert` (security alerts).
  * `/mitigation-config`, `/mitigation-update` (mitigation policies, blocks and unblocks).
  * `/delegated-login-callback` (audit record of a delegated wp-admin login).
* **What data is sent and when:**
  * Pairing and unpairing: site ID and pairing code, linking token or bulk pairing key, the site URL and home URL, the plugin, WordPress and PHP versions, and the whitelisted IP addresses.
  * Heartbeat, on a schedule: site ID, URLs, site name, language, time zone, theme, and the plugin, WordPress and PHP versions.
  * Alerts, when a security event is detected: site ID, type, severity, time and the details of the event. These can include personal data such as IP addresses, user agents, and the user names and e-mail addresses of the accounts involved.
  * Inventory, daily and after changes: installed plugins, themes and WordPress core, and server versions.
  * Mitigation, when rules are synced or applied: site ID, action, IP address, reason and duration.
  * Delegated login, when your panel asks for it: the list of administrators (user name, display name and masked e-mail address), and the user and IP address of each access.
* **Who is responsible for the data:** the operator of the Core you configure, which is normally you. If other people use your site, mention it in your privacy policy.

WordPress is a registered trademark of the WordPress Foundation. This project is not affiliated with or endorsed by the WordPress Foundation.

== Installation ==
1. Download `siem-wordpress.zip` from the [latest release](https://github.com/M4nuTCP/SIEM-Wordpress-Plugin/releases/latest). To check the download, compare it with `siem-wordpress.zip.sha256`.
2. In WordPress, open **Plugins > Add New Plugin > Upload Plugin**, choose the file and activate the plugin.
3. Open **SIEM WordPress** and enter the backend URL of your Core, or define it in `wp-config.php`: `define( 'SIEMWP_BASE_URL', 'https://<project-ref>.supabase.co/functions/v1' );`
4. Add the site in your Core panel and enter the Site ID and Pairing Code it gives you.

To connect many sites from the command line, create a bulk pairing key in the panel and run `wp siem-wordpress connect --pairing-key=<key>` on each one.

All the options are described in `docs/CONFIGURATION.md`, inside the plugin folder.

== Frequently Asked Questions ==

= Do I need a SIEM WordPress Core backend? =
Yes. Without it the plugin cannot be paired and has nowhere to send its events. Core is open source and you host it yourself: see [SIEM WordPress Core](https://github.com/M4nuTCP/SIEM-Wordpress-Core).

= How do I update the plugin? =
Download the new `siem-wordpress.zip` from the [releases page](https://github.com/M4nuTCP/SIEM-Wordpress-Plugin/releases/latest) and upload it again in **Plugins > Add New Plugin > Upload Plugin**. WordPress offers to replace the current version and keeps the settings and the connection. The plugin is not in the WordPress.org directory, so WordPress does not announce its new versions.

= Will the plugin slow down my site? =
The firewall checks each request against data stored on your own server. Alerts are sent with a short timeout, failed ones are retried in the background, and after several failures in a row the plugin stops calling the Core for 15 minutes.

= Can I disable certain alerts? =
Notification rules and mitigation thresholds per alert type are managed in the SIEM WordPress Core panel. On the site you can also whitelist IP addresses so their events do not create alerts.

= How does the assisted connection work? =
From the panel you can start an assisted connection instead of copying a Site ID and a Pairing Code. The panel issues a single-use linking token that lasts 15 minutes and hands it to this site with a POST to wp-admin; the plugin keeps it in a transient tied to your user account and shows a confirmation card with the organization and the registered domain. The token is never placed in a URL or in the page. To confirm, you need your current WordPress password; the plugin then exchanges the token for the site credentials, server to server. The exchange only succeeds when the URL of this site matches the domain registered in the panel, and the token is discarded after three failed confirmations. The origin of your panel has to be configured first, in **SIEM WordPress > Settings > Backend**.

= How do remote updates interact with WordPress automatic updates? =
The update settings and exclusions of your Core panel only control the updates requested from the panel. WordPress keeps its own automatic-update preferences for plugins and themes, and pairing does not change them. Disabling an update or excluding a component in the panel does not disable native WordPress updates; manage those separately in WordPress. Remote updates use WordPress's own upgrader and return a retryable failure while a native background update is running.

= What happens when I uninstall the plugin? =
Its settings, firewall files, `.htaccess` blocks and scheduled tasks are removed. A copy of the pairing data stays in the database so that a later reinstall can restore the connection. To remove that too, set the option `siemwp_uninstall_full_purge` to `1` before uninstalling.

= How does delegated login decide a request really came over HTTPS? (trust model) =
The `/sso` gate and the plugin's HTTPS shim only believe forwarded headers (`X-Forwarded-Proto`, `X-Forwarded-SSL`) when the immediate network hop (`REMOTE_ADDR`) is a trusted proxy. Trusted means: an entry you configured in the `siemwp_trusted_proxies` option (IPs or CIDRs; recommended, keep it to the minimal real ranges of your proxy/CDN), or a private/reserved address, which is auto-trusted by default for compatibility with same-host reverse proxies. `X-Forwarded-Proto` is authoritative and fail-closed: any non-`https` segment rejects the request and `X-Forwarded-SSL: on` cannot override it. If a client could reach your origin directly from the private network, disable the automatic trust by returning `false` from the `siemwp_trust_private_proxies` filter (e.g. in a mu-plugin) and declare your proxies explicitly. Direct internet connections must satisfy `is_ssl()`. Cloudflare detection and the proxies declared in the SIEM WordPress panel (see the next question) only affect which client IP is used; they never make the HTTPS shim or the `/sso` gate trust forwarded headers.

= How does SIEM WordPress find the real visitor IP behind Cloudflare? =
By default (mode "Automatic"), when the connecting address (`REMOTE_ADDR`) is in Cloudflare's published IP ranges, the client IP is taken only from `CF-Connecting-IP` (or `CF-Connecting-IPv6` when Cloudflare sends a pseudo-IPv4 address); `X-Forwarded-For`, `X-Real-IP` and `Forwarded` are ignored, and Cloudflare Worker subrequests (`CF-Worker` header) keep the connecting address. Separately, the plugin samples public requests (about one per minute) and marks the site as behind Cloudflare once at least 20 of them in 24 hours arrive through Cloudflare with a visitor `CF-Connecting-IP` (Worker subrequests are not counted) and the site's own host name (the WordPress address stored in the database) resolves in public DNS only to Cloudflare addresses. The DNS check runs in WP-Cron, at most once a day and only on sites that see Cloudflare traffic, and keeps someone else's traffic from switching this on or off. If the host name cannot be resolved (no outbound DNS, or WP-Cron disabled), the site is never marked automatically: use "Always Cloudflare" in the panel. It returns to normal when the host name stops resolving to Cloudflare or after 7 days without Cloudflare traffic. On a site marked behind Cloudflare, Cloudflare edge addresses and the proxies declared in the panel are never auto-blocked. Residual risk: a Cloudflare Worker or Snippet in a zone that points at your origin can set `CF-Connecting-IP`; Worker subrequests are excluded through the `CF-Worker` header, and if the site does not use Cloudflare you can switch detection off from the panel. From the SIEM WordPress panel you can force the mode on ("Always Cloudflare"), switch it off and declare your own proxies (up to 32 IPs or CIDRs). The read-only "IP detection" card in SIEM WordPress > Mitigation shows the current mode, whether Cloudflare was detected and the IP the plugin sees for you. HTTPS detection is not affected.

= What is the HTTPS proxy shim and how do I disable it? =
When TLS terminates at a trusted proxy and the origin receives plain HTTP, WordPress' `is_ssl()` is false, and session cookies would be written (and later read) with the wrong scheme. On load, the plugin applies the standard WordPress reverse-proxy shim (it sets `$_SERVER['HTTPS']`), but only after the same fail-closed validation as the SSO gate (trusted hop + all-`https` forwarded chain; never from an untrusted direct client). This keeps `is_ssl()` consistent site-wide so delegated-login cookies always carry the `Secure` attribute and remain readable in wp-admin. To disable it, set the option `siemwp_https_proxy_shim` to `0` or return `false` from the `siemwp_https_proxy_shim` filter; the canonical `X-Forwarded-Proto` shim in `wp-config.php` remains a valid alternative. Deliberate fail-closed: with the shim disabled and TLS only at the proxy, `/sso` answers 400 rather than ever issuing a non-`Secure` admin cookie.

One-time note: on a site behind a TLS-terminating proxy that did **not** already have an `is_ssl()` shim, activating the plugin flips `is_ssl()` to true, so WordPress starts using the secure auth cookie. Admin sessions opened before the activation are invalidated once and those users are asked to log in again. If you already run the `X-Forwarded-Proto` shim in `wp-config.php`, nothing changes.

= What does the renamed login hide, and how do I make an exception? =
With the renamed login enabled, anonymous visitors get a 404 from wp-login.php and wp-admin, and WordPress no longer sends them to the renamed URL. Logged-in users still see it (for example in the log-out link), and so does anyone you show a "Log in" link to. Valid password-reset and personal-data links that point at wp-login.php still work. If a single sign-on or social login plugin needs to reach wp-login.php directly, return `true` from the `siemwp_allow_direct_wp_login` filter (arguments: the action WordPress will run and the request method) in a mu-plugin or early plugin code; it is evaluated on `init` priority 10. To send wp-admin pages that ask to log in again to the renamed URL as before, return `true` from `siemwp_reveal_login_on_auth_redirect`. The password form of protected posts and the confirmation link of personal-data requests use wp-login.php, so if your server, firewall or host blocks wp-login.php, let `?action=postpass` (POST) and `?action=confirmaction` (GET) through.

= How do I disable delegated login on my site? (kill switch) =
Set the option `siemwp_delegated_login_enabled` to `0`, or return `false` from the `siemwp_delegated_login_enabled` filter from code you control (a mu-plugin or your theme). The filter is evaluated on your site, so the panel cannot override it. While disabled, `/sso` answers 403 and no session can be created.

= How is the /sso rate limit enforced? =
Each redemption attempt atomically reserves one slot for the real client identity (resolved through the trusted proxy chain; IPv6 grouped by /64, IPv4 per host) in a fixed 300-second window, with a hard cap of 10 admitted attempts per identity and window; a concurrent burst cannot exceed it. A successful login refunds its slot, so only failures consume budget. The number of live rate-limit rows in `wp_options` is capped (oldest buckets are evicted deterministically, never merged into a shared bucket), and closed windows are swept hourly.

== Changelog ==

= 1.4.7 =
First open-source release.

* Security alerts, firewall and login hardening for WordPress, reported to your own SIEM WordPress Core.
* Backend URL, rotation public key and panel origin are configurable; there is no default backend.
* Pairing by code, by assisted connection or in bulk with WP-CLI.
* Real visitor IP behind Cloudflare and trusted proxies, for IPv4 and IPv6.

== Upgrade Notice ==

= 1.4.7 =
First open-source release.
