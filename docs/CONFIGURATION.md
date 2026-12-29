# Configuration

SIEM WordPress ships with **no default backend**. Until you configure the URL of
a SIEM WordPress Core, the plugin shows an admin notice ("Configure your backend
URL") and makes **no remote calls** (no pairing, heartbeat, alerts, inventory
sync or mitigation sync) to any backend.

Download the plugin from the
[latest release](https://github.com/M4nuTCP/SIEM-Wordpress-Plugin/releases/latest)
(`siem-wordpress.zip`; its SHA-256 is in `siem-wordpress.zip.sha256`).

## Backend URL: `SIEMWP_BASE_URL`

Base URL of the Core API (the Supabase Edge Functions endpoint), without a
trailing slash. Two ways to set it; the constant wins over the stored option:

1. In `wp-config.php` (above the "That's all, stop editing" line):

   ```php
   define('SIEMWP_BASE_URL', 'https://<project-ref>.supabase.co/functions/v1');
   ```

2. In the WordPress admin: **SIEM WordPress > Settings > Backend** (on a site
   that is not paired yet, the same card is shown on the connection screen).
   It is stored in the `siemwp_base_url` option. When the constant is defined
   the field is read-only.

Only `http://` and `https://` URLs without embedded credentials are accepted.
Use HTTPS in production.

## Rotation public key: `SIEMWP_ROTATION_PUBLIC_KEY`

Core can replace the site credentials (token and signing secret) without
disconnecting it, using a command signed with an Ed25519 private key. The plugin
verifies it with the matching **public key**, base64 encoded (32 raw bytes).

```php
define('SIEMWP_ROTATION_PUBLIC_KEY', 'BASE64_ED25519_PUBLIC_KEY');
```

or the **Rotation public key** field in Settings (option
`siemwp_rotation_public_key`). There is no built-in key. If it is missing or
invalid, signed credential rotation is disabled and every such command is
rejected (`verification_unavailable`); the rest of the plugin works normally.
It must be the pair of the private key your Core signs with
(`SIEMWP_ROTATION_PRIVATE_KEY`); see
[Self-hosting](https://github.com/M4nuTCP/SIEM-Wordpress-Core/blob/main/docs/self-hosting.md#credential-rotation-optional)
in the Core documentation.

## Panel origin (optional)

For the "assisted connection" (the Core panel POSTs a one-time linking token to
wp-admin) set the panel origin, e.g. `https://panel.example.com`, in Settings
(option `siemwp_panel_origin`) or allow several with
`define('SIEMWP_PANEL_ORIGINS', 'https://panel.example.com,https://panel2.example.com');`.
With none configured the handoff is rejected; manual pairing still works.

## Pairing with a self-hosted Core

1. Deploy SIEM WordPress Core (Supabase project with the Edge Functions and the
   React panel) and note its functions URL
   (`https://<project-ref>.supabase.co/functions/v1`).
2. Set `SIEMWP_BASE_URL` (or the Settings field) on the WordPress site to that URL.
3. In the Core panel add the site; it issues a **Site ID** and a **Pairing Code**
   (or use the assisted connection with the panel origin configured).
4. In WordPress open **SIEM WordPress**, enter Site ID and Pairing Code and
   connect. The plugin calls `POST {SIEMWP_BASE_URL}/pair-plugin`; after pairing
   it sends heartbeats and alerts to the same base URL.
5. If you use signed credential rotation, set `SIEMWP_ROTATION_PUBLIC_KEY`.

To connect many sites, create a bulk pairing key in the panel and run this on
each server, with the backend URL already configured:

```bash
wp siem-wordpress connect --pairing-key=<key-from-your-panel>
```

| Option | Effect |
|---|---|
| `--dry-run` | Runs the local checks without changing or sending anything |
| `--allow-db-fallback` | Keeps the firewall state in the database when the disk is not writable |
| `--force` | Pairs again a site that is already connected |
| `--public-ip-whitelist=<ip>` | Adds a public IP address to the local whitelist while pairing |

Core must be reachable from the web server (outbound HTTPS) and must be able to
call back the site REST namespace `/wp-json/siem-wordpress/v1/` (mitigation,
connection health, rotation).

## Nginx

The plugin protects its data folders with `.htaccess`, which Nginx ignores. Deny
them in the `server` block (adapt the paths if your content or uploads folder is
not the default one) and reload Nginx:

```nginx
location ^~ /wp-content/uploads/siem-wordpress-data/ { deny all; }
location ^~ /wp-content/uploads/siem-wordpress-firewall/ { deny all; }
location ^~ /wp-content/uploads/siem-wordpress-logs/ { deny all; }
location ^~ /wp-content/siem-wordpress-data/ { deny all; }
location ^~ /wp-content/siem-wordpress-firewall/ { deny all; }
location ^~ /wp-content/siem-wordpress-logs/ { deny all; }
```

## Resilience

- **Retry queue** (processed hourly via WP-Cron): five attempts for critical
  alerts, three for high, two for medium and one for the rest (`SIEMWP_RETRY_MAX_ATTEMPTS`
  can lower them), exponential
  backoff between attempts (5 min doubling up to 6 h), and at most 50 queued
  entries (`SIEMWP_RETRY_QUEUE_MAX`). Exhausted alerts move to the failed list.
- **Circuit breaker**: after 5 consecutive failures (network errors, HTTP 5xx or
  429; `SIEMWP_BREAKER_THRESHOLD`) all calls to the backend are skipped for 15
  minutes (`SIEMWP_BREAKER_COOLDOWN`, seconds). The first call after the
  cool-down is a probe: a success resets the breaker, a failure reopens it.
  Retry queues do not consume attempts while it is open. The thresholds can be
  overridden by defining the constants in `wp-config.php`.
