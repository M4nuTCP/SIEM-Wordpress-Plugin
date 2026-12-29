#!/bin/sh
# Runs every PHP suite. Each harness is its own process, so globals stay isolated,
# and none of them writes to the source tree (it can be mounted read-only).
set -eu
cd "$(dirname "$0")/.."
for suite in run-tests.php pairing-storage-security.php runtime-path-security.php updater-coexistence.php suspicious-query-evidence.php block-duration.php cidr-blocks.php request-rules.php firewall-request-exemption.php firewall-nested-root.php automatic-request-protection.php organization-whitelist.php ip-normalization.php ip-candidates.php whitelist-ipv6.php firewall-sync.php cloudflare-trust.php cloudflare-guards.php ip-trust-wiring.php release-fix-unblock.php release-fix-bulk.php release-fix-htaccess.php login-hidden-access.php core-auth-scenario.php credential-rotation-scenario.php backend-config-resilience.php; do
    printf '\n=== %s ===\n' "$suite"
    php "tests/$suite"
done
# The real WordPress marker helper requires a wordpress image, not php:cli.
if [ -f /usr/src/wordpress/wp-admin/includes/misc.php ]; then
    php tests/release-fix-wordpress-markers.php
fi
