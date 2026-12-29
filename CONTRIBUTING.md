# Contributing

Thanks for helping. This repository is the WordPress plugin; the panel and backend live in [M4nuTCP/SIEM-Wordpress-Core](https://github.com/M4nuTCP/SIEM-Wordpress-Core).

## Ground rules

- Open an issue before a large change so we can agree on the approach.
- Keep pull requests focused, with a test when the behaviour can be tested.
- **Do not change the Core contract on one side only.** REST routes (`siem-wordpress/v1/*`), HTTP headers (`x-siemwp-*`, `x-site-id`, `x-signature`), query parameters (`siemwp_site_id`, `siemwp_pair_code`), POST fields (`siemwp_link_handoff`, `linking_token`), signature strings (`siem-wordpress-rotate-v1`, `siem-wordpress-rotate-ack-v1`) and admin page slugs are listed in Core's [docs/plugin-contract.md](https://github.com/M4nuTCP/SIEM-Wordpress-Core/blob/main/docs/plugin-contract.md). A change needs a matching pull request there.
- Follow the WordPress coding standards, escape output and sanitize input, and keep PHP 7.4 compatibility.
- Never commit secrets, real site URLs or customer data. In tests and examples use `example.com` or a `.example` name, and the documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`). When a test needs a globally routable address, use a special-purpose block that belongs to no customer (`192.31.196.0/24`, `192.52.193.0/24`, `192.175.48.0/24`, `2620:4f:8000::/48`).

## Running the tests

```bash
sh tests/run-ipv6-tests.sh            # every PHP suite, including run-tests.php
node tests/admin-js-globals.test.js
node tests/linking-globals.test.js
bash tests/build-release.test.sh      # release build; needs git, zip, unzip and PHP
```

The PHP suites run offline against the stubs in `tests/wp-stubs.php` and only need the PHP command line with the sodium extension. You can run one of them on its own, for example `php tests/block-duration.php`.

`tests/release-fix-wordpress-markers.php` uses the real WordPress code, so `run-ipv6-tests.sh` only includes it inside a WordPress image:

```bash
docker run --rm --entrypoint sh -v "$PWD":/p:ro -w /p wordpress:php8.3-apache tests/run-ipv6-tests.sh
```

`tests/build-release.test.sh` packages the last commit, so commit your changes first. It rewrites `dist/`.

## Releases

1. Set the same version in the `siem-wordpress.php` header, in `SIEMWP_VERSION` and in `Stable tag` (`readme.txt`), and add it to `CHANGELOG.md` and to the changelog of `readme.txt`.
2. Commit, and run `bash bin/build-release.sh` on Linux. It leaves four files in `dist/`: `siem-wordpress-<version>.zip` and `siem-wordpress.zip`, which are identical, and a `.sha256` file for each one.
3. Create a GitHub release and attach the four files. `siem-wordpress.zip` and `siem-wordpress.zip.sha256` must keep those exact names, because the installation links point to them.

## Pull requests

1. Fork and branch from `main`.
2. Make sure the suites above pass.
3. Describe what changed and why, and mention any effect on the Core contract.

By contributing you agree that your work is licensed under GPL-2.0-or-later, the license of this repository.
