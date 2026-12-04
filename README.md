# Online Creations WordPress Plugin Updates

This repository serves public, Ed25519-signed WordPress plugin updates from https://updates.online-creations.com. Each plugin has its own feed and public key.

| Path | Purpose |
| --- | --- |
| `index.html` | Public landing page with the latest stable versions |
| `catalog.json` | Plugin directory with stable and staging release references |
| `plugins/<slug>/public-key.txt` | Base64-encoded Ed25519 public key |
| `plugins/<slug>/metadata.json` | Stable feed read by the WordPress updater |
| `plugins/<slug>/channels/stable.json` | Stable channel feed with the same JSON content as `metadata.json` |
| `plugins/<slug>/channels/staging.json` | Optional staging channel feed |
| `plugins/<slug>/releases/<slug>-<version>.zip` | Versioned WordPress plugin package |

## GitHub Pages and DNS

1. In the GitHub repository’s **Settings → Pages**, select **GitHub Actions** as the source and set the custom domain to `updates.online-creations.com`. [GitHub Pages custom domain setup](https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site/managing-a-custom-domain-for-your-github-pages-site#configuring-a-subdomain)
2. In GoDaddy DNS for `online-creations.com`, create a **CNAME** record with **Name** `updates` and **Value** `jey579oc.github.io`.
3. Enable **Enforce HTTPS** in GitHub Pages after DNS validation and certificate provisioning.

The workflow stages `CNAME`, `.nojekyll`, `index.html`, `catalog.json` and `plugins/` for static publishing. Set the custom domain in GitHub’s Pages settings when deploying through Actions.

## Validation

Run `php tools/validate-feed.php` with PHP 8.2 or later and the `sodium` and `zip` extensions. Validation checks the feed host, catalog, plugin public keys and channel metadata. For each referenced release it checks the package URL, ZIP size, SHA-256 digest, Ed25519 signature, entry paths and plugin bootstrap file. It also scans the checkout for private-key filenames.

Pull requests, pushes to `main` and manual workflow runs all use strict validation. Pushes to `main` and manual runs can deploy after validation passes. Before the first release, run `php tools/validate-feed.php --allow-empty` for a local scaffold check. Strict validation requires at least one release.

## Add a plugin

1. Choose a slug such as `oc-consent-privacy` or `oc-live-quiz`. Add `plugins/<slug>/public-key.txt` with the base64 Ed25519 public key configured in that plugin’s updater. Keep signing keys outside the checkout.
2. Add the plugin to `catalog.json` with its name, slug, description, update URI, metadata URL and matching public key. Set both channel entries to `null` until releases exist.
3. Build `<slug>-<version>.zip` with `<slug>/<slug>.php` and all files under `<slug>/`. Sign the newline-separated fields `oc-wp-plugin-v1`, slug, version, lowercase SHA-256 and byte size, with no trailing newline.
4. Add the ZIP under `releases/`, publish its signed channel metadata and update the catalog. Store the base64-encoded detached signature in the `signature` metadata field. For stable, write semantically identical `metadata.json` and `channels/stable.json` files. Run strict validation before submitting the release.
