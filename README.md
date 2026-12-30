# Besfort Check

Check firewall, identity and backup exports offline in your browser. Zero uploads, zero passwords, zero AI.

Live site: https://check.besfort.ai

## What it checks

- **Firewall backups (Go WebAssembly):** runs Besfort's open-source Go check engine directly in browser memory.
- **OPNsense `config.xml`:** management exposure, SSH settings, private/bogon filtering, permissive rules, DNSSEC and backup settings.
- **Microsoft Entra Conditional Access JSON:** admin MFA, legacy authentication, device-code flow, report-only policies, exclusions and risk policies.
- **Veeam survivability JSON:** immutability, retention length, encryption, MFA, Four-Eyes authorization and offsite copies.
- **MikroTik `/export` (`.rsc`):** insecure services, admin access limits, input drop rules, DNS resolver exposure and MAC-server scope.

All checks enforce a 25 MB client-side file cap, strict HTML escaping, and a Content Security Policy locked to `connect-src 'self'`. Every export stays in browser memory and disappears when you refresh the tab.

## Verify offline

1. Open https://check.besfort.ai and wait until the engine status shows ready.
2. Disconnect Wi-Fi or turn on airplane mode.
3. Drop your export file (or load a built-in sample) and review findings or export a redacted Markdown scorecard.

## Local development

```sh
npx wrangler dev
```

## Deployment

Every push to `main` runs `.github/workflows/deploy.yml`, verifies the static assets, deploys to Cloudflare Workers (`check.besfort.ai`), and checks the live endpoints. Configure the `CLOUDFLARE_API_TOKEN` repository secret and `CLOUDFLARE_ACCOUNT_ID` repository variable.

## License

MIT. See [LICENSE](LICENSE).

Automated baseline check, not a full security audit. All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
