# Besfort Check

Check firewall, identity and backup exports offline in your browser. Zero uploads, zero passwords, zero AI.

Live site: https://check.besfort.ai

## What it checks

- **Firewall backups (Go WebAssembly):** runs Besfort's open-source Go check engine directly in browser memory.
- **OPNsense `config.xml`:** management exposure, SSH settings, private/bogon filtering, permissive rules, DNSSEC and backup settings.
- **Microsoft Entra Conditional Access JSON:** admin MFA, legacy authentication, device-code flow, report-only policies, exclusions and risk policies.
- **Veeam survivability JSON:** immutability, retention length, encryption, MFA, Four-Eyes authorization and offsite copies.
- **MikroTik `/export` (`.rsc`):** insecure services, admin access limits, input drop rules, DNS resolver exposure and MAC-server scope.

All checks run locally in browser memory with a 25 MB file cap and a strict Content Security Policy set in `public/_headers`. Every export disappears when you refresh the tab.

## Verify offline

1. Open https://check.besfort.ai and wait until the engine status shows ready.
2. Disconnect Wi-Fi or turn on airplane mode.
3. Drop your export file (or load a built-in sample) and review findings or export a redacted Markdown scorecard.

## Local development

```sh
npx wrangler dev
```

## Deployment

Pushes to `main` deploy to Cloudflare Workers (`check.besfort.ai`).

## License

MIT. See [LICENSE](LICENSE). The Inter and JetBrains Mono fonts are under the SIL Open Font License; see [public/fonts/OFL.txt](public/fonts/OFL.txt). Go runtime components (`public/wasm_exec.js` and `public/besfort-check.wasm`) are covered by the BSD 3-Clause License; see [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).

Automated baseline check, not a full security audit. All product names and trademarks belong to their owners. Besfort is independent and not affiliated with, endorsed by or sponsored by any company mentioned here.
