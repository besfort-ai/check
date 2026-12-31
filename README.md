# Besfort Check

Check firewall, identity and backup exports offline in your browser. Zero uploads, zero passwords, zero AI.

Live site: https://check.besfort.ai

## What it checks

10 offline formats, scored locally in a Web Worker (`public/worker.js`) using Go WebAssembly for FortiGate and pure-JS analyzers (`public/analyzers.js`) for the rest:

- **FortiGate (`.conf`):** Go WebAssembly check engine compiled from Besfort's open-source relay.
- **OPNsense (`config.xml`):** WebGUI/SSH exposure, private/bogon filtering, permissive rules, DNSSEC, and backups.
- **pfSense (`config.xml`):** WebGUI/SSH exposure, any-to-any pass rules, remote syslog, weak OpenVPN/IPsec crypto, and default admin account.
- **Palo Alto PAN-OS (`running-config.xml`):** any-to-any allow rules, missing security profile groups or session-end logging, management exposure, weak IKE/TLS profiles, and syslog forwarding.
- **Cisco IOS / IOS-XE / ASA (`running-config` `.cfg`/`.txt`):** Telnet/HTTP management, weak type-0/7 or enable passwords, `service password-encryption`, insecure SNMP, SSHv2, logging, NTP, and `permit ip any any` ACLs.
- **MikroTik (`/export` `.rsc`):** insecure services, admin access limits, input drop rules, DNS resolver exposure, and MAC-server scope.
- **UniFi (Network `.json`):** device SSH password auth, open/WEP/WPA1 Wi-Fi, missing guest isolation, risky port forwards, default SNMP communities, and auto-backup status.
- **Microsoft Entra Conditional Access (`.json`):** admin MFA, legacy authentication, device-code flow, report-only policies, exclusions, and risk policies.
- **Active Directory GPO (`Get-GPOReport` `.xml`):** SMBv1/signing, NTLMv1/LM compatibility, LDAP signing/channel binding, password/lockout policy, WDigest/WinRM cleartext settings, and LLMNR/Print Spooler exposure.
- **Veeam survivability (`.json`):** immutability, retention length, encryption, MFA, Four-Eyes authorization, and offsite copies.

Drop 1 file for single-device review or 2 to 50 files for Fleet Review (cross-vendor auto-detection, Executive Scorecard, Worst 5 issues, Finding x Device Drift Matrix, per-device drill-down, and redacted Markdown/CSV exports).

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
