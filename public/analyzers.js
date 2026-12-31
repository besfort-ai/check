/* Shared offline analyzers and vendor auto-detection for Besfort Check.
 * Loaded by both public/index.html (main thread) and public/worker.js (Web Worker).
 * Zero network calls, zero external dependencies.
 */
(function (root) {
  'use strict';

  function buildCounts(findings) {
    const counts = { high: 0, medium: 0, low: 0, info: 0 };
    (findings || []).forEach((f) => {
      const s = (f.severity || 'info').toLowerCase();
      if (s === 'high') counts.high++;
      else if (s === 'medium') counts.medium++;
      else if (s === 'low') counts.low++;
      else counts.info++;
    });
    return counts;
  }

  function sanitizeText(s) {
    return String(s ?? '')
      .replace(/\b\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?\b/g, '[redacted-ip]')
      .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '[redacted-id]')
      .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, '[redacted-email]');
  }

  function countNotChecked(raw) {
    if (!raw || typeof raw !== 'object') return 0;
    const candidates = [raw.not_checked, raw.notChecked, raw.skipped, raw.skipped_checks, raw.blind_spots];
    for (const val of candidates) {
      if (Array.isArray(val)) return val.length;
      if (typeof val === 'number' && Number.isFinite(val) && val >= 0) return val;
    }
    return 0;
  }

  function detectVendor(name, text) {
    if (!text || typeof text !== 'string') return null;
    const head = text.slice(0, 16384);
    const trimmed = head.trimStart();

    // FortiGate backup header
    if (/#config-version\s*=/.test(head) || (/^config\s+system\s+global\b/m.test(head) && /^config\s+firewall\s+policy\b/m.test(head))) {
      return 'fortigate';
    }

    // OPNsense / pfSense XML
    if (trimmed.startsWith('<') && /<(?:opnsense|pfsense)[\s>]/i.test(head)) {
      return 'opnsense';
    }

    // JSON exports: Microsoft Entra Conditional Access vs Veeam survivability
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        const data = JSON.parse(text);
        const isEntraPolicy = (obj) => obj && typeof obj === 'object' && (
          ('conditions' in obj && ('grantControls' in obj || 'state' in obj)) ||
          ('grantControls' in obj && 'displayName' in obj)
        );
        if (Array.isArray(data)) {
          if (data.some(isEntraPolicy)) return 'entra';
        } else if (data && typeof data === 'object') {
          if (Array.isArray(data.value) && data.value.some(isEntraPolicy)) return 'entra';
          if (Array.isArray(data.policies) && data.policies.some(isEntraPolicy)) return 'entra';
          if (isEntraPolicy(data)) return 'entra';
          const veeamKeys = [
            'repositories', 'backupJobs', 'backup_jobs', 'immutability', 'immutable',
            'survivability', 'fourEyes', 'four_eyes', 'retentionDays', 'retention_days',
            'offsite', 'offsiteCopy', 'backupServers', 'mfaEnabled', 'encryptionEnabled'
          ];
          const lowerKeys = Object.keys(data).map((k) => k.toLowerCase());
          if (veeamKeys.some((k) => lowerKeys.includes(k.toLowerCase()))) return 'veeam';
          if (Array.isArray(data.jobs) && data.jobs.length > 0) return 'veeam';
        }
      } catch (e) {
        return null;
      }
      return null;
    }

    // MikroTik RouterOS /export (.rsc)
    if (
      /^#\s*software id\s*=/im.test(head) ||
      /^\/(?:ip\s+(?:firewall|service|dns|address)|interface|system\s+identity|tool\s+mac-server|user)\b/m.test(head)
    ) {
      return 'mikrotik';
    }

    // Unambiguous extension fallback only for recognizable text
    const lower = String(name || '').toLowerCase();
    if (lower.endsWith('.rsc') && trimmed.length > 0 && trimmed.includes('/')) {
      return 'mikrotik';
    }
    return null;
  }

    function analyzeEntraCA(jsonText) {
      let data;
      try {
        data = JSON.parse(jsonText);
      } catch (e) {
        return { error: 'Invalid JSON: ' + e.message };
      }
      const policies = Array.isArray(data) ? data : (Array.isArray(data?.value) ? data.value : null);
      if (!policies) {
        return { error: 'Expected a JSON array or Microsoft Graph object with a "value" array of Conditional Access policies.' };
      }
      const findings = [];
      const ADMIN_ROLES = new Set([
        '62e90394-69f5-4237-9190-012177145e10', // Global Administrator
        '194ae4cb-b126-40b2-bd5b-6091b380977d', // Security Administrator
        'e8611ab8-c189-46e8-94e1-60213ab1f814', // Privileged Role Administrator
        '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3'  // Application Administrator
      ]);

      const enabled = policies.filter(p => (p.state || '').toLowerCase() === 'enabled');
      const reportOnly = policies.filter(p => (p.state || '').toLowerCase() === 'enabledforreportingbutnotenforced');

      const requiresMfa = (p) => {
        const g = p.grantControls || {};
        const controls = (g.builtInControls || []).map(x => String(x).toLowerCase());
        return controls.includes('mfa') || !!g.authenticationStrength;
      };

      // 1. Admin MFA enforced
      const hasEnforcedAdminMfa = enabled.some(p => {
        if (!requiresMfa(p)) return false;
        const users = p.conditions?.users || {};
        const roles = users.includeRoles || [];
        const incUsers = users.includeUsers || [];
        return incUsers.includes('All') || roles.some(r => ADMIN_ROLES.has(String(r).toLowerCase()));
      });
      if (!hasEnforcedAdminMfa) {
        findings.push({
          severity: 'high',
          id: 'ENTRA-001',
          title: 'No enforced MFA policy covers Global/privileged admins',
          detail: 'No enabled Conditional Access policy enforces MFA or authentication strength for privileged roles or All users.',
          recommendation: 'Enable a dedicated Conditional Access policy requiring phishing-resistant MFA for all privileged admin roles.'
        });
      }

      // 2. Legacy authentication blocked
      const blocksLegacy = enabled.some(p => {
        const apps = (p.conditions?.clientAppTypes || []).map(x => String(x).toLowerCase());
        const controls = (p.grantControls?.builtInControls || []).map(x => String(x).toLowerCase());
        const incAll = (p.conditions?.users?.includeUsers || []).includes('All');
        return incAll && controls.includes('block') && apps.includes('exchangeactivesync') && apps.includes('other');
      });
      if (!blocksLegacy) {
        findings.push({
          severity: 'high',
          id: 'ENTRA-002',
          title: 'Legacy authentication is not blocked',
          detail: 'No enabled policy blocks Exchange ActiveSync and other legacy clients for all users.',
          recommendation: 'Add and enable a Block policy targeting clientAppTypes: exchangeActiveSync and other.'
        });
      }

      // 3. Device-code flow blocked
      const blocksDeviceCode = enabled.some(p => {
        const flows = String(p.conditions?.authenticationFlows?.transferMethods || '').toLowerCase();
        const controls = (p.grantControls?.builtInControls || []).map(x => String(x).toLowerCase());
        return flows.includes('devicecodeflow') && controls.includes('block');
      });
      if (!blocksDeviceCode) {
        findings.push({
          severity: 'medium',
          id: 'ENTRA-003',
          title: 'Device-code authentication flow is not blocked',
          detail: 'Device-code phishing attacks bypass standard browser protections when transferMethods are unrestricted.',
          recommendation: 'Create an enabled Block policy targeting authenticationFlows.transferMethods = deviceCodeFlow.'
        });
      }

      // 4. Report-only policies
      if (reportOnly.length > 0) {
        findings.push({
          severity: 'medium',
          id: 'ENTRA-004',
          title: reportOnly.length + ' policy stuck in report-only mode',
          detail: 'Report-only policies log evaluations but do not enforce protection against real sign-ins.',
          recommendation: 'Review sign-in report-only logs and switch validated policies to "enabled".'
        });
      }

      // 5. Broad exclusions
      policies.forEach((p, idx) => {
        const st = (p.state || '').toLowerCase();
        if (st === 'disabled') return;
        const users = p.conditions?.users || {};
        const exUsers = (users.excludeUsers || []).length;
        const exGroups = (users.excludeGroups || []).length;
        const exRoles = (users.excludeRoles || []).length;
        if (exUsers > 1 || exGroups > 0 || exRoles > 0) {
          findings.push({
            severity: 'medium',
            id: 'ENTRA-005',
            title: 'Broad exclusions detected on policy #' + (idx + 1),
            detail: 'Policy excludes ' + exUsers + ' user(s), ' + exGroups + ' group(s), and ' + exRoles + ' role(s).',
            recommendation: 'Keep exclusions limited strictly to monitored break-glass emergency accounts.'
          });
        }
      });

      // 6. Risk-based policies
      const hasRiskPolicy = enabled.some(p => {
        const ur = p.conditions?.userRiskLevels || [];
        const sr = p.conditions?.signInRiskLevels || [];
        return ur.length > 0 || sr.length > 0;
      });
      if (!hasRiskPolicy) {
        findings.push({
          severity: 'low',
          id: 'ENTRA-006',
          title: 'No risk-based Conditional Access policy found',
          detail: 'No enabled policy evaluates userRiskLevels or signInRiskLevels (requires Entra ID P2).',
          recommendation: 'If licensed for P2, enforce password change on high user risk and MFA on medium/high sign-in risk.'
        });
      }

      return {
        vendor: 'Entra Conditional Access',
        metaLine: policies.length + ' policies reviewed (' + enabled.length + ' enabled) · ' + findings.length + ' findings',
        statLabel: 'Policies',
        statValue: policies.length,
        counts: buildCounts(findings),
        findings
      };
    }

    // --- Veeam Survivability JSON Analyzer (100% offline) ---
    function analyzeVeeam(jsonText) {
      let data;
      try {
        data = JSON.parse(jsonText);
      } catch (e) {
        return { error: 'Invalid JSON: ' + e.message };
      }
      if (!data || typeof data !== 'object') {
        return { error: 'Expected a JSON object describing Veeam repositories, jobs, and security settings.' };
      }
      const findings = [];
      const repos = Array.isArray(data.repositories) ? data.repositories : [];
      const jobs = Array.isArray(data.jobs) ? data.jobs : [];
      const sec = data.security || {};

      // 1. Immutable / hardened repository
      const immutableRepos = repos.filter(r => r.immutable === true || String(r.type || '').toLowerCase().includes('hardened'));
      if (repos.length > 0 && immutableRepos.length === 0) {
        findings.push({
          severity: 'high',
          id: 'VEEAM-001',
          title: 'No immutable or hardened repository configured',
          detail: 'None of the ' + repos.length + ' repositories enforce immutability against ransomware deletion.',
          recommendation: 'Deploy a Linux Hardened Repository or Object Lock S3 repository with immutability enabled.'
        });
      }

      // 2. Short immutability window (<14 days)
      immutableRepos.forEach((r, idx) => {
        const days = Number(r.immutabilityDays ?? r.retentionDays ?? 0);
        if (days > 0 && days < 14) {
          findings.push({
            severity: 'high',
            id: 'VEEAM-002',
            title: 'Short immutability window (' + days + ' days)',
            detail: 'Immutable repository #' + (idx + 1) + ' expires immutability in fewer than 14 days, inside typical ransomware dwell time.',
            recommendation: 'Increase immutability retention to at least 14–30 days.'
          });
        }
      });

      // 3. Encryption disabled
      const unencRepos = repos.filter(r => r.encryptionEnabled === false);
      const unencJobs = jobs.filter(j => j.encrypted === false);
      if (sec.configBackupEncrypted === false) {
        findings.push({
          severity: 'high',
          id: 'VEEAM-003',
          title: 'Veeam configuration backup is not encrypted',
          detail: 'Unencrypted configuration backups expose credentials and infrastructure topology if stolen.',
          recommendation: 'Enable password encryption on Configuration Backup and store the recovery password offline.'
        });
      }
      if (unencRepos.length > 0 || unencJobs.length > 0) {
        findings.push({
          severity: 'medium',
          id: 'VEEAM-004',
          title: 'Backup encryption disabled on ' + unencRepos.length + ' repo(s) and ' + unencJobs.length + ' job(s)',
          detail: 'Unencrypted backup files can be read directly if storage media or object buckets are accessed.',
          recommendation: 'Enable AES-256 backup encryption on all jobs and repositories.'
        });
      }

      // 4. MFA / Four-Eyes authorization
      if (sec.mfaEnabled === false) {
        findings.push({
          severity: 'high',
          id: 'VEEAM-005',
          title: 'Veeam console MFA is disabled',
          detail: 'A single compromised admin password grants full control over backup infrastructure.',
          recommendation: 'Enable MFA for all VBR console accounts immediately.'
        });
      }
      if (sec.fourEyesEnabled === false) {
        findings.push({
          severity: 'medium',
          id: 'VEEAM-006',
          title: 'Four-Eyes authorization is disabled',
          detail: 'A single administrator can delete backups or disable immutability settings without secondary approval.',
          recommendation: 'Enable Four-Eyes authorization under Users and Roles → Settings.'
        });
      }

      // 5. Offsite / air-gapped copy job
      const hasOffsite = jobs.some(j => j.offsite === true || String(j.type || '').toLowerCase().includes('copy'));
      if (jobs.length > 0 && !hasOffsite) {
        findings.push({
          severity: 'high',
          id: 'VEEAM-007',
          title: 'No offsite or air-gapped backup copy job detected',
          detail: 'All backups appear local only; a site-level outage or compromise could wipe all restore points.',
          recommendation: 'Add a 3-2-1-1-0 offsite copy job targeting immutable cloud or air-gapped storage.'
        });
      }

      return {
        vendor: 'Veeam Survivability',
        metaLine: repos.length + ' repositories · ' + jobs.length + ' jobs reviewed · ' + findings.length + ' findings',
        statLabel: 'Repos',
        statValue: repos.length,
        counts: buildCounts(findings),
        findings
      };
    }

    // --- MikroTik RouterOS /export (.rsc) Analyzer (100% offline) ---
    function analyzeMikroTik(text) {
      if (!text || !text.trim()) {
        return { error: 'Empty file: expected a MikroTik RouterOS /export (.rsc) text file.' };
      }
      const lines = text.split(/\r?\n/);
      let section = '';
      const insecureEnabled = [];
      const unrestrictedAdmin = [];
      let dnsRemoteRequests = false;
      let hasInputDrop = false;
      let hasWanDnsDrop = false;
      const macServerAll = [];

      lines.forEach(raw => {
        const line = raw.trim();
        if (!line || line.startsWith('#')) return;
        if (line.startsWith('/')) {
          section = line.toLowerCase();
          return;
        }
        if (section === '/ip service') {
          const m = line.match(/^set\s+([a-z0-9-]+)\s+(.*)$/i);
          if (m) {
            const svc = m[1].toLowerCase();
            const rest = m[2].toLowerCase();
            const disabled = rest.includes('disabled=yes');
            const hasAddr = /address=\S+/.test(rest);
            if (!disabled && ['telnet', 'ftp', 'www', 'api'].includes(svc)) {
              insecureEnabled.push(svc);
            }
            if (!disabled && ['winbox', 'ssh'].includes(svc) && !hasAddr) {
              unrestrictedAdmin.push(svc);
            }
          }
        } else if (section === '/ip dns') {
          if (/allow-remote-requests=yes/i.test(line)) dnsRemoteRequests = true;
        } else if (section === '/ip firewall filter') {
          const lower = line.toLowerCase();
          if (lower.includes('chain=input') && (lower.includes('action=drop') || lower.includes('action=reject'))) {
            if (!lower.includes('dst-port=53')) {
              hasInputDrop = true;
            } else if (lower.includes('wan')) {
              hasWanDnsDrop = true;
            }
          }
          if (lower.includes('chain=input') && lower.includes('action=accept') && lower.includes('wan')) {
            if (/dst-port=[^\s]*(8291|22)\b/.test(lower) && !/src-address/.test(lower)) {
              const p = lower.includes('8291') ? 'winbox' : 'ssh';
              if (!unrestrictedAdmin.includes(p + ' (WAN accept)')) unrestrictedAdmin.push(p + ' (WAN accept)');
            }
          }
        } else if (section === '/tool mac-server' || section === '/tool mac-server mac-winbox') {
          if (/allowed-interface-list=all/i.test(line)) {
            macServerAll.push(section.includes('mac-winbox') ? 'mac-winbox' : 'mac-server');
          }
        }
      });

      const findings = [];
      if (insecureEnabled.length) {
        findings.push({
          severity: 'high',
          id: 'MTK-001',
          title: 'Insecure plaintext services enabled (' + [...new Set(insecureEnabled)].join(', ') + ')',
          detail: 'Legacy unencrypted management/API services expose credentials and control endpoints.',
          recommendation: 'Disable telnet, ftp, www, and plaintext api under /ip service; prefer SSH/HTTPS/WireGuard.'
        });
      }
      if (unrestrictedAdmin.length) {
        findings.push({
          severity: 'high',
          id: 'MTK-002',
          title: 'Unrestricted admin service access (' + [...new Set(unrestrictedAdmin)].join(', ') + ')',
          detail: 'Winbox or SSH lacks source address restrictions or is explicitly accepted on the WAN interface.',
          recommendation: 'Set address=<mgmt-subnet> on /ip service and remove public WAN accept rules for ports 22/8291.'
        });
      }
      if (!hasInputDrop) {
        findings.push({
          severity: 'high',
          id: 'MTK-003',
          title: 'No default input chain drop rule found',
          detail: 'RouterOS /ip firewall filter has no drop/reject rule on the input chain to protect the router itself.',
          recommendation: 'Add a final input rule dropping traffic arriving from non-LAN/non-management interfaces.'
        });
      }
      if (dnsRemoteRequests && !hasWanDnsDrop && !hasInputDrop) {
        findings.push({
          severity: 'high',
          id: 'MTK-004',
          title: 'DNS open resolver risk (allow-remote-requests=yes)',
          detail: 'Remote DNS queries are enabled without an obvious WAN drop rule, risking DNS amplification abuse.',
          recommendation: 'Drop UDP/TCP port 53 from WAN on chain=input or disable allow-remote-requests.'
        });
      } else if (dnsRemoteRequests) {
        findings.push({
          severity: 'low',
          id: 'MTK-004',
          title: 'Verify WAN DNS drop covers allow-remote-requests=yes',
          detail: 'Remote DNS requests are enabled; confirm your input drop rules block port 53 from WAN.',
          recommendation: 'Explicitly test port 53 from outside or restrict allow-remote-requests to LAN clients.'
        });
      }
      if (macServerAll.length) {
        findings.push({
          severity: 'medium',
          id: 'MTK-005',
          title: 'MAC-level management open on all interfaces (' + [...new Set(macServerAll)].join(', ') + ')',
          detail: 'Layer-2 MAC-server/MAC-winbox access is allowed across every interface including untrusted ports.',
          recommendation: 'Set allowed-interface-list=LAN under /tool mac-server and /tool mac-server mac-winbox.'
        });
      }

      return {
        vendor: 'MikroTik RouterOS',
        metaLine: lines.length + ' config lines reviewed · ' + findings.length + ' findings',
        statLabel: 'Lines',
        statValue: lines.length,
        counts: buildCounts(findings),
        findings
      };
    }

  root.BesfortAnalyzers = {
    buildCounts,
    sanitizeText,
    countNotChecked,
    detectVendor,
    analyzeEntraCA,
    analyzeVeeam,
    analyzeMikroTik
  };
})(typeof self !== 'undefined' ? self : this);
