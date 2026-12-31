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

    // XML exports: pfSense, OPNsense, AD GPO, Palo Alto PAN-OS
    if (trimmed.startsWith('<')) {
      if (/<pfsense[\s>]/i.test(head)) return 'pfsense';
      if (/<opnsense[\s>]/i.test(head)) return 'opnsense';
      if (/<(?:GPO|GPOReport)[\s>]/i.test(head) || head.includes('microsoft.com/GroupPolicy/Settings')) return 'adgpo';
      if (/<config[\s>]/i.test(head) && (/<devices[\s>]/i.test(head) || /<mgt-config[\s>]/i.test(head) || /<vsys[\s>]/i.test(head) || /<security[\s>]/i.test(head))) {
        return 'panos';
      }
    }

    // JSON exports: Entra CA, UniFi Network, Veeam survivability
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        const data = JSON.parse(text);
        const isEntraPolicy = (obj) => obj && typeof obj === 'object' && (
          ('conditions' in obj && ('grantControls' in obj || 'state' in obj)) ||
          ('grantControls' in obj && 'displayName' in obj)
        );
        const isUnifiObject = (obj) => obj && typeof obj === 'object' && (
          ('meta' in obj && Array.isArray(obj.data)) ||
          'wlanconf' in obj || 'networkconf' in obj || 'port_forward' in obj || 'firewall_rule' in obj ||
          'wpa_mode' in obj || 'is_guest' in obj || 'l2_isolation' in obj || 'autobackup_enabled' in obj
        );
        if (Array.isArray(data)) {
          if (data.some(isEntraPolicy)) return 'entra';
          if (data.some(isUnifiObject)) return 'unifi';
        } else if (data && typeof data === 'object') {
          if (Array.isArray(data.value) && data.value.some(isEntraPolicy)) return 'entra';
          if (Array.isArray(data.policies) && data.policies.some(isEntraPolicy)) return 'entra';
          if (isEntraPolicy(data)) return 'entra';
          if (isUnifiObject(data)) return 'unifi';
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

    // Cisco IOS / IOS-XE / ASA running-config
    if (
      /^ASA Version\b/im.test(head) ||
      ((/^version\s+\d+/im.test(head) || /^hostname\s+\S+/im.test(head)) &&
       (/^interface\s+\S+/im.test(head) || /^access-list\s+/im.test(head) || /^line\s+vty\b/im.test(head) || /^ip\s+access-list\b/im.test(head)))
    ) {
      return 'cisco';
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


  // Minimal pure-JS XML parser (safe in Web Workers, no DOMParser/innerHTML).
  function decodeXmlEntities(s) {
    return String(s || '')
      .replace(/&lt;/g, '<')
      .replace(/&gt;/g, '>')
      .replace(/&quot;/g, '"')
      .replace(/&apos;/g, "'")
      .replace(/&amp;/g, '&');
  }

  function parseXmlTree(xmlText) {
    if (typeof xmlText !== 'string' || !xmlText.trim()) return null;
    if (/<!DOCTYPE|<!ENTITY/i.test(xmlText)) return null;
    const root = { tag: '#document', children: [], text: '' };
    const stack = [root];
    const tokenRe = /<!\[CDATA\[([\s\S]*?)\]\]>|<!--[\s\S]*?-->|<\?[\s\S]*?\?>|<(\/?)([A-Za-z_][\w.:-]*)(?:[^>"']|"[^"]*"|'[^']*')*?(\/?)>|([^<]+)/g;
    let match;
    while ((match = tokenRe.exec(xmlText)) !== null) {
      if (match[1] !== undefined) {
        stack[stack.length - 1].text += match[1];
      } else if (match[3] !== undefined) {
        const isClose = match[2] === '/';
        const tag = match[3];
        const isSelf = match[4] === '/';
        if (isClose) {
          if (stack.length > 1 && stack[stack.length - 1].tag.toLowerCase() === tag.toLowerCase()) {
            stack.pop();
          } else {
            // Find matching ancestor to tolerate minor tag nesting quirks
            let found = -1;
            for (let i = stack.length - 1; i >= 1; i--) {
              if (stack[i].tag.toLowerCase() === tag.toLowerCase()) { found = i; break; }
            }
            if (found > 0) stack.length = found;
            else return null;
          }
        } else {
          const node = { tag, children: [], text: '' };
          stack[stack.length - 1].children.push(node);
          if (!isSelf) stack.push(node);
        }
      } else if (match[5] !== undefined) {
        stack[stack.length - 1].text += decodeXmlEntities(match[5]);
      }
    }
    if (stack.length !== 1) return null;
    return root;
  }

  function xmlQueryAll(node, path) {
    const parts = String(path || '').split('>').map((p) => p.trim().toLowerCase()).filter(Boolean);
    if (!node || !parts.length) return [];
    let current = [node];
    for (const part of parts) {
      const next = [];
      for (const cur of current) {
        for (const ch of (cur.children || [])) {
          const lt = ch.tag.toLowerCase();
          const local = lt.includes(':') ? lt.slice(lt.indexOf(':') + 1) : lt;
          if (lt === part || local === part) next.push(ch);
        }
      }
      current = next;
    }
    return current;
  }

  function xmlQuery(node, path) {
    return xmlQueryAll(node, path)[0] || null;
  }

  function analyzeOPNsense(xmlText) {
    const doc = parseXmlTree(xmlText);
    if (!doc) {
      return { error: 'Invalid XML: could not parse OPNsense config.xml.' };
    }
    const root = xmlQuery(doc, 'opnsense') || xmlQuery(doc, 'pfsense');
    if (!root) {
      return { error: 'Unrecognized XML structure: expected <opnsense> root element.' };
    }
    const textOf = (sel) => (xmlQuery(root, sel)?.text || '').trim();
    const findings = [];

    const webProto = textOf('system > webgui > protocol').toLowerCase();
    const webIfs = textOf('system > webgui > interfaces').toLowerCase();
    if (webProto === 'http') {
      findings.push({
        severity: 'high',
        id: 'OPN-001',
        title: 'WebGUI uses unencrypted HTTP',
        detail: 'Management interface is configured for plaintext HTTP instead of HTTPS.',
        recommendation: 'Switch System -> Settings -> Administration -> Protocol to HTTPS.'
      });
    }
    const filterRules = xmlQueryAll(root, 'filter > rule');
    const wanGuiRule = filterRules.some((r) => {
      const type = (xmlQuery(r, 'type')?.text || 'pass').trim().toLowerCase();
      const iface = (xmlQuery(r, 'interface')?.text || '').trim().toLowerCase();
      const dstPort = (xmlQuery(r, 'destination > port')?.text || '').trim();
      const webPort = textOf('system > webgui > port') || (webProto === 'http' ? '80' : '443');
      return type === 'pass' && iface.includes('wan') && (dstPort === webPort || dstPort === '443' || dstPort === '8443');
    });
    if (webIfs.includes('wan') || wanGuiRule) {
      findings.push({
        severity: 'high',
        id: 'OPN-002',
        title: 'WebGUI exposed on WAN interface',
        detail: 'Firewall rules or interface bindings allow reaching the management UI from WAN.',
        recommendation: 'Restrict WebGUI to LAN/VPN management interfaces and remove WAN pass rules targeting the GUI port.'
      });
    }

    const sshEnabled = textOf('system > ssh > enabled');
    const permitRoot = textOf('system > ssh > permitrootlogin');
    const passAuth = textOf('system > ssh > passwordauth');
    if (sshEnabled && permitRoot === '1') {
      findings.push({
        severity: 'high',
        id: 'OPN-003',
        title: 'SSH root login is enabled',
        detail: 'Direct root SSH access increases brute-force and lateral-movement risk.',
        recommendation: 'Disable "Permit root user login" under System -> Settings -> Administration -> Secure Shell.'
      });
    }
    if (sshEnabled && passAuth === '1') {
      findings.push({
        severity: 'medium',
        id: 'OPN-004',
        title: 'SSH password authentication is enabled',
        detail: 'SSH accepts passwords instead of enforcing key-only authentication.',
        recommendation: 'Disable password login and require SSH public keys for admin accounts.'
      });
    }

    const wan = xmlQuery(root, 'interfaces > wan');
    if (wan) {
      if (!xmlQuery(wan, 'blockpriv')) {
        findings.push({
          severity: 'medium',
          id: 'OPN-005',
          title: 'WAN does not block private networks (RFC 1918)',
          detail: 'Private source addresses (10/8, 172.16/12, 192.168/16) are not blocked on WAN.',
          recommendation: 'Enable "Block private networks" on the WAN interface (unless behind an upstream private router).'
        });
      }
      if (!xmlQuery(wan, 'blockbogons')) {
        findings.push({
          severity: 'medium',
          id: 'OPN-006',
          title: 'WAN does not block bogon networks',
          detail: 'Unallocated or reserved source IP space is not dropped on WAN.',
          recommendation: 'Enable "Block bogon networks" on the WAN interface.'
        });
      }
    }

    filterRules.forEach((r, idx) => {
      const type = (xmlQuery(r, 'type')?.text || 'pass').trim().toLowerCase();
      const iface = (xmlQuery(r, 'interface')?.text || '').trim().toLowerCase();
      const srcAny = !!xmlQuery(r, 'source > any');
      const dstAny = !!xmlQuery(r, 'destination > any');
      const disabled = !!xmlQuery(r, 'disabled');
      if (!disabled && type === 'pass' && iface.includes('wan') && srcAny && dstAny) {
        findings.push({
          severity: 'high',
          id: 'OPN-007',
          title: 'WAN rule allows any -> any traffic',
          detail: 'Rule #' + (idx + 1) + ' on WAN passes traffic from any source to any destination.',
          recommendation: 'Replace with least-privilege rules specifying exact source IPs, destination hosts, and ports.'
        });
      }
    });

    const unboundEnabled = textOf('OPNsense > unboundplus > general > enabled') || textOf('unbound > enable');
    const dnssec = textOf('OPNsense > unboundplus > general > dnssec') || textOf('unbound > dnssec');
    if (unboundEnabled && dnssec !== '1') {
      findings.push({
        severity: 'low',
        id: 'OPN-008',
        title: 'Unbound DNSSEC validation is disabled',
        detail: 'DNS answers are not cryptographically validated against spoofing.',
        recommendation: 'Enable DNSSEC support under Services -> Unbound DNS -> General.'
      });
    }

    const hasBackup = !!(
      xmlQuery(root, 'OPNsense > backup') ||
      xmlQuery(root, 'system > backup') ||
      xmlQuery(root, 'OPNsense > GitBackup') ||
      xmlQuery(root, 'system > acb')
    );
    if (!hasBackup) {
      findings.push({
        severity: 'medium',
        id: 'OPN-009',
        title: 'No automatic config backup configured',
        detail: 'No automated remote/encrypted backup plugin configuration was detected in config.xml.',
        recommendation: 'Configure encrypted automatic backups (e.g., os-git-backup, S3, Nextcloud, or scheduled export).'
      });
    }

    return {
      vendor: 'OPNsense',
      metaLine: filterRules.length + ' firewall rules reviewed · ' + findings.length + ' findings',
      statLabel: 'Rules',
      statValue: filterRules.length,
      counts: buildCounts(findings),
      findings
    };
  }


  // --- pfSense config.xml Analyzer (pure-JS XML, 100% offline) ---
  function analyzePfSense(xmlText) {
    const doc = parseXmlTree(xmlText);
    if (!doc) return { error: 'Invalid XML: could not parse pfSense config.xml.' };
    const root = xmlQuery(doc, 'pfsense');
    if (!root) return { error: 'Unrecognized XML structure: expected <pfsense> root element.' };
    const textOf = (sel) => (xmlQuery(root, sel)?.text || '').trim();
    const findings = [];

    const webProto = textOf('system > webgui > protocol').toLowerCase();
    const webIfs = textOf('system > webgui > interfaces').toLowerCase();
    const webPort = textOf('system > webgui > port') || (webProto === 'http' ? '80' : '443');
    if (webProto === 'http') {
      findings.push({
        severity: 'high',
        id: 'PFS-001',
        title: 'WebGUI uses unencrypted HTTP',
        detail: 'Management interface is configured for plaintext HTTP instead of HTTPS.',
        recommendation: 'Switch the WebGUI protocol to HTTPS with a valid TLS certificate.'
      });
    }

    const filterRules = xmlQueryAll(root, 'filter > rule');
    const wanGuiRule = filterRules.some((r) => {
      const type = (xmlQuery(r, 'type')?.text || 'pass').trim().toLowerCase();
      const iface = (xmlQuery(r, 'interface')?.text || '').trim().toLowerCase();
      const dstPort = (xmlQuery(r, 'destination > port')?.text || '').trim();
      return !xmlQuery(r, 'disabled') && type === 'pass' && iface.includes('wan') && (dstPort === webPort || dstPort === '443' || dstPort === '8443');
    });
    if (webIfs.includes('wan') || wanGuiRule) {
      findings.push({
        severity: 'high',
        id: 'PFS-002',
        title: 'WebGUI exposed on WAN interface',
        detail: 'Interface binding or firewall pass rules allow reaching the management UI from WAN.',
        recommendation: 'Restrict WebGUI access to internal management networks or VPN only.'
      });
    }

    const sshEnabled = textOf('system > ssh > enable');
    const sshKeyOnly = textOf('system > ssh > sshdkeyonly');
    const wanSshRule = filterRules.some((r) => {
      const type = (xmlQuery(r, 'type')?.text || 'pass').trim().toLowerCase();
      const iface = (xmlQuery(r, 'interface')?.text || '').trim().toLowerCase();
      const dstPort = (xmlQuery(r, 'destination > port')?.text || '').trim();
      return !xmlQuery(r, 'disabled') && type === 'pass' && iface.includes('wan') && dstPort === '22';
    });
    if (sshEnabled && (wanSshRule || sshKeyOnly !== 'enabled')) {
      findings.push({
        severity: wanSshRule ? 'high' : 'medium',
        id: 'PFS-003',
        title: wanSshRule ? 'SSH exposed on WAN interface' : 'SSH allows password authentication',
        detail: wanSshRule ? 'A WAN pass rule permits direct TCP/22 SSH access.' : 'SSH is enabled without enforcing key-only authentication.',
        recommendation: 'Remove WAN SSH pass rules and require SSH public key authentication only.'
      });
    }

    const wan = xmlQuery(root, 'interfaces > wan');
    if (wan) {
      if (!xmlQuery(wan, 'blockpriv')) {
        findings.push({
          severity: 'medium',
          id: 'PFS-004',
          title: 'WAN does not block private networks (RFC 1918)',
          detail: 'Private source addresses are not blocked on the WAN interface.',
          recommendation: 'Enable private network blocking on WAN unless behind an upstream private router.'
        });
      }
      if (!xmlQuery(wan, 'blockbogons')) {
        findings.push({
          severity: 'medium',
          id: 'PFS-005',
          title: 'WAN does not block bogon networks',
          detail: 'Reserved or unallocated source IP ranges are not dropped on WAN.',
          recommendation: 'Enable bogon network blocking on the WAN interface.'
        });
      }
    }

    filterRules.forEach((r, idx) => {
      const type = (xmlQuery(r, 'type')?.text || 'pass').trim().toLowerCase();
      const iface = (xmlQuery(r, 'interface')?.text || '').trim().toLowerCase();
      const srcAny = !!xmlQuery(r, 'source > any');
      const dstAny = !!xmlQuery(r, 'destination > any');
      if (!xmlQuery(r, 'disabled') && type === 'pass' && iface.includes('wan') && srcAny && dstAny) {
        findings.push({
          severity: 'high',
          id: 'PFS-006',
          title: 'WAN rule allows any -> any traffic',
          detail: 'Rule #' + (idx + 1) + ' passes traffic from any source to any destination on WAN.',
          recommendation: 'Replace with least-privilege rules specifying explicit source, destination, and port.'
        });
      }
    });

    const syslogEnable = textOf('syslog > enable');
    const remoteSyslog = textOf('syslog > remoteserver');
    if (!syslogEnable && !remoteSyslog) {
      findings.push({
        severity: 'medium',
        id: 'PFS-007',
        title: 'Remote syslog forwarding is not configured',
        detail: 'Security and firewall logs stay only on the local appliance.',
        recommendation: 'Configure remote syslog forwarding to a central SIEM or log collector.'
      });
    }

    const weakCryptoRe = /\b(?:des|3des|bf-cbc|rc4|md5|sha1)\b/i;
    const ovpnServers = xmlQueryAll(root, 'openvpn > openvpn-server');
    const ipsecP1 = xmlQueryAll(root, 'ipsec > phase1');
    const ipsecP2 = xmlQueryAll(root, 'ipsec > phase2');
    let weakVpnFound = false;
    ovpnServers.forEach((s) => {
      const crypto = (xmlQuery(s, 'crypto')?.text || '') + ' ' + (xmlQuery(s, 'digest')?.text || '');
      if (weakCryptoRe.test(crypto)) weakVpnFound = true;
    });
    ipsecP1.forEach((p) => {
      const algo = (xmlQuery(p, 'encryption > item > encryption-algorithm > name')?.text || '') + ' ' + (xmlQuery(p, 'hash-algorithm')?.text || '');
      const dh = (xmlQuery(p, 'dhgroup')?.text || '').trim();
      if (weakCryptoRe.test(algo) || dh === '1' || dh === '2' || dh === '5') weakVpnFound = true;
    });
    ipsecP2.forEach((p) => {
      const algo = (xmlQuery(p, 'encryption-algorithm-option > name')?.text || '') + ' ' + (xmlQuery(p, 'hash-algorithm-option')?.text || '');
      if (weakCryptoRe.test(algo)) weakVpnFound = true;
    });
    if (weakVpnFound) {
      findings.push({
        severity: 'high',
        id: 'PFS-008',
        title: 'Weak or legacy VPN cryptography detected',
        detail: 'OpenVPN or IPsec tunnel uses deprecated ciphers, hashes, or DH groups (DES/3DES/BF-CBC/MD5/SHA1/DH<=5).',
        recommendation: 'Upgrade tunnels to AES-256-GCM or ChaCha20-Poly1305 with SHA-256+ and DH group 14+.'
      });
    }

    const users = xmlQueryAll(root, 'system > user');
    const hasDefaultAdmin = users.some((u) => {
      const uname = (xmlQuery(u, 'name')?.text || '').trim().toLowerCase();
      const disabled = !!xmlQuery(u, 'disabled');
      return uname === 'admin' && !disabled;
    });
    if (hasDefaultAdmin) {
      findings.push({
        severity: 'low',
        id: 'PFS-009',
        title: 'Default admin account is enabled',
        detail: 'The built-in admin account remains active.',
        recommendation: 'Create named administrator accounts with strong authentication and disable the default admin account.'
      });
    }

    return {
      vendor: 'pfSense',
      metaLine: filterRules.length + ' firewall rules reviewed · ' + findings.length + ' findings',
      statLabel: 'Rules',
      statValue: filterRules.length,
      counts: buildCounts(findings),
      findings
    };
  }

  // --- UniFi Network JSON Analyzer (100% offline) ---
  function analyzeUniFi(jsonText) {
    let data;
    try {
      data = JSON.parse(jsonText);
    } catch (e) {
      return { error: 'Invalid JSON: ' + e.message };
    }
    if (!data || typeof data !== 'object') {
      return { error: 'Unrecognized UniFi JSON export.' };
    }
    const items = Array.isArray(data) ? data : (Array.isArray(data.data) ? data.data : []);
    const wlans = Array.isArray(data.wlanconf) ? data.wlanconf : items.filter((x) => x && ('wpa_mode' in x || 'security' in x) && 'name' in x);
    const networks = Array.isArray(data.networkconf) ? data.networkconf : items.filter((x) => x && ('purpose' in x || 'is_guest' in x));
    const portForwards = Array.isArray(data.port_forward) ? data.port_forward : items.filter((x) => x && 'dst_port' in x && 'fwd_port' in x);
    const settings = data.setting || data.settings || {};
    const findings = [];

    // 1. Device SSH enabled / password auth
    const mgmt = data.mgmt || settings.mgmt || items.find((x) => x && (x.key === 'mgmt' || 'x_ssh_enabled' in x));
    if (mgmt && (mgmt.x_ssh_enabled === true || mgmt.ssh_enabled === true)) {
      if (mgmt.x_ssh_auth_password_enabled !== false) {
        findings.push({
          severity: 'high',
          id: 'UFI-001',
          title: 'Device SSH enabled with password authentication',
          detail: 'Managed UniFi devices allow SSH login using passwords instead of key-only auth.',
          recommendation: 'Disable device SSH when not needed, or enforce SSH key-only authentication.'
        });
      }
    }

    // 2. Legacy WPA/WEP or open Wi-Fi
    wlans.forEach((w) => {
      if (w.enabled === false) return;
      const sec = String(w.security || '').toLowerCase();
      const wpa = String(w.wpa_mode || '').toLowerCase();
      const enc = String(w.wpa_enc || '').toLowerCase();
      if (sec === 'open' || sec === 'wep') {
        findings.push({
          severity: 'high',
          id: 'UFI-002',
          title: 'Open or WEP wireless network enabled',
          detail: 'SSID "' + String(w.name || 'unnamed') + '" uses ' + sec.toUpperCase() + ' security.',
          recommendation: 'Upgrade to WPA2-AES or WPA3, or isolate open guest access behind a captive portal and VLAN.'
        });
      } else if (wpa === 'wpa1' || wpa === 'wpa' || enc === 'tkip') {
        findings.push({
          severity: 'high',
          id: 'UFI-003',
          title: 'Legacy WPA1/TKIP wireless encryption enabled',
          detail: 'SSID "' + String(w.name || 'unnamed') + '" allows deprecated WPA1 or TKIP.',
          recommendation: 'Enforce WPA2-CCMP (AES) or WPA3-SAE.'
        });
      }
      if (w.is_guest && w.l2_isolation !== true) {
        findings.push({
          severity: 'medium',
          id: 'UFI-004',
          title: 'Guest Wi-Fi lacks client (L2) isolation',
          detail: 'SSID "' + String(w.name || 'unnamed') + '" is marked as guest without L2 isolation.',
          recommendation: 'Enable client isolation on guest SSIDs to block lateral traffic between guests.'
        });
      }
    });

    // 3. Guest network isolation missing on networkconf
    networks.forEach((n) => {
      if (n.purpose === 'guest' && n.isolation_enabled === false) {
        findings.push({
          severity: 'medium',
          id: 'UFI-004',
          title: 'Guest VLAN network isolation is disabled',
          detail: 'Network "' + String(n.name || 'guest') + '" lacks explicit network isolation.',
          recommendation: 'Enable isolation to block traffic from guest subnets to corporate VLANs.'
        });
      }
    });

    // 4. Overly permissive port forwards
    const riskyPorts = new Set(['22', '23', '445', '3389', '8080', '8443']);
    portForwards.forEach((pf) => {
      if (pf.enabled === false) return;
      const src = String(pf.src || 'any').toLowerCase();
      const port = String(pf.dst_port || pf.fwd_port || '').trim();
      if ((src === 'any' || src === '0.0.0.0/0' || !src) && riskyPorts.has(port)) {
        findings.push({
          severity: 'high',
          id: 'UFI-005',
          title: 'Risky WAN port forward exposed to any source',
          detail: 'Port forward "' + String(pf.name || port) + '" exposes port ' + port + ' to the entire internet.',
          recommendation: 'Remove direct admin/SMB/RDP port forwards and place access behind a VPN.'
        });
      }
    });

    // 5. SNMPv1/v2c public/private
    const snmp = data.snmp || settings.snmp || items.find((x) => x && (x.key === 'snmp' || 'community' in x));
    if (snmp && (snmp.enabled !== false)) {
      const comm = String(snmp.community || '').toLowerCase();
      if (comm === 'public' || comm === 'private') {
        findings.push({
          severity: 'high',
          id: 'UFI-006',
          title: 'SNMP uses default community string',
          detail: 'SNMP is configured with the default "' + comm + '" community string.',
          recommendation: 'Migrate to SNMPv3 with authentication and privacy, or replace default community strings.'
        });
      }
    }

    // 6. Auto-backup disabled
    const autobackup = data.autobackup || settings.autobackup || items.find((x) => x && (x.key === 'super_autobackup' || 'autobackup_enabled' in x));
    if (autobackup && autobackup.autobackup_enabled === false) {
      findings.push({
        severity: 'medium',
        id: 'UFI-007',
        title: 'Automatic controller backups are disabled',
        detail: 'Scheduled controller backups are turned off in this export.',
        recommendation: 'Enable scheduled encrypted backups and store copies off-host.'
      });
    }

    const totalObjects = wlans.length + networks.length + portForwards.length + items.length;
    return {
      vendor: 'UniFi',
      metaLine: totalObjects + ' objects reviewed · ' + findings.length + ' findings',
      statLabel: 'Objects',
      statValue: totalObjects,
      counts: buildCounts(findings),
      findings
    };
  }

  // --- Cisco IOS / IOS-XE / ASA running-config Analyzer (100% offline) ---
  function analyzeCisco(text) {
    if (!text || !text.trim()) {
      return { error: 'Empty file: expected a Cisco IOS, IOS-XE, or ASA running-config.' };
    }
    const lines = text.split(/\r?\n/);
    const findings = [];
    let hasServicePwEnc = false;
    let hasSshV2 = false;
    let hasRemoteLogging = false;
    let hasNtp = false;
    let hasHttpServer = false;
    let noHttpServer = false;
    let telnetInVty = false;
    let weakPwFound = false;
    let weakEnablePw = false;
    let weakSnmp = [];
    let anyAnyAcls = [];
    let inVty = false;

    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i];
      const line = raw.trim();
      if (!line || line.startsWith('!')) continue;
      const lower = line.toLowerCase();

      if (lower.startsWith('line vty')) {
        inVty = true;
        continue;
      }
      if (!raw.startsWith(' ') && !raw.startsWith('\t') && inVty) {
        inVty = false;
      }
      if (inVty && (lower.includes('transport input telnet') || lower.includes('transport input all'))) {
        telnetInVty = true;
      }
      if (lower === 'ip http server') hasHttpServer = true;
      if (lower === 'no ip http server') noHttpServer = true;
      if (lower === 'service password-encryption') hasServicePwEnc = true;
      if (lower.startsWith('ip ssh version 2')) hasSshV2 = true;
      if (lower.startsWith('logging host ') || /^logging\s+\d/.test(lower)) hasRemoteLogging = true;
      if (lower.startsWith('ntp server ')) hasNtp = true;
      if (/\bpassword\s+[07]\s+\S+/i.test(line)) weakPwFound = true;
      if (/^enable\s+password\b/i.test(line)) weakEnablePw = true;

      if (lower.startsWith('snmp-server community ')) {
        const parts = line.split(/\s+/);
        const comm = (parts[2] || '').toLowerCase();
        const mode = (parts[3] || '').toUpperCase();
        if (comm === 'public' || comm === 'private' || mode === 'RW') {
          weakSnmp.push(mode === 'RW' ? 'RW community' : 'default community');
        }
      }

      if (/^(?:access-list\s+\S+\s+)?permit\s+ip\s+any\s+any\b/i.test(line) && !lower.includes('log')) {
        anyAnyAcls.push(i + 1);
      }
    }

    if (telnetInVty) {
      findings.push({
        severity: 'high',
        id: 'CSC-001',
        title: 'Telnet permitted on VTY management lines',
        detail: 'VTY configuration includes "transport input telnet" or "all".',
        recommendation: 'Restrict VTY lines to SSH only ("transport input ssh").'
      });
    }
    if (hasHttpServer && !noHttpServer) {
      findings.push({
        severity: 'high',
        id: 'CSC-002',
        title: 'Unencrypted HTTP management server enabled',
        detail: '"ip http server" exposes management over plaintext HTTP.',
        recommendation: 'Disable plaintext HTTP ("no ip http server") and use HTTPS only if required.'
      });
    }
    if (weakPwFound || weakEnablePw) {
      findings.push({
        severity: 'high',
        id: 'CSC-003',
        title: 'Cleartext or weak type-7/enable password present',
        detail: 'Configuration contains password 0/7 or legacy "enable password" entries.',
        recommendation: 'Replace with scrypt/PBKDF2 hashed secrets ("enable secret" / "username ... secret").'
      });
    }
    if (!hasServicePwEnc) {
      findings.push({
        severity: 'medium',
        id: 'CSC-004',
        title: 'service password-encryption is missing',
        detail: 'Local passwords may be stored in plaintext without encryption enabled.',
        recommendation: 'Enable "service password-encryption" and prefer algorithm-type scrypt secrets.'
      });
    }
    if (weakSnmp.length) {
      findings.push({
        severity: 'high',
        id: 'CSC-005',
        title: 'Insecure SNMPv1/v2c community configured',
        detail: 'Found ' + weakSnmp.length + ' weak or read-write SNMP community definition(s).',
        recommendation: 'Disable SNMPv1/v2c default/RW communities and migrate to SNMPv3 authPriv.'
      });
    }
    if (!hasSshV2) {
      findings.push({
        severity: 'medium',
        id: 'CSC-006',
        title: 'SSH version 2 is not explicitly enforced',
        detail: 'Missing "ip ssh version 2" allows legacy SSHv1 fallback if supported.',
        recommendation: 'Add "ip ssh version 2" and remove legacy ciphers.'
      });
    }
    if (!hasRemoteLogging) {
      findings.push({
        severity: 'medium',
        id: 'CSC-007',
        title: 'No remote syslog server configured',
        detail: 'Missing "logging host" means logs are lost on reboot or compromise.',
        recommendation: 'Forward logs to a central syslog collector or SIEM.'
      });
    }
    if (!hasNtp) {
      findings.push({
        severity: 'low',
        id: 'CSC-008',
        title: 'No NTP server configured',
        detail: 'Missing "ntp server" causes clock drift that undermines log correlation and certificates.',
        recommendation: 'Configure at least two authenticated NTP servers.'
      });
    }
    if (anyAnyAcls.length) {
      findings.push({
        severity: 'high',
        id: 'CSC-009',
        title: 'Overly permissive "permit ip any any" ACL rule(s)',
        detail: 'Found ' + anyAnyAcls.length + ' unlogged permit-all ACL line(s).',
        recommendation: 'Scope ACLs to least-privilege subnets, protocols, and ports with logging enabled.'
      });
    }

    return {
      vendor: 'Cisco',
      metaLine: lines.length + ' config lines reviewed · ' + findings.length + ' findings',
      statLabel: 'Lines',
      statValue: lines.length,
      counts: buildCounts(findings),
      findings
    };
  }

  // --- Active Directory GPO XML Analyzer (Get-GPOReport, pure-JS XML) ---
  function analyzeADGPO(xmlText) {
    const doc = parseXmlTree(xmlText);
    if (!doc) return { error: 'Invalid XML: could not parse Active Directory GPO report.' };
    const gpoRoot = xmlQuery(doc, 'GPO') || xmlQuery(doc, 'GPOReport > GPO') || xmlQuery(doc, 'GPOReport');
    if (!gpoRoot) return { error: 'Unrecognized XML structure: expected <GPO> or <GPOReport> root.' };
    const findings = [];
    const lowerText = xmlText.toLowerCase();

    // Helper: collect <KeyName> / <Name> -> numeric/string value pairs from SecurityOptions, Account, and Registry
    const kv = new Map();
    const recordKv = (name, val) => {
      if (!name) return;
      const k = String(name).trim().toLowerCase();
      const v = String(val ?? '').trim();
      if (k) kv.set(k, v);
    };

    const walk = (node) => {
      if (!node || !node.children) return;
      const nameNode = xmlQuery(node, 'Name') || xmlQuery(node, 'KeyName');
      const valNode = xmlQuery(node, 'SettingNumber') || xmlQuery(node, 'SettingBoolean') || xmlQuery(node, 'SettingString') || xmlQuery(node, 'Value > Number') || xmlQuery(node, 'Value > String') || xmlQuery(node, 'State');
      if (nameNode && valNode) recordKv(nameNode.text, valNode.text);
      for (const ch of node.children) walk(ch);
    };
    walk(gpoRoot);

    const getVal = (substrs) => {
      for (const [k, v] of kv.entries()) {
        if (substrs.some((s) => k.includes(s))) return v;
      }
      return null;
    };

    // 1. SMBv1 enabled or SMB signing not required
    const smb1 = getVal(['smb1']);
    const smbSign = getVal(['requiresecuritysignature', 'digitally sign communications (always)']);
    if (smb1 === '1' || smb1 === 'true') {
      findings.push({
        severity: 'high',
        id: 'GPO-001',
        title: 'SMBv1 protocol is enabled',
        detail: 'Legacy SMBv1 exposes hosts to wormable exploits and lacks modern signing/encryption.',
        recommendation: 'Disable SMBv1 across domain clients and servers.'
      });
    }
    if (smbSign === '0' || smbSign === 'false') {
      findings.push({
        severity: 'high',
        id: 'GPO-002',
        title: 'SMB signing is not required',
        detail: 'Without required SMB signing, NTLM relay attacks can intercept or alter file-share traffic.',
        recommendation: 'Require SMB signing on both clients and servers via Group Policy.'
      });
    }

    // 2. NTLMv1 / LM compatibility level < 5
    const lmCompat = getVal(['lmcompatibilitylevel', 'lan manager authentication level']);
    if (lmCompat !== null && Number(lmCompat) < 5) {
      findings.push({
        severity: 'high',
        id: 'GPO-003',
        title: 'Weak LM/NTLMv1 authentication level',
        detail: 'LmCompatibilityLevel is ' + lmCompat + ' (expected 5: Send NTLMv2 response only, refuse LM & NTLM).',
        recommendation: 'Set LmCompatibilityLevel to 5 to block LM and NTLMv1 authentication.'
      });
    }

    // 3. LDAP signing / channel binding
    const ldapSign = getVal(['ldapserverintegrity', 'ldap server signing']);
    const ldapCb = getVal(['ldapenforcechannelbinding']);
    if (ldapSign !== null && Number(ldapSign) < 2) {
      findings.push({
        severity: 'high',
        id: 'GPO-004',
        title: 'LDAP server signing is not required',
        detail: 'LDAPServerIntegrity is ' + ldapSign + ' (expected 2: Require signing).',
        recommendation: 'Enforce LDAP signing (2) to prevent LDAP relay attacks against domain controllers.'
      });
    }
    if (ldapCb !== null && Number(ldapCb) < 2) {
      findings.push({
        severity: 'medium',
        id: 'GPO-005',
        title: 'LDAP channel binding is not enforced',
        detail: 'LdapEnforceChannelBinding is ' + ldapCb + ' (expected 2: Always).',
        recommendation: 'Set LdapEnforceChannelBinding to 2 after verifying client compatibility.'
      });
    }

    // 4. Password length, complexity, lockout
    const minLen = getVal(['minimumpasswordlength']);
    const complexity = getVal(['passwordcomplexity']);
    const lockout = getVal(['lockoutbadcount']);
    if (minLen !== null && Number(minLen) < 12) {
      findings.push({
        severity: 'medium',
        id: 'GPO-006',
        title: 'Weak minimum password length',
        detail: 'MinimumPasswordLength is ' + minLen + ' characters (recommended >= 12).',
        recommendation: 'Raise minimum password length to at least 12 characters (14+ for privileged accounts).'
      });
    }
    if (complexity === '0' || complexity === 'false') {
      findings.push({
        severity: 'medium',
        id: 'GPO-007',
        title: 'Password complexity requirements disabled',
        detail: 'PasswordComplexity is set to 0.',
        recommendation: 'Enable password complexity requirements across the domain policy.'
      });
    }
    if (lockout === '0') {
      findings.push({
        severity: 'medium',
        id: 'GPO-008',
        title: 'Account lockout threshold is disabled',
        detail: 'LockoutBadCount is 0, permitting unlimited online password guessing.',
        recommendation: 'Set a reasonable account lockout threshold (e.g., 5-10 failed attempts).'
      });
    }

    // 5. WDigest cleartext caching / WinRM basic or unencrypted
    const wdigest = getVal(['uselogoncredential']);
    const winrmBasic = getVal(['allowbasic']);
    const winrmUnenc = getVal(['allowunencryptedtraffic']);
    if (wdigest === '1' || winrmBasic === '1' || winrmUnenc === '1') {
      findings.push({
        severity: 'high',
        id: 'GPO-009',
        title: 'Cleartext credential caching or insecure WinRM enabled',
        detail: 'Detected WDigest UseLogonCredential=1 or WinRM basic/unencrypted traffic enabled.',
        recommendation: 'Disable WDigest credential caching (0) and block WinRM basic/unencrypted traffic.'
      });
    }

    // 6. LLMNR / Print Spooler hardening
    const llmnr = getVal(['enablemulticast']);
    if (llmnr === '1' || lowerText.includes('spooler') && lowerText.includes('<startuptype>automatic</startuptype>')) {
      findings.push({
        severity: 'medium',
        id: 'GPO-010',
        title: 'LLMNR or Print Spooler attack surface exposed',
        detail: 'LLMNR multicast name resolution or automatic Print Spooler startup is enabled.',
        recommendation: 'Disable LLMNR and disable Print Spooler on servers that do not print.'
      });
    }

    return {
      vendor: 'AD GPO',
      metaLine: kv.size + ' policy settings reviewed · ' + findings.length + ' findings',
      statLabel: 'Settings',
      statValue: kv.size,
      counts: buildCounts(findings),
      findings
    };
  }

  // --- Palo Alto PAN-OS running-config.xml Analyzer (pure-JS XML, 100% offline) ---
  function analyzePANOS(xmlText) {
    const doc = parseXmlTree(xmlText);
    if (!doc) return { error: 'Invalid XML: could not parse PAN-OS running-config.xml.' };
    const root = xmlQuery(doc, 'config');
    if (!root) return { error: 'Unrecognized XML structure: expected <config> root element.' };
    const findings = [];

    const memberValues = (node) => xmlQueryAll(node, 'member').map((m) => (m.text || '').trim().toLowerCase());
    const secRules = xmlQueryAll(root, 'devices > entry > vsys > entry > rulebase > security > rules > entry');
    let anyAnyCount = 0;
    let noProfileCount = 0;
    let noLogEndCount = 0;

    secRules.forEach((rule) => {
      if ((xmlQuery(rule, 'disabled')?.text || '').trim().toLowerCase() === 'yes') return;
      const action = (xmlQuery(rule, 'action')?.text || '').trim().toLowerCase();
      if (action !== 'allow') return;
      const srcs = memberValues(xmlQuery(rule, 'source'));
      const dsts = memberValues(xmlQuery(rule, 'destination'));
      const apps = memberValues(xmlQuery(rule, 'application'));
      if (srcs.includes('any') && dsts.includes('any') && apps.includes('any')) anyAnyCount++;
      const hasGroup = xmlQueryAll(rule, 'profile-setting > group > member').length > 0;
      const hasProfiles = !!xmlQuery(rule, 'profile-setting > profiles');
      if (!hasGroup && !hasProfiles) noProfileCount++;
      const logEnd = (xmlQuery(rule, 'log-end')?.text || '').trim().toLowerCase();
      if (logEnd !== 'yes') noLogEndCount++;
    });

    if (anyAnyCount > 0) {
      findings.push({
        severity: 'high',
        id: 'PAN-001',
        title: 'Any-to-any allow security rule(s) detected',
        detail: anyAnyCount + ' enabled allow rule(s) permit source=any, destination=any, application=any.',
        recommendation: 'Restrict rules to explicit zones, addresses, and App-ID applications.'
      });
    }
    if (noProfileCount > 0) {
      findings.push({
        severity: 'medium',
        id: 'PAN-002',
        title: 'Allow rule(s) missing security profile group',
        detail: noProfileCount + ' enabled allow rule(s) have no threat/URL/antivirus profile attached.',
        recommendation: 'Attach a standard Security Profile Group to all allow rules.'
      });
    }
    if (noLogEndCount > 0) {
      findings.push({
        severity: 'low',
        id: 'PAN-003',
        title: 'Allow rule(s) missing log-at-session-end',
        detail: noLogEndCount + ' enabled allow rule(s) do not log session end events.',
        recommendation: 'Enable log-end=yes and attach a log forwarding profile for incident visibility.'
      });
    }

    const sys = xmlQuery(root, 'devices > entry > deviceconfig > system');
    if (sys) {
      const disHttp = (xmlQuery(sys, 'service > disable-http')?.text || '').trim().toLowerCase();
      const disTelnet = (xmlQuery(sys, 'service > disable-telnet')?.text || '').trim().toLowerCase();
      if (disHttp !== 'yes' || disTelnet !== 'yes') {
        findings.push({
          severity: 'high',
          id: 'PAN-004',
          title: 'Management interface permits HTTP or Telnet',
          detail: 'Plaintext management services (HTTP and/or Telnet) are not disabled.',
          recommendation: 'Set disable-http=yes and disable-telnet=yes on the management interface.'
        });
      }
      const permIps = xmlQueryAll(sys, 'permitted-ip > entry').map((e) => (e.text || '').trim());
      const mgmtOpen = permIps.length === 0 || permIps.includes('0.0.0.0/0');
      if (mgmtOpen) {
        findings.push({
          severity: 'high',
          id: 'PAN-005',
          title: 'Management permitted-ip list is unrestricted',
          detail: permIps.length === 0 ? 'No management permitted-ip allowlist is defined.' : 'Management permitted-ip allows 0.0.0.0/0.',
          recommendation: 'Restrict management access to dedicated administrator jump-host subnets.'
        });
      }
    }

    const weakCryptoRe = /\b(?:des|3des|md5|sha1|group1|group2|tls1-0|tls1-1)\b/i;
    const cryptoText = xmlQueryAll(root, 'devices > entry > network > ike > crypto-profiles > ike-crypto-profiles > entry')
      .map((e) => (xmlQuery(e, 'encryption')?.children || []).map((c) => c.text).join(' ') + ' ' + (xmlQuery(e, 'hash')?.children || []).map((c) => c.text).join(' ') + ' ' + (xmlQuery(e, 'dh-group')?.children || []).map((c) => c.text).join(' '))
      .join(' ');
    const tlsText = xmlQueryAll(root, 'shared > ssl-tls-service-profile > entry > protocol-settings')
      .map((e) => (xmlQuery(e, 'min-version')?.text || '')).join(' ');
    if (weakCryptoRe.test(cryptoText) || weakCryptoRe.test(tlsText)) {
      findings.push({
        severity: 'high',
        id: 'PAN-006',
        title: 'Weak IKE or TLS crypto profile configured',
        detail: 'Detected deprecated cipher, hash, DH group, or TLS 1.0/1.1 minimum version.',
        recommendation: 'Enforce AES-256-GCM / SHA-256+ / DH group 14+ and TLS 1.2+ minimum.'
      });
    }

    const hasSyslog = xmlQueryAll(root, 'shared > log-settings > syslog > entry').length > 0 ||
                      xmlQueryAll(root, 'devices > entry > vsys > entry > log-settings > syslog > entry').length > 0;
    if (!hasSyslog) {
      findings.push({
        severity: 'medium',
        id: 'PAN-007',
        title: 'No syslog log forwarding configured',
        detail: 'No syslog server profile was detected for forwarding firewall traffic and threat logs.',
        recommendation: 'Configure a syslog server profile and attach it to a log forwarding profile.'
      });
    }

    return {
      vendor: 'PAN-OS',
      metaLine: secRules.length + ' security rules reviewed · ' + findings.length + ' findings',
      statLabel: 'Rules',
      statValue: secRules.length,
      counts: buildCounts(findings),
      findings
    };
  }

  root.BesfortAnalyzers = {
    buildCounts,
    sanitizeText,
    countNotChecked,
    detectVendor,
    analyzeOPNsense,
    analyzePfSense,
    analyzeEntraCA,
    analyzeUniFi,
    analyzeVeeam,
    analyzeMikroTik,
    analyzeCisco,
    analyzeADGPO,
    analyzePANOS
  };
})(typeof self !== 'undefined' ? self : this);
