/* Single Web Worker for Besfort Check.
 * Loads Go WASM (./wasm_exec.js + ./besfort-check.wasm) ONCE and scores files sequentially.
 * Drops raw config text immediately after scoring. Zero external network calls.
 */
'use strict';

importScripts('./wasm_exec.js', './analyzers.js');

var wasmReady = false;
var wasmError = '';
var wasmLoadPromise = null;

function ensureWasm() {
  if (wasmReady) return Promise.resolve(true);
  if (wasmLoadPromise) return wasmLoadPromise;
  wasmLoadPromise = (async function () {
    try {
      var go = new Go();
      var instance;
      try {
        var streamed = await WebAssembly.instantiateStreaming(fetch('./besfort-check.wasm'), go.importObject);
        instance = streamed.instance;
      } catch (streamErr) {
        var res = await fetch('./besfort-check.wasm');
        if (!res.ok) throw new Error('HTTP ' + res.status + ' loading besfort-check.wasm');
        var buf = await res.arrayBuffer();
        var compiled = await WebAssembly.instantiate(buf, go.importObject);
        instance = compiled.instance;
      }
      go.run(instance);
      wasmReady = typeof self.besfortCheckBackup === 'function';
      if (!wasmReady) {
        wasmError = 'WASM loaded, but entrypoint was missing.';
        return false;
      }
      self.postMessage({ type: 'ready' });
      return true;
    } catch (err) {
      wasmError = 'Could not load besfort-check.wasm: ' + (err && err.message ? err.message : String(err));
      self.postMessage({ type: 'wasm-error', error: wasmError });
      return false;
    }
  })();
  return wasmLoadPromise;
}

self.onmessage = async function (event) {
  var msg = event.data || {};
  if (msg.type === 'init') {
    await ensureWasm();
    return;
  }
  if (msg.type !== 'check') return;

  var id = msg.id;
  var name = String(msg.name || 'export');
  var text = typeof msg.text === 'string' ? msg.text : '';
  var vendor = msg.vendor || 'auto';
  var A = self.BesfortAnalyzers;

  if (vendor === 'auto') {
    vendor = A.detectVendor(name, text);
  }

  if (!vendor) {
    text = '';
    self.postMessage({
      type: 'result',
      id: id,
      name: name,
      report: { error: 'Unrecognized export format. Supported: FortiGate, OPNsense, pfSense, Palo Alto PAN-OS, Cisco, MikroTik, UniFi, Entra CA, AD GPO, Veeam.' }
    });
    return;
  }

  var report;
  try {
    if (vendor === 'fortigate') {
      var ok = await ensureWasm();
      if (!ok) {
        report = { error: wasmError || 'Go WASM engine failed to load.' };
      } else {
        var rawStr = self.besfortCheckBackup(text, name);
        text = '';
        var raw = JSON.parse(rawStr);
        if (raw.error) {
          report = { error: raw.error };
        } else {
          var fList = raw.findings || [];
          report = {
            vendor: 'FortiGate',
            vendorKey: 'fortigate',
            engineShort: 'Go WASM',
            metaLine: (raw.firmware ? 'FortiOS ' + raw.firmware + ' · ' : '') +
              (raw.policies_reviewed || 0) + ' policies reviewed · ' +
              fList.length + ' findings',
            statLabel: 'Policies',
            statValue: raw.policies_reviewed || 0,
            counts: raw.counts || A.buildCounts(fList),
            findings: fList,
            firmware: raw.firmware || '',
            notChecked: A.countNotChecked(raw)
          };
        }
      }
    } else if (vendor === 'entra') {
      report = A.analyzeEntraCA(text);
      text = '';
      if (report && !report.error) {
        report.vendorKey = 'entra';
        report.engineShort = 'Offline JSON';
        report.notChecked = 0;
      }
    } else if (vendor === 'veeam') {
      report = A.analyzeVeeam(text);
      text = '';
      if (report && !report.error) {
        report.vendorKey = 'veeam';
        report.engineShort = 'Offline JSON';
        report.notChecked = 0;
      }
    } else if (vendor === 'mikrotik') {
      report = A.analyzeMikroTik(text);
      text = '';
      if (report && !report.error) {
        report.vendorKey = 'mikrotik';
        report.engineShort = 'Offline RSC';
        report.notChecked = 0;
      }
    } else if (vendor === 'opnsense') {
      report = A.analyzeOPNsense(text);
      text = '';
      if (report && !report.error) {
        report.vendorKey = 'opnsense';
        report.engineShort = 'Offline XML';
        report.notChecked = 0;
      }
    } else if (vendor === 'pfsense') {
      report = A.analyzePfSense(text);
      text = '';
      if (report && !report.error) {
        report.vendorKey = 'pfsense';
        report.engineShort = 'Offline XML';
        report.notChecked = 0;
      }
    } else if (vendor === 'unifi') {
      report = A.analyzeUniFi(text);
      text = '';
      if (report && !report.error) {
        report.vendorKey = 'unifi';
        report.engineShort = 'Offline JSON';
        report.notChecked = 0;
      }
    } else if (vendor === 'cisco') {
      report = A.analyzeCisco(text);
      text = '';
      if (report && !report.error) {
        report.vendorKey = 'cisco';
        report.engineShort = 'Offline CFG';
        report.notChecked = 0;
      }
    } else if (vendor === 'adgpo') {
      report = A.analyzeADGPO(text);
      text = '';
      if (report && !report.error) {
        report.vendorKey = 'adgpo';
        report.engineShort = 'Offline XML';
        report.notChecked = 0;
      }
    } else if (vendor === 'panos') {
      report = A.analyzePANOS(text);
      text = '';
      if (report && !report.error) {
        report.vendorKey = 'panos';
        report.engineShort = 'Offline XML';
        report.notChecked = 0;
      }
    } else {
      report = { error: 'Unsupported vendor format: ' + vendor };
    }
  } catch (err) {
    report = { error: err && err.message ? err.message : String(err) };
  } finally {
    text = '';
  }

  self.postMessage({ type: 'result', id: id, name: name, report: report });
};
