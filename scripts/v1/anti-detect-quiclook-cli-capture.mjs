// Capture fresh first flights from the shipped CLI lookProfile=u2Look path through a local UDP relay,
// run them through the approved H3/H4 oracle, and write a provenance-bearing evidence report.
// Usage: node scripts/v1/anti-detect-quiclook-cli-capture.mjs --out <dir> --cli-exe <tsubasa.exe> --server-exe <TsubasaSharp.ServerHost.exe> --refsite-exe <RefSite.exe> --probe-dll <TsubasaSharp.QuicLook.Probe.dll> --dotnet <dotnet.exe> --reports <reports-dir> --evidence <u2-invariants-dir> [--count 6] [--source-commit <sha>]
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import net from 'node:net';
import dgram from 'node:dgram';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const EXPECTED_MSQUIC = '7aac9f083547518625a0838a0f6d5d8a5719696d8d0b000b127490eeaece2cc9';
const args = process.argv.slice(2);
function opt(name, fallback) { const i = args.indexOf('--' + name); return i >= 0 ? args[i + 1] : fallback; }
const outDir = opt('out'); const cliExe = opt('cli-exe'); const serverExe = opt('server-exe');
const refsiteExe = opt('refsite-exe'); const probeDll = opt('probe-dll'); const dotnet = opt('dotnet', 'dotnet');
const reportsDir = opt('reports'); const evidenceDir = opt('evidence'); const count = Number(opt('count', '6'));
const lookName = opt('look-name', 'localhost'); const payloadBytes = Number(opt('payload', '4096'));
if (!outDir || !cliExe || !serverExe || !refsiteExe || !probeDll || !reportsDir || !evidenceDir) {
  console.error('missing required option (out, cli-exe, server-exe, refsite-exe, probe-dll, reports, evidence)'); process.exit(2);
}
if (!Number.isInteger(count) || count < 5) { console.error('--count must be >= 5'); process.exit(2); }
for (const [label, p] of Object.entries({ cliExe, serverExe, refsiteExe, probeDll, reportsDir, evidenceDir })) if (!fs.existsSync(p)) { console.error('missing ' + label + ': ' + p); process.exit(2); }
const OUT = path.resolve(outDir); const RAW = path.join(OUT, 'raw'); const LOGS = path.join(OUT, 'logs');
for (const d of [OUT, RAW, LOGS]) fs.mkdirSync(d, { recursive: true });
const RUN_ID = 'cli-look-' + new Date().toISOString().replace(/[-:.TZ]/g, '').slice(0, 14);
const PRIV = path.join(os.tmpdir(), 'quiclook-m4-cli-capture', RUN_ID); const PKI = path.join(PRIV, 'pki');
const TOKENS = path.join(PRIV, 'tokens'); fs.mkdirSync(PKI, { recursive: true }); fs.mkdirSync(TOKENS, { recursive: true });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const shaFile = (p) => sha(fs.readFileSync(p));
const readSafe = (p) => { try { return fs.readFileSync(p, 'utf8'); } catch { return ''; } };
const procs = [];
function start(name, exe, argv, envExtra) {
  const outPath = path.join(LOGS, name + '.out'); const errPath = path.join(LOGS, name + '.err');
  const outFd = fs.openSync(outPath, 'w'); const errFd = fs.openSync(errPath, 'w');
  const p = spawn(exe, argv, { cwd: OUT, windowsHide: true, stdio: ['ignore', outFd, errFd], env: { ...process.env, ...(envExtra || {}) } });
  let exitInfo = null; p.on('exit', (code, signal) => { exitInfo = { code, signal }; });
  const rec = { name, p, outFd, errFd, outPath, errPath, out: () => readSafe(outPath), err: () => readSafe(errPath), get exitInfo() { return exitInfo; } };
  procs.push(rec); return rec;
}
async function stop(rec) { if (!rec || !rec.p) return; try { rec.p.kill(); } catch {} await Promise.race([once(rec.p, 'exit'), sleep(3000)]); try { fs.closeSync(rec.outFd); } catch {} try { fs.closeSync(rec.errFd); } catch {} }
async function waitFor(fn, ms, step = 50) { const t0 = Date.now(); while (Date.now() - t0 < ms) { try { const v = await fn(); if (v) return v; } catch {} await sleep(step); } return null; }
const freeTcp = () => new Promise((res, rej) => { const s = net.createServer(); s.once('error', rej); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => res(p)); }); });
const testUdp = (port) => new Promise((res) => { const s = dgram.createSocket('udp4'); s.once('error', () => res(false)); s.bind(port, '127.0.0.1', () => s.close(() => res(true))); });
async function freeSamePort() { for (let i = 0; i < 80; i++) { const p = await freeTcp(); if (await testUdp(p)) return p; } throw new Error('no free TCP+UDP port'); }
function findNonLoopbackIPv4() { for (const addrs of Object.values(os.networkInterfaces())) for (const a of (addrs || [])) if (a.family === 'IPv4' && !a.internal && !a.address.startsWith('169.254.')) return a.address; return null; }
const ECHO_IP = findNonLoopbackIPv4();
if (!ECHO_IP) { console.error('No non-loopback IPv4 interface available for the CLI exit target.'); process.exit(2); }
function startRelay(targetPort, capturePath) {
  const sock = dgram.createSocket('udp4'); const fh = fs.openSync(capturePath, 'w'); const lines = []; const start = Number(process.hrtime.bigint() / 1000n) / 1000; let client = null;
  sock.on('message', (msg, rinfo) => {
    const t = Number(process.hrtime.bigint() / 1000n) / 1000 - start; let dir = 'c2s';
    if (rinfo.port === targetPort && rinfo.address === '127.0.0.1') dir = 's2c'; else client = { address: rinfo.address, port: rinfo.port };
    const l = { t, dir, len: msg.length, hex: msg.toString('hex') }; lines.push(l); try { fs.writeSync(fh, JSON.stringify(l) + '\n'); } catch {}
    if (dir === 'c2s') { try { sock.send(msg, targetPort, '127.0.0.1'); } catch {} } else if (client) { try { sock.send(msg, client.port, client.address); } catch {} }
  });
  return new Promise((res, rej) => { sock.once('error', rej); sock.bind(0, '127.0.0.1', () => res({ port: sock.address().port, lines, close: () => { try { fs.closeSync(fh); } catch {} try { sock.close(); } catch {} } })); });
}
class BufferedSocket {
  constructor(sock) { this.sock = sock; this.buf = Buffer.alloc(0); this.waiters = []; this.ended = false; this.error = null; sock.on('data', (d) => { this.buf = Buffer.concat([this.buf, d]); this.pump(); }); sock.on('end', () => { this.ended = true; this.pump(); }); sock.on('close', () => { this.ended = true; this.pump(); }); sock.on('error', (e) => { this.error = e; this.pump(); }); }
  pump() { while (this.waiters.length) { const w = this.waiters[0]; if (this.buf.length >= w.n) { this.waiters.shift(); const out = this.buf.subarray(0, w.n); this.buf = this.buf.subarray(w.n); w.resolve(out); } else if (this.ended || this.error) { this.waiters.shift(); w.reject(this.error || new Error('eof')); } else break; } }
  read(n) { if (this.buf.length >= n) { const out = this.buf.subarray(0, n); this.buf = this.buf.subarray(n); return Promise.resolve(out); } if (this.ended || this.error) return Promise.reject(this.error || new Error('eof')); return new Promise((res, rej) => this.waiters.push({ n, resolve: res, reject: rej })); }
}
async function socksRoundTrip(proxyPort, ip, port, payloadLen) {
  const started = Date.now(); const sock = net.connect({ host: '127.0.0.1', port: proxyPort }); sock.setNoDelay(true); sock.setTimeout(20000, () => { try { sock.destroy(new Error('timeout')); } catch {} });
  try {
    await once(sock, 'connect'); const r = new BufferedSocket(sock); sock.write(Buffer.from([5, 1, 0])); const g = await r.read(2); if (g[0] !== 5 || g[1] !== 0) throw new Error('socks greet rejected');
    const octets = ip.split('.').map(Number); sock.write(Buffer.from([5, 1, 0, 1, ...octets, (port >> 8) & 255, port & 255])); const rep = await r.read(4); if (rep[1] !== 0) throw new Error('socks connect reply ' + rep[1]);
    let skip; if (rep[3] === 1) skip = 4 + 2; else if (rep[3] === 4) skip = 16 + 2; else { const l = await r.read(1); skip = l[0] + 2; } await r.read(skip);
    const payload = crypto.randomBytes(payloadLen); sock.write(payload); let got = 0; const deadline = Date.now() + 20000;
    while (got < payloadLen) { const remain = deadline - Date.now(); if (remain <= 0) throw new Error('socks read timeout after ' + got); const chunk = await Promise.race([r.read(Math.min(payloadLen - got, 65536)), new Promise((_, rej) => setTimeout(() => rej(new Error('socks read timeout after ' + got)), remain))]); if (!chunk.equals(payload.subarray(got, got + chunk.length))) throw new Error('echo payload mismatch at ' + got); got += chunk.length; }
    try { sock.end(); } catch {} return { ok: true, got, elapsedMs: Date.now() - started, payloadBytes: payloadLen, payloadSha256: sha(payload) };
  } catch (e) { try { sock.destroy(); } catch {} return { ok: false, error: String((e && e.message) || e), elapsedMs: Date.now() - started, payloadBytes: payloadLen }; }
}
const provenancePath = path.join(OUT, 'provenance.json');
function probe(argv) { return spawnSync(dotnet, [probeDll, ...argv], { encoding: 'utf8', windowsHide: true }); }
let echoServer = null; let echoSockets = new Set(); const samples = []; let exitCode = 0;
try {
  const prov = probe(['provenance', '--json-out', provenancePath]);
  if (prov.status !== 0) throw new Error('probe provenance failed: ' + (prov.stderr || prov.stdout).slice(0, 300));
  const provenance = JSON.parse(fs.readFileSync(provenancePath, 'utf8'));
  const gitHead = spawnSync('git', ['-C', REPO, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim();
  const gitStatus = spawnSync('git', ['-C', REPO, 'status', '--porcelain'], { encoding: 'utf8' }).stdout.trim();
  const sourceCommit = opt('source-commit', provenance.sourceCommit || gitHead);
  if (shaFile(path.join(path.dirname(serverExe), 'msquic.dll')) !== EXPECTED_MSQUIC) throw new Error('ServerHost msquic.dll is not the approved OpenSSL MsQuic 2.6.5 build');
  const mk = spawnSync(refsiteExe, ['mkcert', '--out', PKI], { encoding: 'utf8', windowsHide: true }); if (mk.status !== 0) throw new Error('mkcert failed: ' + (mk.stderr || '').slice(0, 300));
  echoServer = net.createServer((s) => { s.on('error', () => {}); echoSockets.add(s); s.on('close', () => echoSockets.delete(s)); s.pipe(s); });
  await new Promise((res, rej) => { echoServer.once('error', rej); echoServer.listen(0, ECHO_IP, res); });
  const echoPort = echoServer.address().port;
  const port = await freeSamePort();
  const ti = spawnSync(serverExe, ['token', 'issue', '--store', TOKENS, '--label', 'quiclook-cli-capture'], { encoding: 'utf8', windowsHide: true });
  const tm = /^token:\s*(\S+)\s*$/m.exec(String(ti.stdout || '')); if (ti.status !== 0 || !tm) throw new Error('token issue failed: ' + String(ti.stderr || '').slice(0, 200));
  const serverCfg = { version: 1, domains: [lookName], listeners: [{ id: 'primary', bind: '127.0.0.1', port }], certificate: { kind: 'manualPem', certificate: { path: path.join(PKI, 'cert.pem') }, privateKey: { path: path.join(PKI, 'key.pem') } }, cover: { mode: 'welcome', welcome: { brandName: 'QuicLook M4 Capture Cover' } }, quicStream: { bind: '127.0.0.1', port, tokenStoreDirectory: TOKENS, allow: [{ cidr: ECHO_IP + '/32', ports: [echoPort] }], profile: 'http3Exit' } };
  const scfgPath = path.join(PRIV, 'server.json'); fs.writeFileSync(scfgPath, JSON.stringify(serverCfg, null, 2));
  const server = start('server', serverExe, ['serve', '--config', scfgPath, '--allow-external-certificate-files'], {});
  if (!(await waitFor(() => /serve: listening/.test(server.out()) || server.exitInfo, 20000)) || !/serve: listening/.test(server.out())) throw new Error('server not ready: ' + (server.err() || server.out()).slice(0, 400));
  await sleep(300);
  for (let k = 0; k < count; k++) {
    const rawPath = path.join(RAW, 'cli-look-' + k + '.jsonl'); const relay = await startRelay(port, rawPath); const proxyPort = await freeTcp();
    const clientCfg = { version: 1, localProxy: { bind: '127.0.0.1', port: proxyPort }, nodes: [{ id: 'edge-a', name: 'Edge A', endpoint: 'https://127.0.0.1:' + relay.port + '/', serverName: lookName, credential: { kind: 'environment', name: 'QUICLOOK_CAPTURE_TOKEN' } }], pools: [{ id: 'primary', members: ['edge-a'], selector: 'failover' }], policy: { defaultPool: 'primary', rulesVersion: 1, rules: [{ id: 'capture-explicit-target', match: { destinationCidr: [ECHO_IP + '/32'], destinationPorts: [echoPort], transport: 'tcp' }, action: 'route', pool: 'primary' }] }, quicStream: { profile: 'http3Exit', lookProfile: 'u2Look' } };
    const ccfgPath = path.join(PRIV, 'client-' + k + '.json'); fs.writeFileSync(ccfgPath, JSON.stringify(clientCfg, null, 2));
    const client = start('client-' + k, cliExe, ['run', '--config', ccfgPath, '--trust-root', path.join(PKI, 'root.pem')], { QUICLOOK_CAPTURE_TOKEN: tm[1] });
    const ready = await waitFor(() => (/run: listening on 127\.0\.0\.1:/.test(client.out()) && /exit: edge-a state=Connected carrier=QUIC-STREAM\/1/.test(client.out())) || client.exitInfo, 30000);
    let flow = { ok: false, error: 'client_not_ready' }; let clientOut = ''; let clientErr = '';
    if (ready && !client.exitInfo) { flow = await socksRoundTrip(proxyPort, ECHO_IP, echoPort, payloadBytes); await sleep(600); }
    clientOut = client.out().trim().slice(-500); clientErr = client.err().trim().slice(-500); await stop(client); relay.close();
    const lines = readSafe(rawPath).split(/\r?\n/).filter(Boolean).map((l) => JSON.parse(l));
    const sample = { k, rawFile: path.relative(OUT, rawPath).replaceAll('\\', '/'), rawSha256: shaFile(rawPath), rawBytes: fs.statSync(rawPath).size, datagrams: lines.length, c2s: lines.filter((l) => l.dir === 'c2s').length, s2c: lines.filter((l) => l.dir === 's2c').length, firstDatagramLen: lines.find((l) => l.dir === 'c2s')?.len || 0, flow, clientExitObserved: client.exitInfo, clientStdoutTail: clientOut, clientStderrTail: clientErr };
    samples.push(sample); console.log('capture ' + k + ': c2s=' + sample.c2s + ' s2c=' + sample.s2c + ' firstLen=' + sample.firstDatagramLen + ' flow=' + (flow.ok ? 'ok' : flow.error));
    if (!flow.ok) exitCode = 1;
  }
  await stop(server);
  const checkPath = path.join(OUT, 'capture-check.json'); const check = probe(['check-captures', '--dir', RAW, '--sni', lookName, '--json-out', checkPath]);
  const refPath = path.join(OUT, 'u2-reference-check.json'); const ref = probe(['verify-u2', '--reports', reportsDir, '--evidence', evidenceDir, '--json-out', refPath]);
  if (check.status !== 0 || ref.status !== 0) exitCode = 1;
  const evidence = {
    schemaVersion: 1, runId: RUN_ID, capturedAt: new Date().toISOString(), sourceCommit, gitHeadAtRun: gitHead, worktreeCleanAtRun: gitStatus.length === 0,
    kind: 'actual-cli-lookProfile-u2Look', lookProfile: 'u2Look', captureCount: count, lookName, echo: { ip: ECHO_IP, port: echoPort, payloadBytes },
    binaries: { cliExe: { path: cliExe, bytes: fs.statSync(cliExe).size, sha256: shaFile(cliExe) }, cliQuicLookDll: { sha256: shaFile(path.join(path.dirname(cliExe), 'TsubasaSharp.QuicLook.dll')) }, serverExe: { path: serverExe, sha256: shaFile(serverExe) }, serverMsQuicDll: { sha256: shaFile(path.join(path.dirname(serverExe), 'msquic.dll')) }, probeDll: { path: probeDll, sha256: shaFile(probeDll) } },
    probe: provenance,
    captureCheck: { passed: check.status === 0, reportFile: 'capture-check.json', reportSha256: shaFile(checkPath) },
    u2Reference: { passed: ref.status === 0, reportFile: 'u2-reference-check.json', reportSha256: shaFile(refPath) },
    artifacts: { 'capture-check.json': shaFile(checkPath), 'u2-reference-check.json': shaFile(refPath), 'provenance.json': shaFile(provenancePath) },
    samples,
  };
  fs.writeFileSync(path.join(OUT, 'evidence.json'), JSON.stringify(evidence, null, 2));
  console.log('captureCheck=' + evidence.captureCheck.passed + ' u2Reference=' + evidence.u2Reference.passed + ' evidence=' + path.join(OUT, 'evidence.json'));
} catch (e) { console.error('CAPTURE ERROR ' + String((e && e.stack) || e)); exitCode = 1; }
finally { for (const r of procs) { try { await stop(r); } catch {} } try { for (const s of echoSockets) s.destroy(); echoServer && echoServer.close(); } catch {} }
process.exit(exitCode);
