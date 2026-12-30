// Local M4 benchmark harness for the shipped CLI lookProfile=u2Look path, the default MsQuic HTTP/3
// look, and the official upstream U2 UDP forwarder. Loopback results are local engineering data, not WAN claims.
// Usage: node scripts/v1/anti-detect-quiclook-bench.mjs --out <dir> --cli-exe <tsubasa.exe> --server-exe <TsubasaSharp.ServerHost.exe> --refsite-exe <RefSite.exe> [--upstream-client-exe <exe> --upstream-server-exe <exe>] [options]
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
const argv = process.argv.slice(2);
function opt(name, fallback) { const i = argv.indexOf('--' + name); return i >= 0 ? argv[i + 1] : fallback; }
function flag(name) { return argv.includes('--' + name); }
const outDir = opt('out'); const cliExe = opt('cli-exe'); const serverExe = opt('server-exe'); const refsiteExe = opt('refsite-exe');
const upstreamClientExe = opt('upstream-client-exe'); const upstreamServerExe = opt('upstream-server-exe'); const skipCandidates = flag('skip-candidates') || opt('skip-candidates', 'false') === 'true';
const probeDll = opt('probe-dll'); const dotnet = opt('dotnet', 'dotnet');
const handshakeRuns = Number(opt('handshake-runs', '15')); const bulkSeconds = Number(opt('bulk-seconds', '30'));
const idleSeconds = Number(opt('idle-seconds', '30')); const flowCount = Number(opt('flows', '8')); const flowBytes = Number(opt('flow-bytes', String(1024 * 1024)));
const sizes = opt('sizes', '1024,65536,1048576,10485760').split(',').map(Number).filter((v) => v > 0);
const impairLossPct = Number(opt('impairment-loss-pct', '2')); const impairDelayMs = Number(opt('impairment-delay-ms', '25'));
const impairHandshakeRuns = Number(opt('impairment-handshake-runs', '5')); const impairEchoRuns = Number(opt('impairment-echo-runs', '3'));
const skipImpairment = flag('skip-impairment'); const skipUpstream = flag('skip-upstream') || !upstreamClientExe || !upstreamServerExe;
if (!outDir || !cliExe || !serverExe || !refsiteExe) { console.error('missing required option (out, cli-exe, server-exe, refsite-exe)'); process.exit(2); }
for (const [label, p] of Object.entries({ cliExe, serverExe, refsiteExe })) if (!fs.existsSync(p)) { console.error('missing ' + label + ': ' + p); process.exit(2); }
const OUT = path.resolve(outDir); const LOGS = path.join(OUT, 'logs'); fs.mkdirSync(LOGS, { recursive: true });
const RUN_ID = 'bench-' + new Date().toISOString().replace(/[-:.TZ]/g, '').slice(0, 14);
const PRIV = path.join(os.tmpdir(), 'quiclook-m4-bench', RUN_ID); const PKI = path.join(PRIV, 'pki'); const TOKENS = path.join(PRIV, 'tokens');
fs.mkdirSync(PKI, { recursive: true }); fs.mkdirSync(TOKENS, { recursive: true });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const now = () => performance.now();
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const shaFile = (p) => sha(fs.readFileSync(p));
const readSafe = (p) => { try { return fs.readFileSync(p, 'utf8'); } catch { return ''; } };
const procs = []; let echoServer = null; const echoSockets = new Set(); let udpEcho = null; let refsite = null; let upstream = null; let upstreamClient = null;
function start(name, exe, args, envExtra) {
  const outPath = path.join(LOGS, name + '.out'); const errPath = path.join(LOGS, name + '.err');
  const outFd = fs.openSync(outPath, 'w'); const errFd = fs.openSync(errPath, 'w');
  const p = spawn(exe, args, { cwd: OUT, windowsHide: true, stdio: ['ignore', outFd, errFd], env: { ...process.env, ...(envExtra || {}) } });
  let exitInfo = null; p.on('exit', (code, signal) => { exitInfo = { code, signal }; });
  const rec = { name, p, pid: p.pid, outFd, errFd, outPath, errPath, out: () => readSafe(outPath), err: () => readSafe(errPath), get exitInfo() { return exitInfo; } };
  procs.push(rec); return rec;
}
async function stop(rec) { if (!rec || !rec.p) return; if (!rec.exitInfo) { try { rec.p.kill(); } catch {} if (!rec.exitInfo) await Promise.race([once(rec.p, 'exit'), sleep(2500)]); } try { fs.closeSync(rec.outFd); } catch {} try { fs.closeSync(rec.errFd); } catch {} }
async function waitFor(fn, ms, step = 10) { const t0 = Date.now(); while (Date.now() - t0 < ms) { try { const v = await fn(); if (v) return v; } catch {} await sleep(step); } return null; }
const freeTcp = () => new Promise((res, rej) => { const s = net.createServer(); s.once('error', rej); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => res(p)); }); });
const freeUdp = () => new Promise((res, rej) => { const s = dgram.createSocket('udp4'); s.once('error', rej); s.bind(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => res(p)); }); });
const testUdp = (port) => new Promise((res) => { const s = dgram.createSocket('udp4'); s.once('error', () => res(false)); s.bind(port, '127.0.0.1', () => s.close(() => res(true))); });
async function freeSamePort() { for (let i = 0; i < 80; i++) { const p = await freeTcp(); if (await testUdp(p)) return p; } throw new Error('no free TCP+UDP port'); }
function findNonLoopbackIPv4() { for (const addrs of Object.values(os.networkInterfaces())) for (const a of (addrs || [])) if (a.family === 'IPv4' && !a.internal && !a.address.startsWith('169.254.')) return a.address; return null; }
const ECHO_IP = findNonLoopbackIPv4(); if (!ECHO_IP) { console.error('no non-loopback IPv4 interface'); process.exit(2); }
function stats(values) { const s = [...values].filter((v) => Number.isFinite(v)).sort((a, b) => a - b); if (!s.length) return null; const pick = (q) => s[Math.min(s.length - 1, Math.max(0, Math.ceil(q * s.length) - 1))]; return { n: s.length, min: s[0], p50: pick(0.5), p95: pick(0.95), max: s[s.length - 1], mean: s.reduce((a, b) => a + b, 0) / s.length }; }

class StreamReader {
  constructor(sock) { this.sock = sock; this.chunks = []; this.length = 0; this.ended = false; this.error = null; this.waiters = []; this.onData = (d) => { this.chunks.push(d); this.length += d.length; this.pump(); }; this.onEnd = () => { this.ended = true; this.pump(); }; this.onError = (e) => { this.error = e; this.pump(); }; sock.on('data', this.onData); sock.on('end', this.onEnd); sock.on('close', this.onEnd); sock.on('error', this.onError); }
  pump() { this.waiters = this.waiters.filter((w) => { if (w.cancelled) return false; let done = false; try { done = w.try(); } catch (e) { w.reject(e); return false; } if (done) return false; return true; }); }
  async readExact(n) { const out = Buffer.allocUnsafe(n); let off = 0; while (off < n) { const c = await this.readChunk(n - off); if (c === null) throw new Error('eof'); c.copy(out, off); off += c.length; } return out; }
  readChunk(max) { if (this.length > 0) return Promise.resolve(this.take(max)); if (this.error) return Promise.reject(this.error); if (this.ended) return Promise.resolve(null); return new Promise((resolve, reject) => { const w = { cancelled: false, try: () => { if (this.error) throw this.error; if (this.length > 0) { resolve(this.take(max)); return true; } if (this.ended) { resolve(null); return true; } return false; }, reject }; this.waiters.push(w); }); }
  take(max) { let out = []; let n = 0; while (n < max && this.chunks.length) { const head = this.chunks[0]; const take = Math.min(max - n, head.length); if (take === head.length) { this.chunks.shift(); out.push(head); } else { out.push(head.subarray(0, take)); this.chunks[0] = head.subarray(take); } n += take; } this.length -= n; return out.length === 1 ? out[0] : Buffer.concat(out, n); }
}
async function openSocks(proxyPort, ip, port, timeoutMs = 30000) {
  const sock = net.connect({ host: '127.0.0.1', port: proxyPort }); sock.setNoDelay(true); sock.setTimeout(timeoutMs, () => { try { sock.destroy(new Error('socks timeout')); } catch {} });
  await once(sock, 'connect'); const reader = new StreamReader(sock);
  sock.write(Buffer.from([5, 1, 0])); const greet = await reader.readExact(2); if (greet[0] !== 5 || greet[1] !== 0) throw new Error('socks greet rejected');
  const octets = ip.split('.').map(Number); sock.write(Buffer.from([5, 1, 0, 1, ...octets, (port >> 8) & 255, port & 255])); const rep = await reader.readExact(4); if (rep[1] !== 0) throw new Error('socks connect reply ' + rep[1]);
  if (rep[3] === 1) await reader.readExact(6); else if (rep[3] === 4) await reader.readExact(18); else { const l = await reader.readExact(1); await reader.readExact(l[0] + 2); }
  return { sock, reader };
}
async function echoExchange(sock, reader, payload, timeoutMs = 30000) {
  const started = now(); if (!sock.write(payload)) await once(sock, 'drain'); let got = 0; while (got < payload.length) { const chunk = await reader.readChunk(65536); if (chunk === null) throw new Error('echo eof at ' + got); if (!chunk.equals(payload.subarray(got, got + chunk.length))) throw new Error('echo mismatch at ' + got); got += chunk.length; } return now() - started;
}
async function socksEcho(proxyPort, ip, port, payloadBytes, timeoutMs = 45000) {
  const started = now(); let sock = null;
  try { const c = await openSocks(proxyPort, ip, port, timeoutMs); sock = c.sock; const connectMs = now() - started; const payload = crypto.randomBytes(payloadBytes); const transferMs = await echoExchange(c.sock, c.reader, payload, timeoutMs); sock.end(); return { ok: true, payloadBytes, connectMs, transferMs, totalMs: now() - started, throughputMbps: payloadBytes * 2 * 8 / (transferMs / 1000) / 1e6 }; }
  catch (e) { try { if (sock) sock.destroy(); } catch {} return { ok: false, payloadBytes, error: String((e && e.message) || e), totalMs: now() - started }; }
}
async function socksBulk(proxyPort, ip, port, durationMs, timeoutMs = 120000) {
  const c = await openSocks(proxyPort, ip, port, timeoutMs); const { sock, reader } = c; let received = 0; let readError = null;
  const readLoop = (async () => { try { while (true) { const chunk = await reader.readChunk(65536); if (chunk === null) break; received += chunk.length; } } catch (e) { readError = e; } })();
  const chunk = crypto.randomBytes(64 * 1024); const start = now(); let sent = 0; let writeEndedAt = start;
  try { while (now() - start < durationMs) { if (!sock.write(chunk)) await once(sock, 'drain'); sent += chunk.length; } } catch (e) { readError = e; }
  writeEndedAt = now(); sock.end(); await Promise.race([readLoop, sleep(timeoutMs)]); const endedAt = now(); const elapsed = endedAt - start; try { sock.destroy(); } catch {}
  return { ok: !readError && received === sent, bytesOneWay: received, bytesSent: sent, durationMs: elapsed, writeWindowMs: writeEndedAt - start, drainMs: endedAt - writeEndedAt, throughputMbps: received * 2 * 8 / (elapsed / 1000) / 1e6, error: readError ? String(readError.message || readError) : (received === sent ? null : 'incomplete echo') };
}
async function socksFlows(proxyPort, ip, port, flows, bytesEach, timeoutMs = 120000) {
  const conns = []; try { for (let i = 0; i < flows; i++) conns.push(await openSocks(proxyPort, ip, port, timeoutMs)); } catch (e) { for (const c of conns) try { c.sock.destroy(); } catch {} return { ok: false, flows, bytesEach, error: String(e.message || e) }; }
  const payloads = Array.from({ length: flows }, () => crypto.randomBytes(bytesEach)); let ready = 0; let release; const barrier = new Promise((res) => { release = res; });
  const workers = conns.map((c, i) => (async () => { ready++; if (ready === flows) release(); await barrier; const ms = await echoExchange(c.sock, c.reader, payloads[i], timeoutMs); c.sock.end(); try { c.sock.destroy(); } catch {} return ms; })());
  const started = now(); try { const times = await Promise.all(workers); const totalMs = now() - started; return { ok: true, flows, bytesEach, totalMs, perFlowMs: times, aggregateThroughputMbps: flows * bytesEach * 2 * 8 / (totalMs / 1000) / 1e6, minFlowThroughputMbps: Math.min(...times.map((t) => bytesEach * 2 * 8 / (t / 1000) / 1e6)) }; }
  catch (e) { for (const c of conns) try { c.sock.destroy(); } catch {} return { ok: false, flows, bytesEach, error: String(e.message || e) }; }
}

function readMetrics(file) { const rows = readSafe(file).trim().split(/\r?\n/).filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean); return rows; }
function processStatsWindows(pid) { const r = spawnSync('powershell', ['-NoProfile', '-Command', `$p=Get-Process -Id ${pid} -ErrorAction SilentlyContinue; if($p){ [Console]::WriteLine(('{0}|{1}|{2}' -f $p.WorkingSet64,$p.PrivateMemorySize64,$p.TotalProcessorTime.TotalMilliseconds} )) }`], { encoding: 'utf8', windowsHide: true }); const parts = String(r.stdout || '').trim().split('|'); if (parts.length !== 3) return null; return { workingSetBytes: Number(parts[0]), privateBytes: Number(parts[1]), cpuMs: Number(parts[2]) }; }

function makeCliConfig(proxyPort, targetPort, lookProfile, echoPort) {
  const qs = { profile: 'http3Exit' }; if (lookProfile) qs.lookProfile = lookProfile;
  return { version: 1, localProxy: { bind: '127.0.0.1', port: proxyPort }, nodes: [{ id: 'edge-a', name: 'Edge A', endpoint: 'https://127.0.0.1:' + targetPort + '/', serverName: 'localhost', credential: { kind: 'environment', name: 'QUICLOOK_BENCH_TOKEN' } }], pools: [{ id: 'primary', members: ['edge-a'], selector: 'failover' }], policy: { defaultPool: 'primary', rulesVersion: 1, rules: [{ id: 'bench-target', match: { destinationCidr: [ECHO_IP + '/32'], destinationPorts: [echoPort], transport: 'tcp' }, action: 'route', pool: 'primary' }] }, quicStream: qs };
}
async function startCli(name, lookProfile, targetPort, token, echoPort, metricsFile = null, timeoutMs = 30000) {
  const proxyPort = await freeTcp(); const cfgPath = path.join(PRIV, name + '.json'); fs.writeFileSync(cfgPath, JSON.stringify(makeCliConfig(proxyPort, targetPort, lookProfile, echoPort), null, 2));
  const env = { QUICLOOK_BENCH_TOKEN: token }; if (metricsFile) { try { fs.unlinkSync(metricsFile); } catch {} env.TSUBASHARP_CLI_BENCH_METRICS = metricsFile; }
  const t0 = now(); const rec = start(name, cliExe, ['run', '--config', cfgPath, '--trust-root', path.join(PKI, 'root.pem')], env);
  const ok = await waitFor(() => (/run: listening on 127\.0\.0\.1:/.test(rec.out()) && /exit: edge-a state=Connected carrier=QUIC-STREAM\/1/.test(rec.out())) || rec.exitInfo, timeoutMs, 5);
  const connectedMs = now() - t0; if (!ok || rec.exitInfo) { const err = rec.err().slice(-500); const out = rec.out().slice(-500); await stop(rec); throw new Error('CLI ' + name + ' did not connect: ' + (err || out)); }
  return { rec, proxyPort, connectedMs };
}

function startImpairmentRelay(targetPort) {
  const sock = dgram.createSocket('udp4'); let client = null; let state = 0x12345678n; const rnd = () => { state ^= state << 13n; state ^= state >> 7n; state ^= state << 17n; return Number(state & 0xffffffn) / 0x1000000; };
  const timers = new Set();
  sock.on('message', (msg, rinfo) => { let dir = 'c2s'; if (rinfo.port === targetPort && rinfo.address === '127.0.0.1') dir = 's2c'; else client = { address: rinfo.address, port: rinfo.port }; if (rnd() * 100 < impairLossPct) return; const timer = setTimeout(() => { timers.delete(timer); try { if (dir === 'c2s') sock.send(msg, targetPort, '127.0.0.1'); else if (client) sock.send(msg, client.port, client.address); } catch {} }, impairDelayMs); timers.add(timer); });
  return new Promise((res, rej) => { sock.once('error', rej); sock.bind(0, '127.0.0.1', () => res({ port: sock.address().port, close: () => { for (const t of timers) clearTimeout(t); try { sock.close(); } catch {} } })); });
}

function startUpstreamUdpEcho() { return new Promise((res, rej) => { const s = dgram.createSocket('udp4'); s.on('message', (m, r) => { try { s.send(m, r.port, r.address); } catch {} }); s.once('error', rej); s.bind(0, '127.0.0.1', () => res({ port: s.address().port, close: () => { try { s.close(); } catch {} } })); }); }
async function startU2Client(name, targetPort, upstreamSessionKey, timeoutMs = 12000) {
  const localPort = await freeUdp(); const rec = start(name, upstreamClientExe, ['-listen', '127.0.0.1:' + localPort, '-server', '127.0.0.1:' + targetPort, '-fec', '-look', 'quic', '-look-name', 'localhost'], { TSUBASA_upstreamSessionKey: upstreamSessionKey });
  const ok = await waitFor(() => /tsubasa-client: 127\.0\.0\.1:/.test(rec.err()) || rec.exitInfo, timeoutMs, 20); if (!ok || rec.exitInfo) { await stop(rec); throw new Error('U2 client did not start: ' + rec.err().slice(0, 400)); }
  return { rec, localPort };
}
function udpEchoOnce(localPort, payload, timeoutMs = 20000) { return new Promise((resolve) => { const s = dgram.createSocket('udp4'); let done = false; const finish = (v) => { if (done) return; done = true; clearTimeout(timer); try { s.close(); } catch {} resolve(v); }; const timer = setTimeout(() => finish({ ok: false, error: 'udp echo timeout' }), timeoutMs); s.on('message', (m) => finish({ ok: true, bytes: m.length, transferMs: now() - started })); s.once('error', (e) => finish({ ok: false, error: String(e.message || e) })); const started = now(); s.send(payload, localPort, '127.0.0.1', (e) => { if (e) finish({ ok: false, error: String(e.message || e) }); }); }); }
function u2Handshake(localPort, timeoutMs = 20000) { return new Promise((resolve) => { const s = dgram.createSocket('udp4'); let done = false; const started = now(); const payload = crypto.randomBytes(96); const finish = (v) => { if (done) return; done = true; clearTimeout(timer); clearInterval(retry); try { s.close(); } catch {} resolve(v); }; const timer = setTimeout(() => finish({ ok: false, error: 'udp echo timeout' }), timeoutMs); const retry = setInterval(() => { try { s.send(payload, localPort, '127.0.0.1', () => {}); } catch {} }, 100); s.on('message', (m) => finish({ ok: true, ms: now() - started, payloadBytes: m.length })); s.once('error', (e) => finish({ ok: false, error: String(e.message || e) })); s.send(payload, localPort, '127.0.0.1', () => {}); }); }
function u2StreamEcho(localPort, totalBytes, chunkBytes = 1024, window = 32, timeoutMs = 60000) { return new Promise((resolve) => { const s = dgram.createSocket('udp4'); let sent = 0, received = 0, outstanding = 0, done = false, error = null; const start = now(); const finish = (ok, err) => { if (done) return; done = true; clearTimeout(timer); try { s.close(); } catch {} resolve(ok ? { ok: true, bytes: received, transferMs: now() - start, throughputMbps: received * 2 * 8 / ((now() - start) / 1000) / 1e6, chunkBytes } : { ok: false, error: err || 'udp stream timeout', bytes: received, bytesExpected: totalBytes, chunkBytes }); }; const timer = setTimeout(() => finish(false, 'udp stream timeout received=' + received + '/' + totalBytes), timeoutMs);
  const sendMore = () => { while (!done && sent < totalBytes && outstanding < window) { const remaining = totalBytes - sent; const len = Math.min(chunkBytes, remaining); const seq = sent % 1000000000; const buf = Buffer.allocUnsafe(len); buf.writeUInt32BE(seq >>> 0, 0); buf.fill(0x5a, 4); const sendBytes = len; outstanding++; s.send(buf, localPort, '127.0.0.1', (e) => { if (e) finish(false, String(e.message || e)); }); sent += sendBytes; } };
  s.on('message', (m) => { outstanding--; received += m.length; if (received >= totalBytes) finish(true); else sendMore(); }); s.once('error', (e) => finish(false, String(e.message || e))); sendMore(); }); }
async function u2Bulk(localPort, durationMs, timeoutMs = 120000) { return new Promise((resolve) => { const s = dgram.createSocket('udp4'); const chunkBytes = 1024; const window = 32; const chunk = Buffer.allocUnsafe(chunkBytes); chunk.fill(0x33); let sent = 0, received = 0, outstanding = 0, stop = false, done = false; const start = now(); const finish = () => { if (done) return; done = true; clearTimeout(timer); try { s.close(); } catch {} const elapsed = now() - start; resolve({ ok: true, bytesOneWay: received, bytesSent: sent, durationMs: elapsed, throughputMbps: received * 2 * 8 / (elapsed / 1000) / 1e6 }); }; const timer = setTimeout(() => finish(), timeoutMs); const sendMore = () => { while (!stop && outstanding < window) { outstanding++; sent += chunkBytes; s.send(chunk, localPort, '127.0.0.1', () => {}); } }; s.on('message', (m) => { received += m.length; outstanding--; if (stop) { if (outstanding <= 0) finish(); } else sendMore(); }); s.once('error', () => finish()); const tick = setInterval(() => { if (now() - start >= durationMs) { clearInterval(tick); stop = true; if (outstanding <= 0) finish(); else setTimeout(() => finish(), 500); } }, 5); sendMore(); }); }

// Upstream helper for multi-socket flows: same as u2StreamEcho but caller supplies an already-open socket/localPort.
function openUdpSender() { return new Promise((res, rej) => { const s = dgram.createSocket('udp4'); s.once('error', rej); s.bind(0, '127.0.0.1', () => res(s)); }); }
async function u2Flows(localPort, flows, bytesEach) {
  const socks = []; for (let i = 0; i < flows; i++) socks.push(await openUdpSender()); const start = now();
  const workers = socks.map((s) => new Promise((resolve) => { const chunk = 1024; const window = 32; let sent = 0, recv = 0, outstanding = 0, done = false; const timeout = setTimeout(() => { if (!done) { done = true; try { s.close(); } catch {} resolve({ ok: false, received: recv, error: 'timeout' }); } }, 120000); const finish = (ok) => { if (done) return; done = true; clearTimeout(timeout); try { s.close(); } catch {} resolve({ ok, received: recv }); }; const sendMore = () => { while (!done && sent < bytesEach && outstanding < window) { const len = Math.min(chunk, bytesEach - sent); const buf = Buffer.allocUnsafe(len); buf.fill(0x44); outstanding++; s.send(buf, localPort, '127.0.0.1', () => {}); sent += len; } }; s.on('message', (m) => { recv += m.length; outstanding--; if (recv >= bytesEach) finish(true); else sendMore(); }); s.once('error', () => finish(false)); sendMore(); }));
  const results = await Promise.all(workers); const totalMs = now() - start; const ok = results.every((r) => r.ok && r.received === bytesEach); return { ok, flows, bytesEach, totalMs, aggregateThroughputMbps: flows * bytesEach * 2 * 8 / (totalMs / 1000) / 1e6, results };
}

async function u2FlowsMulti(targetPort, upstreamSessionKey, flows, bytesEach) { const clients = []; let results = []; const started = now(); try { for (let i = 0; i < flows; i++) clients.push(await startU2Client('u2-flow-' + i, targetPort, upstreamSessionKey)); const workers = clients.map((c) => u2StreamEcho(c.localPort, bytesEach, 1024, 32, 60000)); results = await Promise.all(workers); } catch (e) { results = [{ ok: false, error: String(e.message || e) }]; } finally { for (const c of clients) await stop(c.rec); } const totalMs = now() - started; const ok = results.length === flows && results.every((r) => r.ok && r.bytes === bytesEach); return { ok, flows, bytesEach, totalMs, note: 'upstream UDP packet-mode forwarder measured with one fresh U2 client per flow; tsubasa benchmark used eight SOCKS5 streams over one tunnel', aggregateThroughputMbps: ok ? flows * bytesEach * 2 * 8 / (totalMs / 1000) / 1e6 : (results.reduce((a, r) => a + (r.bytes || 0), 0) * 2 * 8 / (totalMs / 1000) / 1e6), results }; }
const report = { schemaVersion: 1, runId: RUN_ID, startedAt: new Date().toISOString(), host: { platform: process.platform, release: os.release(), cpus: os.cpus().length, cpu: os.cpus()[0]?.model || '', node: process.version, echoIp: ECHO_IP }, config: { handshakeRuns, bulkSeconds, idleSeconds, flows: flowCount, flowBytes, sizes, impairment: { lossPctEachDirection: impairLossPct, oneWayDelayMs: impairDelayMs, handshakeRuns: impairHandshakeRuns, echoRuns: impairEchoRuns } }, binaries: {}, results: {} };
function fileInfo(p) { return fs.existsSync(p) ? { path: p, bytes: fs.statSync(p).size, sha256: shaFile(p) } : null; }
report.binaries = { cliExe: fileInfo(cliExe), cliQuicLookDll: fileInfo(path.join(path.dirname(cliExe), 'TsubasaSharp.QuicLook.dll')), serverExe: fileInfo(serverExe), serverMsQuicDll: fileInfo(path.join(path.dirname(serverExe), 'msquic.dll')), upstreamClientExe: fileInfo(upstreamClientExe), upstreamServerExe: fileInfo(upstreamServerExe) };
report.sourceCommit = opt('source-commit', spawnSync('git', ['-C', REPO, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim());

let exitCode = 0; const tokenHolder = {}; let serverPort = 0; let echoPort = 0; let upstreamSessionKey = ''; let upstreamPort = 0; let upstreamRelay = null; let cliImpairRelay = null;
try {
  if (shaFile(path.join(path.dirname(serverExe), 'msquic.dll')) !== EXPECTED_MSQUIC) throw new Error('server msquic.dll is not the approved MsQuic 2.6.5 OpenSSL build');
  if (probeDll && fs.existsSync(probeDll)) { const prov = spawnSync(dotnet, [probeDll, 'provenance', '--json-out', path.join(OUT, 'provenance.json')], { encoding: 'utf8', windowsHide: true }); if (prov.status === 0) report.probe = JSON.parse(readSafe(path.join(OUT, 'provenance.json'))); }
  const mk = spawnSync(refsiteExe, ['mkcert', '--out', PKI], { encoding: 'utf8', windowsHide: true }); if (mk.status !== 0) throw new Error('mkcert failed: ' + (mk.stderr || '').slice(0, 300));
  echoServer = net.createServer((s) => { s.on('error', () => {}); echoSockets.add(s); s.on('close', () => echoSockets.delete(s)); s.pipe(s); }); await new Promise((res, rej) => { echoServer.once('error', rej); echoServer.listen(0, ECHO_IP, res); }); echoPort = echoServer.address().port;
  serverPort = await freeSamePort();
  const ti = spawnSync(serverExe, ['token', 'issue', '--store', TOKENS, '--label', 'quiclook-m4-bench'], { encoding: 'utf8', windowsHide: true }); const tm = /^token:\s*(\S+)\s*$/m.exec(String(ti.stdout || '')); if (ti.status !== 0 || !tm) throw new Error('token issue failed: ' + String(ti.stderr || '').slice(0, 200)); tokenHolder.token = tm[1];
  const serverCfg = { version: 1, domains: ['localhost'], listeners: [{ id: 'primary', bind: '127.0.0.1', port: serverPort }], certificate: { kind: 'manualPem', certificate: { path: path.join(PKI, 'cert.pem') }, privateKey: { path: path.join(PKI, 'key.pem') } }, cover: { mode: 'welcome', welcome: { brandName: 'QuicLook M4 Bench Cover' } }, quicStream: { bind: '127.0.0.1', port: serverPort, tokenStoreDirectory: TOKENS, allow: [{ cidr: ECHO_IP + '/32', ports: [echoPort] }], profile: 'http3Exit' } };
  const scfgPath = path.join(PRIV, 'server.json'); fs.writeFileSync(scfgPath, JSON.stringify(serverCfg, null, 2));
  const server = start('server', serverExe, ['serve', '--config', scfgPath, '--allow-external-certificate-files'], {});
  if (!(await waitFor(() => /serve: listening/.test(server.out()) || server.exitInfo, 20000))) throw new Error('server not ready'); await sleep(250);
  const candidates = [{ id: 'tsubasa-default-msquic-h3', lookProfile: null }, { id: 'tsubasa-u2look', lookProfile: 'u2Look' }];
  if (!skipCandidates) for (const candidate of candidates) {
    console.log('== ' + candidate.id + ' =='); const r = {}; report.results[candidate.id] = r;
    const hs = []; for (let i = 0; i < handshakeRuns; i++) { let ctx = null; try { ctx = await startCli('hs-' + candidate.id + '-' + i, candidate.lookProfile, serverPort, tokenHolder.token, echoPort); hs.push(ctx.connectedMs); } catch (e) { hs.push(null); r.handshakeErrors = [...(r.handshakeErrors || []), String(e.message || e)]; } finally { if (ctx) await stop(ctx.rec); } }
    r.handshake = { runsMs: hs, ...stats(hs.filter((v) => v !== null)) }; console.log(candidate.id + ' handshake p50=' + (r.handshake.p50 || 0).toFixed(1) + 'ms p95=' + (r.handshake.p95 || 0).toFixed(1) + 'ms');
    const longCtx = await startCli('main-' + candidate.id, candidate.lookProfile, serverPort, tokenHolder.token, echoPort);
    r.single = {};
    try {
      for (const size of sizes) { const runs = size <= 1024 ? 30 : size <= 65536 ? 20 : size <= 1048576 ? 5 : 3; const warm = await socksEcho(longCtx.proxyPort, ECHO_IP, echoPort, size, 60000); const list = []; for (let i = 0; i < runs; i++) { const e = await socksEcho(longCtx.proxyPort, ECHO_IP, echoPort, size, 60000); list.push(e); } const ok = list.filter((e) => e.ok); r.single[size] = { runs, warmup: warm, okCount: ok.length, transferMs: stats(ok.map((e) => e.transferMs)), throughputMbps: stats(ok.map((e) => e.throughputMbps)), errors: list.filter((e) => !e.ok).map((e) => e.error) }; console.log(candidate.id + ' single ' + size + ': ok=' + ok.length + '/' + runs + ' p50=' + (r.single[size].transferMs?.p50 || 0).toFixed(2) + 'ms ' + (r.single[size].throughputMbps?.p50 || 0).toFixed(1) + ' Mbps'); }
      r.flows = await socksFlows(longCtx.proxyPort, ECHO_IP, echoPort, flowCount, flowBytes); console.log(candidate.id + ' flows=' + flowCount + ' ok=' + r.flows.ok + ' aggregate=' + (r.flows.aggregateThroughputMbps || 0).toFixed(1) + ' Mbps');
      r.bulk = await socksBulk(longCtx.proxyPort, ECHO_IP, echoPort, bulkSeconds * 1000, (bulkSeconds + 30) * 1000); console.log(candidate.id + ' bulk ' + bulkSeconds + 's ok=' + r.bulk.ok + ' ' + r.bulk.throughputMbps.toFixed(1) + ' Mbps');
    } finally { await stop(longCtx.rec); }
    const metricsFile = path.join(PRIV, 'metrics-' + candidate.id + '.jsonl'); const idleCtx = await startCli('idle-' + candidate.id, candidate.lookProfile, serverPort, tokenHolder.token, echoPort, metricsFile);
    try { await sleep(1500); let rows = readMetrics(metricsFile); const first = rows[rows.length - 1]; await sleep(idleSeconds * 1000); rows = readMetrics(metricsFile); const last = rows[rows.length - 1]; r.idle = { seconds: idleSeconds, samples: rows.length, start: first, end: last, cpuPctOfOneCore: first && last ? (last.cpuMs - first.cpuMs) / (idleSeconds * 1000) * 100 : null, allocatedBytesDelta: first && last ? last.allocatedBytes - first.allocatedBytes : null, allocatedBytesPerSecond: first && last ? (last.allocatedBytes - first.allocatedBytes) / idleSeconds : null, workingSetBytesEnd: last?.workingSetBytes, privateBytesEnd: last?.privateBytes, heapBytesEnd: last?.heapBytes }; console.log(candidate.id + ' idle cpu=' + (r.idle.cpuPctOfOneCore || 0).toFixed(2) + '% alloc/s=' + (r.idle.allocatedBytesPerSecond || 0).toFixed(0) + ' wsMB=' + ((r.idle.workingSetBytesEnd || 0) / 1048576).toFixed(1)); } finally { await stop(idleCtx.rec); }
    if (!skipImpairment) {
      cliImpairRelay = await startImpairmentRelay(serverPort); const ih = []; for (let i = 0; i < impairHandshakeRuns; i++) { let ctx = null; try { ctx = await startCli('imp-hs-' + candidate.id + '-' + i, candidate.lookProfile, cliImpairRelay.port, tokenHolder.token, echoPort, null, 30000); ih.push(ctx.connectedMs); } catch (e) { ih.push(null); r.impairmentHandshakeErrors = [...(r.impairmentHandshakeErrors || []), String(e.message || e)]; } finally { if (ctx) await stop(ctx.rec); } }
      r.impairment = { lossPctEachDirection: impairLossPct, oneWayDelayMs: impairDelayMs, handshakeRunsMs: ih, handshake: stats(ih.filter((v) => v !== null)) };
      let impCtx = null; try { impCtx = await startCli('imp-main-' + candidate.id, candidate.lookProfile, cliImpairRelay.port, tokenHolder.token, echoPort, null, 30000); const echoes = []; for (let i = 0; i < impairEchoRuns; i++) echoes.push(await socksEcho(impCtx.proxyPort, ECHO_IP, echoPort, 1048576, 90000)); r.impairment.echo1MB = echoes; } catch (e) { r.impairment.echo1MBError = String(e.message || e); } finally { if (impCtx) await stop(impCtx.rec); }
      cliImpairRelay.close(); cliImpairRelay = null; console.log(candidate.id + ' impaired handshake ok=' + (r.impairment.handshake?.n || 0) + '/' + impairHandshakeRuns + ' p50=' + (r.impairment.handshake?.p50 || 0).toFixed(1) + 'ms echo1MB ok=' + r.impairment.echo1MB.filter((e) => e.ok).length + '/' + impairEchoRuns);
    }
  }
  if (!skipUpstream) {
    console.log('== upstream-u2 =='); const r = {}; report.results['upstream-u2'] = r; upstreamSessionKey = crypto.randomBytes(32).toString('hex');
    if (!fs.existsSync(upstreamClientExe) || !fs.existsSync(upstreamServerExe)) throw new Error('upstream exe missing');
    const rp = await freeSamePort(); const rstatus = path.join(PRIV, 'refsite-status.json'); refsite = start('refsite', refsiteExe, ['serve', '--port', String(rp), '--pki', PKI, '--status', rstatus], {}); if (!(await waitFor(() => fs.existsSync(rstatus), 10000))) throw new Error('refsite not ready');
    const echo = await startUpstreamUdpEcho(); udpEcho = echo; upstreamPort = await freeUdp(); upstream = start('u2-server', upstreamServerExe, ['-listen', '127.0.0.1:' + upstreamPort, '-upstream', '127.0.0.1:' + echo.port, '-fec', '-look-site', 'localhost:' + rp, '-v'], { TSUBASA_upstreamSessionKey: upstreamSessionKey }); if (!(await waitFor(() => /\[udp\]/.test(upstream.err()) || upstream.exitInfo, 10000))) throw new Error('u2 server not ready: ' + upstream.err().slice(0, 300)); await sleep(400);
    const hs = []; for (let i = 0; i < handshakeRuns; i++) { let c = null; try { c = await startU2Client('u2-hs-' + i, upstreamPort, upstreamSessionKey); const e = await u2Handshake(c.localPort); hs.push(e.ok ? e.ms : null); } catch (e) { r.handshakeErrors = [...(r.handshakeErrors || []), String(e.message || e)]; hs.push(null); } finally { if (c) await stop(c.rec); } } r.handshake = { definition: 'fresh U2 client ready -> first 96-byte UDP app datagram echoed (includes U2 session handshake)', runsMs: hs, ...stats(hs.filter((v) => v !== null)) }; console.log('upstream handshake p50=' + (r.handshake.p50 || 0).toFixed(1) + 'ms p95=' + (r.handshake.p95 || 0).toFixed(1) + 'ms');
    const uc = await startU2Client('u2-main', upstreamPort, upstreamSessionKey); const lp = uc.localPort; r.single = {};
    try {
      for (const size of sizes) { const runs = size <= 1024 ? 30 : size <= 65536 ? 15 : size <= 1048576 ? 5 : 3; const singleDatagram = size <= 1024; let warm = singleDatagram ? await udpEchoOnce(lp, crypto.randomBytes(size), 30000) : await u2StreamEcho(lp, size, 1024, 32, 60000); const list = []; for (let i = 0; i < runs; i++) { list.push(singleDatagram ? await udpEchoOnce(lp, crypto.randomBytes(size), 30000) : await u2StreamEcho(lp, size, 1024, 32, 60000)); } const ok = list.filter((e) => e.ok); const ms = ok.map((e) => e.transferMs); r.single[size] = { runs, mode: singleDatagram ? 'single-udp-datagram' : 'chunked-1KiB-udp-datagram-stream', warmup: warm, okCount: ok.length, transferMs: stats(ms), throughputMbps: stats(ok.map((e) => e.throughputMbps !== undefined ? e.throughputMbps : (size * 2 * 8 / ((e.ms || 1) / 1000) / 1e6))), errors: list.filter((e) => !e.ok).map((e) => e.error) }; console.log('upstream single ' + size + ': ok=' + ok.length + '/' + runs + ' p50=' + (r.single[size].transferMs?.p50 || 0).toFixed(2) + 'ms'); }
      r.flows = await u2FlowsMulti(upstreamPort, upstreamSessionKey, flowCount, flowBytes); console.log('upstream flows=' + flowCount + ' ok=' + r.flows.ok + ' aggregate=' + r.flows.aggregateThroughputMbps.toFixed(1) + ' Mbps');
      r.bulk = await u2Bulk(lp, bulkSeconds * 1000, (bulkSeconds + 30) * 1000); console.log('upstream bulk ' + bulkSeconds + 's ok=' + r.bulk.ok + ' ' + r.bulk.throughputMbps.toFixed(1) + ' Mbps');
    } finally { await stop(uc.rec); }
    const idle = await startU2Client('u2-idle', upstreamPort, upstreamSessionKey); try { await sleep(1000); const a = processStatsWindows(idle.rec.pid); await sleep(idleSeconds * 1000); const b = processStatsWindows(idle.rec.pid); r.idle = { pid: idle.rec.p.pid, seconds: idleSeconds, start: a, end: b, cpuPctOfOneCore: a && b ? (b.cpuMs - a.cpuMs) / (idleSeconds * 1000) * 100 : null, workingSetBytesEnd: b?.workingSetBytes, privateBytesEnd: b?.privateBytes, allocatedBytesDelta: null, note: 'upstream U2 is a native Go binary; managed allocation counter is not applicable' }; console.log('upstream idle cpu=' + (r.idle.cpuPctOfOneCore || 0).toFixed(2) + '% wsMB=' + ((r.idle.workingSetBytesEnd || 0) / 1048576).toFixed(1)); } finally { await stop(idle.rec); }
    if (!skipImpairment) { upstreamRelay = await startImpairmentRelay(upstreamPort); const ih = []; for (let i = 0; i < impairHandshakeRuns; i++) { let c = null; try { c = await startU2Client('u2-imp-hs-' + i, upstreamRelay.port, upstreamSessionKey); const e = await u2Handshake(c.localPort, 30000); ih.push(e.ok ? e.ms : null); } catch (e) { ih.push(null); } finally { if (c) await stop(c.rec); } } r.impairment = { lossPctEachDirection: impairLossPct, oneWayDelayMs: impairDelayMs, handshakeRunsMs: ih, handshake: stats(ih.filter((v) => v !== null)) }; let ic = null; try { ic = await startU2Client('u2-imp-main', upstreamRelay.port, upstreamSessionKey); r.impairment.echo1MB = await u2StreamEcho(ic.localPort, 1048576, 1024, 32, 60000); } catch (e) { r.impairment.echo1MB = { ok: false, error: String(e.message || e) }; } finally { if (ic) await stop(ic.rec); } console.log('upstream impaired handshake ok=' + (r.impairment.handshake?.n || 0) + '/' + impairHandshakeRuns + ' echo1MB ok=' + r.impairment.echo1MB.ok); }
  }
} catch (e) { console.error('BENCH ERROR ' + String((e && e.stack) || e)); report.error = String((e && e.stack) || e); exitCode = 1; }
finally {
  if (cliImpairRelay) { try { cliImpairRelay.close(); } catch {} }
  if (upstreamRelay) { try { upstreamRelay.close(); } catch {} }
  for (const rec of procs) { try { await stop(rec); } catch {} }
  try { if (udpEcho) udpEcho.close(); } catch {} try { for (const s of echoSockets) s.destroy(); echoServer && echoServer.close(); } catch {}
}
report.finishedAt = new Date().toISOString(); report.exitCode = exitCode; fs.writeFileSync(path.join(OUT, 'benchmark.json'), JSON.stringify(report, null, 2));
console.log('wrote ' + path.join(OUT, 'benchmark.json') + ' exit=' + exitCode); process.exit(exitCode);
