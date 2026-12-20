// izzy-vless: VLESS over WebSocket on Cloudflare Workers
import { connect } from 'cloudflare:sockets';

const UUID = 'd7a4c92e-51f8-4b6a-9c3e-8f2d6a1b4e75';
const PROXY_IPS = ["proxyip.cmliussss.net","proxyip.us.cmliussss.net"];

const CF_V4 = [
  ['173.245.48.0', 20], ['103.21.244.0', 22], ['103.22.200.0', 22], ['103.31.4.0', 22],
  ['141.101.64.0', 18], ['108.162.192.0', 18], ['190.93.240.0', 20], ['188.114.96.0', 20],
  ['197.234.240.0', 22], ['198.41.128.0', 17], ['162.158.0.0', 15], ['104.16.0.0', 13],
  ['104.24.0.0', 14], ['172.64.0.0', 13], ['131.0.72.0', 22],
];
const ip2n = (ip) => ip.split('.').reduce((a, b) => ((a << 8) | (+b)) >>> 0, 0);
const isCfV4 = (ip) => CF_V4.some(([n, m]) => { const mask = (~0 << (32 - m)) >>> 0; return (ip2n(ip) & mask) === (ip2n(n) & mask); });
const isIPv4 = (s) => /^\d+\.\d+\.\d+\.\d+$/.test(s);

async function resolvesToCf(host) {
  try {
    if (isIPv4(host)) return isCfV4(host);
    if (host.includes(':')) return false;
    const r = await fetch('https://cloudflare-dns.com/dns-query?name=' + encodeURIComponent(host) + '&type=A', { headers: { accept: 'application/dns-json' } });
    const j = await r.json();
    return (j.Answer || []).filter((a) => a.type === 1).some((a) => isCfV4(a.data));
  } catch { return false; }
}

const concat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a, 0); o.set(b, a.length); return o; };

function toBytes(data) {
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (typeof data === 'string') return new TextEncoder().encode(data);
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  return null;
}

class Session {
  constructor(ws) {
    this.ws = ws;
    this.closed = false;
    this.uuidHex = UUID.replace(/-/g, '').toLowerCase();
    this.headerBuf = new Uint8Array(0);
    this.headerDone = false;
    this.mode = null;
    this.udpBuf = new Uint8Array(0);
    this.respSent = false;
    // tcp state
    this.candidates = [];
    this.candIdx = 0;
    this.sock = null;
    this.writer = null;
    this.opening = true;
    this.pendingUp = [];
    this.history = [];
    this.historyLen = 0;
    this.downBytes = 0;
    this.port = 0;
  }
  send(data) { if (!this.closed) { try { this.ws.send(data); } catch { this.close(); } } }
  close() {
    if (this.closed) return;
    this.closed = true;
    try { this.ws.close(); } catch {}
    try { this.sock && this.sock.close(); } catch {}
  }
  respHeader() { return new Uint8Array([0, 0]); }

  parseHeader(v) {
    if (v.length < 18) return { need: true };
    let hex = '';
    for (let i = 1; i < 17; i++) hex += v[i].toString(16).padStart(2, '0');
    if (hex !== this.uuidHex) return { invalid: true };
    const cmdIdx = 18 + v[17];
    if (v.length < cmdIdx + 4) return { need: true };
    const cmd = v[cmdIdx];
    const port = (v[cmdIdx + 1] << 8) | v[cmdIdx + 2];
    const atyp = v[cmdIdx + 3];
    let idx = cmdIdx + 4;
    let host = '';
    if (atyp === 1) {
      if (v.length < idx + 4) return { need: true };
      host = Array.from(v.slice(idx, idx + 4)).join('.'); idx += 4;
    } else if (atyp === 2) {
      if (v.length < idx + 1) return { need: true };
      const len = v[idx]; idx += 1;
      if (v.length < idx + len) return { need: true };
      host = new TextDecoder().decode(v.slice(idx, idx + len)); idx += len;
    } else if (atyp === 3) {
      if (v.length < idx + 16) return { need: true };
      const parts = [];
      for (let i = 0; i < 8; i++) parts.push(((v[idx + i * 2] << 8) | v[idx + i * 2 + 1]).toString(16));
      idx += 16; host = '[' + parts.join(':') + ']';
    } else return { invalid: true };
    return { cmd, port, host, payloadOffset: idx };
  }

  async onData(data) {
    if (this.closed) return;
    const v = toBytes(data);
    if (!v) return;
    if (!this.headerDone) {
      this.headerBuf = concat(this.headerBuf, v);
      const h = this.parseHeader(this.headerBuf);
      if (h.need) return;
      if (h.invalid) { this.close(); return; }
      this.headerDone = true;
      const payload = this.headerBuf.slice(h.payloadOffset);
      if (h.cmd === 1) {
        this.mode = 'tcp';
        this.port = h.port;
        if (payload.length) this.upTcp(payload);
        this.startTcp(h.host, h.port);
      } else if (h.cmd === 2 && h.port === 53) {
        this.mode = 'udp';
        if (payload.length) await this.upUdp(payload);
      } else this.close();
      return;
    }
    if (this.mode === 'udp') await this.upUdp(v);
    else if (this.mode === 'tcp') this.upTcp(v);
  }

  upTcp(v) {
    const c = new Uint8Array(v);
    if (this.historyLen < 65536) { this.history.push(c); this.historyLen += c.length; }
    if (this.opening || !this.writer) { this.pendingUp.push(c); return; }
    this.writer.write(c).catch(() => {});
  }

  async openCandidate(i) {
    const s = connect({ hostname: this.candidates[i], port: this.port });
    await s.opened;
    return s;
  }

  async startTcp(host, port) {
    const cf = await resolvesToCf(host);
    const proxies = PROXY_IPS.filter((p) => p && p !== host);
    this.candidates = cf ? [...proxies, host] : [host, ...proxies];
    for (let i = 0; i < this.candidates.length; i++) {
      try {
        const s = await this.openCandidate(i);
        this.candIdx = i;
        await this.attach(s);
        return;
      } catch {}
    }
    this.close();
  }

  async attach(sock) {
    this.sock = sock;
    const w = sock.writable.getWriter();
    this.writer = w;
    this.opening = false;
    const pend = this.pendingUp; this.pendingUp = [];
    for (const c of pend) { try { await w.write(c); } catch {} }
    this.pumpDown(sock, w);
  }

  async pumpDown(sock, w) {
    const reader = sock.readable.getReader();
    let got = 0;
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value && value.byteLength) {
          got += value.byteLength;
          this.downBytes += value.byteLength;
          const v = value instanceof Uint8Array ? value : new Uint8Array(value);
          if (!this.respSent) {
            this.respSent = true;
            this.send(concat(this.respHeader(), v).buffer);
          } else this.send(v);
        }
      }
    } catch {}
    if (this.closed || this.sock !== sock) return;
    // upstream closed without sending anything: retry next candidate, replaying client bytes
    if (got === 0 && this.downBytes === 0) {
      for (let i = this.candIdx + 1; i < this.candidates.length; i++) {
        try {
          const s2 = await this.openCandidate(i);
          this.candIdx = i;
          this.sock = s2;
          const w2 = s2.writable.getWriter();
          this.writer = w2;
          for (const c of this.history) { try { await w2.write(c); } catch {} }
          this.pumpDown(s2, w2);
          return;
        } catch {}
      }
    }
    if (!this.respSent) { this.respSent = true; this.send(this.respHeader().buffer); }
    this.close();
  }

  async upUdp(chunk) {
    this.udpBuf = concat(this.udpBuf, chunk);
    while (this.udpBuf.length >= 2) {
      const len = (this.udpBuf[0] << 8) | this.udpBuf[1];
      if (this.udpBuf.length < 2 + len) break;
      const q = this.udpBuf.slice(2, 2 + len);
      this.udpBuf = this.udpBuf.slice(2 + len);
      try {
        const res = await fetch('https://1.1.1.1/dns-query', {
          method: 'POST',
          headers: { 'content-type': 'application/dns-message', accept: 'application/dns-message' },
          body: q,
        });
        const ans = new Uint8Array(await res.arrayBuffer());
        const frame = new Uint8Array(2 + ans.length);
        frame[0] = (ans.length >> 8) & 0xff; frame[1] = ans.length & 0xff;
        frame.set(ans, 2);
        if (!this.respSent) { this.respSent = true; this.send(concat(this.respHeader(), frame).buffer); }
        else this.send(frame.buffer);
      } catch {}
    }
  }
}

export default {
  async fetch(request) {
    const upgrade = request.headers.get('Upgrade');
    if (!upgrade || upgrade.toLowerCase() !== 'websocket') {
      return new Response('OK', { status: 200, headers: { 'content-type': 'text/plain; charset=utf-8' } });
    }
    const pair = new WebSocketPair();
    const [client, ws] = Object.values(pair);
    ws.accept();
    const s = new Session(ws);
    let chain = Promise.resolve();
    const push = (d) => { chain = chain.then(() => s.onData(d)).catch(() => {}); };
    ws.addEventListener('message', (e) => push(e.data));
    ws.addEventListener('close', () => { try { s.sock && s.sock.close(); } catch {} });
    ws.addEventListener('error', () => s.close());

    const ed = request.headers.get('sec-websocket-protocol');
    if (ed) {
      try {
        let b64 = ed.trim().split(',')[0].trim().replace(/-/g, '+').replace(/_/g, '/');
        while (b64.length % 4) b64 += '=';
        const bin = atob(b64);
        const arr = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
        push(arr);
      } catch {}
    }
    return new Response(null, { status: 101, webSocket: client });
  },
};
