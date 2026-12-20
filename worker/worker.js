// CF Borrowed-Exit Pack - minimal Worker skeleton
//
// Clean-room template written for this pack. It expresses the mechanism
// only: accept a VLESS-style WebSocket connection, check the UUID, open
// a TCP stream to the requested target, and - when the direct stream
// cannot be used for a Cloudflare-fronted target - relay the stream
// through the PROXYIP landing host instead. It is a starting skeleton
// for the reader's own deployment, not a copy of any existing worker.
//
// Bindings / environment variables (set ONCE before the single deploy):
//   UUID     - reader-generated UUID v4, e.g. 00000000-0000-4000-8000-000000000000 (placeholder only)
//   PROXYIP  - landing-pool hostname or one pinned landing IP,
//              e.g. proxyip.hk.example.com (placeholder only)
//
// No real value of any kind appears in this file.
//
// First-packet handling supports BOTH client styles at once:
//   1. Normal WebSocket: the VLESS header arrives as the first WS message
//      (it may even be split across the first few WS messages).
//   2. Early data: the VLESS header (+ first payload bytes) arrives in the
//      Sec-WebSocket-Protocol handshake header, base64url-encoded, and any
//      remaining bytes continue as normal WS messages.
// A Sec-WebSocket-Protocol value is only consumed as early data when it
// actually decodes to a VLESS header for the configured UUID. A plain
// subprotocol name (or any other token) is ignored as payload, so normal
// clients that merely offer a subprotocol still get their first WS
// message parsed as the header instead of being rejected.

import { connect } from 'cloudflare:sockets';

const PLACEHOLDER_UUID = '00000000-0000-4000-8000-000000000000';
const MAX_HEADER_BYTES = 8192;

function uuidToBytes(uuid) {
  const hex = uuid.replace(/-/g, '');
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 16; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function toBytes(data) {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  if (typeof data === 'string') return new TextEncoder().encode(data);
  return null;
}

function concatBytes(a, b) {
  if (a.length === 0) return b;
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

// Parse the VLESS-style header at the start of buf:
// version(1) uuid(16) addonLen(1) addons(...) command(1) port(2)
// addrType(1) addr(...)
// Returns { port, host, payload } on success, { incomplete: true } when
// buf is a plausible prefix of a header but more bytes are still needed,
// and null when buf definitively is not a header for the configured
// UUID. The incomplete/invalid distinction is what lets one code path
// accept a header from early data, from a single normal WS message, or
// split across early data + WS messages / several WS messages.
function parseHeader(buf, expectedUuid) {
  const data = toBytes(buf);
  if (!data || data.length === 0) return { incomplete: true };
  if (data[0] !== 0) return null; // VLESS version byte
  if (data.length < 17) {
    const uuid = uuidToBytes(expectedUuid);
    return bytesEqual(data.slice(1), uuid.slice(0, data.length - 1))
      ? { incomplete: true }
      : null;
  }
  if (!bytesEqual(data.slice(1, 17), uuidToBytes(expectedUuid))) return null;
  if (data.length < 18) return { incomplete: true };
  let offset = 17;
  const addonLen = data[offset++];
  offset += addonLen;
  if (data.length < offset + 4) return { incomplete: true };
  const command = data[offset++];
  if (command !== 1) return null; // only TCP (0x01) is supported
  const port = (data[offset] << 8) | data[offset + 1];
  offset += 2;
  const addrType = data[offset++];
  let host = '';
  if (addrType === 1) {
    if (data.length < offset + 4) return { incomplete: true };
    host = Array.from(data.slice(offset, offset + 4)).join('.');
    offset += 4;
  } else if (addrType === 2) {
    if (data.length < offset + 1) return { incomplete: true };
    const len = data[offset++];
    if (len === 0) return null;
    if (data.length < offset + len) return { incomplete: true };
    host = new TextDecoder().decode(data.slice(offset, offset + len));
    offset += len;
  } else if (addrType === 3) {
    if (data.length < offset + 16) return { incomplete: true };
    const parts = [];
    for (let i = 0; i < 8; i++) {
      parts.push(((data[offset] << 8) | data[offset + 1]).toString(16));
      offset += 2;
    }
    host = parts.join(':');
  } else {
    return null;
  }
  if (!host || port === 0) return null;
  return { port, host, payload: data.slice(offset) };
}

// VLESS-over-WS early data: the client base64url-encodes the first bytes
// into Sec-WebSocket-Protocol during the handshake (?ed=...). That header
// may hold several comma-separated tokens, and normal clients may put a
// plain subprotocol name there instead. So decode every token and accept
// one as early data ONLY if it parses as (or is a plausible prefix of) a
// VLESS header for this UUID; otherwise return null and let the first
// normal WS message be the header.
function decodeEarlyData(headerValue, expectedUuid) {
  if (!headerValue) return null;
  for (const rawToken of headerValue.split(',')) {
    const token = rawToken.trim();
    if (!token || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(token)) continue;
    let b64 = token.replace(/-/g, '+').replace(/_/g, '/');
    const rem = b64.length % 4;
    if (rem === 1) continue; // cannot be valid base64
    if (rem) b64 += '='.repeat(4 - rem);
    let bytes;
    try {
      const binary = atob(b64);
      bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    } catch {
      continue;
    }
    if (bytes.length === 0) continue;
    if (parseHeader(bytes, expectedUuid) !== null) return { token, bytes };
  }
  return null;
}

// Open the outbound TCP stream. Try the target directly; if that fails
// (e.g. the target is itself Cloudflare-fronted and the direct stream is
// unusable), relay through the PROXYIP landing host on port 443 instead.
async function openStream(host, port, proxyIp) {
  try {
    const direct = connect({ hostname: host, port });
    await direct.opened;
    return direct;
  } catch {
    if (!proxyIp) throw new Error('direct connect failed and PROXYIP is not set');
    const viaLanding = connect({ hostname: proxyIp, port: 443 });
    await viaLanding.opened;
    return viaLanding;
  }
}

export default {
  async fetch(request, env) {
    const uuid = (env.UUID || '').trim();
    const proxyIp = (env.PROXYIP || '').trim();
    if (!uuid || uuid === PLACEHOLDER_UUID) {
      return new Response('UUID is not configured. Set the UUID environment variable before deploying.', { status: 500 });
    }
    const upgrade = (request.headers.get('Upgrade') || '').toLowerCase();
    if (upgrade !== 'websocket') {
      return new Response('Borrowed-exit worker is running. Connect with a WebSocket client.', { status: 200 });
    }

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    server.accept();

    let writer = null;
    let remote = null;
    let established = false;
    // Header bytes accumulated so far. Seeded from early data when the
    // handshake carried it; otherwise filled by the first WS message(s).
    let pending = new Uint8Array(0);
    // Serialize message handling so early data and the WS messages that
    // follow it (or a header split across messages) stay in order.
    let chain = Promise.resolve();

    const handleMessage = async (data) => {
      const chunk = toBytes(data);
      if (!chunk || chunk.length === 0) return;
      if (established) {
        if (writer) await writer.write(chunk);
        return;
      }
      pending = concatBytes(pending, chunk);
      const parsed = parseHeader(pending, uuid);
      if (parsed && parsed.incomplete) {
        if (pending.length > MAX_HEADER_BYTES) {
          try { server.close(1008, 'header too large'); } catch {}
        }
        return; // wait for the next WS message to complete the header
      }
      if (!parsed) {
        try { server.close(1008, 'bad header'); } catch {}
        return;
      }
      established = true;
      pending = new Uint8Array(0);
      remote = await openStream(parsed.host, parsed.port, proxyIp);
      writer = remote.writable.getWriter();
      server.send(new Uint8Array([0, 0])); // VLESS response header
      if (parsed.payload.length > 0) await writer.write(parsed.payload);
      remote.readable
        .pipeTo(
          new WritableStream({
            write(chunk) {
              try { server.send(chunk); } catch {}
            },
            close() {
              try { server.close(1000, 'done'); } catch {}
            },
            abort() {
              try { server.close(1011, 'remote aborted'); } catch {}
            },
          })
        )
        .catch(() => {
          try { server.close(1011, 'pipe failed'); } catch {}
        });
    };

    const enqueue = (data) => {
      chain = chain.then(() => handleMessage(data)).catch(() => {
        try { server.close(1011, 'handler failed'); } catch {}
      });
    };

    server.addEventListener('message', (event) => enqueue(event.data));
    server.addEventListener('close', () => {
      if (writer) writer.close().catch(() => {});
      if (remote) remote.close().catch(() => {});
    });
    server.addEventListener('error', () => {
      if (writer) writer.abort().catch(() => {});
      if (remote) remote.close().catch(() => {});
    });

    // Early data, when present and valid, is simply the first chunk fed
    // through the same path as a normal first WS message. When absent or
    // not a VLESS header, nothing is queued here and the first normal WS
    // message becomes the header.
    const protocolHeader = request.headers.get('sec-websocket-protocol');
    const early = decodeEarlyData(protocolHeader, uuid);
    if (early) enqueue(early.bytes);

    // Echo back the subprotocol we actually used (the early-data token,
    // or the client's first offered subprotocol) so strict clients that
    // require a selected Sec-WebSocket-Protocol complete the handshake.
    const selectedProtocol =
      (early && early.token) ||
      (protocolHeader ? protocolHeader.split(',')[0].trim() : '');
    const responseInit = { status: 101, webSocket: client };
    if (selectedProtocol) {
      responseInit.headers = { 'Sec-WebSocket-Protocol': selectedProtocol };
    }
    return new Response(null, responseInit);
  },
};
