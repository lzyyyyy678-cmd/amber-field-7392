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

import { connect } from 'cloudflare:sockets';

const PLACEHOLDER_UUID = '00000000-0000-4000-8000-000000000000';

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

// Parse the VLESS-style header at the start of the first WebSocket
// message: version(1) uuid(16) addonLen(1) command(1) port(2)
// addrType(1) addr(...) - returns { port, host, rest } or null.
function parseHeader(buf, expectedUuid) {
  if (buf.length < 24) return null;
  const data = new Uint8Array(buf);
  if (!bytesEqual(data.slice(1, 17), uuidToBytes(expectedUuid))) return null;
  let offset = 17;
  const addonLen = data[offset++];
  offset += addonLen;
  offset += 1; // command: only TCP (0x01) is supported by this skeleton
  const port = (data[offset] << 8) | data[offset + 1];
  offset += 2;
  const addrType = data[offset++];
  let host = '';
  if (addrType === 1) {
    host = Array.from(data.slice(offset, offset + 4)).join('.');
    offset += 4;
  } else if (addrType === 2) {
    const len = data[offset++];
    host = new TextDecoder().decode(data.slice(offset, offset + len));
    offset += len;
  } else if (addrType === 3) {
    const parts = [];
    for (let i = 0; i < 8; i++) {
      parts.push(((data[offset] << 8) | data[offset + 1]).toString(16));
      offset += 2;
    }
    host = parts.join(':');
  } else {
    return null;
  }
  return { port, host, payload: data.slice(offset) };
}

async function openStream(host, port, env) {
  // Primary path: direct TCP to the target.
  // Fallback path: if a PROXYIP landing host is configured, relay
  // through it. For Cloudflare-fronted targets the relay is what makes
  // the target see the landing host's IP as the exit. In a production
  // hardening of this skeleton, decide the fallback per target (for
  // example by trying direct first and falling back on failure, or by
  // an explicit allow-list of Cloudflare-fronted names).
  try {
    const direct = connect({ hostname: host, port });
    await direct.opened;
    return direct;
  } catch (err) {
    const landing = (env.PROXYIP || '').trim();
    if (!landing) throw err;
    const viaLanding = connect({ hostname: landing, port: 443 });
    await viaLanding.opened;
    return viaLanding;
  }
}

export default {
  async fetch(request, env) {
    const uuid = (env.UUID || '').trim();
    if (!uuid || uuid === PLACEHOLDER_UUID) {
      return new Response('UUID is not configured. Set it once, before deploying.', { status: 500 });
    }
    if (request.headers.get('Upgrade') !== 'websocket') {
      return new Response('Borrowed-exit worker is running. Connect with a WebSocket client.', { status: 200 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    server.accept();

    let remote = null;
    let writer = null;
    let  chain=Promise.resolve();// VLESS early data (0-RTT): clients with ?ed=2048 send the first packet
// base64url-encoded in Sec-WebSocket-Protocol instead of as the first
// WebSocket message. Decode it so fetch() can parseHeader() it first;
// otherwise the next message is mistaken for the header and closed 1008.
function decodeEarlyData(value) {
  if (!value) return null;
  try {
    const token = value.split(',')[0].trim();
    if (!token) return null;
    const base64 = token.replace(/-/g, '+').replace(/_/g, '/');
    const padded = base64.padEnd(Math.ceil(base64.length / 4) * 4, '=');
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
  } catch {
    return null;
  }
}


    let first = true;
    const  handleMessage=async(data)=>{
      try {
        if (first) {
          first = false;
          const parsed = parseHeader(data, uuid);
          if (!parsed) { server.close(1008, 'bad header or uuid'); return; }
          remote = await openStream(parsed.host, parsed.port, env);
          writer = remote.writable.getWriter();
          // VLESS-style response header: version + 0x00 addon length.
          server.send(new Uint8Array([0, 0]));
          if (parsed.payload.length) await writer.write(parsed.payload);
          // Pipe target -> client.
          remote.readable.pipeTo(new WritableStream({
            write(chunk) { server.send(chunk); },
          })).catch(() => { try { server.close(); } catch {} });
        } else if (writer) {
          await writer.write(new Uint8Array(data));
        }
      } catch (err) {
        try { server.close(1011, 'relay error'); } catch {}
      }
    };
    const  earlyData=decodeEarlyData(request.headers.get('Sec-WebSocket-Protocol'));
    if(earlyData?.length)chain=chain.then(()=>handleMessage(earlyData));
    server.addEventListener('message',(event)=>{
      chain=chain.then(()=>handleMessage(event.data));
    });

    server.addEventListener('close', async () => {
      try { await writer?.close(); } catch {}
      try { await remote?.close(); } catch {}
    });

    return new Response(null, { status: 101, webSocket: client });
  },
};
