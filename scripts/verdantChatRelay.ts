/**
 * Zero-Dependency Ciphertext-Only Host Chat Relay (`scripts/verdantChatRelay.ts`)
 *
 * Mounted on both Vite dev/preview (`vite.config.ts`) and the local Node host
 * (`scripts/verdant-host.ts`) under `/_verdant/chat/*` to give browsers sharing a
 * host sub-50 ms real-time peer-to-peer delivery while keeping 100% end-to-end
 * encryption:
 *   - Strictly verifies every outer `verdant/envelope/2` (ECDSA P-256 + BLAKE3 + nonce).
 *   - Strictly refuses plaintext thread traffic — accepts ONLY HPKE-sealed
 *     `verdant/encrypted-chat/1` (`payloadKind: 'mls-ciphertext'`) or signed public
 *     `verdant/substrate-profile/1` cards whose `profile.prismId === envelope.senderPrismId`.
 *   - Delivers verified envelopes to addressed `prism:*` inboxes over SSE (`/stream`)
 *     and HTTP cursor catch-up (`/inbox`).
 */

import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { join } from 'node:path';
import { verifyEnvelopeV2, type VerdantEnvelopeV2 } from '../src/engine/verdantEnvelopeV2';

export const CHAT_RELAY_SCHEMA = 'verdant/chat-relay/1' as const;

export interface ChatRelayRecord {
  readonly seq: number;
  readonly receivedAt: string;
  readonly envelope: VerdantEnvelopeV2;
}

export interface VerdantChatRelayOptions {
  readonly dataDir?: string;
  readonly maxRecordsPerInbox?: number;
}

export interface VerdantChatRelay {
  handleRequest(req: IncomingMessage, res: ServerResponse): Promise<boolean>;
  close(): void;
  getStats(): { readonly totalSeq: number; readonly inboxes: number };
}

const MAX_BODY_BYTES = 512 * 1024;
const PRISM_ID_RE = /^prism:[a-z0-9._:@-]{2,128}$/i;

function setRelayHeaders(res: ServerResponse): void {
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Embedder-Policy', 'credentialless');
  res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  setRelayHeaders(res);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(`${JSON.stringify(body)}\n`);
}

async function readJsonBody(req: IncomingMessage, maxBytes = MAX_BODY_BYTES): Promise<unknown> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.byteLength;
    if (total > maxBytes) {
      throw new Error(`refused: request payload exceeds ${maxBytes} bytes`);
    }
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks).toString('utf8').trim();
  if (!text) return {};
  return JSON.parse(text) as unknown;
}

function extractAllowedTargets(envelope: VerdantEnvelopeV2):
  | { readonly ok: true; readonly targets: readonly string[] }
  | { readonly ok: false; readonly reason: string } {
  const payload = envelope.payload as {
    readonly relayPayload?: {
      readonly type?: unknown;
      readonly sealedChat?: {
        readonly schema?: unknown;
        readonly recipients?: Readonly<Record<string, unknown>>;
      };
      readonly recipients?: Readonly<Record<string, unknown>>;
      readonly profile?: { readonly prismId?: unknown };
    };
  };
  const rp = payload?.relayPayload;
  if (!rp || typeof rp !== 'object') {
    return {
      ok: false,
      reason: 'refused: chat relay accepts ciphertext envelopes or signed profiles only',
    };
  }

  const isCiphertext =
    (rp.type === 'verdant/encrypted-chat/1' || rp.sealedChat?.schema === 'verdant/encrypted-chat/1') &&
    envelope.payloadKind === 'mls-ciphertext';

  const isSignedProfile =
    rp.type === 'verdant/substrate-profile/1' &&
    typeof rp.profile?.prismId === 'string' &&
    rp.profile.prismId === envelope.senderPrismId;

  if (!isCiphertext && !isSignedProfile) {
    return {
      ok: false,
      reason: 'refused: chat relay accepts ciphertext envelopes or signed profiles only',
    };
  }

  const targets = new Set<string>();
  if (typeof envelope.destinationKeyId === 'string' && PRISM_ID_RE.test(envelope.destinationKeyId)) {
    targets.add(envelope.destinationKeyId);
  }
  const recipientMap = rp.sealedChat?.recipients ?? rp.recipients;
  if (recipientMap && typeof recipientMap === 'object') {
    for (const key of Object.keys(recipientMap)) {
      if (PRISM_ID_RE.test(key)) targets.add(key);
    }
  }
  if (targets.size === 0) {
    return { ok: false, reason: 'refused: envelope has no valid prism:* destination' };
  }
  return { ok: true, targets: Array.from(targets) };
}

export function createVerdantChatRelay(opts: VerdantChatRelayOptions = {}): VerdantChatRelay {
  const maxRecordsPerInbox = Math.max(16, opts.maxRecordsPerInbox ?? 500);
  const seenNonces = new Set<string>();
  const inboxes = new Map<string, ChatRelayRecord[]>();
  const sseSubscribers = new Map<string, Set<ServerResponse>>();
  const keepaliveTimers = new Set<ReturnType<typeof setInterval>>();
  let globalSeq = 0;

  let logPath: string | null = null;
  if (opts.dataDir) {
    mkdirSync(opts.dataDir, { recursive: true });
    logPath = join(opts.dataDir, 'chat-relay.jsonl');
    if (existsSync(logPath)) {
      try {
        const raw = readFileSync(logPath, 'utf8');
        for (const line of raw.split('\n')) {
          const trimmed = line.trim();
          if (!trimmed) continue;
          const parsed = JSON.parse(trimmed) as {
            seq?: number;
            receivedAt?: string;
            targets?: string[];
            envelope?: VerdantEnvelopeV2;
          };
          if (
            typeof parsed.seq === 'number' &&
            parsed.envelope &&
            Array.isArray(parsed.targets)
          ) {
            if (parsed.seq > globalSeq) globalSeq = parsed.seq;
            if (parsed.envelope.nonceHex) seenNonces.add(parsed.envelope.nonceHex);
            const rec: ChatRelayRecord = {
              seq: parsed.seq,
              receivedAt: parsed.receivedAt || new Date().toISOString(),
              envelope: parsed.envelope,
            };
            for (const target of parsed.targets) {
              const list = inboxes.get(target) ?? [];
              list.push(rec);
              if (list.length > maxRecordsPerInbox) {
                list.splice(0, list.length - maxRecordsPerInbox);
              }
              inboxes.set(target, list);
            }
          }
        }
      } catch {
        // Ignore corrupt relay log on startup
      }
    }
  }

  const deliverRecord = (targets: readonly string[], envelope: VerdantEnvelopeV2): ChatRelayRecord => {
    globalSeq += 1;
    const record: ChatRelayRecord = {
      seq: globalSeq,
      receivedAt: new Date().toISOString(),
      envelope,
    };
    const sseFrame = `id: ${record.seq}\ndata: ${JSON.stringify(record)}\n\n`;
    for (const target of targets) {
      const list = inboxes.get(target) ?? [];
      list.push(record);
      if (list.length > maxRecordsPerInbox) {
        list.splice(0, list.length - maxRecordsPerInbox);
      }
      inboxes.set(target, list);

      const subs = sseSubscribers.get(target);
      if (subs) {
        for (const sub of subs) {
          try {
            sub.write(sseFrame);
          } catch {
            subs.delete(sub);
          }
        }
      }
    }
    if (logPath) {
      try {
        appendFileSync(
          logPath,
          `${JSON.stringify({ seq: record.seq, receivedAt: record.receivedAt, targets, envelope })}\n`,
          'utf8',
        );
      } catch {
        // Non-fatal persistence failure
      }
    }
    return record;
  };

  return {
    async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<boolean> {
      const rawUrl = req.url ?? '/';
      const url = new URL(rawUrl, 'http://localhost');
      const pathname = decodeURIComponent(url.pathname);
      if (!pathname.startsWith('/_verdant/chat')) {
        return false;
      }

      const method = (req.method ?? 'GET').toUpperCase();

      if (pathname === '/_verdant/chat/health' && method === 'GET') {
        sendJson(res, 200, {
          ok: true,
          schema: CHAT_RELAY_SCHEMA,
          mode: 'ciphertext-only',
        });
        return true;
      }

      if (pathname === '/_verdant/chat/envelope' && method === 'POST') {
        let body: unknown;
        try {
          body = await readJsonBody(req);
        } catch (err) {
          sendJson(res, 400, {
            ok: false,
            error: err instanceof Error ? err.message : 'refused: invalid JSON body',
          });
          return true;
        }
        const verdict = await verifyEnvelopeV2(body, { seenNonces });
        if (!verdict.ok) {
          sendJson(res, 400, {
            ok: false,
            code: verdict.code,
            error: verdict.reason,
          });
          return true;
        }
        const checked = extractAllowedTargets(verdict.envelope);
        if (!checked.ok) {
          sendJson(res, 400, {
            ok: false,
            error: checked.reason,
          });
          return true;
        }
        const record = deliverRecord(checked.targets, verdict.envelope);
        sendJson(res, 200, {
          ok: true,
          seq: record.seq,
          id: verdict.envelope.id,
          deliveredTo: checked.targets.length,
        });
        return true;
      }

      if (pathname === '/_verdant/chat/inbox' && method === 'GET') {
        const prismId = (url.searchParams.get('prismId') ?? '').trim();
        if (!PRISM_ID_RE.test(prismId)) {
          sendJson(res, 400, { ok: false, error: 'refused: valid prismId query parameter required' });
          return true;
        }
        const since = Math.max(0, Number.parseInt(url.searchParams.get('since') ?? '0', 10) || 0);
        const list = inboxes.get(prismId) ?? [];
        const records = list.filter((r) => r.seq > since);
        sendJson(res, 200, {
          ok: true,
          prismId,
          seq: globalSeq,
          records,
        });
        return true;
      }

      if (pathname === '/_verdant/chat/stream' && method === 'GET') {
        const prismId = (url.searchParams.get('prismId') ?? '').trim();
        if (!PRISM_ID_RE.test(prismId)) {
          sendJson(res, 400, { ok: false, error: 'refused: valid prismId query parameter required' });
          return true;
        }
        const since = Math.max(0, Number.parseInt(url.searchParams.get('since') ?? '0', 10) || 0);
        setRelayHeaders(res);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-transform',
          Connection: 'keep-alive',
        });
        res.write(': connected\n\n');

        const existing = (inboxes.get(prismId) ?? []).filter((r) => r.seq > since);
        for (const rec of existing) {
          res.write(`id: ${rec.seq}\ndata: ${JSON.stringify(rec)}\n\n`);
        }

        let subs = sseSubscribers.get(prismId);
        if (!subs) {
          subs = new Set();
          sseSubscribers.set(prismId, subs);
        }
        subs.add(res);

        const keepalive = setInterval(() => {
          try {
            res.write(': keepalive\n\n');
          } catch {
            clearInterval(keepalive);
            keepaliveTimers.delete(keepalive);
            subs?.delete(res);
          }
        }, 25_000);
        keepalive.unref?.();
        keepaliveTimers.add(keepalive);

        req.on('close', () => {
          clearInterval(keepalive);
          keepaliveTimers.delete(keepalive);
          subs?.delete(res);
          if (subs && subs.size === 0) {
            sseSubscribers.delete(prismId);
          }
        });
        return true;
      }

      sendJson(res, 404, { ok: false, error: 'refused: unknown chat relay route' });
      return true;
    },

    close(): void {
      for (const timer of keepaliveTimers) {
        clearInterval(timer);
      }
      keepaliveTimers.clear();
      for (const subs of sseSubscribers.values()) {
        for (const sub of subs) {
          try {
            sub.end();
          } catch {
            // Ignore closed socket
          }
        }
      }
      sseSubscribers.clear();
    },

    getStats(): { readonly totalSeq: number; readonly inboxes: number } {
      return { totalSeq: globalSeq, inboxes: inboxes.size };
    },
  };
}
