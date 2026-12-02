#!/usr/bin/env node
/**
 * VerdantUI Zero-Dependency Local Runtime Host (`scripts/verdant-host.ts`)
 *
 * Sovereign local device host (`npm run host`) built purely on Node 22 built-ins
 * (`node:http`, `node:fs`, `node:path`) with zero external server dependencies:
 *   1. Verifies `dist/holos/verdant-ui.holo` & `dist/verdant-pin.json` on startup and
 *      refuses `--carrier github` alone through `VerdantUI.Instance`.
 *   2. Serves `dist/` (including `dist/shards/<part>/shard-*.stch` as a local Stitch relay)
 *      with native COOP/COEP/CORP headers so `SharedArrayBuffer` and offline PWA precaching
 *      work cleanly on desktop browsers and paired LAN phones (`--host 0.0.0.0`).
 *   3. Exposes `/_verdant/health`, `/_verdant/gui/:journey` (5 canonical Studio journeys),
 *      `/_verdant/mcp` (PR #565 2-stage Stitch relay + signed MCP transport gated by
 *      `VerdantUI.Relay`, answering exact MCP `CallToolResult` JSON), and `/_verdant/sync`
 *      (same-`prism:<id>` `VE-24` signed journal batch exchange gated by `VerdantUI.Instance`).
 *   4. Appends W3C OTLP/JSON Lines (`OTEL-SPEC-1.60.0-FILE-EXPORTER`) to `.verdant/telemetry.jsonl`.
 */

import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { extname, join, normalize, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';
import { ObserverStreamBus } from '../src/engine/observerStreamBus';
import { VerdantHoloHost } from '../src/host/verdantHoloHost';
import {
  createPrismIdentity,
  parseKernelPin,
  recoverStch2KofN,
  verifyJournalBatch,
  verifyKernelShard,
  type HostCarrierKind,
  type PrismInstanceIdentity,
  type SignedJournalBatch,
  type VerdantHistoryPinV2,
} from '../src/engine/stitchKernelCustody';
import type {
  GeneratorJsonSchema,
  GeneratorProbeSpec,
  GeneratorTemplateKind,
  StudioCitation,
} from '../src/engine/studioGeneratorCatalog';
import { StudioApiStore } from './studioApiStore';
import { createVerdantChatRelay } from './verdantChatRelay';

const MIME_TYPES: Readonly<Record<string, string>> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.wasm': 'application/wasm',
  '.holo': 'application/octet-stream',
  '.stch': 'application/octet-stream',
  '.gguf': 'application/octet-stream',
  '.txt': 'text/plain; charset=utf-8',
};

export interface VerdantHostOptions {
  readonly host?: string;
  readonly port?: number;
  readonly distDir?: string;
  readonly dataDir?: string;
  readonly carriers?: readonly string[];
  readonly cwd?: string;
}

interface HostIdentityFile {
  readonly identity: PrismInstanceIdentity;
  readonly linkedAgents: readonly string[];
}

export interface RunningVerdantHost {
  readonly url: string;
  readonly host: string;
  readonly port: number;
  readonly prismId: string;
  readonly instanceId: string;
  readonly linkedAgents: readonly string[];
  readonly holoAddress: string;
  readonly telemetryPath: string;
  readonly server: Server;
  close(): Promise<void>;
}

function setSecurityHeaders(res: ServerResponse): void {
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Embedder-Policy', 'credentialless');
  res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  setSecurityHeaders(res);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(`${JSON.stringify(body)}\n`);
}

function mcpCallToolResult(text: string): {
  readonly content: readonly [{ readonly type: 'text'; readonly text: string }];
  readonly isError: boolean;
  readonly resultType: 'complete';
} {
  const isError = text.startsWith('refused:') || text === 'invalid request';
  return {
    content: [{ type: 'text', text }],
    isError,
    resultType: 'complete',
  };
}

async function readJsonBody(req: IncomingMessage, maxBytes = 512 * 1024): Promise<Record<string, unknown>> {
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
  const text = Buffer.concat(chunks).toString('utf8');
  return (text.trim() ? JSON.parse(text) : {}) as Record<string, unknown>;
}

async function loadOrCreateHostIdentity(dataDir: string, carrier: HostCarrierKind): Promise<HostIdentityFile> {
  mkdirSync(dataDir, { recursive: true });
  const idPath = join(dataDir, 'identity.json');
  if (existsSync(idPath)) {
    const parsed = JSON.parse(readFileSync(idPath, 'utf8')) as HostIdentityFile;
    if (parsed?.identity?.prismId?.startsWith('prism:')) {
      const selfLink = `${parsed.identity.prismId}=${parsed.identity.prismId}`;
      const links = parsed.linkedAgents.includes(selfLink)
        ? parsed.linkedAgents
        : [...parsed.linkedAgents, selfLink];
      return { identity: parsed.identity, linkedAgents: links };
    }
  }
  const identity = await createPrismIdentity({ slug: 'maintainer', carrier });
  const record: HostIdentityFile = {
    identity,
    linkedAgents: [`prism:agent=${identity.prismId}`, `${identity.prismId}=${identity.prismId}`],
  };
  writeFileSync(idPath, `${JSON.stringify(record, null, 2)}\n`, 'utf8');
  return record;
}

interface MountedEngineFile {
  readonly mimeType: string;
  readonly bytes: Buffer;
}

interface EngineCapsuleMount {
  readonly capsuleKappa: string;
  readonly version: string;
  readonly defaultRoute: string;
  readonly files: ReadonlyMap<string, MountedEngineFile>;
}

/**
 * Unpacks a locally held `stitch://verdant/engine` `VDNT_HOLO_REL_V1` capsule from
 * `.verdant/custody/<kappa>/shard-*.stch` in memory with per-file SHA-256 verification.
 * Zero network or GitHub calls.
 */
async function tryMountEngineFromCustody(custodyDir: string): Promise<EngineCapsuleMount | null> {
  if (!existsSync(custodyDir)) return null;
  for (const entry of readdirSync(custodyDir).sort()) {
    const dir = join(custodyDir, entry);
    if (!statSync(dir).isDirectory()) continue;
    const pFile = join(dir, 'pin.json');
    if (!existsSync(pFile)) continue;
    try {
      const pin = parseKernelPin(readFileSync(pFile, 'utf8'));
      if (pin.name !== 'stitch://verdant/engine') continue;
      const shardFiles = readdirSync(dir)
        .filter((f) => /^shard-\d+\.stch$/.test(f))
        .sort()
        .slice(0, pin.dataShardsK);
      if (shardFiles.length < pin.dataShardsK) continue;
      const rawShards = shardFiles.map((f) => new Uint8Array(readFileSync(join(dir, f))));
      const recovered = await recoverStch2KofN(rawShards);
      if (recovered.manifestRootHex !== pin.capsuleKappa) continue;
      const buf = Buffer.from(recovered.capsuleBytes);
      const magic = buf.subarray(0, 16).toString('utf8');
      if (magic !== 'VDNT_HOLO_REL_V1') continue;
      const manifestLen = buf.readUInt32LE(16);
      const manifest = JSON.parse(buf.subarray(20, 20 + manifestLen).toString('utf8')) as {
        spec?: string;
        version?: string;
        defaultRoute?: string;
        compression?: string;
        files?: Array<{ path: string; mimeType: string; byteLen: number; sha256Hex: string }>;
      };
      if (manifest.spec !== 'verdant/release-capsule/1' || !Array.isArray(manifest.files)) continue;
      const rawPayload = buf.subarray(20 + manifestLen);
      const payload = manifest.compression === 'gzip' ? gunzipSync(rawPayload) : rawPayload;
      const files = new Map<string, MountedEngineFile>();
      let cursor = 0;
      for (const f of manifest.files) {
        const slice = payload.subarray(cursor, cursor + f.byteLen);
        cursor += f.byteLen;
        const sha = createHash('sha256').update(slice).digest('hex');
        if (sha !== f.sha256Hex) {
          throw new Error(`refused: engine capsule file "${f.path}" SHA-256 mismatch`);
        }
        files.set(f.path.replace(/^\/+/, ''), {
          mimeType: f.mimeType || 'application/octet-stream',
          bytes: Buffer.from(slice),
        });
      }
      return {
        capsuleKappa: pin.capsuleKappa,
        version: manifest.version ?? 'unknown',
        defaultRoute: manifest.defaultRoute ?? 'studio/index.html',
        files,
      };
    } catch {
      // Try next custody entry if malformed
    }
  }
  return null;
}

export async function startVerdantHost(options: VerdantHostOptions = {}): Promise<RunningVerdantHost> {
  const cwd = resolve(options.cwd ?? process.cwd());
  const host = options.host ?? '127.0.0.1';
  const port = options.port ?? 4173;
  const distDir = resolve(cwd, options.distDir ?? 'dist');
  const dataDir = resolve(cwd, options.dataDir ?? '.verdant');
  const carriers = options.carriers ?? ['local', 'browser'];
  const telemetryPath = join(dataDir, 'telemetry.jsonl');
  const syncDir = join(dataDir, 'sync');
  const custodyDir = join(dataDir, 'custody');
  const studioDir = join(dataDir, 'studio');

  if (!existsSync(distDir)) {
    throw new Error(`refused: dist directory not found (${distDir}); run \`npm run build:pages\` first`);
  }

  const holoPath = join(distDir, 'holos/verdant-ui.holo');
  if (!existsSync(holoPath)) {
    throw new Error(`refused: missing ${holoPath}; run \`npm run prism:build && npm run build:pages\``);
  }

  const bus = new ObserverStreamBus();
  const holoHost = new VerdantHoloHost(bus);
  const holoSnap = await holoHost.loadFromBytes(new Uint8Array(readFileSync(holoPath)));

  const { identity, linkedAgents } = await loadOrCreateHostIdentity(dataDir, 'local');

  // Gate startup carrier list through Lean-proved VerdantUI.Instance (refuses github-only!)
  const carrierGate = await holoHost.verifyHostCarrier(identity.prismId, carriers);
  if (!carrierGate.ok || carrierGate.refused) {
    throw new Error(carrierGate.raw);
  }

  // Verify verdant-pin.json (`stitch://verdant/verdant-ui`) if present
  const pinPath = join(distDir, 'verdant-pin.json');
  let verdantUri = 'stitch://verdant/verdant-ui';
  if (existsSync(pinPath)) {
    const pin = parseKernelPin(readFileSync(pinPath, 'utf8'));
    const pinGate = await holoHost.verifyPinUri(pin.name);
    if (!pinGate.ok || pinGate.refused) {
      throw new Error(pinGate.raw);
    }
    verdantUri = pin.name;
  }

  mkdirSync(syncDir, { recursive: true });
  mkdirSync(custodyDir, { recursive: true });
  const studioStore = new StudioApiStore({
    studioDir,
    custodyDir,
    maintainerPrismId: identity.prismId,
  });
  let engineMountCache: EngineCapsuleMount | null | undefined;
  const getEngineMount = async (): Promise<EngineCapsuleMount | null> => {
    if (engineMountCache !== undefined) return engineMountCache;
    engineMountCache = await tryMountEngineFromCustody(custodyDir);
    return engineMountCache;
  };

  const scanCustodyInventory = (): Array<{
    readonly name: string;
    readonly capsuleKappa: string;
    readonly dataShardsK: number;
    readonly totalShardsN: number;
    readonly held: readonly number[];
    readonly pinUrl: string;
    readonly shardBaseUrl: string;
  }> => {
    const out: Array<{
      name: string;
      capsuleKappa: string;
      dataShardsK: number;
      totalShardsN: number;
      held: number[];
      pinUrl: string;
      shardBaseUrl: string;
    }> = [];
    if (!existsSync(custodyDir)) return out;
    for (const entry of readdirSync(custodyDir).sort()) {
      const dir = join(custodyDir, entry);
      if (!statSync(dir).isDirectory()) continue;
      const pFile = join(dir, 'pin.json');
      if (!existsSync(pFile)) continue;
      try {
        const pin = parseKernelPin(readFileSync(pFile, 'utf8'));
        const held = readdirSync(dir)
          .filter((f) => /^shard-\d+\.stch$/.test(f))
          .map((f) => Number(f.slice(6, -5)))
          .sort((a, b) => a - b);
        out.push({
          name: pin.name,
          capsuleKappa: pin.capsuleKappa,
          dataShardsK: pin.dataShardsK,
          totalShardsN: pin.totalShardsN,
          held,
          pinUrl: `/_verdant/custody/${pin.capsuleKappa}/pin.json`,
          shardBaseUrl: `/_verdant/custody/${pin.capsuleKappa}`,
        });
      } catch {
        // Ignore malformed custody directory
      }
    }
    return out;
  };
  const mcpManifestPath = join(cwd, 'surface/mcp-tools.json');
  const mcpManifest = existsSync(mcpManifestPath)
    ? (JSON.parse(readFileSync(mcpManifestPath, 'utf8')) as {
        tools?: Array<{ name: string }>;
        _meta?: Record<string, string>;
      })
    : { tools: [], _meta: { 'io.github.afflom/instance': 'verdant-ui' } };
  const allowedTools = new Set((mcpManifest.tools ?? []).map((t) => t.name));

  const seenNonces = new Map<string, number>();
  const startedAt = Date.now();
  const sseClients = new Set<ServerResponse>();
  let liveEventSeq = 0;

  const buildStudioStatePayload = async () => {
    const engineMount = await getEngineMount();
    return {
      ok: true,
      ...studioStore.snapshot(),
      engineMount: engineMount
        ? {
            mounted: true,
            capsuleKappa: engineMount.capsuleKappa,
            version: engineMount.version,
            defaultUrl: `/_verdant/engine/${engineMount.defaultRoute}`,
            fileCount: engineMount.files.size,
          }
        : { mounted: false },
    };
  };

  const broadcastLiveEvent = async (
    eventType:
      | 'snapshot'
      | 'coordination.message'
      | 'proposal.created'
      | 'proposal.decided'
      | 'generator.admitted'
      | 'prism.generated'
      | 'composition.promoted'
      | 'decision.recorded',
    detail: Record<string, unknown>,
  ): Promise<void> => {
    if (sseClients.size === 0) return;
    liveEventSeq += 1;
    const statePayload = await buildStudioStatePayload();
    const frame = `id: ${liveEventSeq}\nevent: ${eventType}\ndata: ${JSON.stringify({
      seq: liveEventSeq,
      type: eventType,
      at: new Date().toISOString(),
      detail,
      state: statePayload,
    })}\n\n`;
    for (const client of Array.from(sseClients)) {
      if (client.writableEnded || client.destroyed) {
        sseClients.delete(client);
        continue;
      }
      try {
        client.write(frame);
      } catch {
        sseClients.delete(client);
      }
    }
  };

  const sseKeepalive = setInterval(() => {
    for (const client of Array.from(sseClients)) {
      if (client.writableEnded || client.destroyed) {
        sseClients.delete(client);
        continue;
      }
      try {
        client.write(': keepalive\n\n');
      } catch {
        sseClients.delete(client);
      }
    }
  }, 20_000);
  sseKeepalive.unref();

  const flushOtlpLine = (actorPrismId: string) => {
    try {
      const lines = bus.exportOtlpJsonLines({
        actorPrismId,
        instanceId: identity.serviceInstanceId,
      });
      appendFileSync(telemetryPath, lines, 'utf8');
    } catch {
      // Telemetry file write failure must not crash local host
    }
  };

  const purgeExpiredNonces = (nowMs: number) => {
    for (const [nonce, ts] of seenNonces.entries()) {
      if (nowMs - ts > 120_000) seenNonces.delete(nonce);
    }
  };

  const chatRelay = createVerdantChatRelay({ dataDir: join(dataDir, 'chat-relay') });

  const server = createServer(async (req, res) => {
    const method = req.method ?? 'GET';
    const rawUrl = req.url ?? '/';
    const url = new URL(rawUrl, `http://${host}:${port || 80}`);
    const pathname = decodeURIComponent(url.pathname);

    if (pathname.startsWith('/_verdant/chat')) {
      const handled = await chatRelay.handleRequest(req, res);
      if (handled) return;
    }

    // 1. Health endpoint
    if (pathname === '/_verdant/health' && method === 'GET') {
      const span = bus.startSpan('host.health', {
        kind: 'SERVER',
        endpointKind: 'observer',
        endpointId: identity.serviceInstanceId,
      });
      span.end('ok');
      flushOtlpLine(identity.prismId);
      const custody = scanCustodyInventory();
      const engineMount = await getEngineMount();
      sendJson(res, 200, {
        ok: true,
        verdantUri,
        instanceId: identity.serviceInstanceId,
        prismId: identity.prismId,
        linkedAgents,
        holoAddress: holoSnap.address,
        holoVectors: `${holoSnap.vectorsPassed}/${holoSnap.vectorCount}`,
        carriers,
        custodyPackages: custody.length,
        custodyShards: custody.reduce((sum, c) => sum + c.held.length, 0),
        studioGenerators: studioStore.listGenerators().length,
        studioPendingProposals: studioStore.listProposals().filter((p) => p.status === 'pending').length,
        engineMounted: Boolean(engineMount),
        engineVersion: engineMount?.version ?? null,
        githubRole: 'mirror',
        uptimeMs: Date.now() - startedAt,
      });
      return;
    }

    // 1c. Read-Only Sovereign Verdant Studio State, Live Composed App, & Real-Time SSE Stream
    if (pathname === '/_verdant/events' && method === 'GET') {
      setSecurityHeaders(res);
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no',
      });
      sseClients.add(res);
      req.on('close', () => {
        sseClients.delete(res);
      });
      const initial = await buildStudioStatePayload();
      liveEventSeq += 1;
      res.write(
        `id: ${liveEventSeq}\nevent: snapshot\ndata: ${JSON.stringify({
          seq: liveEventSeq,
          type: 'snapshot',
          at: new Date().toISOString(),
          detail: { connectedClients: sseClients.size },
          state: initial,
        })}\n\n`,
      );
      return;
    }
    if (pathname === '/_verdant/studio/state' && method === 'GET') {
      sendJson(res, 200, await buildStudioStatePayload());
      return;
    }
    if (pathname === '/_verdant/studio/composed' && method === 'GET') {
      sendJson(res, 200, {
        ok: true,
        composition: studioStore.getComposition(),
      });
      return;
    }

    // 1d. Local Custody Verdant Engine Studio Mount (`GET /_verdant/engine/*` — zero GitHub!)
    if ((pathname === '/_verdant/engine' || pathname.startsWith('/_verdant/engine/')) && method === 'GET') {
      const engineMount = await getEngineMount();
      if (!engineMount) {
        sendJson(res, 404, {
          ok: false,
          error: 'refused: stitch://verdant/engine capsule not held in local custody',
        });
        return;
      }
      const sub = pathname === '/_verdant/engine' || pathname === '/_verdant/engine/'
        ? engineMount.defaultRoute
        : pathname.slice('/_verdant/engine/'.length).replace(/^\/+/, '');
      const safeSub = normalize(sub).replace(/^(\.\.(\/|\\|$))+/, '').split('\\').join('/');
      const file =
        engineMount.files.get(safeSub) ??
        engineMount.files.get(`${safeSub.replace(/\/+$/, '')}/index.html`);
      if (!file) {
        sendJson(res, 404, { ok: false, error: `engine capsule asset not found: ${safeSub}` });
        return;
      }
      setSecurityHeaders(res);
      res.writeHead(200, {
        'Content-Type': file.mimeType,
        'Cache-Control': 'public, max-age=3600',
      });
      res.end(file.bytes);
      return;
    }

    // 1b. Verdant Bootstrap Custody Relay (`GET /_verdant/custody`, `/_verdant/custody/:kappa/...`, `POST /_verdant/custody/import`)
    if (pathname === '/_verdant/custody' && method === 'GET') {
      const packages = scanCustodyInventory();
      sendJson(res, 200, { ok: true, packages });
      return;
    }
    if (pathname === '/_verdant/custody/import' && method === 'POST') {
      const span = bus.startSpan('host.custody.import', {
        kind: 'SERVER',
        endpointKind: 'prism',
        endpointId: identity.serviceInstanceId,
      });
      try {
        const body = await readJsonBody(req, 4 * 1024 * 1024);
        const pin = parseKernelPin(body.pin as Record<string, unknown>);
        const pinGate = await holoHost.verifyPinUri(pin.name);
        if (!pinGate.ok || pinGate.refused) throw new Error(pinGate.raw);
        const rawShards = Array.isArray(body.shardsBase64) ? (body.shardsBase64 as unknown[]).map(String) : [];
        const pkgDir = join(custodyDir, pin.capsuleKappa);
        mkdirSync(pkgDir, { recursive: true });
        writeFileSync(join(pkgDir, 'pin.json'), `${JSON.stringify(pin, null, 2)}\n`, 'utf8');
        const stored: number[] = [];
        for (const b64 of rawShards) {
          const bytes = new Uint8Array(Buffer.from(b64, 'base64'));
          const verified = await verifyKernelShard(pin as VerdantHistoryPinV2, bytes);
          writeFileSync(join(pkgDir, `shard-${verified.index}.stch`), verified.rawBytes);
          stored.push(verified.index);
        }
        span.end('ok');
        flushOtlpLine(identity.prismId);
        sendJson(res, 200, { ok: true, name: pin.name, capsuleKappa: pin.capsuleKappa, stored });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        span.setAttributes({ 'error.type': 'refusal' });
        span.end('error', msg);
        flushOtlpLine(identity.prismId);
        sendJson(res, 400, { ok: false, error: msg });
      }
      return;
    }
    if (pathname.startsWith('/_verdant/custody/') && method === 'GET') {
      const sub = pathname.slice('/_verdant/custody/'.length);
      const m = /^([0-9a-f]{64})\/(pin\.json|shard-\d+\.stch)$/.exec(sub);
      if (!m) {
        sendJson(res, 400, { ok: false, error: 'refused: invalid custody path' });
        return;
      }
      const targetFile = join(custodyDir, m[1], m[2]);
      if (!existsSync(targetFile)) {
        sendJson(res, 404, { ok: false, error: 'custody artifact not held' });
        return;
      }
      setSecurityHeaders(res);
      res.writeHead(200, {
        'Content-Type': m[2].endsWith('.json') ? 'application/json; charset=utf-8' : 'application/octet-stream',
        'Cache-Control': 'public, max-age=31536000, immutable',
      });
      res.end(readFileSync(targetFile));
      return;
    }

    // 2. Canonical 5-Journey GUI Resource Endpoint (`verdant-ui://gui/:journey`)
    if (pathname.startsWith('/_verdant/gui/') && method === 'GET') {
      const journey = pathname.slice('/_verdant/gui/'.length).replace(/\/+$/, '');
      const participant = url.searchParams.get('participant') || identity.prismId;
      const role = url.searchParams.get('role') === 'agent' ? 'agent' : 'human';
      const span = bus.startSpan('host.gui.journey', {
        kind: 'SERVER',
        endpointKind: 'observer',
        endpointId: identity.serviceInstanceId,
        attributes: { 'verdant.journey': journey, 'verdant.role': role },
      });
      const obs = await holoHost.dispatchObserverJourney(participant, role, journey);
      const usability = obs.ok ? await holoHost.dispatchGuiUsability(journey) : null;
      if (!obs.ok || obs.refused) {
        span.setAttributes({ 'error.type': 'refusal' });
        span.end('error', obs.raw);
        flushOtlpLine(participant);
        sendJson(res, 400, { ok: false, error: obs.raw });
        return;
      }
      span.end('ok');
      flushOtlpLine(participant);
      sendJson(res, 200, {
        ok: true,
        uri: `verdant-ui://gui/${journey}`,
        journey,
        participant,
        role,
        observed: obs.raw,
        usability: usability?.raw ?? '',
        observerParity: true,
      });
      return;
    }

    // 3. Signed MCP + Stitch Sealed Relay Endpoint (`POST /_verdant/mcp`, PR #565 parity)
    if (pathname === '/_verdant/mcp' && method === 'POST') {
      const span = bus.startSpan('host.mcp.call', {
        kind: 'SERVER',
        endpointKind: 'prism',
        endpointId: identity.serviceInstanceId,
      });
      let actor = 'prism:unknown';
      try {
        const body = await readJsonBody(req);
        const tool = String(body.tool ?? '');
        const agent = String(body.agent ?? '');
        const maintainer = String(body.maintainer ?? identity.prismId);
        const audience = String(body.audience ?? '');
        const nonce = String(body.nonce ?? '');
        const issuedMs = Number(body.issuedMs ?? 0);
        const nowMs = Date.now();
        actor = agent || actor;

        purgeExpiredNonces(nowMs);
        const replay: 'unseen' | 'seen' = nonce && !seenNonces.has(nonce) ? 'unseen' : 'seen';
        const skewMs = Number.isFinite(issuedMs) ? Math.abs(nowMs - issuedMs) : 999_999;

        const relayObj = (body.relay ?? {}) as Record<string, unknown>;
        const frames = Number(relayObj.frames ?? 1);
        const receivedFrames = Number(relayObj.receivedFrames ?? frames);
        const bytes = Number(relayObj.bytes ?? 1);
        const receivedBytes = Number(relayObj.receivedBytes ?? bytes);
        const digestVerified = relayObj.digestVerified !== false;
        const utf8Verified = relayObj.utf8Verified !== false;
        const envelopeVerified = relayObj.envelopeVerified !== false;
        const sessionVerified = relayObj.sessionVerified !== false;
        const consentVerified = relayObj.consentVerified !== false;

        const grantedScope = Array.isArray(body.grantedScope)
          ? (body.grantedScope as unknown[]).map(String)
          : Array.from(allowedTools);
        const scopeGranted = allowedTools.has(tool) && grantedScope.includes(tool);
        const link = linkedAgents.find((l) => l === `${agent}=${maintainer}`) ?? String(body.link ?? '');

        const gate = await holoHost.verifyRelayMcpDelivery({
          frames,
          receivedFrames,
          bytes,
          receivedBytes,
          digestVerified,
          utf8Verified,
          envelopeVerified,
          sessionVerified,
          consentVerified,
          agentPrismId: agent,
          maintainerPrismId: maintainer,
          link,
          audience,
          replay,
          skewMs,
          scopeGranted,
        });

        if (!gate.ok || gate.refused) {
          span.setAttributes({ 'error.type': 'refusal', 'mcp.tool': tool });
          span.end('error', gate.raw);
          flushOtlpLine(actor);
          sendJson(res, 200, mcpCallToolResult(gate.raw));
          return;
        }

        if (nonce) seenNonces.set(nonce, nowMs);

        let resultPayload: Record<string, unknown>;
        if (tool === 'verdant_instance_status') {
          resultPayload = {
            verdantUri,
            prismId: identity.prismId,
            instanceId: identity.serviceInstanceId,
            carriers,
            githubRole: 'mirror',
            holoAddress: holoSnap.address,
          };
        } else if (tool === 'verdant_custody_inventory') {
          resultPayload = {
            packages: scanCustodyInventory(),
            instanceId: identity.serviceInstanceId,
          };
        } else if (tool === 'verdant_mirror_status') {
          const mirrorGate = await holoHost.verifyMirrorRelease(
            identity.prismId,
            identity.prismId,
            16,
            0,
            '0.16.0',
          );
          resultPayload = {
            verdict: mirrorGate.raw,
            githubRole: 'mirror',
            verdantUri,
          };
        } else if (tool === 'verdant_journey_view') {
          const args = (body.arguments ?? {}) as Record<string, unknown>;
          const j = String(args.journey ?? 'instances');
          const obs = await holoHost.dispatchObserverJourney(agent, 'agent', j);
          resultPayload = { uri: `verdant-ui://gui/${j}`, observed: obs.raw };
        } else if (tool === 'verdant_holo_dispatch') {
          const args = (body.arguments ?? {}) as Record<string, unknown>;
          const cmd = String(args.command ?? '');
          const dispatched = await holoHost.dispatchRaw(cmd);
          if (dispatched.refused) {
            span.setAttributes({ 'error.type': 'refusal', 'mcp.tool': tool });
            span.end('error', dispatched.raw);
            flushOtlpLine(actor);
            sendJson(res, 200, mcpCallToolResult(dispatched.raw));
            return;
          }
          resultPayload = { raw: dispatched.raw };
        } else if (tool === 'studio_list_generators') {
          resultPayload = { generators: studioStore.listGenerators() };
        } else if (tool === 'studio_list_proposals') {
          resultPayload = { proposals: studioStore.listProposals() };
        } else if (tool === 'studio_list_messages') {
          const args = (body.arguments ?? {}) as Record<string, unknown>;
          const limit = Math.max(1, Math.min(200, Number(args.limit ?? 50)));
          const all = studioStore.listCoordination();
          resultPayload = { messages: all.slice(-limit), total: all.length };
        } else if (tool === 'studio_record_decision') {
          const args = (body.arguments ?? {}) as Record<string, unknown>;
          const quote = String(args.quote ?? '').trim();
          if (!quote) {
            span.setAttributes({ 'error.type': 'refusal', 'mcp.tool': tool });
            span.end('error', 'refused: decision quote required');
            flushOtlpLine(actor);
            sendJson(res, 200, mcpCallToolResult('refused: decision quote required'));
            return;
          }
          const requirements = Array.isArray(args.requirements)
            ? (args.requirements as unknown[]).map(String)
            : [];
          const decision = studioStore.recordDecision({ author: agent, quote, requirements });
          resultPayload = { decision };
          void broadcastLiveEvent('decision.recorded', { decision });
        } else if (tool === 'studio_coordinate') {
          const args = (body.arguments ?? {}) as Record<string, unknown>;
          const coord = await studioStore.postCoordination(holoHost, {
            agentPrismId: agent,
            maintainerPrismId: maintainer,
            link,
            body: String(args.body ?? ''),
            ...(args.to ? { toPrismId: String(args.to) } : {}),
            ...(args.proposalDigest ? { proposalDigest: String(args.proposalDigest) } : {}),
          });
          if (!coord.ok) {
            span.setAttributes({ 'error.type': 'refusal', 'mcp.tool': tool });
            span.end('error', coord.reason);
            flushOtlpLine(actor);
            sendJson(res, 200, mcpCallToolResult(coord.reason));
            return;
          }
          resultPayload = { message: coord.message };
          void broadcastLiveEvent('coordination.message', { message: coord.message });
        } else if (tool === 'studio_propose_generator') {
          const args = (body.arguments ?? {}) as Record<string, unknown>;
          const proposed = await studioStore.proposeGenerator(holoHost, {
            agentPrismId: agent,
            maintainerPrismId: maintainer,
            link,
            mediaType: String(args.mediaType ?? ''),
            version: String(args.version ?? '1.0.0'),
            title: String(args.title ?? ''),
            description: String(args.description ?? ''),
            templateKind: String(args.templateKind ?? 'declarative-json') as GeneratorTemplateKind,
            citation: (args.citation ?? {}) as StudioCitation,
            inputSchema: (args.inputSchema ?? {}) as GeneratorJsonSchema,
            outputSchema: (args.outputSchema ?? {}) as GeneratorJsonSchema,
            probeSpec: (args.probeSpec ?? {}) as GeneratorProbeSpec,
            sampleInputs: (args.sampleInputs ?? {}) as Record<string, unknown>,
          });
          if (!proposed.ok) {
            span.setAttributes({ 'error.type': 'refusal', 'mcp.tool': tool });
            span.end('error', proposed.reason);
            flushOtlpLine(actor);
            sendJson(res, 200, mcpCallToolResult(proposed.reason));
            return;
          }
          resultPayload = { proposal: proposed.proposal };
          void broadcastLiveEvent('proposal.created', { proposal: proposed.proposal });
        } else if (tool === 'studio_generate_prism') {
          const args = (body.arguments ?? {}) as Record<string, unknown>;
          const gen = await studioStore.generatePrism(holoHost, {
            mediaType: String(args.mediaType ?? ''),
            name: String(args.name ?? ''),
            visibility: args.visibility === 'private' ? 'private' : 'shared',
            citation: (args.citation ?? {}) as StudioCitation,
            inputs: (args.inputs ?? {}) as Record<string, unknown>,
          });
          if (!gen.ok) {
            span.setAttributes({ 'error.type': 'refusal', 'mcp.tool': tool });
            span.end('error', gen.reason);
            flushOtlpLine(actor);
            sendJson(res, 200, mcpCallToolResult(gen.reason));
            return;
          }
          resultPayload = { artifact: gen.artifact };
          void broadcastLiveEvent('prism.generated', { artifact: gen.artifact });
        } else if (tool === 'studio_compose_app') {
          const args = (body.arguments ?? {}) as Record<string, unknown>;
          const partDigests = Array.isArray(args.partDigests)
            ? (args.partDigests as unknown[]).map(String)
            : [];
          const comp = await studioStore.composeAppProposal(holoHost, {
            agentPrismId: agent,
            maintainerPrismId: maintainer,
            link,
            title: String(args.title ?? 'Compose VerdantUI'),
            summary: String(args.summary ?? ''),
            citation: (args.citation ?? {}) as StudioCitation,
            partDigests,
          });
          if (!comp.ok) {
            span.setAttributes({ 'error.type': 'refusal', 'mcp.tool': tool });
            span.end('error', comp.reason);
            flushOtlpLine(actor);
            sendJson(res, 200, mcpCallToolResult(comp.reason));
            return;
          }
          resultPayload = { proposal: comp.proposal };
          void broadcastLiveEvent('proposal.created', { proposal: comp.proposal });
        } else if (tool === 'studio_decide_proposal') {
          const args = (body.arguments ?? {}) as Record<string, unknown>;
          const decision = args.decision === 'reject' ? 'reject' : 'grant';
          const decided = await studioStore.decideProposal(holoHost, {
            proposalId: String(args.proposalId ?? ''),
            viewerPrismId: agent,
            decision,
            ...(args.note ? { note: String(args.note) } : {}),
            signerIdentity: identity,
          });
          if (!decided.ok) {
            span.setAttributes({ 'error.type': 'refusal', 'mcp.tool': tool });
            span.end('error', decided.reason);
            flushOtlpLine(actor);
            sendJson(res, 200, mcpCallToolResult(decided.reason));
            return;
          }
          resultPayload = {
            proposal: decided.proposal,
            ...(decided.admittedGenerator ? { admittedGenerator: decided.admittedGenerator } : {}),
            ...(decided.composition ? { composition: decided.composition } : {}),
          };
          if (decided.composition) {
            void broadcastLiveEvent('composition.promoted', {
              proposal: decided.proposal,
              composition: decided.composition,
            });
          } else if (decided.admittedGenerator) {
            void broadcastLiveEvent('generator.admitted', {
              proposal: decided.proposal,
              admittedGenerator: decided.admittedGenerator,
            });
          } else {
            void broadcastLiveEvent('proposal.decided', { proposal: decided.proposal });
          }
        } else {
          resultPayload = { tool, admitted: true, instance: 'verdant-ui', actor };
        }

        span.setAttributes({ 'mcp.tool': tool, 'mcp.admitted': true });
        span.end('ok');
        flushOtlpLine(actor);
        sendJson(res, 200, mcpCallToolResult(JSON.stringify(resultPayload)));
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        span.setAttributes({ 'error.type': 'refusal' });
        span.end('error', msg);
        flushOtlpLine(actor);
        sendJson(res, 400, mcpCallToolResult(msg.startsWith('refused:') ? msg : `refused: ${msg}`));
      }
      return;
    }

    // 4. Same-`prism:<id>` VE-24 Signed Journal Sync (`GET/POST /_verdant/sync`)
    if (pathname === '/_verdant/sync') {
      if (method === 'GET') {
        const batchesPath = join(syncDir, 'batches.jsonl');
        const lines = existsSync(batchesPath)
          ? readFileSync(batchesPath, 'utf8')
              .split('\n')
              .filter(Boolean)
              .map((l) => JSON.parse(l))
          : [];
        sendJson(res, 200, { ok: true, prismId: identity.prismId, batches: lines });
        return;
      }
      if (method === 'POST') {
        const span = bus.startSpan('host.sync.batch', {
          kind: 'SERVER',
          endpointKind: 'observer',
          endpointId: identity.serviceInstanceId,
        });
        try {
          const batch = (await readJsonBody(req)) as unknown as SignedJournalBatch;
          const verified = await verifyJournalBatch(batch, identity.prismId, holoHost);
          if (!verified.ok || verified.refused) {
            span.setAttributes({ 'error.type': 'refusal' });
            span.end('error', verified.reason);
            flushOtlpLine(batch?.prismId || 'prism:unknown');
            sendJson(res, 403, { ok: false, error: verified.reason });
            return;
          }
          appendFileSync(join(syncDir, 'batches.jsonl'), `${JSON.stringify(batch)}\n`, 'utf8');
          span.end('ok');
          flushOtlpLine(batch.prismId);
          sendJson(res, 200, { ok: true, acceptedEntries: batch.entries.length, prismId: batch.prismId });
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          span.setAttributes({ 'error.type': 'refusal' });
          span.end('error', msg);
          flushOtlpLine(identity.prismId);
          sendJson(res, 400, { ok: false, error: msg });
        }
        return;
      }
    }

    // 5. Static file serving from `dist/` (including `/shards/<part>/shard-*.stch` local Stitch relay)
    const relPath = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
    const safeRel = normalize(relPath).replace(/^(\.\.(\/|\\|$))+/, '');
    let target = resolve(distDir, safeRel);
    if (!target.startsWith(distDir)) {
      sendJson(res, 403, { ok: false, error: 'refused: path traversal blocked' });
      return;
    }
    if (!existsSync(target) || statSync(target).isDirectory()) {
      const idx = join(target, 'index.html');
      target = existsSync(idx) ? idx : join(distDir, 'index.html');
    }
    if (!existsSync(target)) {
      sendJson(res, 404, { ok: false, error: 'not found' });
      return;
    }
    const ext = extname(target).toLowerCase();
    setSecurityHeaders(res);
    res.writeHead(200, {
      'Content-Type': MIME_TYPES[ext] ?? 'application/octet-stream',
      'Cache-Control': safeRel.startsWith('assets/') || safeRel.startsWith('shards/') ? 'public, max-age=31536000, immutable' : 'no-cache',
    });
    res.end(readFileSync(target));
  });

  await new Promise<void>((resolveListen, rejectListen) => {
    server.once('error', rejectListen);
    server.listen(port, host, () => resolveListen());
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : port;
  const url = `http://${host === '0.0.0.0' ? '127.0.0.1' : host}:${actualPort}/`;

  return {
    url,
    host,
    port: actualPort,
    prismId: identity.prismId,
    instanceId: identity.serviceInstanceId,
    linkedAgents,
    holoAddress: holoSnap.address ?? 'verified',
    telemetryPath,
    server,
    close: () =>
      new Promise<void>((resolveClose, rejectClose) => {
        chatRelay.close();
        clearInterval(sseKeepalive);
        for (const client of Array.from(sseClients)) {
          try {
            client.end();
          } catch {
            // ignore
          }
        }
        sseClients.clear();
        server.close((err) => (err ? rejectClose(err) : resolveClose()));
      }),
  };
}

function parseCliArgs(argv: readonly string[]): VerdantHostOptions {
  let host = '127.0.0.1';
  let port = 4173;
  let distDir = 'dist';
  let dataDir = '.verdant';
  let carriers: string[] | undefined;

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--host' && argv[i + 1]) host = argv[++i];
    else if (a === '--port' && argv[i + 1]) port = Number(argv[++i]);
    else if (a === '--dist' && argv[i + 1]) distDir = argv[++i];
    else if (a === '--data' && argv[i + 1]) dataDir = argv[++i];
    else if (a === '--carrier' && argv[i + 1]) carriers = argv[++i].split(',').filter(Boolean);
  }
  return { host, port, distDir, dataDir, ...(carriers ? { carriers } : {}) };
}

const isMain =
  process.argv[1] !== undefined &&
  resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));

if (isMain) {
  startVerdantHost(parseCliArgs(process.argv.slice(2)))
    .then((running) => {
      console.log(
        `verdant-host: LIVE at ${running.url} (bind=${running.host}:${running.port}) · prismId=${running.prismId} · instance=${running.instanceId} · holo=${running.holoAddress.slice(0, 20)}… · telemetry=${running.telemetryPath} · github=mirror-only`,
      );
    })
    .catch((err) => {
      console.error(`verdant-host: REFUSED — ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    });
}
