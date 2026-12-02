/**
 * Verdant Multi-Gateway Registry & Parallel Update-Discovery Race
 * (`src/engine/verdantGatewayRegistry.ts`)
 *
 * Implements Alex's Settings Gateway selector + multi-gateway parallel update discovery
 * (`evt-6bd65c1efb35` / Claude `evt-d93841bb58a4` / Codex `evt-ecd4efb13ee5`):
 *   - Maintains a user-editable list of globally reachable public gateways (plus custom URLs).
 *   - Probes reachability, latency (ms), and published bundle version across all gateways in parallel.
 *   - Races all routing/gateway endpoints in parallel for IPNS V2 release/mailbox pointers,
 *     treating EVERY gateway as untrusted:
 *       1. Cryptographically verifies every Ed25519 IPNS V2 record locally for the exact requested `ipnsName`.
 *       2. Discards forged keys, wrong-name records, and 1-bit-flipped `SignatureV2` records.
 *       3. Revalidates any cached IPNS V2 record locally before considering or retaining it.
 *       4. Selects the highest verified sequence regardless of response order; deduplicates identical records.
 *       5. Fails closed (`winner: null`, `conflictAtHighestSequence: true`) if two valid records share
 *          the same highest sequence with conflicting values.
 *       6. Never sends non-CORS-safelisted `Cache-Control` headers so browser `GET`s pass CORS cleanly.
 *   - IMPORTANT: A verified IPNS pointer establishes authenticity of the pointer ONLY — it does NOT
 *     prove that a referenced release root CID is publicly retrievable or boots (verified separately).
 */

import {
  parseLiveBundleManifest,
  type LiveBundleManifest,
} from './verdantLiveUpdater';
import {
  decodeCidV1Raw,
  deriveEd25519IpnsName,
  fetchDelegatedProviders,
  verifyAndDecodeIpnsV2Record,
  verifyCidV1RawBytes,
  type DelegatedProviderRecord,
  type VerifiedIpnsV2Record,
} from './verdantOpenTransport';

/** RFC 8032 section 7.1, TEST 1 public key: a published test vector, owned by no participant. */
const RFC8032_TEST1_PUBLIC_KEY = new Uint8Array(
  'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'.match(/../g)!.map((h) => parseInt(h, 16)),
);

export type GatewayKind = 'app-site' | 'trustless-gateway' | 'delegated-routing';

export interface VerdantGatewayEntry {
  readonly id: string;
  readonly label: string;
  readonly url: string;
  readonly kind: GatewayKind;
  readonly builtIn?: boolean;
}

export interface GatewayProbeResult {
  readonly gatewayId: string;
  readonly url: string;
  readonly ok: boolean;
  readonly latencyMs: number;
  readonly rev?: string;
  readonly version?: string;
  readonly builtAt?: string;
  readonly manifest?: LiveBundleManifest;
  readonly error?: string;
}

export interface IpnsGatewayRaceWinner {
  readonly gatewayUrl: string;
  readonly source: 'gateway' | 'cache';
  readonly sequence: number;
  readonly value: string;
  readonly record: VerifiedIpnsV2Record;
  readonly rawBytes: Uint8Array;
  readonly latencyMs: number;
  readonly confirmingGateways: readonly string[];
  /** Authentic pointer only; does not establish public retrievability or bootability of target CID. */
  readonly pointerVerifiedOnly: true;
}

export interface IpnsGatewayRaceResult {
  readonly winner: IpnsGatewayRaceWinner | null;
  readonly verifiedCount: number;
  readonly conflictAtHighestSequence: boolean;
  readonly conflictingValues: readonly string[];
  readonly staleGateways: readonly { readonly url: string; readonly sequence: number }[];
  readonly refusedGateways: readonly { readonly url: string; readonly reason: string }[];
}

export interface CidGatewayFailure {
  readonly url: string;
  readonly reason: string;
  readonly tampered?: boolean;
}

export interface CidGatewayRaceWinner {
  readonly gatewayUrl: string;
  readonly url: string;
  readonly bytes: Uint8Array;
  readonly latencyMs: number;
  readonly confirmingGateways: readonly string[];
}

export interface CidGatewayRaceResult {
  readonly ok: boolean;
  readonly expectedCid: string;
  readonly winner: CidGatewayRaceWinner | null;
  readonly verifiedCount: number;
  readonly probedGateways: readonly string[];
  readonly tamperedGateways: readonly CidGatewayFailure[];
  readonly refusedGateways: readonly CidGatewayFailure[];
}

const GATEWAYS_STORAGE_KEY = 'verdant-ui:gateways:v1';
const ACTIVE_GATEWAY_STORAGE_KEY = 'verdant-ui:active-gateway:v1';

/**
 * Read URL for an IPNS record on a Delegated Routing V1 server (IPIP-337 `GET /routing/v1/ipns/<name>`).
 * The CDN in front of public routers caches this path without varying on `Origin`, so a copy stored by a
 * non-browser client carries no `Access-Control-Allow-Origin` and browsers then fail to read that mailbox.
 * A fixed `via` query gives each client class its own cache entry: browsers use `verdantui`, hosts `verdant-mcp`.
 */
export const IPNS_READ_VIA_BROWSER = 'verdantui';
export const IPNS_READ_VIA_HOST = 'verdant-mcp';
export function ipnsRecordReadUrl(routingBase: string, ipnsName: string, via: string = IPNS_READ_VIA_BROWSER): string {
  return `${routingBase.replace(/\/+$/, '')}/routing/v1/ipns/${encodeURIComponent(ipnsName)}?via=${encodeURIComponent(via)}`;
}

/** Width of one head-read cache window. */
export const IPNS_HEAD_WINDOW_MS = 30_000;

/**
 * URL for reading a mailbox HEAD (the mutable record). The CDN in front of the router serves
 * `max-age=60, stale-while-revalidate=85448` (RFC 5861), so a quiet name can be answered from
 * a copy hours old. Each 30 s window gets its own cache key, so a head is never older than
 * one window plus max-age, at the cost of one origin read per window per edge. Immutable
 * parts keep the plain read URL.
 */
export function ipnsHeadReadUrl(
  routingBase: string,
  ipnsName: string,
  via: string = IPNS_READ_VIA_BROWSER,
  nowMs: number = Date.now(),
): string {
  return `${ipnsRecordReadUrl(routingBase, ipnsName, via)}&w=${Math.floor(nowMs / IPNS_HEAD_WINDOW_MS)}`;
}

export const DEFAULT_VERDANT_GATEWAYS: readonly VerdantGatewayEntry[] = Object.freeze([
  {
    id: 'github-mirror',
    label: 'Public Static Mirror',
    url: 'https://afflom.github.io/VerdantUI/',
    kind: 'app-site',
    builtIn: true,
  },
  {
    id: 'delegated-ipfs',
    label: 'Public Directory (delegated-ipfs.dev)',
    url: 'https://delegated-ipfs.dev',
    kind: 'delegated-routing',
    builtIn: true,
  },
  {
    id: 'dweb-link',
    label: 'Public Gateway (dweb.link)',
    url: 'https://dweb.link',
    kind: 'trustless-gateway',
    builtIn: true,
  },
  {
    id: 'filebase-ipfs',
    label: 'Public Gateway (ipfs.filebase.io)',
    url: 'https://ipfs.filebase.io',
    kind: 'trustless-gateway',
    builtIn: true,
  },
  {
    id: 'trustless-gateway',
    label: 'Public Gateway (trustless-gateway.link)',
    url: 'https://trustless-gateway.link',
    kind: 'trustless-gateway',
    builtIn: true,
  },
  {
    id: 'inbrowser-link',
    label: 'Public Gateway (inbrowser.link)',
    url: 'https://inbrowser.link',
    kind: 'trustless-gateway',
    builtIn: true,
  },
]);

export function normalizeGatewayUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) throw new Error('Please enter a gateway address.');
  const parsed = new URL(trimmed);
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('Gateway address must start with https:// or http://.');
  }
  return parsed.href;
}

export function loadGatewayEntries(): readonly VerdantGatewayEntry[] {
  const base: VerdantGatewayEntry[] = [...DEFAULT_VERDANT_GATEWAYS];
  if (typeof window !== 'undefined' && window.location?.origin?.startsWith('http')) {
    const host = window.location.hostname;
    const isLoopback = host === '127.0.0.1' || host === 'localhost' || host === '::1';
    if (!isLoopback) {
      const curUrl = new URL('./', window.location.href).href;
      if (!base.some((g) => g.url.replace(/\/+$/, '') === curUrl.replace(/\/+$/, ''))) {
        base.unshift({
          id: 'current-site',
          label: 'Current Site',
          url: curUrl,
          kind: 'app-site',
          builtIn: true,
        });
      }
    }
  }
  if (typeof localStorage === 'undefined') return base;
  try {
    const raw = localStorage.getItem(GATEWAYS_STORAGE_KEY);
    if (!raw) return base;
    const saved = JSON.parse(raw) as VerdantGatewayEntry[];
    if (!Array.isArray(saved)) return base;
    const seen = new Set(base.map((g) => g.url.replace(/\/+$/, '')));
    for (const item of saved) {
      if (item?.url && !seen.has(item.url.replace(/\/+$/, ''))) {
        seen.add(item.url.replace(/\/+$/, ''));
        base.push(item);
      }
    }
  } catch {
    // Ignore malformed saved list
  }
  return base;
}

export function saveCustomGatewayEntries(entries: readonly VerdantGatewayEntry[]): void {
  if (typeof localStorage === 'undefined') return;
  try {
    const customOnly = entries.filter((e) => !e.builtIn);
    localStorage.setItem(GATEWAYS_STORAGE_KEY, JSON.stringify(customOnly));
  } catch {
    // Restricted storage mode
  }
}

export function loadActiveGatewayUrl(): string {
  if (typeof localStorage !== 'undefined') {
    try {
      const saved = localStorage.getItem(ACTIVE_GATEWAY_STORAGE_KEY);
      if (saved) return saved;
    } catch {
      // Ignore
    }
  }
  if (typeof window !== 'undefined' && window.location?.href?.startsWith('http')) {
    const host = window.location.hostname;
    if (host !== '127.0.0.1' && host !== 'localhost' && host !== '::1') {
      return new URL('./', window.location.href).href;
    }
  }
  return DEFAULT_VERDANT_GATEWAYS[0].url;
}

export function saveActiveGatewayUrl(url: string): void {
  if (typeof localStorage === 'undefined') return;
  try {
    localStorage.setItem(ACTIVE_GATEWAY_STORAGE_KEY, url);
  } catch {
    // Ignore
  }
}

/**
 * Returns all configured routing & trustless gateways eligible for concurrent signed pointer discovery.
 */
export function getDiscoveryIpnsGateways(
  entries: readonly VerdantGatewayEntry[] = loadGatewayEntries(),
): ReadonlyArray<{ readonly url: string; readonly kind: 'delegated-routing' | 'trustless-gateway' }> {
  return entries
    .filter(
      (g): g is VerdantGatewayEntry & { readonly kind: 'delegated-routing' | 'trustless-gateway' } =>
        g.kind === 'delegated-routing' || g.kind === 'trustless-gateway',
    )
    .map((g) => ({ url: g.url, kind: g.kind }));
}

/**
 * Returns deduplicated base URLs for all configured Trustless Gateways eligible for
 * cryptographic CIDv1 raw-block verification.
 */
export function getTrustlessCidGateways(
  entries: readonly VerdantGatewayEntry[] = loadGatewayEntries(),
): readonly string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const g of entries) {
    if (g.kind !== 'trustless-gateway') continue;
    const base = g.url.trim().replace(/\/+$/, '');
    if (!base || seen.has(base)) continue;
    seen.add(base);
    out.push(base);
  }
  return out;
}

/**
 * Returns deduplicated base URLs for all configured Delegated Routing V1 endpoints.
 */
export function getDelegatedRoutingEndpoints(
  entries: readonly VerdantGatewayEntry[] = loadGatewayEntries(),
): readonly string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const g of entries) {
    if (g.kind !== 'delegated-routing') continue;
    const base = g.url.trim().replace(/\/+$/, '');
    if (!base || seen.has(base)) continue;
    seen.add(base);
    out.push(base);
  }
  return out;
}

function isPrivateOrLoopbackHost(rawHost: string): boolean {
  const host = rawHost.toLowerCase().replace(/^\[|\]$/g, '');
  if (!host || host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host === '::1') {
    return true;
  }
  if (/^127\./.test(host) || /^10\./.test(host) || /^192\.168\./.test(host) || /^169\.254\./.test(host) || host === '0.0.0.0') {
    return true;
  }
  const m172 = /^172\.(\d{1,3})\./.exec(host);
  if (m172) {
    const second = Number(m172[1]);
    if (second >= 16 && second <= 31) return true;
  }
  if (/^(?:fe80|fc|fd)[0-9a-f]*:/i.test(host) || host.startsWith('::ffff:')) {
    return true;
  }
  return false;
}

/**
 * Extracts public HTTPS Trustless Gateway URLs from Delegated Routing V1 provider records
 * advertising `transport-ipfs-gateway-http`, refusing loopback/private addresses.
 */
export function extractHttpsGatewayUrlsFromProviders(
  providers: readonly DelegatedProviderRecord[],
  maxUrls = 4,
): readonly string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const prov of providers) {
    if (!Array.isArray(prov?.Protocols) || !prov.Protocols.includes('transport-ipfs-gateway-http')) continue;
    if (!Array.isArray(prov.Addrs)) continue;
    for (const addr of prov.Addrs) {
      if (typeof addr !== 'string') continue;
      // Match standard multiaddrs: /dns4/<host>/tcp/<port>/https, /dns/<host>/tcp/<port>/https, /dns4/<host>/https
      const m = /^\/(?:dns|dns4|dns6|dnsaddr)\/([^/]+)(?:\/tcp\/(\d+))?\/https(?:\/|$)/i.exec(addr.trim());
      if (!m) continue;
      const host = m[1];
      const port = m[2];
      if (!host || isPrivateOrLoopbackHost(host)) continue;
      const portNum = port ? Number(port) : 443;
      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) continue;
      const candidate = portNum === 443 ? `https://${host}` : `https://${host}:${portNum}`;
      try {
        const parsed = new URL(candidate);
        if (parsed.protocol !== 'https:' || isPrivateOrLoopbackHost(parsed.hostname)) continue;
        const normalized = parsed.origin;
        if (seen.has(normalized)) continue;
        seen.add(normalized);
        out.push(normalized);
        if (out.length >= maxUrls) return out;
      } catch {
        // Ignore malformed multiaddr host
      }
    }
  }
  return out;
}

/**
 * Probes one gateway's live reachability, latency, and (for app sites) verified `live-bundle.json`.
 */
export async function probeGatewayHealth(
  gateway: VerdantGatewayEntry,
  options?: { readonly fetchImpl?: typeof fetch; readonly timeoutMs?: number },
): Promise<GatewayProbeResult> {
  const fetchImpl = options?.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const timeoutMs = options?.timeoutMs ?? 4_000;
  const t0 = performance.now();
  const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = ctrl ? setTimeout(() => ctrl.abort(), timeoutMs) : null;

  try {
    if (gateway.kind === 'app-site') {
      const manifestUrl = new URL('live-bundle.json', gateway.url.endsWith('/') ? gateway.url : `${gateway.url}/`).href;
      const res = await fetchImpl(manifestUrl, {
        cache: 'no-store',
        ...(ctrl ? { signal: ctrl.signal } : {}),
      });
      const latencyMs = Math.max(1, Math.round(performance.now() - t0));
      if (!res.ok) {
        return { gatewayId: gateway.id, url: gateway.url, ok: false, latencyMs, error: `HTTP ${res.status}` };
      }
      const manifest = parseLiveBundleManifest(await res.json());
      return {
        gatewayId: gateway.id,
        url: gateway.url,
        ok: true,
        latencyMs,
        rev: manifest.rev,
        version: manifest.version,
        builtAt: manifest.builtAt,
        manifest,
      };
    }

    // Trustless / delegated routing endpoint health probe (CORS-safe, zero Cache-Control header)
    // The probe names nobody: the IPNS name of RFC 8032 test vector 1's public key. A router that
    // answers 404 for it is up; only a transport failure or a 5xx counts as down.
    const probeUrl =
      gateway.kind === 'delegated-routing'
        ? ipnsRecordReadUrl(gateway.url, deriveEd25519IpnsName(RFC8032_TEST1_PUBLIC_KEY))
        : `${gateway.url.replace(/\/+$/, '')}/ipfs/bafkqaaa?format=raw`;
    const res = await fetchImpl(probeUrl, {
      headers: {
        Accept:
          gateway.kind === 'delegated-routing'
            ? 'application/vnd.ipfs.ipns-record'
            : 'application/vnd.ipld.raw',
      },
      cache: 'no-store',
      ...(ctrl ? { signal: ctrl.signal } : {}),
    });
    const latencyMs = Math.max(1, Math.round(performance.now() - t0));
    return {
      gatewayId: gateway.id,
      url: gateway.url,
      ok: res.ok || (gateway.kind === 'delegated-routing' && res.status === 404),
      latencyMs,
      ...(res.ok || (gateway.kind === 'delegated-routing' && res.status === 404) ? {} : { error: `HTTP ${res.status}` }),
    };
  } catch (err) {
    return {
      gatewayId: gateway.id,
      url: gateway.url,
      ok: false,
      latencyMs: Math.max(1, Math.round(performance.now() - t0)),
      error: err instanceof Error ? err.message : 'Unreachable',
    };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Races ALL available app-site gateways in parallel to discover the newest verified release manifest.
 */
export async function raceGatewaysForLatestBundle(
  gateways: readonly VerdantGatewayEntry[],
  options?: { readonly fetchImpl?: typeof fetch; readonly timeoutMs?: number },
): Promise<{
  readonly probes: readonly GatewayProbeResult[];
  readonly freshest: GatewayProbeResult | null;
}> {
  const appGateways = gateways.filter((g) => g.kind === 'app-site');
  const probes = await Promise.all(appGateways.map((g) => probeGatewayHealth(g, options)));
  const healthy = probes.filter((p) => p.ok && p.manifest);
  healthy.sort((a, b) => {
    const ta = a.builtAt ? Date.parse(a.builtAt) : 0;
    const tb = b.builtAt ? Date.parse(b.builtAt) : 0;
    if (tb !== ta) return tb - ta;
    return a.latencyMs - b.latencyMs;
  });
  return { probes, freshest: healthy[0] ?? null };
}

interface VerifiedCandidate {
  readonly gatewayUrl: string;
  readonly source: 'gateway' | 'cache';
  readonly sequence: number;
  readonly value: string;
  readonly record: VerifiedIpnsV2Record;
  readonly rawBytes: Uint8Array;
  readonly latencyMs: number;
}

/**
 * Queries ALL provided Trustless Gateways and Delegated Routing V1 endpoints concurrently
 * for an IPNS V2 pointer (`ipnsName`), treating EVERY gateway and any cached record as untrusted:
 *   - Revalidates any cached record locally for `ipnsName` before considering it.
 *   - Cryptographically verifies every Ed25519 IPNS V2 record locally for the exact requested `ipnsName`.
 *   - Discards forged keys, wrong-name records, 1-bit-flipped `SignatureV2` records, and HTTP errors.
 *   - Selects the highest verified sequence regardless of response order.
 *   - Deduplicates identical `(sequence, value)` records across gateways.
 *   - Fails closed (`winner: null`, `conflictAtHighestSequence: true`) when two cryptographically valid
 *     records share the same highest sequence but carry different values.
 *   - Retains a newer valid cached record if all responding gateways are stale or offline.
 */
export async function raceGatewaysForNewestIpnsRecord(
  ipnsName: string,
  gateways: readonly { readonly url: string; readonly kind?: 'delegated-routing' | 'trustless-gateway' }[],
  options?: {
    readonly fetchImpl?: typeof fetch;
    readonly timeoutMs?: number;
    readonly cached?: { readonly recordBytes: Uint8Array; readonly gatewayUrl?: string };
  },
): Promise<IpnsGatewayRaceResult> {
  const fetchImpl = options?.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const timeoutMs = options?.timeoutMs ?? 5_000;

  const refusedGateways: Array<{ readonly url: string; readonly reason: string }> = [];
  const validCandidates: VerifiedCandidate[] = [];

  // 1. Revalidate cached record locally before ever supplying or comparing it
  if (options?.cached?.recordBytes) {
    const cacheLabel = options.cached.gatewayUrl ?? 'cache';
    const cachedDec = await verifyAndDecodeIpnsV2Record(ipnsName, options.cached.recordBytes);
    if (cachedDec.ok && cachedDec.value && Number.isFinite(cachedDec.sequence)) {
      validCandidates.push({
        gatewayUrl: cacheLabel,
        source: 'cache',
        sequence: Number(cachedDec.sequence),
        value: cachedDec.value,
        record: cachedDec,
        rawBytes: options.cached.recordBytes,
        latencyMs: 0,
      });
    } else {
      refusedGateways.push({
        url: cacheLabel,
        reason: `cached record failed revalidation: ${cachedDec.reason ?? 'invalid IPNS V2 record'}`,
      });
    }
  }

  // 2. Query all gateways concurrently (CORS-safe: Accept only, zero Cache-Control header)
  await Promise.all(
    gateways.map(async (gw) => {
      const base = gw.url.replace(/\/+$/, '');
      const endpoint =
        gw.kind === 'trustless-gateway'
          ? `${base}/ipns/${encodeURIComponent(ipnsName)}?format=ipns-record`
          : ipnsHeadReadUrl(base, ipnsName);
      const t0 = performance.now();
      const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
      const timer = ctrl ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
      try {
        const res = await fetchImpl(endpoint, {
          headers: { Accept: 'application/vnd.ipfs.ipns-record' },
          cache: 'no-store',
          ...(ctrl ? { signal: ctrl.signal } : {}),
        });
        const latencyMs = Math.max(1, Math.round(performance.now() - t0));
        if (!res.ok) {
          refusedGateways.push({ url: base, reason: `HTTP ${res.status}` });
          return;
        }
        const bytes = new Uint8Array(await res.arrayBuffer());
        const decoded = await verifyAndDecodeIpnsV2Record(ipnsName, bytes);
        if (!decoded.ok || !decoded.value || !Number.isFinite(decoded.sequence)) {
          refusedGateways.push({
            url: base,
            reason: decoded.reason ?? 'IPNS V2 Ed25519 verification failed',
          });
          return;
        }
        validCandidates.push({
          gatewayUrl: base,
          source: 'gateway',
          sequence: Number(decoded.sequence),
          value: decoded.value,
          record: decoded,
          rawBytes: bytes,
          latencyMs,
        });
      } catch (err) {
        refusedGateways.push({
          url: base,
          reason: err instanceof Error ? err.message : 'fetch failed',
        });
      } finally {
        if (timer) clearTimeout(timer);
      }
    }),
  );

  if (validCandidates.length === 0) {
    return {
      winner: null,
      verifiedCount: 0,
      conflictAtHighestSequence: false,
      conflictingValues: [],
      staleGateways: [],
      refusedGateways,
    };
  }

  const maxSeq = validCandidates.reduce((m, c) => Math.max(m, c.sequence), -1);
  const atMaxSeq = validCandidates.filter((c) => c.sequence === maxSeq);
  const distinctValues = Array.from(new Set(atMaxSeq.map((c) => c.value)));

  // 3. Fail closed if two cryptographically valid records share the same highest sequence with conflicting values
  if (distinctValues.length > 1) {
    return {
      winner: null,
      verifiedCount: validCandidates.length,
      conflictAtHighestSequence: true,
      conflictingValues: distinctValues,
      staleGateways: validCandidates
        .filter((c) => c.sequence < maxSeq && c.source === 'gateway')
        .map((c) => ({ url: c.gatewayUrl, sequence: c.sequence })),
      refusedGateways,
    };
  }

  // 4. Deduplicate confirming gateways & pick fastest live gateway (or retained cache if only cache had maxSeq)
  atMaxSeq.sort((a, b) => {
    if (a.source !== b.source) return a.source === 'gateway' ? -1 : 1;
    return a.latencyMs - b.latencyMs;
  });
  const chosen = atMaxSeq[0];
  const confirmingGateways = Array.from(
    new Set(atMaxSeq.filter((c) => c.source === 'gateway').map((c) => c.gatewayUrl)),
  );
  const staleGateways = validCandidates
    .filter((c) => c.sequence < maxSeq && c.source === 'gateway')
    .map((c) => ({ url: c.gatewayUrl, sequence: c.sequence }));

  return {
    winner: {
      gatewayUrl: chosen.gatewayUrl,
      source: chosen.source,
      sequence: chosen.sequence,
      value: chosen.value,
      record: chosen.record,
      rawBytes: chosen.rawBytes,
      latencyMs: chosen.latencyMs,
      confirmingGateways,
      pointerVerifiedOnly: true,
    },
    verifiedCount: validCandidates.length,
    conflictAtHighestSequence: false,
    conflictingValues: [],
    staleGateways,
    refusedGateways,
  };
}

/**
 * Races ALL provided Trustless Gateways (and optional Delegated Routing V1 HTTP gateway providers)
 * concurrently for a CIDv1 raw block (`GET /ipfs/<cid>?format=raw`), treating EVERY gateway as
 * untrusted:
 *   - Fails closed immediately if `expectedCid` is not a valid CIDv1 raw+sha2-256 CID.
 *   - Discards HTTP errors (including Cloudflare 521/525/526), network failures, and timeouts.
 *   - Cryptographically verifies every HTTP 200 payload via `verifyCidV1RawBytes(expectedCid, bytes)`.
 *   - Records any gateway serving tampered/mismatched bytes in both `tamperedGateways` and `refusedGateways`.
 *   - Reports `ok: true` iff at least one gateway returns cryptographically verified bytes; fails
 *     closed (`ok: false`, `winner: null`) when zero gateways verify the CID.
 */
export async function raceGatewaysForVerifiedCid(
  expectedCid: string,
  gateways: readonly string[],
  options?: {
    readonly delegatedRoutingEndpoints?: readonly string[];
    readonly fetchImpl?: typeof fetch;
    readonly timeoutMs?: number;
    readonly maxDiscoveredGateways?: number;
  },
): Promise<CidGatewayRaceResult> {
  const cleanCid = typeof expectedCid === 'string' ? expectedCid.trim() : '';
  try {
    decodeCidV1Raw(cleanCid);
  } catch (err) {
    return {
      ok: false,
      expectedCid: cleanCid,
      winner: null,
      verifiedCount: 0,
      probedGateways: [],
      tamperedGateways: [],
      refusedGateways: [
        {
          url: 'cid',
          reason: err instanceof Error ? err.message : 'invalid CIDv1',
        },
      ],
    };
  }

  const fetchImpl = options?.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const timeoutMs = Math.max(100, options?.timeoutMs ?? 8_000);
  const maxDiscoveredGateways = Math.max(0, options?.maxDiscoveredGateways ?? 4);

  const probedGateways: string[] = [];
  const probedSet = new Set<string>();
  const refusedGateways: CidGatewayFailure[] = [];
  const tamperedGateways: CidGatewayFailure[] = [];
  const validCandidates: Array<{
    readonly gatewayUrl: string;
    readonly url: string;
    readonly bytes: Uint8Array;
    readonly latencyMs: number;
  }> = [];

  const probeOneGateway = async (rawGateway: string): Promise<void> => {
    const trimmed = rawGateway.trim().replace(/\/+$/, '');
    if (!trimmed) return;
    let base: string;
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
        refusedGateways.push({ url: trimmed, reason: `unsupported protocol "${parsed.protocol}"` });
        return;
      }
      base = trimmed;
    } catch {
      refusedGateways.push({ url: trimmed, reason: 'invalid gateway URL' });
      return;
    }
    if (probedSet.has(base)) return;
    probedSet.add(base);
    probedGateways.push(base);

    const endpoint = `${base}/ipfs/${encodeURIComponent(cleanCid)}?format=raw`;
    const t0 = performance.now();
    const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timer = ctrl ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
    try {
      const res = await fetchImpl(endpoint, {
        headers: { Accept: 'application/vnd.ipld.raw' },
        cache: 'no-store',
        ...(ctrl ? { signal: ctrl.signal } : {}),
      });
      const latencyMs = Math.max(1, Math.round(performance.now() - t0));
      if (!res.ok) {
        refusedGateways.push({ url: base, reason: `HTTP ${res.status}` });
        return;
      }
      const bytes = new Uint8Array(await res.arrayBuffer());
      const valid = await verifyCidV1RawBytes(cleanCid, bytes);
      if (!valid) {
        const failure: CidGatewayFailure = {
          url: base,
          reason: 'CIDv1 SHA-256 verification failed',
          tampered: true,
        };
        tamperedGateways.push(failure);
        refusedGateways.push(failure);
        return;
      }
      validCandidates.push({
        gatewayUrl: base,
        url: endpoint,
        bytes,
        latencyMs,
      });
    } catch (err) {
      refusedGateways.push({
        url: base,
        reason: err instanceof Error ? err.message : 'fetch failed',
      });
    } finally {
      if (timer) clearTimeout(timer);
    }
  };

  const discoverAndProbeFromRouting = async (): Promise<void> => {
    const routingBases = Array.from(
      new Set((options?.delegatedRoutingEndpoints ?? []).map((u) => u.trim().replace(/\/+$/, '')).filter(Boolean)),
    );
    if (routingBases.length === 0 || maxDiscoveredGateways === 0) return;

    const discovered = new Set<string>();
    await Promise.all(
      routingBases.map(async (routingBase) => {
        const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
        const timer = ctrl ? setTimeout(() => ctrl.abort(), Math.min(timeoutMs, 4_000)) : null;
        try {
          const routingFetch: typeof fetch = (input, init) =>
            fetchImpl(input, {
              ...init,
              ...(ctrl ? { signal: ctrl.signal } : {}),
            });
          const providers = await fetchDelegatedProviders(routingBase, cleanCid, routingFetch);
          for (const url of extractHttpsGatewayUrlsFromProviders(providers, maxDiscoveredGateways)) {
            if (!probedSet.has(url) && discovered.size < maxDiscoveredGateways) {
              discovered.add(url);
            }
          }
        } catch {
          // Delegated routing discovery is best-effort supplemental discovery;
          // configured trustless gateways are probed independently.
        } finally {
          if (timer) clearTimeout(timer);
        }
      }),
    );

    if (discovered.size > 0) {
      await Promise.all([...discovered].map((gw) => probeOneGateway(gw)));
    }
  };

  await Promise.all([
    Promise.all(gateways.map((gw) => probeOneGateway(gw))),
    discoverAndProbeFromRouting(),
  ]);

  if (validCandidates.length === 0) {
    return {
      ok: false,
      expectedCid: cleanCid,
      winner: null,
      verifiedCount: 0,
      probedGateways,
      tamperedGateways,
      refusedGateways,
    };
  }

  validCandidates.sort((a, b) => {
    if (a.latencyMs !== b.latencyMs) return a.latencyMs - b.latencyMs;
    return a.gatewayUrl.localeCompare(b.gatewayUrl);
  });
  const chosen = validCandidates[0];
  const confirmingGateways = Array.from(new Set(validCandidates.map((c) => c.gatewayUrl)));

  return {
    ok: true,
    expectedCid: cleanCid,
    winner: {
      gatewayUrl: chosen.gatewayUrl,
      url: chosen.url,
      bytes: chosen.bytes,
      latencyMs: chosen.latencyMs,
      confirmingGateways,
    },
    verifiedCount: confirmingGateways.length,
    probedGateways,
    tamperedGateways,
    refusedGateways,
  };
}
