#!/usr/bin/env node
/**
 * Verdant Browserless MCP Server (`scripts/verdant-mcp-server.ts`)
 *
 * Zero-dependency MCP JSON-RPC 2.0 stdio server built on Node 22 built-ins so the agent
 * operates purely through MCP (never launching or grabbing the user's browser):
 *   1. GitHub Identity Stream (`github:<login>`): uses the local authenticated `gh` CLI to
 *      discover and synchronize Prism IDs via a private authenticated discovery Gist
 *      (`verdant-identity-stream.json`) + Stitch sealed relay (`https://ntfy.sh`) — zero
 *      manual WebRTC SDP copy-paste.
 *   2. Universal Threads: Self (1-party), Dyadic (1:1), and Multi-party (3+, RFC 9420 MLS
 *      epoch) threads across H2H, H2M, and M2M with the 5 typed events (`message`,
 *      `decision`, `proposal`, `approval`, `frame-update`).
 *   3. Mechanical `advance` Closure: signed maintainer `approval` events automatically run
 *      verify -> admit -> shard (`STCH2_RS` 4-of-8) -> keyless `VE-85` KernelCatalog ->
 *      strict `VE-86` `verdant/catalog-pin/1` -> `VE-88` signed pin -> `frame-update` emit.
 *   4. Full W3C OTLP/JSONL telemetry to `.verdant/mcp/telemetry.jsonl`.
 */

import { IPNS_READ_VIA_HOST, ipnsHeadReadUrl, ipnsRecordReadUrl } from '../src/engine/verdantGatewayRegistry';
import {
  RELEASE_STEWARD_KEYS,
  MAX_INLINE_ENVELOPE_BYTES,
  publishV2OnlyParts,
  resolveRelayPayload,
  type IpnsPartRef,
} from '../src/engine/verdantIpnsMailbox';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { join, resolve } from 'node:path';
import { ObserverStreamBus } from '../src/engine/observerStreamBus';
import { VerdantHoloHost } from '../src/host/verdantHoloHost';
import {
  CATALOG_PIN_SPEC,
  KERNEL_PIN_SPEC,
  checkCatalogPin,
  createKernelCatalog,
  createPrismIdentity,
  createSelfVerifiedKernelRecord,
  parseCatalogPin,
  parseKernelPin,
  recoverStch2KofN,
  sha256Hex,
  shardStch2KofN,
  signHostedPin,
  type CatalogPin,
  type PrismInstanceIdentity,
  type SignedPinRecord,
  type VerdantHistoryPinV2,
} from '../src/engine/stitchKernelCustody';
import { blake3Digest, canonicalJson } from '../src/engine/studioGeneratorCatalog';
import { keyOrderConflict } from '../src/generated/studio/history-envelope.mjs';
import {
  detectThreadEpochDrift,
  p256KeyThumbprint,
  threadRecordRefusal,
  verifyStitchThreadEvent,
  type ThreadEpochDriftInfo,
} from '../src/engine/verdantStitchSync';
import {
  HELPER_AUTHORIZATION_SCHEMA,
  HELPER_REVOCATION_SCHEMA,
  verifyHelperAuthorization,
  verifyHelperRevocation,
  type SignedHelperAuthorization,
  type SignedHelperRevocation,
} from '../src/engine/verdantHelperOnboarding';
import {
  createSignedEnvelopeV2,
  verifyEnvelopeV2,
  type VerdantEnvelopeV2,
} from '../src/engine/verdantEnvelopeV2';
import {
  createEd25519IpnsKeypair,
  createSignedIpnsV2Record,
  decodeIdentityCidV1,
  encodeIdentityCidV1,
  verifyAndDecodeIpnsV2Record,
} from '../src/engine/verdantOpenTransport';
import {
  ForgeProposalAssembler,
  VerdantDiskForge,
  type ForgePutSpec,
} from './verdant-forge-bridge';
import {
  ENCRYPTED_CHAT_SCHEMA,
  SUBSTRATE_PROFILE_SCHEMA,
  type SealedChatEnvelopePayload,
  type SubstrateProfileRecord,
} from '../src/engine/verdantEncryptedChat';
import {
  STUDIO_CUTOVER_TOOLS,
  STUDIO_FORGE_HAS_COMMITS_TOOL,
  STUDIO_PUSH_TOOLS,
  VerdantMcpStudioAdapter,
} from './verdant-mcp-studio-adapter';
import { isEntryModule } from './entry-module';
import { parseReleaseDigest, uiReleaseDigestOf, verifyOwnerGrant } from './verdant-mcp-release';
import { finalTargetStates, RELEASE_RECEIPTS_SCHEMA } from './release-ledger';
import { IngressBudget } from '../src/engine/verdantObserverOps';
import {
  SPACE_AGREEMENT_SCHEMA,
  SPACE_PROMOTION_SCHEMA,
  SPACE_PROPOSAL_SCHEMA,
  SPACE_REVISION_SCHEMA,
  SPACE_STEWARD_SIGNATURE_SCHEMA,
  SPACE_WITHDRAWAL_SCHEMA,
  SPACE_COMMENT_SCHEMA,
  foldSpaceProposals,
} from '../src/engine/verdantSpaceProposals';
import { foldStewardship, mayAct, signedByKeys, stewardsOf, type StewardshipState } from '../src/engine/verdantStewardship';

/** The steward context whose 'maintain' grant authorizes gated Studio-lane writes to main. */
const STUDIO_STEWARD_CONTEXT = 'verdant-studio';

/** Thread payloads waiting for a participant's key, kept on this node instead of sent in the clear. */
const HELD_SENDS_FILE = 'held-sends.jsonl';
/** Durable per-mailbox IPNS sync checkpoints & unresolved predecessor cursors (public metadata only, zero keys). */
const IPNS_SYNC_STATE_FILE = 'ipns-sync-state.json';
const IPNS_SYNC_STATE_SCHEMA = 'verdant/mcp-ipns-sync-state/1' as const;
const DEFAULT_MAX_UNRESOLVED_PREDECESSORS_PER_PEER = 64;
const DEFAULT_MAX_SEEN_ABOVE_GAP_PER_PEER = 2048;
const DEFAULT_MAX_UNRESOLVED_PAYLOAD_ENVELOPES = 512;
const DEFAULT_MAX_DEFERRED_MEMBERSHIP_ENVELOPES = 256;
const DEFAULT_MAX_DISCOVERY_PASSES = 3;
const DEFAULT_RECOVERY_MAX_PREV_DEPTH = 64;
const IPNS_MAILBOX_HINT_RE = /^k51[0-9a-z]{50,70}$/;

export const IDENTITY_STREAM_SPEC = 'verdant/identity-stream/1';
export const IDENTITY_STREAM_FILENAME = 'verdant-identity-stream.json';
export const IDENTITY_STREAM_GIST_DESC =
  'Verdant GitHub Identity Stream — Prism ID Sync & Stitch Rendezvous';
export const STITCH_RELAY_URL = 'https://ntfy.sh';

export type ThreadCardinality = 'self' | 'dyadic' | 'multi-party';
export type ActorKind = 'human' | 'agent';
export type ThreadEventKind = 'message' | 'decision' | 'proposal' | 'approval' | 'frame-update';

export interface IdentityStreamDeviceRecord {
  readonly prismId: string;
  readonly role: ActorKind;
  readonly label: string;
  readonly deviceId: string;
  readonly publicKeyJwk: JsonWebKey;
  readonly stitchRelay: string;
  readonly syncTopic: string;
  readonly rendezvousTopic: string;
  readonly updatedAt: string;
  readonly signatureHex: string;
}

export interface IdentityStreamDocument {
  readonly spec: typeof IDENTITY_STREAM_SPEC;
  readonly stream: 'github';
  readonly handle: string;
  readonly githubUserId: number;
  readonly syncTopic: string;
  readonly rendezvousTopic: string;
  readonly stitchRelay: string;
  readonly devices: readonly IdentityStreamDeviceRecord[];
  readonly updatedAt: string;
}

export interface ThreadParticipant {
  readonly prismId: string;
  readonly kind: ActorKind;
  readonly label?: string;
  readonly githubHandle?: string;
  readonly ipnsMailbox?: string;
}

export interface McpIpnsPrevLocator {
  readonly seq?: number;
  readonly id?: string;
  readonly digest?: string;
  readonly sha256?: string;
  readonly parts: readonly IpnsPartRef[];
}

export interface PersistedMailboxCheckpoint {
  readonly mailbox: string;
  readonly contiguousDigest?: string;
  readonly contiguousSeq?: number;
  readonly latestHeadDigest?: string;
  readonly latestHeadSeq?: number;
  readonly seenAboveGapDigests: readonly string[];
  readonly unresolvedPredecessors: readonly McpIpnsPrevLocator[];
  readonly coverageTruncated?: boolean;
}

export interface PersistedQueuedEnvelope {
  readonly digest: string;
  readonly mailbox?: string;
  readonly threadId?: string;
  readonly envelope: VerdantEnvelopeV2;
}

export interface McpIpnsSyncStateSnapshot {
  readonly schema: typeof IPNS_SYNC_STATE_SCHEMA;
  readonly readerPrismId: string;
  readonly mailboxes: Readonly<Record<string, PersistedMailboxCheckpoint>>;
  readonly staleEpochThreads: Readonly<Record<string, ThreadEpochDriftInfo>>;
  readonly unresolvedPayloadEnvelopes?: readonly PersistedQueuedEnvelope[];
  readonly deferredMembershipEnvelopes?: readonly PersistedQueuedEnvelope[];
}

export type McpDeliveryStatus =
  | { readonly state: 'sealed' }
  | {
      readonly state: 'held';
      readonly waitingForKeys: readonly string[];
      readonly rosterStale?: boolean;
      readonly code?: string;
      readonly reason?: string;
      readonly localEpoch?: number;
      readonly observedEpoch?: number;
    };

interface HeldSendRecord {
  readonly threadId: string;
  readonly inner: Readonly<Record<string, unknown>>;
  readonly waitingForKeys: readonly string[];
  readonly audience?: readonly string[];
  readonly mlsEpoch?: number;
  readonly rosterStale?: boolean;
  readonly observedEpoch?: number;
  readonly needsReview?: boolean;
  readonly at: string;
}

interface MutableMailboxCheckpoint {
  readonly mailbox: string;
  contiguousDigest?: string;
  contiguousSeq?: number;
  latestHeadDigest?: string;
  latestHeadSeq?: number;
  seenAboveGapDigests: Set<string>;
  unresolvedPredecessors: McpIpnsPrevLocator[];
  coverageTruncated: boolean;
}

export interface UniversalThreadRecord {
  readonly schema: 'verdant/universal-thread/1';
  readonly id: string;
  readonly title: string;
  readonly cardinality: ThreadCardinality;
  readonly mlsEpoch: number;
  readonly participants: readonly ThreadParticipant[];
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface UniversalThreadEvent {
  readonly schema: 'verdant/thread-event/1';
  readonly id: string;
  readonly threadId: string;
  readonly kind: ThreadEventKind;
  readonly at: string;
  readonly senderPrismId: string;
  readonly senderKind: ActorKind;
  readonly mlsEpoch: number;
  readonly body: string;
  readonly data?: Readonly<Record<string, unknown>>;
  readonly digest: string;
  readonly signatureHex: string;
  readonly publicKeyJwk: JsonWebKey;
}

export interface GitHubIdentityBridge {
  getUser(): Promise<{ readonly login: string; readonly id: number; readonly name?: string }>;
  findStreamGist(): Promise<{ readonly gistId: string; readonly content: string } | null>;
  createStreamGist(content: string): Promise<{ readonly gistId: string }>;
  updateStreamGist(gistId: string, content: string): Promise<void>;
}

export interface StitchRelayBridge {
  publish(topic: string, payload: unknown): Promise<void>;
  poll(topic: string, since?: string): Promise<readonly { readonly id: string; readonly data: unknown }[]>;
}

export interface VerdantMcpRuntimeOptions {
  readonly cwd?: string;
  readonly dataDir?: string;
  readonly custodyDir?: string;
  readonly holoPath?: string;
  readonly githubBridge?: GitHubIdentityBridge;
  readonly relayBridge?: StitchRelayBridge;
  /** Optional open-protocol 443 mailbox (`verdant-open-peer`) running beside `ntfy.sh`. */
  readonly openMailboxUrl?: string;
  readonly delegatedRoutingUrl?: string;
  readonly fetchImpl?: typeof fetch;
  readonly followedMailboxes?: readonly string[];
  readonly ingressBudget?: IngressBudget;
  /** Identities whose signed grants authorize releases (default: the owner anchor). */
  readonly owners?: ReadonlyArray<{ readonly role?: string; readonly prismId?: string; readonly publicKeyXY: readonly [string, string] }>;
  readonly subscriptionPollIntervalMs?: number;
  readonly maxRetainedThreadEvents?: number;
  /** Maximum parked unresolved predecessor locators retained per peer mailbox before surfacing coverage truncation. */
  readonly maxUnresolvedPredecessorsPerPeer?: number;
  /** Maximum seen-above-gap digests retained per peer mailbox before compaction. */
  readonly maxSeenAboveGapPerPeer?: number;
  /** Maximum unresolved `relayPayloadRef` envelopes persisted across restarts before surfacing coverage truncation. */
  readonly maxUnresolvedPayloadEnvelopes?: number;
  /** Maximum deferred membership-mismatch envelopes retained while peer gaps/drift are open. */
  readonly maxDeferredMembershipEnvelopes?: number;
}

export type McpLogLevel =
  | 'debug'
  | 'info'
  | 'notice'
  | 'warning'
  | 'error'
  | 'critical'
  | 'alert'
  | 'emergency';

export interface McpJsonRpcNotification {
  readonly jsonrpc: '2.0';
  readonly method: string;
  readonly params: Record<string, unknown>;
}

export interface McpAlertEntry {
  readonly seq: number;
  readonly at: string;
  readonly kind: 'resource-updated' | 'resource-list-changed' | 'security-refusal' | 'log';
  readonly uri?: string;
  readonly level?: McpLogLevel;
  readonly logger?: string;
  readonly data?: Record<string, unknown>;
}

const MCP_LOG_SEVERITY: Readonly<Record<McpLogLevel, number>> = {
  debug: 0,
  info: 1,
  notice: 2,
  warning: 3,
  error: 4,
  critical: 5,
  alert: 6,
  emergency: 7,
};

const DEFAULT_DELEGATED_ROUTING_URL = 'https://delegated-ipfs.dev';
/**
 * Hosts read IPNS records under their own `?via=verdant-mcp` cache entry and also send the browser origin, so no
 * copy they cause the routing CDN to store can lack `Access-Control-Allow-Origin` for VerdantUI tabs.
 */
const VERDANT_UI_ORIGIN = 'https://afflom.github.io';
// No person's mailbox is followed by default: a node follows mailboxes it is given and those of
// the participants of threads it is a member of (from their signed profiles).
const DEFAULT_FOLLOWED_IPNS_MAILBOXES: readonly string[] = [];

const te = new TextEncoder();

function writeJsonAtomic(filePath: string, value: unknown): void {
  const tmp = `${filePath}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(value, null, 2)}\n`);
  renameSync(tmp, filePath);
}

function ipnsPrevLocatorKey(loc: McpIpnsPrevLocator): string {
  if (typeof loc.digest === 'string' && loc.digest) return `d:${loc.digest}`;
  if (typeof loc.sha256 === 'string' && loc.sha256) return `s:${loc.sha256}`;
  return `p:${loc.parts.map((p) => `${p.ipns}:${p.sha256}:${p.bytes}`).join('|')}`;
}

function normalizePrevLocator(raw: unknown): McpIpnsPrevLocator | undefined {
  if (!raw || typeof raw !== 'object') return undefined;
  const obj = raw as {
    seq?: unknown;
    id?: unknown;
    digest?: unknown;
    sha256?: unknown;
    parts?: unknown;
  };
  if (!Array.isArray(obj.parts) || obj.parts.length === 0) return undefined;
  const parts: IpnsPartRef[] = [];
  for (const part of obj.parts) {
    if (!part || typeof part !== 'object') return undefined;
    const p = part as { ipns?: unknown; bytes?: unknown; sha256?: unknown };
    if (
      typeof p.ipns !== 'string' ||
      !p.ipns ||
      typeof p.bytes !== 'number' ||
      !Number.isFinite(p.bytes) ||
      p.bytes <= 0 ||
      typeof p.sha256 !== 'string' ||
      !p.sha256
    ) {
      return undefined;
    }
    parts.push({ ipns: p.ipns, bytes: Math.floor(p.bytes), sha256: p.sha256 });
  }
  return {
    ...(typeof obj.seq === 'number' && Number.isFinite(obj.seq) ? { seq: Math.floor(obj.seq) } : {}),
    ...(typeof obj.id === 'string' && obj.id ? { id: obj.id } : {}),
    ...(typeof obj.digest === 'string' && obj.digest ? { digest: obj.digest } : {}),
    ...(typeof obj.sha256 === 'string' && obj.sha256 ? { sha256: obj.sha256 } : {}),
    parts,
  };
}

function extractPrevLocator(env: VerdantEnvelopeV2): McpIpnsPrevLocator | undefined {
  const payload = env.payload as { prev?: unknown } | undefined;
  return normalizePrevLocator(payload?.prev);
}

function dedupePrevLocators(list: readonly McpIpnsPrevLocator[]): McpIpnsPrevLocator[] {
  const seen = new Set<string>();
  const out: McpIpnsPrevLocator[] = [];
  for (const loc of list) {
    const k = ipnsPrevLocatorKey(loc);
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(loc);
  }
  return out;
}

function audienceOfParticipants(participants: readonly { readonly prismId: string }[]): string[] {
  return Array.from(new Set(participants.map((p) => p.prismId))).sort();
}

function sameAudience(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function signBytesEcdsa(identity: PrismInstanceIdentity, payload: Uint8Array): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle || !identity.privateKeyJwk) {
    throw new Error('refused: WebCrypto SubtleCrypto or private key unavailable');
  }
  const key = await subtle.importKey(
    'jwk',
    identity.privateKeyJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );
  const sig = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new Uint8Array(payload));
  return toHex(new Uint8Array(sig));
}

function createGhCliBridge(): GitHubIdentityBridge {
  const ghJson = (args: readonly string[], stdin?: string): unknown => {
    const out = execFileSync('gh', args, {
      encoding: 'utf8',
      input: stdin,
      stdio: ['pipe', 'pipe', 'pipe'],
      timeout: 15_000,
    });
    return out.trim() ? JSON.parse(out) : null;
  };

  return {
    async getUser() {
      const u = ghJson(['api', 'user']) as { login: string; id: number; name?: string };
      if (!u?.login) throw new Error('refused: gh CLI is not authenticated with GitHub');
      return { login: u.login, id: u.id, name: u.name };
    },
    async findStreamGist() {
      const gists = (ghJson(['api', 'gists?per_page=100']) ?? []) as Array<{
        id: string;
        files?: Record<string, { filename?: string }>;
      }>;
      const match = gists.find((g) => g.files && Object.prototype.hasOwnProperty.call(g.files, IDENTITY_STREAM_FILENAME));
      if (!match) return null;
      const full = ghJson(['api', `gists/${match.id}`]) as {
        id: string;
        files?: Record<string, { content?: string }>;
      };
      const content = full?.files?.[IDENTITY_STREAM_FILENAME]?.content ?? '';
      return { gistId: full.id, content };
    },
    async createStreamGist(content: string) {
      const body = JSON.stringify({
        description: IDENTITY_STREAM_GIST_DESC,
        public: false,
        files: { [IDENTITY_STREAM_FILENAME]: { content } },
      });
      const created = ghJson(['api', 'gists', '--method', 'POST', '--input', '-'], body) as { id: string };
      return { gistId: created.id };
    },
    async updateStreamGist(gistId: string, content: string) {
      const body = JSON.stringify({
        description: IDENTITY_STREAM_GIST_DESC,
        files: { [IDENTITY_STREAM_FILENAME]: { content } },
      });
      ghJson(['api', `gists/${gistId}`, '--method', 'PATCH', '--input', '-'], body);
    },
  };
}

function createNtfyStitchRelayBridge(baseUrl = STITCH_RELAY_URL): StitchRelayBridge {
  return {
    async publish(topic, payload) {
      const res = await fetch(`${baseUrl}/${encodeURIComponent(topic)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json; charset=utf-8' },
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        throw new Error(`refused: Stitch relay publish HTTP ${res.status}`);
      }
    },
    async poll(topic, since = 'all') {
      const url = `${baseUrl}/${encodeURIComponent(topic)}/json?poll=1&since=${encodeURIComponent(since)}`;
      const res = await fetch(url, { headers: { Accept: 'application/x-ndjson' } });
      if (!res.ok) return [];
      const text = await res.text();
      const items: Array<{ id: string; data: unknown }> = [];
      for (const line of text.split('\n')) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        try {
          const rec = JSON.parse(trimmed) as { id?: string; event?: string; message?: string };
          if (rec.event !== 'message' || !rec.message) continue;
          const parsed = JSON.parse(rec.message) as unknown;
          items.push({ id: rec.id ?? `ntfy-${items.length}`, data: parsed });
        } catch {
          // Ignore non-JSON relay control frames
        }
      }
      return items;
    },
  };
}

export function createOpenMailboxRelayBridge(
  openMailboxUrl: string,
  getIdentity: () => Promise<PrismInstanceIdentity>,
): StitchRelayBridge {
  const base = openMailboxUrl.replace(/\/+$/, '');
  const seenNonces = new Set<string>();
  let lastSeq = 0;

  return {
    async publish(topic, payload) {
      const id = await getIdentity();
      const envelope = await createSignedEnvelopeV2(id, {
        destinationKeyId: topic,
        payloadKind: 'thread-event',
        deliveryClass: 'persistent',
        payload: { relayPayload: payload },
      });
      const res = await fetch(`${base}/mailbox/envelope`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json; charset=utf-8' },
        body: JSON.stringify(envelope),
      });
      if (!res.ok) {
        throw new Error(`refused: open mailbox publish HTTP ${res.status}`);
      }
    },
    async poll(topic, since) {
      const seqParam = since && /^\d+$/.test(since) ? Number(since) : lastSeq;
      const url = `${base}/mailbox/${encodeURIComponent(topic)}?since=${seqParam}`;
      const res = await fetch(url, { headers: { Accept: 'application/json' } });
      if (!res.ok) return [];
      const data = (await res.json()) as {
        records?: Array<{ seq?: number; cid?: string; envelope?: VerdantEnvelopeV2 }>;
      };
      const items: Array<{ id: string; data: unknown }> = [];
      for (const rec of data.records ?? []) {
        if (typeof rec.seq === 'number' && rec.seq > lastSeq) lastSeq = rec.seq;
        if (!rec.envelope) continue;
        const verdict = await verifyEnvelopeV2(rec.envelope, { seenNonces });
        if (!verdict.ok) continue;
        const relayPayload = (verdict.envelope.payload as { relayPayload?: unknown })?.relayPayload;
        if (relayPayload !== undefined) {
          items.push({ id: rec.cid ?? `om-${rec.seq ?? items.length}`, data: relayPayload });
        }
      }
      return items;
    },
  };
}

export function createDualStitchRelayBridge(bridges: readonly StitchRelayBridge[]): StitchRelayBridge {
  return {
    async publish(topic, payload) {
      const settled = await Promise.allSettled(bridges.map((b) => b.publish(topic, payload)));
      if (!settled.some((r) => r.status === 'fulfilled')) {
        const firstErr = settled.find((r) => r.status === 'rejected') as PromiseRejectedResult | undefined;
        throw firstErr?.reason ?? new Error('refused: all relay bridges failed to publish');
      }
    },
    async poll(topic, since) {
      const lists = await Promise.all(bridges.map((b) => b.poll(topic, since).catch(() => [])));
      const seen = new Set<string>();
      const merged: Array<{ id: string; data: unknown }> = [];
      for (const list of lists) {
        for (const item of list) {
          const eventId =
            (item.data as { event?: { id?: string } } | null)?.event?.id ?? item.id;
          if (seen.has(eventId)) continue;
          seen.add(eventId);
          merged.push(item);
        }
      }
      return merged;
    },
  };
}

export const VERDANT_MCP_TOOLS = [
  {
    name: 'verdant_identity_sync',
    description:
      'Synchronize this MCP agent Prism ID with your browser Prism ID over your authenticated GitHub Identity Stream (private discovery gist + sealed Stitch topic, zero manual copy-paste).',
    inputSchema: {
      type: 'object',
      properties: {
        label: { type: 'string', description: 'Optional human-readable label for this agent device' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'verdant_thread_list',
    description:
      'List all Universal Threads (self, dyadic 1:1, and multi-party 3+ RFC 9420 MLS threads across H2H, H2M, M2M).',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'verdant_thread_create',
    description:
      'Create a Universal Thread (self, dyadic, or multi-party) across human and/or agent Prism IDs and announce it on the synced Stitch relay.',
    inputSchema: {
      type: 'object',
      properties: {
        title: { type: 'string', minLength: 1 },
        cardinality: { type: 'string', enum: ['self', 'dyadic', 'multi-party'] },
        participants: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              prismId: { type: 'string' },
              kind: { type: 'string', enum: ['human', 'agent'] },
              label: { type: 'string' },
              githubHandle: { type: 'string' },
            },
            required: ['prismId', 'kind'],
          },
        },
      },
      required: ['title', 'cardinality'],
      additionalProperties: false,
    },
  },
  {
    name: 'verdant_space_proposal',
    description:
      'Work on a VerdantUI Space proposal: create (names its context and refiners), revise (extends the latest revision), agree (signs one exact revision digest), promote (after every refiner agreed), sign (steward signature on a promoted revision), withdraw (proposer only) or comment (a message in the proposal discussion, from text). Each step is a signed event in the Space thread.',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['create', 'revise', 'agree', 'promote', 'sign', 'withdraw', 'comment'] },
        text: { type: 'string', description: 'The comment, for action comment.' },
        revisionDigest: { type: 'string', description: 'For action comment: the digest of the revision you read.' },
        threadId: { type: 'string', minLength: 1 },
        proposalId: { type: 'string', minLength: 1 },
        context: { type: 'string' },
        refiners: { type: 'array', items: { type: 'string' } },
        title: { type: 'string' },
        summary: { type: 'string' },
        body: { type: 'object' },
      },
      required: ['action', 'threadId', 'proposalId'],
      additionalProperties: false,
    },
  },
  {
    name: 'verdant_thread_send',
    description:
      'Append a signed typed event (message, decision, proposal, approval, frame-update) to a Universal Thread and push it over the Stitch relay in real time.',
    inputSchema: {
      type: 'object',
      properties: {
        threadId: { type: 'string', minLength: 1 },
        kind: { type: 'string', enum: ['message', 'decision', 'proposal', 'approval', 'frame-update'] },
        body: { type: 'string', minLength: 1 },
        data: { type: 'object' },
      },
      required: ['threadId', 'kind', 'body'],
      additionalProperties: false,
    },
  },
  {
    name: 'verdant_thread_poll',
    description:
      'Sync peer mailboxes and read one bounded page of compact thread event summaries (default limit 20, max 50, <= 8 KB, never offloads) plus mechanical advance status. Give threadId with at most one cursor (sinceEventId, afterIso, or beforeEventId), or omit threadId to list synced threads.',
    inputSchema: {
      type: 'object',
      properties: {
        threadId: { type: 'string', description: 'Optional thread ID to read a bounded event page for' },
        limit: { type: 'integer', minimum: 1, maximum: 50, default: 20 },
        sinceEventId: { type: 'string' },
        afterIso: { type: 'string', format: 'date-time' },
        beforeEventId: { type: 'string' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'verdant_advance',
    description:
      'Run the deterministic fixed-point advance closure (next -> verify -> admit -> STCH2_RS shard -> VE-85 keyless kernel -> VE-86 catalog pin -> VE-88 signed pin -> emit frame-update) over all approved proposals.',
    inputSchema: {
      type: 'object',
      properties: {
        threadId: { type: 'string', description: 'Optional thread ID to advance' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'verdant_custody_status',
    description:
      'Inspect local STCH2_RS custody shards, VE-85 keyless kernel lineage, and strict VE-86 verdant/catalog-pin/1 status (paginated and strictly <= 8 KB so it never offloads).',
    inputSchema: {
      type: 'object',
      properties: {
        limit: { type: 'integer', minimum: 1, maximum: 50, default: 20 },
        offset: { type: 'integer', minimum: 0, default: 0 },
        query: { type: 'string', description: 'Optional substring filter on capsule name or kappa' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'verdant_studio_propose',
    description:
      'Stage a Verdant Studio proposal (record-decision, propose-encoding, or Verdant Prism update) into a thread with its BLAKE3 digest and structured 6-field approval context (summary, changes, why, ifDeclined, reversible, requestedBy).',
    inputSchema: {
      type: 'object',
      properties: {
        threadId: { type: 'string', minLength: 1 },
        operation: {
          type: 'string',
          enum: ['record-decision', 'propose-encoding', 'stage-bindings', 'prism-update'],
        },
        title: { type: 'string', minLength: 1 },
        citation: { type: 'string', minLength: 1 },
        payload: { type: 'object' },
        summary: { type: 'string', description: '1-sentence plain summary of what is being approved' },
        changes: { type: 'string', description: 'What changes and where (branch/main, files, constructs)' },
        why: { type: 'string', description: 'Why this is needed, with exact quote or standard' },
        ifDeclined: { type: 'string', description: 'What happens if the maintainer declines' },
        reversible: {
          oneOf: [{ type: 'boolean' }, { type: 'string' }],
          description: 'Whether and how the change can be undone',
        },
        requestedBy: { type: 'string', description: 'Human-readable requester name/identity' },
      },
      required: ['threadId', 'operation', 'title', 'citation', 'payload'],
      additionalProperties: false,
    },
  },
  {
    name: 'verdant_contact_invite',
    description:
      'Create a signed Address Book invite link for this node (JSContact card with its public key and mailbox), so a person can follow it again even if their device lost its profile. Carries no thread or channel access.',
    inputSchema: {
      type: 'object',
      properties: { note: { type: 'string', maxLength: 160 }, ttlHours: { type: 'number', minimum: 1, maximum: 720 } },
      additionalProperties: false,
    },
  },
  {
    name: 'verdant_forge_inspect',
    description:
      'Inspect the Verdant Engine frame pin held in local parity-verified custody (VE-85 keyless kernel kappa) and the local custody inventory. Reads no gateway.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'verdant_forge_tree',
    description:
      'List paths and head commit of a peer-held Verdant Git history capsule (e.g. stitch://verdant/studio 36349e19…) via verdant-vcs.wasm.',
    inputSchema: {
      type: 'object',
      properties: {
        capsuleKappa: { type: 'string', minLength: 64, maxLength: 64 },
        branch: { type: 'string', description: 'Branch ref or commit SHA (default refs/heads/main)' },
        prefix: { type: 'string', description: 'Optional path prefix filter' },
      },
      required: ['capsuleKappa'],
      additionalProperties: false,
    },
  },
  {
    name: 'verdant_forge_read',
    description:
      'Read a file (with SHA-256 and optional line slice) from a peer-held Verdant Git history capsule via verdant-vcs.wasm.',
    inputSchema: {
      type: 'object',
      properties: {
        capsuleKappa: { type: 'string', minLength: 64, maxLength: 64 },
        branch: { type: 'string', description: 'Branch ref or commit SHA (default refs/heads/main)' },
        path: { type: 'string', minLength: 1 },
        encoding: { type: 'string', enum: ['utf8', 'base64'] },
        startLine: { type: 'integer', minimum: 1 },
        endLine: { type: 'integer', minimum: 1 },
      },
      required: ['capsuleKappa', 'path'],
      additionalProperties: false,
    },
  },
  {
    name: 'verdant_forge_write',
    description:
      'Perform a Studio-gated branching write (non-main refs/heads/<agent>/… only) against a peer-held capsule via verdant-vcs.wasm + studioGate (raised V8 stack), saving new shards into local custody and optionally posting a frame-update pin.',
    inputSchema: {
      type: 'object',
      properties: {
        capsuleKappa: { type: 'string', minLength: 64, maxLength: 64 },
        branch: { type: 'string', minLength: 1 },
        from: { type: 'string' },
        puts: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              path: { type: 'string', minLength: 1 },
              sha256: { type: 'string' },
              bytes: { type: 'string' },
              bytesBase64: { type: 'string' },
              fromCapsule: {
                type: 'object',
                properties: {
                  capsuleKappa: { type: 'string' },
                  branch: { type: 'string' },
                  path: { type: 'string' },
                },
                required: ['capsuleKappa', 'path'],
              },
            },
            required: ['path'],
          },
        },
        deletes: { type: 'array', items: { type: 'string' } },
        message: { type: 'string', minLength: 1 },
        author: { type: 'string' },
        time: { type: 'integer' },
        postFrameUpdateThreadId: { type: 'string' },
      },
      required: ['capsuleKappa', 'branch', 'message'],
      additionalProperties: false,
    },
  },
  ...STUDIO_PUSH_TOOLS,
  STUDIO_FORGE_HAS_COMMITS_TOOL,
  ...STUDIO_CUTOVER_TOOLS,
  {
    name: 'verdant_push_listen',
    description:
      'Start or inspect this node\'s in-process Mozilla Autopush WebSocket listener (45s keepalive, RFC 8291 decryption, idempotent CIDv1 inbox acceptance, and live encrypted chat ingestion).',
    inputSchema: {
      type: 'object',
      properties: {
        rotate: { type: 'boolean', description: 'Rotate to a fresh Autopush UAID and channel' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'verdant_push_offer',
    description:
      'Create an HPKE-sealed verdant/hpke-push-offer/1 for this node\'s active Autopush channel addressed to a peer\'s HPKE public key; never exposes endpoint or keys in clear.',
    inputSchema: {
      type: 'object',
      required: ['peer'],
      properties: {
        peer: { type: 'string', pattern: '^prism:[a-z0-9-]+$' },
        peerHpkePublicKey: { type: 'string' },
        senderVapidPublicKey: {
          type: 'string',
          description:
            "The peer's VAPID public key (base64url, uncompressed P-256). The offer then names a channel registered with that key, the only key Autopush accepts pushes from on it (RFC 8292). Defaults to the vapidPublicKey in the peer's substrate profile.",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'verdant_forge_job_status',
    description:
      'Inspect the live stage, status, and compact receipt of a queued or running verdant_forge_run_queue job.',
    inputSchema: {
      type: 'object',
      required: ['jobId'],
      properties: {
        jobId: { type: 'string', minLength: 1 },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'verdant_history_migrate',
    description:
      'Archive verified plaintext bootstrapping threads into an encrypted STCH2_RS-sharded custody package sealed with HPKE and optionally publish a clean verdant/substrate-profile/1 IPNS head with no prev pointer.',
    inputSchema: {
      type: 'object',
      properties: {
        publishCleanProfile: { type: 'boolean', default: true },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'verdant_ui_release_propose',
    description:
      'Prepare a VerdantUI release for the owner: runs all 11 mirror-publish gates (dry run) on main, records the gate-generated proof session, and posts a signed proposal card (proposalDigest verdantui-v<version>@<commit>) to the thread. The owner approves on the card; verdant_ui_publish then publishes exactly that commit.',
    inputSchema: {
      type: 'object',
      required: ['threadId', 'why'],
      properties: {
        threadId: { type: 'string', minLength: 1 },
        why: { type: 'string', minLength: 1, maxLength: 400 },
        ifDeclined: { type: 'string', maxLength: 300 },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'verdant_ui_publish',
    description:
      'Gated MCP release publisher for VerdantUI: requires a human-signed approvalEventId (refuses missing or agent self-approval with ERR_MISSING_GRANT), runs all 11 mirror-publish gates, and returns a compact 3-reference release receipt.',
    inputSchema: {
      type: 'object',
      required: ['approvalEventId'],
      properties: {
        approvalEventId: { type: 'string', minLength: 1 },
        stage: { type: 'string', enum: ['canary', 'production'], default: 'production' },
        includeGitHubMirror: { type: 'boolean', default: true },
        dryRun: { type: 'boolean', default: false },
      },
      additionalProperties: false,
    },
  },
] as const;

export class VerdantMcpRuntime {
  readonly cwd: string;
  readonly dataDir: string;
  readonly custodyDir: string;
  readonly threadsDir: string;
  readonly telemetryPath: string;
  private readonly identityPath: string;
  private readonly streamStatePath: string;
  private readonly kernelCatalogPath: string;
  private readonly ipnsSyncStatePath: string;
  private readonly github: GitHubIdentityBridge;
  private readonly relay: StitchRelayBridge;
  private readonly customRelayInjected: boolean;
  private readonly bus: ObserverStreamBus;
  private readonly holoHost: VerdantHoloHost;
  private readonly forgeProposalAssembler = new ForgeProposalAssembler();
  private diskForge: VerdantDiskForge | null = null;
  private studioAdapter: VerdantMcpStudioAdapter | null = null;
  private readonly processedForgeProposalsPath: string;
  private holoReady = false;
  private identity: PrismInstanceIdentity | null = null;
  private streamState: {
    gistId: string;
    doc: IdentityStreamDocument;
    lastPollId?: string;
  } | null = null;
  private readonly delegatedRoutingUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly owners: ReadonlyArray<{ readonly role?: string; readonly prismId?: string; readonly publicKeyXY: readonly [string, string] }>;
  private readonly followedMailboxes: Set<string>;
  /** Per-mailbox ingress budget (RFC 4732); a full first sync of a long chain fits within the burst. */
  private readonly ingressBudget: IngressBudget;
  private readonly subscriptionPollIntervalMs: number;
  private readonly maxRetainedThreadEvents: number;
  private readonly maxUnresolvedPredecessorsPerPeer: number;
  private readonly maxSeenAboveGapPerPeer: number;
  private readonly maxUnresolvedPayloadEnvelopes: number;
  private readonly maxDeferredMembershipEnvelopes: number;
  private readonly subscriptions = new Set<string>();
  private readonly subscriptionViewers = new Map<string, string>();
  private readonly notificationListeners = new Set<(notif: McpJsonRpcNotification) => void>();
  private readonly alertRing: McpAlertEntry[] = [];
  private readonly mailboxSeqCache = new Map<string, number>();
  private notificationSeq = 0;
  private minLogLevel: McpLogLevel = 'info';
  private subscriptionTimer: ReturnType<typeof setInterval> | null = null;

  constructor(options: VerdantMcpRuntimeOptions = {}) {
    this.cwd = resolve(options.cwd ?? process.cwd());
    this.dataDir = resolve(this.cwd, options.dataDir ?? '.verdant/mcp');
    this.custodyDir = resolve(this.cwd, options.custodyDir ?? '.verdant/custody');
    this.threadsDir = join(this.dataDir, 'threads');
    this.telemetryPath = join(this.dataDir, 'telemetry.jsonl');
    this.identityPath = join(this.dataDir, 'identity.json');
    this.streamStatePath = join(this.dataDir, 'github-stream.json');
    this.kernelCatalogPath = join(this.dataDir, 'kernel-catalog.json');
    this.ipnsSyncStatePath = join(this.dataDir, IPNS_SYNC_STATE_FILE);
    this.processedForgeProposalsPath = join(this.cwd, '.verdant', 'forge', 'processed-proposals.json');
    this.delegatedRoutingUrl = (options.delegatedRoutingUrl ?? DEFAULT_DELEGATED_ROUTING_URL).replace(/\/+$/, '');
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.owners =
      options.owners ??
      RELEASE_STEWARD_KEYS.map((k) => ({ role: k.role, publicKeyXY: k.publicKeyXY }));
    this.followedMailboxes = new Set(options.followedMailboxes ?? DEFAULT_FOLLOWED_IPNS_MAILBOXES);
    this.ingressBudget = options.ingressBudget ?? new IngressBudget(256 * 1024, 8 * 1024 * 1024, 10 * 60_000);
    const peersFile = join(this.dataDir, 'ipns-peers.json');
    if (existsSync(peersFile)) {
      try {
        const extra = JSON.parse(readFileSync(peersFile, 'utf8')) as
          | readonly string[]
          | { readonly peers?: readonly string[] };
        const list = Array.isArray(extra)
          ? extra
          : extra && typeof extra === 'object' && 'peers' in extra && Array.isArray(extra.peers)
            ? extra.peers
            : [];
        for (const name of list) {
          if (typeof name === 'string' && /^k51[a-z0-9]+$/i.test(name.trim())) {
            this.followedMailboxes.add(name.trim());
          }
        }
      } catch {
        // Ignore malformed optional peers file
      }
    }
    this.subscriptionPollIntervalMs = options.subscriptionPollIntervalMs ?? 0;
    this.maxRetainedThreadEvents = Math.max(1, options.maxRetainedThreadEvents ?? 1000);
    this.maxUnresolvedPredecessorsPerPeer = Math.max(
      1,
      Math.floor(options.maxUnresolvedPredecessorsPerPeer ?? DEFAULT_MAX_UNRESOLVED_PREDECESSORS_PER_PEER),
    );
    this.maxSeenAboveGapPerPeer = Math.max(
      1,
      Math.floor(options.maxSeenAboveGapPerPeer ?? DEFAULT_MAX_SEEN_ABOVE_GAP_PER_PEER),
    );
    this.maxUnresolvedPayloadEnvelopes = Math.max(
      1,
      Math.floor(options.maxUnresolvedPayloadEnvelopes ?? DEFAULT_MAX_UNRESOLVED_PAYLOAD_ENVELOPES),
    );
    this.maxDeferredMembershipEnvelopes = Math.max(
      1,
      Math.floor(options.maxDeferredMembershipEnvelopes ?? DEFAULT_MAX_DEFERRED_MEMBERSHIP_ENVELOPES),
    );
    this.github = options.githubBridge ?? createGhCliBridge();
    const openMailboxUrl = (options.openMailboxUrl ?? process.env.VERDANT_OPEN_MAILBOX_URL ?? '').trim();
    this.customRelayInjected = Boolean(options.relayBridge);
    if (options.relayBridge) {
      this.relay = options.relayBridge;
    } else if (openMailboxUrl) {
      this.relay = createDualStitchRelayBridge([
        createOpenMailboxRelayBridge(openMailboxUrl, () => this.ensureInitialized()),
        createNtfyStitchRelayBridge(),
      ]);
    } else {
      this.relay = createNtfyStitchRelayBridge();
    }
    this.bus = new ObserverStreamBus();
    this.holoHost = new VerdantHoloHost(this.bus);
    mkdirSync(this.threadsDir, { recursive: true });
    mkdirSync(this.custodyDir, { recursive: true });

    if (existsSync(this.streamStatePath)) {
      try {
        this.streamState = JSON.parse(readFileSync(this.streamStatePath, 'utf8'));
      } catch {
        this.streamState = null;
      }
    }

    const holoPath = options.holoPath ?? join(this.cwd, 'app/.prism/build/verdant-ui.holo');
    if (existsSync(holoPath)) {
      this.holoPathToLoad = holoPath;
    }
  }

  private holoPathToLoad: string | null = null;
  private initPromise: Promise<PrismInstanceIdentity> | null = null;

  async ensureInitialized(): Promise<PrismInstanceIdentity> {
    if (this.identity && (!this.holoPathToLoad || this.holoReady)) return this.identity;
    if (!this.initPromise) {
      this.initPromise = (async () => {
        if (!this.holoReady && this.holoPathToLoad && existsSync(this.holoPathToLoad)) {
          await this.holoHost.loadFromBytes(new Uint8Array(readFileSync(this.holoPathToLoad)));
          this.holoReady = true;
        }
        // Bootstrap optional mailbox key from VERDANT_AGENT_MAILBOX_KEY env secret when file is absent
        const mbKeyPath = join(this.dataDir, 'ipns-mailbox-key.json');
        if (!existsSync(mbKeyPath) && process.env.VERDANT_AGENT_MAILBOX_KEY?.trim()) {
          try {
            const parsedMb = JSON.parse(process.env.VERDANT_AGENT_MAILBOX_KEY.trim()) as {
              ipnsName?: string;
              privateKeyJwk?: JsonWebKey;
            };
            if (parsedMb?.ipnsName?.startsWith('k51') && parsedMb.privateKeyJwk) {
              writeFileSync(mbKeyPath, `${JSON.stringify(parsedMb, null, 2)}\n`);
            }
          } catch {
            // Ignore malformed optional env secret
          }
        }
        if (!existsSync(this.identityPath) && process.env.VERDANT_AGENT_IDENTITY?.trim()) {
          try {
            const envId = JSON.parse(process.env.VERDANT_AGENT_IDENTITY.trim()) as PrismInstanceIdentity;
            if (envId?.prismId?.startsWith('prism:')) {
              writeFileSync(this.identityPath, `${JSON.stringify(envId, null, 2)}\n`);
              this.identity = envId;
              return envId;
            }
          } catch {
            // Fall through to normal identity creation
          }
        }
        if (existsSync(this.identityPath)) {
          const parsed = JSON.parse(readFileSync(this.identityPath, 'utf8')) as PrismInstanceIdentity;
          if (parsed?.prismId?.startsWith('prism:')) {
            this.identity = parsed;
            return parsed;
          }
        }
        const created = await createPrismIdentity({ slug: 'agent', carrier: 'local' });
        writeFileSync(this.identityPath, `${JSON.stringify(created, null, 2)}\n`);
        this.identity = created;
        return created;
      })();
    }
    return this.initPromise;
  }

  private flushOtlp(actorPrismId: string): void {
    try {
      const lines = this.bus.exportOtlpJsonLines({
        actorPrismId,
        instanceId: this.identity?.serviceInstanceId ?? 'verdant-mcp',
      });
      appendFileSync(this.telemetryPath, lines, 'utf8');
    } catch {
      // Non-fatal telemetry write
    }
  }

  private readThreads(): UniversalThreadRecord[] {
    if (!existsSync(this.threadsDir)) return [];
    return readdirSync(this.threadsDir)
      .filter((f) => f.endsWith('.json'))
      .sort()
      .map((f) => JSON.parse(readFileSync(join(this.threadsDir, f), 'utf8')) as UniversalThreadRecord);
  }

  private readThread(threadId: string): UniversalThreadRecord | null {
    const p = join(this.threadsDir, `${threadId}.json`);
    if (!existsSync(p)) return null;
    return JSON.parse(readFileSync(p, 'utf8')) as UniversalThreadRecord;
  }

  private readThreadEvents(threadId: string): UniversalThreadEvent[] {
    const p = join(this.threadsDir, `${threadId}.jsonl`);
    if (!existsSync(p)) return [];
    return readFileSync(p, 'utf8')
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean)
      .map((l) => JSON.parse(l) as UniversalThreadEvent);
  }

  private isThreadMember(thread: UniversalThreadRecord, viewerPrismId?: string): boolean {
    if (!viewerPrismId) return true;
    return thread.participants.some((p) => p.prismId === viewerPrismId);
  }

  updateThreadParticipants(
    threadId: string,
    participants: readonly ThreadParticipant[],
  ): UniversalThreadRecord {
    const existing = this.readThread(threadId);
    if (!existing) {
      throw new Error(`refused: thread "${threadId}" not found`);
    }
    const updated: UniversalThreadRecord = {
      ...existing,
      mlsEpoch: existing.mlsEpoch + 1,
      participants: [...participants],
      updatedAt: new Date().toISOString(),
    };
    writeFileSync(join(this.threadsDir, `${threadId}.json`), `${JSON.stringify(updated, null, 2)}\n`);
    this.reconcileEpochDriftAfterThreadUpdate(updated);
    return updated;
  }

  private appendThreadEvent(threadId: string, ev: UniversalThreadEvent): void {
    const existing = this.readThreadEvents(threadId);
    if (existing.some((e) => e.id === ev.id)) return;
    appendFileSync(join(this.threadsDir, `${threadId}.jsonl`), `${JSON.stringify(ev)}\n`);
    const t = this.readThread(threadId);
    if (t) {
      const nextUpdatedAt = ev.at >= t.updatedAt ? ev.at : t.updatedAt;
      if (nextUpdatedAt !== t.updatedAt) {
        writeFileSync(
          join(this.threadsDir, `${threadId}.json`),
          `${JSON.stringify({ ...t, updatedAt: nextUpdatedAt }, null, 2)}\n`,
        );
      }
    }
    const threadUri = `verdant://thread/${threadId}`;
    const subscribedViewer = this.subscriptionViewers.get(threadUri);
    if (t && subscribedViewer && !this.isThreadMember(t, subscribedViewer)) {
      // Former member MUST NOT receive event notifications or payload after membership removal
      return;
    }
    this.emitResourceUpdated(threadUri, {
      eventId: ev.id,
      eventSeq: existing.length + 1,
      senderPrismId: ev.senderPrismId,
      kind: ev.kind,
      at: ev.at,
    });
  }

  addNotificationListener(listener: (notif: McpJsonRpcNotification) => void): () => void {
    this.notificationListeners.add(listener);
    return () => {
      this.notificationListeners.delete(listener);
    };
  }

  getNotificationSeq(): number {
    return this.notificationSeq;
  }

  getAlertsSince(afterSeq = 0): readonly McpAlertEntry[] {
    return this.alertRing.filter((a) => a.seq > afterSeq);
  }

  private pushAlert(entry: Omit<McpAlertEntry, 'seq' | 'at'>): McpAlertEntry {
    const full: McpAlertEntry = {
      ...entry,
      seq: ++this.notificationSeq,
      at: new Date().toISOString(),
    };
    this.alertRing.push(full);
    if (this.alertRing.length > 200) {
      this.alertRing.splice(0, this.alertRing.length - 200);
    }
    return full;
  }

  private dispatchNotification(method: string, params: Record<string, unknown>): void {
    const notif: McpJsonRpcNotification = { jsonrpc: '2.0', method, params };
    for (const listener of this.notificationListeners) {
      try {
        listener(notif);
      } catch {
        // Never allow observer failure to disrupt server execution
      }
    }
  }

  emitResourceUpdated(uri: string, meta?: Record<string, unknown>): McpAlertEntry {
    const entry = this.pushAlert({ kind: 'resource-updated', uri, data: meta });
    const seqVal =
      typeof meta?.sequence === 'number'
        ? meta.sequence
        : typeof meta?.eventSeq === 'number'
          ? meta.eventSeq
          : entry.seq;
    const enrichedMeta = {
      seq: entry.seq,
      sequence: seqVal,
      etag: String(seqVal),
      ...(meta ?? {}),
    };
    if (this.subscriptions.has(uri)) {
      this.dispatchNotification('notifications/resources/updated', {
        uri,
        _meta: enrichedMeta,
      });
    }
    if (this.subscriptions.has('verdant://alerts') && uri !== 'verdant://alerts') {
      this.dispatchNotification('notifications/resources/updated', {
        uri: 'verdant://alerts',
        _meta: { ...enrichedMeta, sourceUri: uri },
      });
    }
    this.emitLogAlert('info', 'verdant.inbox', { uri, ...enrichedMeta }, false);
    return entry;
  }

  emitResourcesListChanged(reason?: string): McpAlertEntry {
    const entry = this.pushAlert({
      kind: 'resource-list-changed',
      ...(reason ? { data: { reason } } : {}),
    });
    this.dispatchNotification('notifications/resources/list_changed', {
      _meta: { seq: entry.seq, ...(reason ? { reason } : {}) },
    });
    return entry;
  }

  emitLogAlert(
    level: McpLogLevel,
    logger: string,
    data: Record<string, unknown>,
    recordAlert = true,
  ): void {
    if (recordAlert) {
      this.pushAlert({
        kind: level === 'warning' || level === 'error' ? 'security-refusal' : 'log',
        level,
        logger,
        data,
      });
    }
    if (MCP_LOG_SEVERITY[level] >= MCP_LOG_SEVERITY[this.minLogLevel]) {
      this.dispatchNotification('notifications/message', { level, logger, data });
    }
  }

  async readVerifiedMailboxResource(ipnsName: string): Promise<{
    readonly uri: string;
    readonly ipnsName: string;
    readonly sequence: number;
    readonly value: string;
    readonly envelope: VerdantEnvelopeV2;
  }> {
    const clean = ipnsName.trim();
    if (!/^k51[a-z0-9]+$/i.test(clean) && !/^bafzaa[a-z2-7]+$/i.test(clean)) {
      const reason = `refused: invalid IPNS mailbox name "${clean}"`;
      this.emitLogAlert('warning', 'verdant.security', { uri: `verdant://mailbox/${clean}`, reason });
      throw new Error(reason);
    }
    const url = ipnsHeadReadUrl(this.delegatedRoutingUrl, clean, IPNS_READ_VIA_HOST);
    let resp = await this.fetchImpl(url, {
      headers: { Accept: 'application/vnd.ipfs.ipns-record', 'Cache-Control': 'no-cache', Origin: VERDANT_UI_ORIGIN },
    });
    const age = resp.headers?.get?.('age');
    if (resp.ok && age && Number(age) > 60) {
      resp = await this.fetchImpl(url, {
        headers: { Accept: 'application/vnd.ipfs.ipns-record', 'Cache-Control': 'no-cache', Origin: VERDANT_UI_ORIGIN },
      });
    }
    if (!resp.ok) {
      throw new Error(`refused: IPNS lookup failed for ${clean} (HTTP ${resp.status})`);
    }
    const bytes = new Uint8Array(await resp.arrayBuffer());
    let decoded;
    try {
      decoded = await verifyAndDecodeIpnsV2Record(clean, bytes);
    } catch (err) {
      const reason = err instanceof Error ? err.message : 'refused: invalid IPNS V2 record signature';
      this.emitLogAlert('warning', 'verdant.security', { uri: `verdant://mailbox/${clean}`, reason });
      throw new Error(reason);
    }
    if (!decoded.ok || !decoded.value) {
      const reason = `refused ERR_BAD_RECORD: ${decoded.reason ?? 'invalid IPNS V2 record signature'}`;
      this.emitLogAlert('warning', 'verdant.security', {
        code: 'ERR_BAD_RECORD',
        uri: `verdant://mailbox/${clean}`,
        reason,
      });
      throw new Error(reason);
    }
    const cid = decoded.value.replace(/^\/ipfs\//, '');
    const seqNum = Number(decoded.sequence ?? 0);
    const payloadBytes = decodeIdentityCidV1(cid);
    const envelope = JSON.parse(new TextDecoder().decode(payloadBytes)) as VerdantEnvelopeV2;
    const verdict = await verifyEnvelopeV2(envelope);
    if (!verdict.ok) {
      const code =
        verdict.code === 'ERR_DIGEST_MISMATCH' ||
        verdict.code === 'ERR_BAD_SIGNATURE' ||
        verdict.code === 'ERR_NON_MEMBER'
          ? verdict.code
          : 'ERR_BAD_SIGNATURE';
      const reason = `refused ${code}: ${verdict.reason ?? 'envelope verification failed'}`;
      this.emitLogAlert('warning', 'verdant.security', {
        code,
        uri: `verdant://mailbox/${clean}`,
        sequence: seqNum,
        envelopeId: envelope?.id ?? 'unknown',
        reason,
      });
      throw new Error(reason);
    }
    this.followedMailboxes.add(clean);
    return {
      uri: `verdant://mailbox/${clean}`,
      ipnsName: clean,
      sequence: seqNum,
      value: decoded.value,
      envelope,
    };
  }

  async pollSubscribedMailboxesOnce(): Promise<number> {
    let updates = 0;
    const targets = new Set<string>();
    for (const uri of this.subscriptions) {
      if (uri.startsWith('verdant://mailbox/')) {
        targets.add(uri.slice('verdant://mailbox/'.length));
      } else if (uri === 'verdant://alerts') {
        for (const m of this.followedMailboxes) targets.add(m);
      }
    }
    for (const ipnsName of targets) {
      try {
        const res = await this.readVerifiedMailboxResource(ipnsName);
        const prevSeq = this.mailboxSeqCache.get(ipnsName);
        if (prevSeq === undefined || res.sequence > prevSeq) {
          this.mailboxSeqCache.set(ipnsName, res.sequence);
          if (prevSeq !== undefined || this.subscriptions.has(`verdant://mailbox/${ipnsName}`)) {
            this.emitResourceUpdated(`verdant://mailbox/${ipnsName}`, {
              sequence: res.sequence,
              envelopeId: res.envelope.id,
              senderPrismId: res.envelope.senderPrismId,
              payloadKind: res.envelope.payloadKind,
            });
            updates += 1;
          }
        }
      } catch {
        // Security refusals already emitted via notifications/message (warning); transient HTTP errors retry next cycle
      }
    }
    return updates;
  }

  private ensureSubscriptionWatcher(): void {
    if (this.subscriptionPollIntervalMs <= 0 || this.subscriptionTimer || this.subscriptions.size === 0) {
      return;
    }
    this.subscriptionTimer = setInterval(() => {
      void this.pollSubscribedMailboxesOnce();
    }, this.subscriptionPollIntervalMs);
    this.subscriptionTimer.unref?.();
  }

  dispose(): void {
    if (this.subscriptionTimer) {
      clearInterval(this.subscriptionTimer);
      this.subscriptionTimer = null;
    }
    this.subscriptions.clear();
    this.studioAdapter?.dispose();
  }

  async syncGitHubIdentityStream(label = 'verdant-mcp-agent'): Promise<{
    readonly gistId: string;
    readonly handle: string;
    readonly agentPrismId: string;
    readonly syncTopic: string;
    readonly rendezvousTopic: string;
    readonly stitchRelay: string;
    readonly devices: readonly IdentityStreamDeviceRecord[];
  }> {
    const id = await this.ensureInitialized();
    const user = await this.github.getUser();
    const existing = await this.github.findStreamGist();

    let gistId: string;
    let prevDoc: Partial<IdentityStreamDocument> | null = null;
    if (existing) {
      gistId = existing.gistId;
      try {
        prevDoc = JSON.parse(existing.content) as Partial<IdentityStreamDocument>;
      } catch {
        prevDoc = null;
      }
    } else {
      const placeholder: IdentityStreamDocument = {
        spec: IDENTITY_STREAM_SPEC,
        stream: 'github',
        handle: user.login,
        githubUserId: user.id,
        syncTopic: '',
        rendezvousTopic: '',
        stitchRelay: STITCH_RELAY_URL,
        devices: [],
        updatedAt: new Date().toISOString(),
      };
      const created = await this.github.createStreamGist(`${JSON.stringify(placeholder, null, 2)}\n`);
      gistId = created.gistId;
    }

    const syncHash = (await sha256Hex(te.encode(`${gistId}:${user.login}:verdant-sync-v1`))).slice(0, 24);
    const rendHash = (await sha256Hex(te.encode(`${gistId}:${user.login}:verdant-rendezvous-v1`))).slice(0, 24);
    const syncTopic = `prism-sync-${syncHash}`;
    const rendezvousTopic = `prism-rendezvous-${rendHash}`;
    const updatedAt = new Date().toISOString();

    const unsignedDevice = {
      prismId: id.prismId,
      role: 'agent' as const,
      label,
      deviceId: id.serviceInstanceId,
      publicKeyJwk: id.publicKeyJwk,
      stitchRelay: STITCH_RELAY_URL,
      syncTopic,
      rendezvousTopic,
      updatedAt,
    };
    const signatureHex = await signBytesEcdsa(id, te.encode(canonicalJson(unsignedDevice)));
    const selfRecord: IdentityStreamDeviceRecord = { ...unsignedDevice, signatureHex };

    const priorDevices = Array.isArray(prevDoc?.devices) ? prevDoc.devices : [];
    const mergedDevices = [
      ...priorDevices.filter(
        (d) =>
          d.deviceId !== id.serviceInstanceId &&
          d.prismId !== id.prismId &&
          !(d.role === 'agent' && d.label === label),
      ),
      selfRecord,
    ];

    const doc: IdentityStreamDocument = {
      spec: IDENTITY_STREAM_SPEC,
      stream: 'github',
      handle: user.login,
      githubUserId: user.id,
      syncTopic,
      rendezvousTopic,
      stitchRelay: STITCH_RELAY_URL,
      devices: mergedDevices,
      updatedAt,
    };

    await this.github.updateStreamGist(gistId, `${JSON.stringify(doc, null, 2)}\n`);
    this.streamState = { gistId, doc, lastPollId: this.streamState?.lastPollId };
    writeFileSync(this.streamStatePath, `${JSON.stringify(this.streamState, null, 2)}\n`);

    // Announce agent presence on the sealed Stitch sync topic (best-effort)
    try {
      await this.relay.publish(syncTopic, {
        type: 'verdant/identity-presence/1',
        handle: user.login,
        device: selfRecord,
      });
    } catch {
      // Relay offline; gist discovery still persisted
    }

    return {
      gistId,
      handle: user.login,
      agentPrismId: id.prismId,
      syncTopic,
      rendezvousTopic,
      stitchRelay: STITCH_RELAY_URL,
      devices: mergedDevices,
    };
  }

  async createThread(params: {
    readonly title: string;
    readonly cardinality: ThreadCardinality;
    readonly participants?: readonly ThreadParticipant[];
  }): Promise<UniversalThreadRecord> {
    const id = await this.ensureInitialized();
    const baseParticipants: ThreadParticipant[] =
      params.participants && params.participants.length > 0
        ? [...params.participants]
        : [{ prismId: id.prismId, kind: 'agent', label: 'verdant-mcp' }];

    if (!baseParticipants.some((p) => p.prismId === id.prismId)) {
      baseParticipants.push({ prismId: id.prismId, kind: 'agent', label: 'verdant-mcp' });
    }
    if (params.cardinality === 'self' && baseParticipants.length !== 1) {
      throw new Error('refused: self thread must have exactly 1 participant');
    }
    if (params.cardinality === 'dyadic' && baseParticipants.length !== 2) {
      throw new Error('refused: dyadic (1:1) thread must have exactly 2 participants');
    }
    if (params.cardinality === 'multi-party' && baseParticipants.length < 3) {
      throw new Error('refused: multi-party (RFC 9420 MLS) thread requires 3 or more participants');
    }

    const now = new Date().toISOString();
    const threadId = `thr-${blake3Digest(canonicalJson({ title: params.title, now, p: baseParticipants })).slice(7, 19)}`;
    const record: UniversalThreadRecord = {
      schema: 'verdant/universal-thread/1',
      id: threadId,
      title: params.title.trim(),
      cardinality: params.cardinality,
      mlsEpoch: 1,
      participants: baseParticipants,
      createdAt: now,
      updatedAt: now,
    };
    writeFileSync(join(this.threadsDir, `${threadId}.json`), `${JSON.stringify(record, null, 2)}\n`);
    this.emitResourcesListChanged(`thread-created:${threadId}`);
    await this.publishThreadPayloadSealed(id, threadId, {
      type: 'verdant/thread-created/1',
      thread: record,
    });

    if (this.streamState?.doc.syncTopic) {
      try {
        await this.relay.publish(this.streamState.doc.syncTopic, {
          type: 'verdant/thread-created/1',
          thread: record,
        });
      } catch {
        // Relay optional when offline
      }
    }
    return record;
  }

  private async publishRelayPayloadToPublicIpns(
    id: PrismInstanceIdentity,
    destinationKeyId: string,
    relayPayload: Readonly<Record<string, unknown>>,
    opts?: { readonly unlinkPrev?: boolean; readonly payloadKind?: 'thread-event' | 'mls-ciphertext' | 'catalog-pin' },
  ): Promise<void> {
    const keyPath = join(this.dataDir, 'ipns-mailbox-key.json');
    if (!existsSync(keyPath)) return;
    try {
      const mbKey = JSON.parse(readFileSync(keyPath, 'utf8')) as {
        readonly ipnsName: string;
        readonly privateKeyJwk: JsonWebKey;
      };
      const headPath = join(this.dataDir, 'ipns-mailbox-head.json');
      let prevState: {
        readonly sequence: number;
        readonly envelopeId: string;
        readonly digest: string;
        readonly envelopeJson: string;
      } | null = null;
      if (existsSync(headPath)) {
        try {
          prevState = JSON.parse(readFileSync(headPath, 'utf8'));
        } catch {
          prevState = null;
        }
      }
      // Another writer holding this mailbox key may have advanced the head: adopt the live
      // head so the next record's sequence is higher and its prev link names the real head.
      try {
        const wasFollowed = this.followedMailboxes.has(mbKey.ipnsName);
        const live = await this.readVerifiedMailboxResource(mbKey.ipnsName);
        if (!wasFollowed) this.followedMailboxes.delete(mbKey.ipnsName);
        if (live.sequence > (prevState?.sequence ?? 0)) {
          prevState = {
            sequence: live.sequence,
            envelopeId: live.envelope.id,
            digest: live.envelope.digest,
            envelopeJson: JSON.stringify(live.envelope),
          };
        }
      } catch {
        // No readable live head (new mailbox or offline): keep the local head.
      }
      let prevField: Record<string, unknown> | undefined;
      if (!opts?.unlinkPrev && prevState?.envelopeJson && prevState.sequence > 0) {
        const prevRaw = te.encode(prevState.envelopeJson);
        const kpPrev = await createEd25519IpnsKeypair();
        const prevRec = await createSignedIpnsV2Record({
          privateKeyJwk: kpPrev.privateKeyJwk,
          value: `/ipfs/${encodeIdentityCidV1(prevRaw)}`,
          sequence: 1,
          ttlMs: 60_000,
          v2Only: true,
        });
        await this.fetchImpl(`${this.delegatedRoutingUrl}/routing/v1/ipns/${encodeURIComponent(kpPrev.ipnsName)}`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/vnd.ipfs.ipns-record' },
          body: new Uint8Array(prevRec),
        });
        const prevSha = await sha256Hex(prevRaw);
        prevField = {
          seq: prevState.sequence,
          id: prevState.envelopeId,
          digest: prevState.digest,
          sha256: prevSha,
          parts: [{ ipns: kpPrev.ipnsName, bytes: prevRaw.byteLength, sha256: prevSha }],
        };
      }
      const nextSeq = (prevState?.sequence ?? 0) + 1;
      // SECURITY: Never write private syncTopic into a public IPNS record — always use threadId or mailbox key id!
      const signEnv = (body: Record<string, unknown>) =>
        createSignedEnvelopeV2(id, {
          destinationKeyId,
          deliveryClass: 'persistent',
          payloadKind: opts?.payloadKind ?? 'thread-event',
          payload: {
            ipnsMailbox: mbKey.ipnsName,
            ...(prevField ? { prev: prevField } : {}),
            ...body,
          },
        });
      let env = await signEnv({ relayPayload });
      let envJson = JSON.stringify(env);
      if (te.encode(envJson).byteLength > MAX_INLINE_ENVELOPE_BYTES || keyOrderConflict(relayPayload) !== null) {
        // Too large for a head record or contains locale-ambiguous map keys (e.g. hex recipient Prism IDs):
        // address the payload by sha256 in immutable parts.
        const payloadBytes = te.encode(JSON.stringify(relayPayload));
        const stored = await publishV2OnlyParts(this.delegatedRoutingUrl, payloadBytes, this.fetchImpl);
        env = await signEnv({
          relayPayloadRef: { sha256: stored.sha256, bytes: payloadBytes.byteLength, parts: stored.parts },
        });
        envJson = JSON.stringify(env);
      }
      const rec = await createSignedIpnsV2Record({
        privateKeyJwk: mbKey.privateKeyJwk,
        value: `/ipfs/${encodeIdentityCidV1(te.encode(envJson))}`,
        sequence: nextSeq,
        ttlMs: 60_000,
        v2Only: true,
      });
      const putRes = await this.fetchImpl(
        `${this.delegatedRoutingUrl}/routing/v1/ipns/${encodeURIComponent(mbKey.ipnsName)}`,
        {
          method: 'PUT',
          headers: { 'Content-Type': 'application/vnd.ipfs.ipns-record' },
          body: new Uint8Array(rec),
        },
      );
      if (!putRes.ok) {
        this.emitLogAlert('warning', 'verdant.mailbox', {
          uri: `verdant://mailbox/${mbKey.ipnsName}`,
          reason: `head publish refused (HTTP ${putRes.status}, ${te.encode(envJson).byteLength} B envelope)`,
        });
      }
      if (putRes.ok) {
        writeFileSync(
          headPath,
          `${JSON.stringify(
            {
              ipnsName: mbKey.ipnsName,
              sequence: nextSeq,
              envelopeId: env.id,
              digest: env.digest,
              envelopeJson: envJson,
            },
            null,
            2,
          )}\n`,
        );
      }
    } catch {
      // Offline tolerance
    }
  }

  private lastDelivery: McpDeliveryStatus | null = null;
  private readonly seenIpnsEnvelopeDigests = new Set<string>();
  /** Verified envelopes whose `relayPayloadRef` parts could not be read yet; durably persisted and retried on every sync. */
  private readonly unresolvedIpnsEnvelopes = new Map<string, PersistedQueuedEnvelope>();
  /** Verified envelopes deferred due to membership mismatch while peer predecessor gaps or epoch drift remain open. */
  private readonly deferredMembershipEnvelopes = new Map<string, PersistedQueuedEnvelope>();
  private syncStateLoadedForReader: string | null = null;
  private readonly mailboxCheckpoints = new Map<string, MutableMailboxCheckpoint>();
  private readonly staleEpochThreads = new Map<string, ThreadEpochDriftInfo>();

  private ensureSyncStateLoaded(readerPrismId: string): void {
    if (this.syncStateLoadedForReader === readerPrismId) return;
    this.syncStateLoadedForReader = readerPrismId;
    this.mailboxCheckpoints.clear();
    this.staleEpochThreads.clear();
    this.unresolvedIpnsEnvelopes.clear();
    this.deferredMembershipEnvelopes.clear();
    if (!existsSync(this.ipnsSyncStatePath)) return;
    try {
      const parsed = JSON.parse(readFileSync(this.ipnsSyncStatePath, 'utf8')) as Partial<McpIpnsSyncStateSnapshot>;
      if (parsed.schema !== IPNS_SYNC_STATE_SCHEMA) return;
      // Bind durable checkpoint state strictly to the authorized reader scope.
      if (typeof parsed.readerPrismId !== 'string' || parsed.readerPrismId !== readerPrismId) return;
      if (parsed.mailboxes && typeof parsed.mailboxes === 'object') {
        for (const [mbKey, raw] of Object.entries(parsed.mailboxes)) {
          if (!raw || typeof raw !== 'object') continue;
          const mailbox = typeof raw.mailbox === 'string' && /^k51[a-z0-9]+$/i.test(raw.mailbox) ? raw.mailbox : mbKey;
          if (!/^k51[a-z0-9]+$/i.test(mailbox)) continue;
          const unresolved: McpIpnsPrevLocator[] = [];
          if (Array.isArray(raw.unresolvedPredecessors)) {
            for (const item of raw.unresolvedPredecessors) {
              const norm = normalizePrevLocator(item);
              if (norm) unresolved.push(norm);
            }
          }
          const seenAbove = new Set<string>();
          if (Array.isArray(raw.seenAboveGapDigests)) {
            for (const d of raw.seenAboveGapDigests) {
              if (typeof d === 'string' && d) seenAbove.add(d);
            }
          }
          const cp: MutableMailboxCheckpoint = {
            mailbox,
            ...(typeof raw.contiguousDigest === 'string' && raw.contiguousDigest
              ? { contiguousDigest: raw.contiguousDigest }
              : {}),
            ...(typeof raw.contiguousSeq === 'number' && Number.isFinite(raw.contiguousSeq)
              ? { contiguousSeq: Math.floor(raw.contiguousSeq) }
              : {}),
            ...(typeof raw.latestHeadDigest === 'string' && raw.latestHeadDigest
              ? { latestHeadDigest: raw.latestHeadDigest }
              : {}),
            ...(typeof raw.latestHeadSeq === 'number' && Number.isFinite(raw.latestHeadSeq)
              ? { latestHeadSeq: Math.floor(raw.latestHeadSeq) }
              : {}),
            seenAboveGapDigests: seenAbove,
            unresolvedPredecessors: dedupePrevLocators(unresolved).slice(0, this.maxUnresolvedPredecessorsPerPeer),
            coverageTruncated: raw.coverageTruncated === true,
          };
          this.mailboxCheckpoints.set(mailbox, cp);
          if (cp.contiguousDigest) this.seenIpnsEnvelopeDigests.add(cp.contiguousDigest);
          if (cp.latestHeadDigest) this.seenIpnsEnvelopeDigests.add(cp.latestHeadDigest);
          for (const d of cp.seenAboveGapDigests) this.seenIpnsEnvelopeDigests.add(d);
        }
      }
      if (Array.isArray(parsed.unresolvedPayloadEnvelopes)) {
        for (const item of parsed.unresolvedPayloadEnvelopes.slice(0, this.maxUnresolvedPayloadEnvelopes)) {
          if (
            !item ||
            typeof item !== 'object' ||
            typeof item.digest !== 'string' ||
            !item.digest ||
            item.envelope?.schema !== 'verdant/envelope/2' ||
            item.envelope.digest !== item.digest
          ) {
            continue;
          }
          const hasRef = Boolean((item.envelope.payload as { relayPayloadRef?: unknown } | undefined)?.relayPayloadRef);
          if (!hasRef) continue;
          const mailbox =
            typeof item.mailbox === 'string' && /^k51[a-z0-9]+$/i.test(item.mailbox) ? item.mailbox : undefined;
          this.unresolvedIpnsEnvelopes.set(item.digest, {
            digest: item.digest,
            ...(mailbox ? { mailbox } : {}),
            envelope: item.envelope,
          });
          this.seenIpnsEnvelopeDigests.add(item.digest);
        }
      }
      if (Array.isArray(parsed.deferredMembershipEnvelopes)) {
        for (const item of parsed.deferredMembershipEnvelopes.slice(0, this.maxDeferredMembershipEnvelopes)) {
          if (
            !item ||
            typeof item !== 'object' ||
            typeof item.digest !== 'string' ||
            !item.digest ||
            item.envelope?.schema !== 'verdant/envelope/2' ||
            item.envelope.digest !== item.digest
          ) {
            continue;
          }
          const mailbox =
            typeof item.mailbox === 'string' && /^k51[a-z0-9]+$/i.test(item.mailbox) ? item.mailbox : undefined;
          this.deferredMembershipEnvelopes.set(item.digest, {
            digest: item.digest,
            ...(mailbox ? { mailbox } : {}),
            ...(typeof item.threadId === 'string' && item.threadId ? { threadId: item.threadId } : {}),
            envelope: item.envelope,
          });
          this.seenIpnsEnvelopeDigests.add(item.digest);
        }
      }
      if (parsed.staleEpochThreads && typeof parsed.staleEpochThreads === 'object') {
        for (const [threadId, drift] of Object.entries(parsed.staleEpochThreads)) {
          if (
            !drift ||
            typeof drift !== 'object' ||
            typeof drift.threadId !== 'string' ||
            !Number.isFinite(drift.localEpoch) ||
            !Number.isFinite(drift.observedEpoch) ||
            drift.observedEpoch <= drift.localEpoch
          ) {
            continue;
          }
          const held = this.readThread(threadId);
          if (held && held.mlsEpoch >= drift.observedEpoch) continue;
          this.staleEpochThreads.set(threadId, {
            threadId,
            localEpoch: held ? held.mlsEpoch : drift.localEpoch,
            observedEpoch: drift.observedEpoch,
            observedEventId: String(drift.observedEventId ?? 'unknown'),
            observedSenderPrismId: String(drift.observedSenderPrismId ?? 'unknown'),
            reason: 'higher-event-epoch',
            detectedAt: typeof drift.detectedAt === 'string' ? drift.detectedAt : new Date().toISOString(),
          });
        }
      }
    } catch {
      // Ignore corrupt optional sync state file
    }
  }

  private getOrCreateMailboxCheckpoint(mailbox: string): MutableMailboxCheckpoint {
    let cp = this.mailboxCheckpoints.get(mailbox);
    if (!cp) {
      cp = {
        mailbox,
        seenAboveGapDigests: new Set<string>(),
        unresolvedPredecessors: [],
        coverageTruncated: false,
      };
      this.mailboxCheckpoints.set(mailbox, cp);
    }
    return cp;
  }

  private persistSyncState(): void {
    const readerPrismId = this.syncStateLoadedForReader ?? this.identity?.prismId;
    if (!readerPrismId) return;
    const mailboxes: Record<string, PersistedMailboxCheckpoint> = {};
    for (const [mb, cp] of this.mailboxCheckpoints.entries()) {
      mailboxes[mb] = {
        mailbox: cp.mailbox,
        ...(cp.contiguousDigest ? { contiguousDigest: cp.contiguousDigest } : {}),
        ...(cp.contiguousSeq !== undefined ? { contiguousSeq: cp.contiguousSeq } : {}),
        ...(cp.latestHeadDigest ? { latestHeadDigest: cp.latestHeadDigest } : {}),
        ...(cp.latestHeadSeq !== undefined ? { latestHeadSeq: cp.latestHeadSeq } : {}),
        seenAboveGapDigests: Array.from(cp.seenAboveGapDigests),
        unresolvedPredecessors: [...cp.unresolvedPredecessors],
        ...(cp.coverageTruncated ? { coverageTruncated: true } : {}),
      };
    }
    const staleEpochThreads: Record<string, ThreadEpochDriftInfo> = {};
    for (const [tid, drift] of this.staleEpochThreads.entries()) {
      staleEpochThreads[tid] = drift;
    }
    const unresolvedPayloadEnvelopes = Array.from(this.unresolvedIpnsEnvelopes.values());
    const deferredMembershipEnvelopes = Array.from(this.deferredMembershipEnvelopes.values());
    const doc: McpIpnsSyncStateSnapshot = {
      schema: IPNS_SYNC_STATE_SCHEMA,
      readerPrismId,
      mailboxes,
      staleEpochThreads,
      ...(unresolvedPayloadEnvelopes.length > 0 ? { unresolvedPayloadEnvelopes } : {}),
      ...(deferredMembershipEnvelopes.length > 0 ? { deferredMembershipEnvelopes } : {}),
    };
    try {
      mkdirSync(this.dataDir, { recursive: true });
      writeJsonAtomic(this.ipnsSyncStatePath, doc);
    } catch {
      // Non-fatal persistence failure when dataDir is read-only
    }
  }

  /** Pending incomplete `prev` cursors per peer mailbox (resumed on subsequent polls and across restarts). */
  getResumePrevByPeer(): Readonly<Record<string, readonly McpIpnsPrevLocator[]>> {
    if (this.identity?.prismId) this.ensureSyncStateLoaded(this.identity.prismId);
    const out: Record<string, readonly McpIpnsPrevLocator[]> = {};
    for (const [mb, cp] of this.mailboxCheckpoints.entries()) {
      if (cp.unresolvedPredecessors.length > 0) {
        out[mb] = [...cp.unresolvedPredecessors];
      }
    }
    return out;
  }

  /** Threads where a cryptographically verified member event carried an epoch higher than the held thread record. */
  getStaleEpochThreads(): Readonly<Record<string, ThreadEpochDriftInfo>> {
    if (this.identity?.prismId) this.ensureSyncStateLoaded(this.identity.prismId);
    const out: Record<string, ThreadEpochDriftInfo> = {};
    for (const tid of this.staleEpochThreads.keys()) {
      const active = this.getActiveThreadEpochDrift(tid);
      if (active) out[tid] = active;
    }
    return out;
  }

  /** Full durable IPNS sync checkpoint snapshot for inspection and auditing (contains zero private keys). */
  getIpnsSyncState(): McpIpnsSyncStateSnapshot {
    if (this.identity?.prismId) this.ensureSyncStateLoaded(this.identity.prismId);
    const mailboxes: Record<string, PersistedMailboxCheckpoint> = {};
    for (const [mb, cp] of this.mailboxCheckpoints.entries()) {
      mailboxes[mb] = {
        mailbox: cp.mailbox,
        ...(cp.contiguousDigest ? { contiguousDigest: cp.contiguousDigest } : {}),
        ...(cp.contiguousSeq !== undefined ? { contiguousSeq: cp.contiguousSeq } : {}),
        ...(cp.latestHeadDigest ? { latestHeadDigest: cp.latestHeadDigest } : {}),
        ...(cp.latestHeadSeq !== undefined ? { latestHeadSeq: cp.latestHeadSeq } : {}),
        seenAboveGapDigests: Array.from(cp.seenAboveGapDigests),
        unresolvedPredecessors: [...cp.unresolvedPredecessors],
        ...(cp.coverageTruncated ? { coverageTruncated: true } : {}),
      };
    }
    const unresolvedPayloadEnvelopes = Array.from(this.unresolvedIpnsEnvelopes.values());
    const deferredMembershipEnvelopes = Array.from(this.deferredMembershipEnvelopes.values());
    return {
      schema: IPNS_SYNC_STATE_SCHEMA,
      readerPrismId: this.syncStateLoadedForReader ?? this.identity?.prismId ?? '',
      mailboxes,
      staleEpochThreads: this.getStaleEpochThreads(),
      ...(unresolvedPayloadEnvelopes.length > 0 ? { unresolvedPayloadEnvelopes } : {}),
      ...(deferredMembershipEnvelopes.length > 0 ? { deferredMembershipEnvelopes } : {}),
    };
  }

  getLastDelivery(): McpDeliveryStatus | null {
    return this.lastDelivery;
  }

  private getActiveThreadEpochDrift(threadId: string): ThreadEpochDriftInfo | null {
    const drift = this.staleEpochThreads.get(threadId);
    if (!drift) return null;
    const held = this.readThread(threadId);
    if (held && held.mlsEpoch >= drift.observedEpoch) {
      this.staleEpochThreads.delete(threadId);
      this.persistSyncState();
      return null;
    }
    if (held && held.mlsEpoch > drift.localEpoch) {
      const updated: ThreadEpochDriftInfo = { ...drift, localEpoch: held.mlsEpoch };
      this.staleEpochThreads.set(threadId, updated);
      return updated;
    }
    return drift;
  }

  private recordThreadEpochDrift(drift: ThreadEpochDriftInfo): void {
    const prev = this.staleEpochThreads.get(drift.threadId);
    if (prev && prev.observedEpoch >= drift.observedEpoch && prev.localEpoch === drift.localEpoch) {
      return;
    }
    const merged: ThreadEpochDriftInfo = prev
      ? {
          ...drift,
          observedEpoch: Math.max(prev.observedEpoch, drift.observedEpoch),
          localEpoch: Math.max(prev.localEpoch, drift.localEpoch),
        }
      : drift;
    this.staleEpochThreads.set(drift.threadId, merged);
    this.persistSyncState();
    this.bus.emit({
      name: 'mcp.thread.epoch_drift',
      endpointKind: 'observer',
      endpointId: 'verdant-mcp',
      status: 'error',
      attributes: {
        threadId: merged.threadId,
        localEpoch: merged.localEpoch,
        observedEpoch: merged.observedEpoch,
        observedEventId: merged.observedEventId,
        observedSenderPrismId: merged.observedSenderPrismId,
      },
    });
    this.emitLogAlert('warning', 'verdant.sync', {
      code: 'ERR_STALE_THREAD_EPOCH',
      uri: `verdant://thread/${merged.threadId}`,
      threadId: merged.threadId,
      localEpoch: merged.localEpoch,
      observedEpoch: merged.observedEpoch,
      observedEventId: merged.observedEventId,
      observedSenderPrismId: merged.observedSenderPrismId,
      reason: `local thread ${merged.threadId} epoch ${merged.localEpoch} is behind verified epoch ${merged.observedEpoch}`,
    });
  }

  private reconcileEpochDriftAfterThreadUpdate(thread: UniversalThreadRecord): void {
    const drift = this.staleEpochThreads.get(thread.id);
    if (!drift) return;
    if (thread.mlsEpoch >= drift.observedEpoch) {
      this.staleEpochThreads.delete(thread.id);
      this.persistSyncState();
    } else if (thread.mlsEpoch > drift.localEpoch) {
      this.staleEpochThreads.set(thread.id, { ...drift, localEpoch: thread.mlsEpoch });
      this.persistSyncState();
    }
  }

  private hasPendingPredecessorForThread(threadId: string, selfPrismId: string): boolean {
    const thread = this.readThread(threadId);
    if (!thread) return false;
    const profiles = this.getStudioAdapter().readPeerProfilesForFollow();
    const revoked = this.getRevokedHelperPrismIds();
    for (const p of thread.participants) {
      if (p.prismId === selfPrismId || revoked.has(p.prismId)) continue;
      const hint = p.ipnsMailbox;
      const mb =
        profiles[p.prismId]?.ipnsMailbox ??
        (typeof hint === 'string' && IPNS_MAILBOX_HINT_RE.test(hint) ? hint : undefined);
      if (mb && (this.mailboxCheckpoints.get(mb)?.unresolvedPredecessors.length ?? 0) > 0) {
        return true;
      }
    }
    for (const mb of this.followedMailboxes) {
      if ((this.mailboxCheckpoints.get(mb)?.unresolvedPredecessors.length ?? 0) > 0) {
        return true;
      }
    }
    return false;
  }

  /**
   * Thread traffic leaves this node only sealed to every participant. When a participant's key is
   * not held, OR when a verified member event has proven our local thread epoch is stale, the
   * payload is kept here as a draft instead of being published in the clear or to a stale roster.
   */
  private async publishThreadPayloadSealed(
    id: PrismInstanceIdentity,
    threadId: string,
    inner: Readonly<Record<string, unknown>>,
    opts?: {
      readonly senderPrismId?: string;
      readonly skipPersistHeld?: boolean;
      readonly frozenAudience?: readonly string[];
      readonly frozenEpoch?: number;
    },
  ): Promise<McpDeliveryStatus> {
    this.ensureSyncStateLoaded(id.prismId);
    const thread = this.readThread(threadId);
    const participants = thread ? thread.participants.map((p) => p.prismId) : [];
    const currentAudience = audienceOfParticipants(thread?.participants ?? []);
    const senderPrismId = opts?.senderPrismId ?? id.prismId;
    if (thread && !thread.participants.some((p) => p.prismId === senderPrismId || p.prismId === id.prismId)) {
      const reason = `refused ERR_NOT_THREAD_MEMBER: ${senderPrismId} is not a current participant of ${threadId}`;
      this.emitLogAlert('warning', 'verdant.security', {
        code: 'ERR_NOT_THREAD_MEMBER',
        uri: `verdant://thread/${threadId}`,
        threadId,
        senderPrismId,
        reason,
      });
      return {
        state: 'held',
        waitingForKeys: [],
        code: 'ERR_NOT_THREAD_MEMBER',
        reason,
      };
    }
    const missing = thread
      ? this.getStudioAdapter().missingRecipientKeys(participants, id.prismId)
      : ['(thread record not held)'];

    // Never seal outbound traffic to a thread whose local roster is known to be behind a verified epoch.
    const drift = this.getActiveThreadEpochDrift(threadId);
    if (drift && (!thread || thread.mlsEpoch < drift.observedEpoch)) {
      const localEpoch = thread?.mlsEpoch ?? drift.localEpoch;
      const reason = `refused ERR_STALE_THREAD_EPOCH: thread ${threadId} local epoch ${localEpoch} is behind verified observed epoch ${drift.observedEpoch}; holding outbound draft until roster converges`;
      this.emitLogAlert('warning', 'verdant.sync', {
        code: 'ERR_STALE_THREAD_EPOCH',
        uri: `verdant://thread/${threadId}`,
        threadId,
        localEpoch,
        observedEpoch: drift.observedEpoch,
        rosterStale: true,
        reason,
      });
      if (!opts?.skipPersistHeld) {
        const entry: HeldSendRecord = {
          threadId,
          inner,
          waitingForKeys: missing,
          audience: opts?.frozenAudience ?? currentAudience,
          mlsEpoch: opts?.frozenEpoch ?? localEpoch,
          rosterStale: true,
          observedEpoch: drift.observedEpoch,
          needsReview: true,
          at: new Date().toISOString(),
        };
        appendFileSync(join(this.dataDir, HELD_SENDS_FILE), `${JSON.stringify(entry)}\n`);
      }
      return {
        state: 'held',
        waitingForKeys: missing,
        rosterStale: true,
        code: 'ERR_STALE_THREAD_EPOCH',
        reason,
        localEpoch,
        observedEpoch: drift.observedEpoch,
      };
    }

    const sealed = missing.length
      ? null
      : await this.getStudioAdapter().sealChatForParticipants({ threadId, participantPrismIds: participants, innerPayload: inner });
    if (!sealed) {
      const waitingForKeys = missing.length ? missing : participants.filter((p) => p !== id.prismId);
      if (!opts?.skipPersistHeld) {
        const entry: HeldSendRecord = {
          threadId,
          inner,
          waitingForKeys,
          audience: opts?.frozenAudience ?? currentAudience,
          mlsEpoch: opts?.frozenEpoch ?? thread?.mlsEpoch,
          at: new Date().toISOString(),
        };
        appendFileSync(join(this.dataDir, HELD_SENDS_FILE), `${JSON.stringify(entry)}\n`);
      }
      return { state: 'held', waitingForKeys };
    }
    await this.publishRelayPayloadToPublicIpns(
      id,
      threadId,
      { type: ENCRYPTED_CHAT_SCHEMA, sealedChat: sealed },
      { payloadKind: 'mls-ciphertext' },
    );
    return { state: 'sealed' };
  }

  /**
   * Sends every held draft whose recipients' keys are now held AND whose frozen audience still
   * matches the current signed roster. Drafts written under an earlier roster (or held due to
   * epoch drift) stay held under their original audience for explicit review instead of being
   * silently re-sealed to newly added participants.
   */
  async retryHeldSends(): Promise<{ readonly sent: number; readonly held: number }> {
    const path = join(this.dataDir, HELD_SENDS_FILE);
    if (!existsSync(path)) return { sent: 0, held: 0 };
    const id = await this.ensureInitialized();
    this.ensureSyncStateLoaded(id.prismId);
    const lines = readFileSync(path, 'utf8').split('\n').filter((l) => l.trim());
    const remaining: HeldSendRecord[] = [];
    let sent = 0;
    for (const line of lines) {
      let held: HeldSendRecord;
      try {
        held = JSON.parse(line) as HeldSendRecord;
      } catch {
        continue;
      }
      const thread = this.readThread(held.threadId);
      const currentAudience = thread ? audienceOfParticipants(thread.participants) : [];
      const frozenAudience = Array.isArray(held.audience) ? [...held.audience].sort() : null;
      const audienceChanged =
        Boolean(frozenAudience && frozenAudience.length > 0 && thread && !sameAudience(frozenAudience, currentAudience));
      if (held.rosterStale || held.needsReview || audienceChanged) {
        remaining.push({
          ...held,
          needsReview: true,
        });
        continue;
      }
      const res = await this.publishThreadPayloadSealed(id, held.threadId, held.inner, {
        skipPersistHeld: true,
        ...(frozenAudience ? { frozenAudience } : {}),
        ...(held.mlsEpoch !== undefined ? { frozenEpoch: held.mlsEpoch } : {}),
      });
      if (res.state === 'sealed') {
        sent += 1;
      } else {
        remaining.push({
          ...held,
          waitingForKeys: res.waitingForKeys,
          ...(res.rosterStale ? { rosterStale: true, needsReview: true } : {}),
          ...(res.observedEpoch !== undefined ? { observedEpoch: res.observedEpoch } : {}),
        });
      }
    }
    const serialized = remaining.map((r) => `${JSON.stringify(r)}\n`).join('');
    const tmp = `${path}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
    writeFileSync(tmp, serialized);
    renameSync(tmp, path);
    return { sent, held: remaining.length };
  }

  private async publishThreadEventToPublicIpns(
    id: PrismInstanceIdentity,
    event: UniversalThreadEvent,
    senderPrismId?: string,
  ): Promise<void> {
    this.lastDelivery = await this.publishThreadPayloadSealed(
      id,
      event.threadId,
      {
        type: 'verdant/thread-event/1',
        event,
      },
      { senderPrismId },
    );
  }

  /** Mailboxes of the other non-revoked participants in threads this node is a member of. */
  private memberMailboxes(self: string, revoked?: ReadonlySet<string>): string[] {
    const profiles = this.getStudioAdapter().readPeerProfilesForFollow();
    const revokedSet = revoked ?? this.getRevokedHelperPrismIds();
    const out = new Set<string>();
    for (const t of this.readThreads()) {
      if (!t.participants.some((p) => p.prismId === self)) continue;
      for (const p of t.participants) {
        if (revokedSet.has(p.prismId)) continue;
        // Profile first, else the roster's mailbox hint (what is read there must still be signed by them).
        const hint = p.ipnsMailbox;
        const mb =
          profiles[p.prismId]?.ipnsMailbox ??
          (typeof hint === 'string' && IPNS_MAILBOX_HINT_RE.test(hint) ? hint : undefined);
        if (p.prismId !== self && mb) out.add(mb);
      }
    }
    return [...out];
  }

  /**
   * Discovers and ingests verified thread-created/updated records AND thread events directly
   * from participants' public-IPFS IPNS V2 mailboxes (starting with Alex's k51...zc13), walking
   * `prev` chains so fresh cloud agents with an empty DATA_DIR discover threads without ntfy.
   */
  /** Steward grants folded from every held thread; bootstraps count only from release steward keys. */
  heldStewardship(): StewardshipState {
    const rt = this as unknown as { readThreads(): { id: string }[]; readThreadEvents(t: string): UniversalThreadEvent[] };
    const events = rt.readThreads().flatMap((t) => rt.readThreadEvents(t.id));
    return foldStewardship(events as never, signedByKeys(this.owners));
  }

  private stewardLookups() {
    const s = this.heldStewardship();
    return {
      stewardsOf: (context: string, at: number) => stewardsOf(s.grants, context, at),
      threshold: (context: string) => s.thresholds[context],
    };
  }

  /** One step of a VerdantUI Space proposal (see src/engine/verdantSpaceProposals.ts). */
  async spaceProposalStep(args: Record<string, unknown>): Promise<unknown> {
    const threadId = String(args.threadId ?? '');
    const proposalId = String(args.proposalId ?? '');
    const action = String(args.action ?? '');
    const events = (this as unknown as { readThreadEvents(t: string): UniversalThreadEvent[] }).readThreadEvents(threadId);
    const self = (await this.ensureInitialized()).prismId;
    const [state] = foldSpaceProposals(
      events.filter((e) => (e.data as { proposalId?: unknown } | undefined)?.proposalId === proposalId),
      this.stewardLookups(),
    );
    const latest = state?.revisions[state.revisions.length - 1];
    const digestOf = (title: string, summary: string, body: unknown, parent: string | null) =>
      blake3Digest(canonicalJson({ proposalId, title, summary, body: body ?? {}, parent }));
    let data: Record<string, unknown>;
    let text: string;
    let kind: 'frame-update' | 'message' = 'frame-update';
    if (action === 'create') {
      if (state) throw new Error(`refused ERR_PROPOSAL_EXISTS: ${proposalId}`);
      const refiners = Array.isArray(args.refiners) ? args.refiners.map(String) : [];
      if (!refiners.includes(self)) throw new Error('refused ERR_NOT_REFINER: the creator must be one of the refiners');
      const title = String(args.title ?? '');
      const summary = String(args.summary ?? '');
      data = { schema: SPACE_PROPOSAL_SCHEMA, proposalId, context: String(args.context ?? ''), refiners, title, summary, body: args.body ?? {}, digest: digestOf(title, summary, args.body, null) };
      text = `Space proposal ${proposalId}: ${title}`;
    } else {
      if (!state || !latest) throw new Error(`refused ERR_NO_PROPOSAL: ${proposalId} is not in ${threadId}`);
      if (action === 'revise') {
        const title = String(args.title ?? latest.title);
        const summary = String(args.summary ?? latest.summary);
        data = { schema: SPACE_REVISION_SCHEMA, proposalId, revision: latest.number + 1, parent: latest.digest, title, summary, body: args.body ?? latest.body ?? {}, digest: digestOf(title, summary, args.body ?? latest.body, latest.digest) };
        text = `Revision ${latest.number + 1} of ${proposalId}`;
      } else if (action === 'agree' || action === 'promote' || action === 'sign') {
        const schema = action === 'agree' ? SPACE_AGREEMENT_SCHEMA : action === 'promote' ? SPACE_PROMOTION_SCHEMA : SPACE_STEWARD_SIGNATURE_SCHEMA;
        data = { schema, proposalId, revisionDigest: latest.digest };
        text = `${action === 'agree' ? 'Agree to' : action === 'promote' ? 'Promote' : 'Steward signature on'} ${proposalId} revision ${latest.number}`;
      } else if (action === 'withdraw') {
        data = { schema: SPACE_WITHDRAWAL_SCHEMA, proposalId };
        text = `Withdraw ${proposalId}`;
      } else if (action === 'comment') {
        text = String(args.text ?? '').trim();
        if (!text) throw new Error('refused ERR_EMPTY_COMMENT: a comment needs text');
        // The revision the author actually read, never the latest looked up at send time.
        const seen = String(args.revisionDigest ?? '');
        if (!state.revisions.some((r) => r.digest === seen)) {
          throw new Error(`refused ERR_UNKNOWN_REVISION: name the revisionDigest you read (latest is revision ${latest.number}, ${latest.digest})`);
        }
        data = { schema: SPACE_COMMENT_SCHEMA, proposalId, revisionDigest: seen };
        kind = 'message';
      } else {
        throw new Error(`refused ERR_UNKNOWN_ACTION: ${action}`);
      }
    }
    const event = await this.sendThreadEvent({ threadId, kind, body: text, data });
    const [after] = foldSpaceProposals(
      [...events, event].filter((e) => (e.data as { proposalId?: unknown } | undefined)?.proposalId === proposalId),
      this.stewardLookups(),
    );
    return { eventId: event.id, status: after?.status ?? null, revision: after?.revisions.length ?? null, refusals: after?.refusals ?? [] };
  }

  /** Republishes this node's signed substrate profile when the last publish is older than 6 hours. */
  private async refreshOwnProfileIfStale(id: { readonly prismId: string }): Promise<boolean> {
    if (!this.getLocalMailboxIpnsName()) return false;
    const stamp = join(this.dataDir, 'profile-refresh.json');
    const maxAgeMs = 6 * 60 * 60 * 1000;
    try {
      const last = JSON.parse(readFileSync(stamp, 'utf8')) as { at?: string; prismId?: string };
      if (last.prismId === id.prismId && last.at && Date.now() - Date.parse(last.at) < maxAgeMs) return false;
    } catch {
      // no stamp yet: publish
    }
    const prof = (await this.getStudioAdapter().handlePushTool('verdant_push_profile', {})) as Record<string, unknown>;
    if (!prof || prof.prismId !== id.prismId || typeof prof.hpkePublicKey !== 'string') return false;
    await this.publishRelayPayloadToPublicIpns(
      id as never,
      id.prismId,
      { type: SUBSTRATE_PROFILE_SCHEMA, profile: prof },
      { payloadKind: 'catalog-pin' },
    );
    writeFileSync(stamp, JSON.stringify({ at: new Date().toISOString(), prismId: id.prismId }));
    return true;
  }

  async syncFromPublicIpnsMailboxes(options?: {
    readonly maxPrevDepth?: number;
    readonly maxDiscoveryPasses?: number;
    readonly recoveryThreadIds?: readonly string[];
  }): Promise<{
    readonly ingested: number;
    readonly refused: ReadonlyArray<{ readonly eventId: string; readonly reason: string }>;
    readonly staleEpochThreads?: Readonly<Record<string, ThreadEpochDriftInfo>>;
    readonly resumedPeers?: readonly string[];
    readonly unresolvedCoverageMailboxes?: readonly string[];
  }> {
    const id = await this.ensureInitialized();
    this.ensureSyncStateLoaded(id.prismId);
    // Keep this node's signed key profile fresh at its mailbox head, so a tab that lost or never
    // saw it (new device, cleared archive) gets the key and does not hold drafts for it.
    await this.refreshOwnProfileIfStale(id).catch(() => undefined);
    const maxPrevDepth =
      typeof options?.maxPrevDepth === 'number' && Number.isFinite(options.maxPrevDepth)
        ? Math.max(0, Math.floor(options.maxPrevDepth))
        : Number.POSITIVE_INFINITY;
    const maxDiscoveryPasses =
      typeof options?.maxDiscoveryPasses === 'number' && Number.isFinite(options.maxDiscoveryPasses)
        ? Math.max(1, Math.min(6, Math.floor(options.maxDiscoveryPasses)))
        : DEFAULT_MAX_DISCOVERY_PASSES;
    const refused: Array<{ readonly eventId: string; readonly reason: string }> = [];
    let ingested = 0;
    const resumedPeersSet = new Set<string>();
    const mailboxesReadyForCompaction = new Set<string>();
    const envelopeByDigest = new Map<string, { readonly envelope: VerdantEnvelopeV2; readonly mailbox?: string }>();
    const localIpns = this.getLocalMailboxIpnsName();
    let syncStateDirty = false;

    const collectTargetMailboxes = (): string[] => {
      const revoked = this.getRevokedHelperPrismIds();
      const mailboxes: string[] = [];
      const add = (mb: string | undefined) => {
        if (typeof mb === 'string' && mb && !mailboxes.includes(mb)) {
          mailboxes.push(mb);
        }
      };
      for (const mb of this.followedMailboxes) add(mb);
      const pendingJoinPath = join(this.dataDir, 'pending-helper-join.json');
      if (existsSync(pendingJoinPath)) {
        try {
          const pending = JSON.parse(readFileSync(pendingJoinPath, 'utf8')) as { ownerIpnsMailbox?: string };
          if (typeof pending.ownerIpnsMailbox === 'string') add(pending.ownerIpnsMailbox);
        } catch {
          // Ignore corrupt pending-helper-join.json
        }
      }
      if (localIpns) add(localIpns);
      for (const mb of this.memberMailboxes(id.prismId, revoked)) add(mb);
      // Include any peer with parked unresolved predecessors so transient gaps always resume.
      for (const [mb, cp] of this.mailboxCheckpoints.entries()) {
        if (cp.unresolvedPredecessors.length > 0) add(mb);
      }
      return mailboxes;
    };

    // Part reads use the host cache key and send the VerdantUI Origin, so a host read never leaves a shared-cache
    // copy of a browser read URL without Access-Control-Allow-Origin (the v0.18.18 lockout, evt-e47f323c1ebb).
    const hostPartFetch: typeof fetch = (input, init) =>
      this.fetchImpl(input, { ...init, headers: { ...(init?.headers as Record<string, string> | undefined), Origin: VERDANT_UI_ORIGIN } });

    type FetchVerifiedResult =
      | { readonly ok: true; readonly embeddedBytes: Uint8Array; readonly sequence?: number }
      | { readonly ok: false; readonly budgetRefused?: boolean };

    const fetchVerifiedRecord = async (ipnsName: string, head = false): Promise<FetchVerifiedResult> => {
      const url = head
        ? ipnsHeadReadUrl(this.delegatedRoutingUrl, ipnsName, IPNS_READ_VIA_HOST)
        : ipnsRecordReadUrl(this.delegatedRoutingUrl, ipnsName, IPNS_READ_VIA_HOST);
      let res: Response;
      try {
        res = await this.fetchImpl(url, {
          headers: { Accept: 'application/vnd.ipfs.ipns-record', Origin: VERDANT_UI_ORIGIN },
          cache: 'no-store',
        });
      } catch {
        return { ok: false };
      }
      if (!res.ok) return { ok: false };
      const bytes = new Uint8Array(await res.arrayBuffer());
      // RFC 4732: charge the mailbox's ingress budget on size before any signature or decrypt work.
      if (ipnsName !== localIpns) {
        const admitted = this.ingressBudget.admit(ipnsName, bytes.byteLength, Date.now());
        if (!admitted.ok) {
          refused.push({ eventId: `mailbox:${ipnsName}`, reason: `refused ERR_INGRESS_${admitted.reason.toUpperCase().replace('-', '_')}: ${ipnsName}` });
          return { ok: false, budgetRefused: true };
        }
      }
      const dec = await verifyAndDecodeIpnsV2Record(ipnsName, bytes);
      if (!dec.ok || !dec.embeddedBytes) return { ok: false };
      const seqNum = typeof dec.sequence === 'number' && Number.isFinite(dec.sequence) ? Number(dec.sequence) : undefined;
      return { ok: true, embeddedBytes: dec.embeddedBytes, ...(seqNum !== undefined ? { sequence: seqNum } : {}) };
    };

    type RelayMsgShape = {
      readonly type?: string;
      readonly profile?: SubstrateProfileRecord;
      readonly sealedChat?: SealedChatEnvelopePayload;
      readonly thread?: UniversalThreadRecord;
      readonly event?: UniversalThreadEvent;
      readonly helperRevocation?: SignedHelperRevocation;
      readonly helperAuthorization?: SignedHelperAuthorization;
    };

    interface UnwrappedEnvelopeItem {
      readonly msg: RelayMsgShape;
      readonly envelopeSender: string;
      readonly envelopeDigest: string;
      readonly mailbox?: string;
    }

    const unwrapRelayPayload = async (
      msg: RelayMsgShape,
      envelopeSender: string,
      envelopeDigest: string,
      mailbox: string | undefined,
      out: UnwrappedEnvelopeItem[],
      depth = 0,
    ): Promise<void> => {
      if (!msg || typeof msg !== 'object' || depth > 3) return;
      if (msg.type === ENCRYPTED_CHAT_SCHEMA || msg.sealedChat?.schema === ENCRYPTED_CHAT_SCHEMA) {
        const sealed = (msg.sealedChat ?? msg) as SealedChatEnvelopePayload;
        try {
          const opened = await this.getStudioAdapter().tryOpenEncryptedChat(sealed);
          if (opened && typeof opened === 'object') {
            await unwrapRelayPayload(opened as RelayMsgShape, envelopeSender, envelopeDigest, mailbox, out, depth + 1);
          }
        } catch {
          // Not addressed to this node
        }
        return;
      }
      out.push({ msg, envelopeSender, envelopeDigest, mailbox });
    };

    type ParseEnvOutcome =
      | { readonly status: 'ok'; readonly envelope: VerdantEnvelopeV2 }
      | { readonly status: 'already-seen'; readonly envelope: VerdantEnvelopeV2 }
      | { readonly status: 'invalid' };

    const parseAndVerifyEnv = async (
      raw: Uint8Array,
      expectedDigest: string | undefined,
      opts: { readonly bypassSeen?: boolean; readonly localSeen: Set<string> },
    ): Promise<ParseEnvOutcome> => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(new TextDecoder().decode(raw));
      } catch {
        return { status: 'invalid' };
      }
      const v = await verifyEnvelopeV2(parsed, { seenNonces: new Set() });
      if (!v.ok) return { status: 'invalid' };
      if (expectedDigest && v.envelope.digest !== expectedDigest) {
        refused.push({
          eventId: v.envelope.id || expectedDigest,
          reason: `refused ERR_PREV_DIGEST_MISMATCH: expected ${expectedDigest}, got ${v.envelope.digest}`,
        });
        return { status: 'invalid' };
      }
      if (opts.bypassSeen) {
        if (opts.localSeen.has(v.envelope.digest)) {
          return { status: 'already-seen', envelope: v.envelope };
        }
        opts.localSeen.add(v.envelope.digest);
        return { status: 'ok', envelope: v.envelope };
      }
      if (this.seenIpnsEnvelopeDigests.has(v.envelope.digest)) {
        return { status: 'already-seen', envelope: v.envelope };
      }
      this.seenIpnsEnvelopeDigests.add(v.envelope.digest);
      opts.localSeen.add(v.envelope.digest);
      return { status: 'ok', envelope: v.envelope };
    };

    type WalkStepOutcome =
      | { readonly kind: 'advanced'; readonly envelope: VerdantEnvelopeV2; readonly nextCursor?: McpIpnsPrevLocator }
      | { readonly kind: 'complete' }
      | { readonly kind: 'transient-failure'; readonly cursor: McpIpnsPrevLocator; readonly budgetRefused: boolean };

    const walkPrevOneStep = async (
      cursor: McpIpnsPrevLocator,
      opts: { readonly bypassSeen?: boolean; readonly localSeen: Set<string> },
    ): Promise<WalkStepOutcome> => {
      if (!cursor.parts.length) return { kind: 'complete' };
      if (!opts.bypassSeen && cursor.digest && this.seenIpnsEnvelopeDigests.has(cursor.digest)) {
        return { kind: 'complete' };
      }
      if (opts.bypassSeen && cursor.digest && opts.localSeen.has(cursor.digest)) {
        return { kind: 'complete' };
      }
      try {
        const chunks: Uint8Array[] = [];
        for (const part of cursor.parts) {
          const pRes = await fetchVerifiedRecord(part.ipns, false);
          if (!pRes.ok) {
            return { kind: 'transient-failure', cursor, budgetRefused: Boolean(pRes.budgetRefused) };
          }
          const pSha = await sha256Hex(pRes.embeddedBytes);
          if (pRes.embeddedBytes.byteLength !== part.bytes || pSha !== part.sha256) {
            return { kind: 'transient-failure', cursor, budgetRefused: false };
          }
          chunks.push(pRes.embeddedBytes);
        }
        const whole = new Uint8Array(chunks.reduce((s, c) => s + c.byteLength, 0));
        let off = 0;
        for (const c of chunks) {
          whole.set(c, off);
          off += c.byteLength;
        }
        if (cursor.sha256 && (await sha256Hex(whole)) !== cursor.sha256) {
          return { kind: 'transient-failure', cursor, budgetRefused: false };
        }
        const parsed = await parseAndVerifyEnv(whole, cursor.digest, opts);
        if (parsed.status === 'already-seen' || parsed.status === 'invalid') {
          return { kind: 'complete' };
        }
        return {
          kind: 'advanced',
          envelope: parsed.envelope,
          nextCursor: extractPrevLocator(parsed.envelope),
        };
      } catch {
        return { kind: 'transient-failure', cursor, budgetRefused: false };
      }
    };

    const pollSingleMailbox = async (
      mb: string,
      opts?: { readonly bypassSeen?: boolean; readonly maxDepth?: number },
    ): Promise<VerdantEnvelopeV2[]> => {
      const localSeen = new Set<string>();
      const effectiveMaxDepth = opts?.maxDepth ?? maxPrevDepth;
      let remainingDepth = effectiveMaxDepth;
      const headCollected: VerdantEnvelopeV2[] = [];
      const resumedCollected: VerdantEnvelopeV2[] = [];

      const headRes = await fetchVerifiedRecord(mb, true);
      if (!headRes.ok && headRes.budgetRefused) {
        return [];
      }

      const existingCp = this.mailboxCheckpoints.get(mb);
      const hadPriorUnresolved = (existingCp?.unresolvedPredecessors.length ?? 0) > 0;
      if (!headRes.ok && !hadPriorUnresolved) {
        return [];
      }

      const cp = !opts?.bypassSeen ? this.getOrCreateMailboxCheckpoint(mb) : undefined;
      let headCursor: McpIpnsPrevLocator | undefined;
      let headIsFresh = false;
      let budgetRefused = false;

      if (headRes.ok) {
        const headParsed = await parseAndVerifyEnv(headRes.embeddedBytes, undefined, {
          bypassSeen: opts?.bypassSeen,
          localSeen,
        });
        if (headParsed.status === 'ok') {
          headIsFresh = true;
          headCollected.push(headParsed.envelope);
          headCursor = extractPrevLocator(headParsed.envelope);
          if (cp) {
            const seqAllowsAdvance =
              headRes.sequence === undefined ||
              cp.latestHeadSeq === undefined ||
              headRes.sequence >= cp.latestHeadSeq;
            if (seqAllowsAdvance) {
              cp.latestHeadDigest = headParsed.envelope.digest;
              if (headRes.sequence !== undefined) cp.latestHeadSeq = headRes.sequence;
            }
            cp.seenAboveGapDigests.add(headParsed.envelope.digest);
            syncStateDirty = true;
          }
        }
      }

      // Copy existing parked gaps so a signed unlink (no `prev` on head) can NEVER erase known missing work.
      const resumeQueue: McpIpnsPrevLocator[] = !opts?.bypassSeen && cp ? [...cp.unresolvedPredecessors] : [];
      const failedThisPoll: McpIpnsPrevLocator[] = [];

      const stepResumeQueue = async (stepLimit: number): Promise<number> => {
        let used = 0;
        while (resumeQueue.length > 0 && used < stepLimit && !budgetRefused) {
          const cur = resumeQueue.shift()!;
          if (cur.digest && this.seenIpnsEnvelopeDigests.has(cur.digest)) {
            syncStateDirty = true;
            continue;
          }
          used += 1;
          const outcome = await walkPrevOneStep(cur, { bypassSeen: false, localSeen });
          if (outcome.kind === 'advanced') {
            resumedCollected.push(outcome.envelope);
            resumedPeersSet.add(mb);
            if (cp) cp.seenAboveGapDigests.add(outcome.envelope.digest);
            if (outcome.nextCursor && !(outcome.nextCursor.digest && this.seenIpnsEnvelopeDigests.has(outcome.nextCursor.digest))) {
              resumeQueue.push(outcome.nextCursor);
            }
            syncStateDirty = true;
          } else if (outcome.kind === 'transient-failure') {
            // Rotate failed predecessor behind healthy parked paths to guarantee fair servicing.
            failedThisPoll.push(outcome.cursor);
            if (outcome.budgetRefused) {
              budgetRefused = true;
              break;
            }
          } else {
            syncStateDirty = true;
          }
        }
        return used;
      };

      const stepHeadCursor = async (stepLimit: number): Promise<number> => {
        let used = 0;
        while (headCursor && used < stepLimit && !budgetRefused) {
          if (!opts?.bypassSeen && headCursor.digest && this.seenIpnsEnvelopeDigests.has(headCursor.digest)) {
            headCursor = undefined;
            break;
          }
          if (opts?.bypassSeen && headCursor.digest && localSeen.has(headCursor.digest)) {
            headCursor = undefined;
            break;
          }
          used += 1;
          const outcome = await walkPrevOneStep(headCursor, { bypassSeen: opts?.bypassSeen, localSeen });
          if (outcome.kind === 'advanced') {
            headCollected.push(outcome.envelope);
            if (cp) cp.seenAboveGapDigests.add(outcome.envelope.digest);
            headCursor = outcome.nextCursor;
            syncStateDirty = true;
          } else if (outcome.kind === 'transient-failure') {
            if (outcome.budgetRefused) budgetRefused = true;
            break;
          } else {
            headCursor = undefined;
            break;
          }
        }
        return used;
      };

      const headNeedsWork = (): boolean =>
        Boolean(
          headCursor &&
            (opts?.bypassSeen
              ? !(headCursor.digest && localSeen.has(headCursor.digest))
              : !(headCursor.digest && this.seenIpnsEnvelopeDigests.has(headCursor.digest))),
        );

      if (opts?.bypassSeen) {
        await stepHeadCursor(remainingDepth);
      } else if (!Number.isFinite(remainingDepth)) {
        if (headNeedsWork()) await stepHeadCursor(Number.POSITIVE_INFINITY);
        if (!budgetRefused && resumeQueue.length > 0) await stepResumeQueue(Number.POSITIVE_INFINITY);
      } else if (remainingDepth > 0) {
        if (resumeQueue.length > 0 && headNeedsWork()) {
          // Fairly split bounded work budget so continuous fresh heads can never starve parked predecessors.
          const resumeShare = Math.max(1, Math.ceil(remainingDepth / 2));
          const usedByResume = await stepResumeQueue(resumeShare);
          remainingDepth = Math.max(0, remainingDepth - usedByResume);
          if (!budgetRefused && remainingDepth > 0 && headNeedsWork()) {
            const usedByHead = await stepHeadCursor(remainingDepth);
            remainingDepth = Math.max(0, remainingDepth - usedByHead);
          }
          if (!budgetRefused && remainingDepth > 0 && resumeQueue.length > 0) {
            const extraResume = await stepResumeQueue(remainingDepth);
            remainingDepth = Math.max(0, remainingDepth - extraResume);
          }
        } else if (resumeQueue.length > 0) {
          const usedByResume = await stepResumeQueue(remainingDepth);
          remainingDepth = Math.max(0, remainingDepth - usedByResume);
        } else if (headNeedsWork()) {
          const usedByHead = await stepHeadCursor(remainingDepth);
          remainingDepth = Math.max(0, remainingDepth - usedByHead);
        }
      }

      if (!opts?.bypassSeen && cp) {
        if (headCursor?.digest && this.seenIpnsEnvelopeDigests.has(headCursor.digest)) {
          headCursor = undefined;
        }
        let nextUnresolved = dedupePrevLocators([
          ...resumeQueue,
          ...(headCursor ? [headCursor] : []),
          ...failedThisPoll,
        ]).filter((loc) => !(loc.digest && this.seenIpnsEnvelopeDigests.has(loc.digest)));

        if (nextUnresolved.length > this.maxUnresolvedPredecessorsPerPeer) {
          const dropped = nextUnresolved.length - this.maxUnresolvedPredecessorsPerPeer;
          nextUnresolved = nextUnresolved.slice(0, this.maxUnresolvedPredecessorsPerPeer);
          cp.coverageTruncated = true;
          this.emitLogAlert('warning', 'verdant.sync', {
            code: 'ERR_SYNC_COVERAGE_TRUNCATED',
            uri: `verdant://mailbox/${mb}`,
            mailbox: mb,
            retained: nextUnresolved.length,
            dropped,
            reason: `unresolved predecessor storage budget (${this.maxUnresolvedPredecessorsPerPeer}) reached for ${mb}`,
          });
        }

        const prevKeys = cp.unresolvedPredecessors.map(ipnsPrevLocatorKey).join(',');
        const nextKeys = nextUnresolved.map(ipnsPrevLocatorKey).join(',');
        if (prevKeys !== nextKeys) syncStateDirty = true;
        cp.unresolvedPredecessors = nextUnresolved;

        // Defer compaction until AFTER `resolveRelayPayload()` confirms zero unresolved `relayPayloadRef`
        // parts remain for this mailbox, so a restart never loses an envelope whose payload part returned 503.
        if (cp.unresolvedPredecessors.length === 0) {
          if ((headIsFresh || hadPriorUnresolved) && cp.latestHeadDigest) {
            mailboxesReadyForCompaction.add(mb);
          }
        } else if (cp.seenAboveGapDigests.size > this.maxSeenAboveGapPerPeer) {
          const keep = Array.from(cp.seenAboveGapDigests).slice(-this.maxSeenAboveGapPerPeer);
          if (cp.latestHeadDigest && !keep.includes(cp.latestHeadDigest)) {
            keep[keep.length - 1] = cp.latestHeadDigest;
          }
          cp.seenAboveGapDigests = new Set(keep);
          cp.coverageTruncated = true;
          syncStateDirty = true;
          this.emitLogAlert('warning', 'verdant.sync', {
            code: 'ERR_SYNC_COVERAGE_TRUNCATED',
            uri: `verdant://mailbox/${mb}`,
            mailbox: mb,
            retained: cp.seenAboveGapDigests.size,
            reason: `seen-above-gap storage budget (${this.maxSeenAboveGapPerPeer}) reached for ${mb}`,
          });
        }
      }

      // Deliver oldest -> newest within both head and resumed segments.
      headCollected.reverse();
      resumedCollected.reverse();
      return [...resumedCollected, ...headCollected];
    };

    const epochDriftDetectedInSync = new Set<string>(options?.recoveryThreadIds ?? []);
    const rosterMismatchHintThreads = new Set<string>();

    interface DeferredThreadRecordItem {
      readonly msg: { readonly type: 'verdant/thread-created/1' | 'verdant/thread-updated/1'; readonly thread: UniversalThreadRecord };
      readonly envelopeSender: string;
      readonly envelopeDigest: string;
      readonly mailbox?: string;
      readonly reason: string;
    }
    interface DeferredThreadEventItem {
      readonly event: UniversalThreadEvent;
      readonly envelopeSender: string;
      readonly envelopeDigest: string;
      readonly mailbox?: string;
      readonly reason: string;
    }

    let deferredThreadRecords: DeferredThreadRecordItem[] = [];
    let deferredThreadEvents: DeferredThreadEventItem[] = [];

    const ingestUnwrappedBatch = async (
      batch: readonly UnwrappedEnvelopeItem[],
      opts?: { readonly skipEvents?: boolean },
    ): Promise<{ readonly rosterAdvanced: boolean }> => {
      let rosterAdvanced = false;
      const revocations: UnwrappedEnvelopeItem[] = [];
      const authorizations: UnwrappedEnvelopeItem[] = [];
      const profiles: UnwrappedEnvelopeItem[] = [];
      const threadRecords: Array<{
        readonly msg: { readonly type: 'verdant/thread-created/1' | 'verdant/thread-updated/1'; readonly thread: UniversalThreadRecord };
        readonly envelopeSender: string;
        readonly envelopeDigest: string;
        readonly mailbox?: string;
      }> = [];
      const threadEvents: Array<{
        readonly event: UniversalThreadEvent;
        readonly envelopeSender: string;
        readonly envelopeDigest: string;
        readonly mailbox?: string;
      }> = [];

      for (const item of batch) {
        const { msg } = item;
        if (msg.type === HELPER_REVOCATION_SCHEMA && msg.helperRevocation?.targetPrismId) {
          revocations.push(item);
        } else if (msg.type === HELPER_AUTHORIZATION_SCHEMA && msg.helperAuthorization?.helperPrismId) {
          authorizations.push(item);
        } else if (msg.type === SUBSTRATE_PROFILE_SCHEMA && msg.profile?.prismId) {
          profiles.push(item);
        } else if (
          (msg.type === 'verdant/thread-created/1' || msg.type === 'verdant/thread-updated/1') &&
          msg.thread?.id
        ) {
          threadRecords.push({
            msg: { type: msg.type, thread: msg.thread },
            envelopeSender: item.envelopeSender,
            envelopeDigest: item.envelopeDigest,
            mailbox: item.mailbox,
          });
        } else if (!opts?.skipEvents && msg.type === 'verdant/thread-event/1' && msg.event?.threadId) {
          threadEvents.push({
            event: msg.event,
            envelopeSender: item.envelopeSender,
            envelopeDigest: item.envelopeDigest,
            mailbox: item.mailbox,
          });
        }
      }

      // Stage 1: helper revocations -> helper authorizations -> substrate profiles
      for (const item of revocations) {
        const rev = item.msg.helperRevocation!;
        const trustedOwners = this.trustedOwnerKeysForHelpers();
        const verdict = await verifyHelperRevocation({ revocation: rev, trustedOwnerKeys: trustedOwners });
        if (!verdict.ok) {
          refused.push({ eventId: `revocation:${rev.targetPrismId}`, reason: verdict.reason });
          continue;
        }
        this.recordVerifiedHelperRevocation(rev);
        ingested += 1;
      }

      for (const item of authorizations) {
        const authz = item.msg.helperAuthorization!;
        const trustedOwners = this.trustedOwnerKeysForHelpers();
        const matchingOwner = trustedOwners.find(
          (k) => k.x === authz.ownerPublicKeyJwk?.x && k.y === authz.ownerPublicKeyJwk?.y,
        );
        const verdict = await verifyHelperAuthorization({
          authz,
          expectedOwnerKey: matchingOwner ?? { x: '__untrusted__', y: '__untrusted__' },
          revokedPrismIds: this.getRevokedHelperPrismIds(),
        });
        if (!verdict.ok) {
          refused.push({ eventId: `authz:${authz.helperPrismId}`, reason: verdict.reason });
          continue;
        }
        this.recordVerifiedHelperAuthorization(authz);
        ingested += 1;
      }

      for (const item of profiles) {
        const prof = item.msg.profile!;
        if (item.envelopeSender !== prof.prismId) {
          refused.push({
            eventId: `profile:${prof.prismId}`,
            reason: `refused ERR_SPOOFED_PROFILE: envelope sender ${item.envelopeSender} does not match profile ${prof.prismId}`,
          });
          continue;
        }
        if (this.getRevokedHelperPrismIds().has(prof.prismId)) {
          refused.push({
            eventId: `profile:${prof.prismId}`,
            reason: `refused ERR_HELPER_REVOKED: profile for revoked helper ${prof.prismId}`,
          });
          continue;
        }
        this.getStudioAdapter().storePeerProfile(prof);
      }

      // Stage 2: thread-created / thread-updated sorted by epoch asc, with fixed-point convergence across mailboxes
      const combinedRecords = [
        ...deferredThreadRecords.map((d) => ({
          msg: d.msg,
          envelopeSender: d.envelopeSender,
          envelopeDigest: d.envelopeDigest,
          mailbox: d.mailbox,
        })),
        ...threadRecords,
      ];
      combinedRecords.sort((a, b) =>
        a.msg.thread.mlsEpoch !== b.msg.thread.mlsEpoch
          ? a.msg.thread.mlsEpoch - b.msg.thread.mlsEpoch
          : a.msg.thread.updatedAt.localeCompare(b.msg.thread.updatedAt),
      );
      deferredThreadRecords = [];

      let pendingRecords = combinedRecords;
      for (let iter = 0; iter < 6 && pendingRecords.length > 0; iter += 1) {
        let iterProgress = false;
        const nextDeferred: DeferredThreadRecordItem[] = [];
        for (const rec of pendingRecords) {
          const { msg, envelopeSender } = rec;
          const p = join(this.threadsDir, `${msg.thread.id}.json`);
          const held = existsSync(p) ? (JSON.parse(readFileSync(p, 'utf8')) as UniversalThreadRecord) : undefined;
          const refusal = threadRecordRefusal(held, msg.thread, envelopeSender, this.getRevokedHelperPrismIds());
          if (refusal) {
            if (/ERR_SPOOFED_THREAD_MEMBERSHIP/.test(refusal)) {
              if (held && msg.thread.mlsEpoch > held.mlsEpoch) {
                rosterMismatchHintThreads.add(msg.thread.id);
              }
              nextDeferred.push({ ...rec, reason: refusal });
            } else {
              refused.push({ eventId: `thread:${msg.thread.id}`, reason: refusal });
            }
            continue;
          }
          if (!existsSync(p)) {
            writeFileSync(p, `${JSON.stringify(msg.thread, null, 2)}\n`);
            this.emitResourcesListChanged(`thread-discovered:${msg.thread.id}`);
            this.reconcileEpochDriftAfterThreadUpdate(msg.thread);
            ingested += 1;
            iterProgress = true;
            rosterAdvanced = true;
          } else if (msg.type === 'verdant/thread-updated/1') {
            try {
              const cur = JSON.parse(readFileSync(p, 'utf8')) as UniversalThreadRecord;
              if (
                msg.thread.mlsEpoch > cur.mlsEpoch ||
                (msg.thread.mlsEpoch === cur.mlsEpoch && msg.thread.updatedAt >= cur.updatedAt)
              ) {
                writeFileSync(p, `${JSON.stringify(msg.thread, null, 2)}\n`);
                this.reconcileEpochDriftAfterThreadUpdate(msg.thread);
                ingested += 1;
                iterProgress = true;
                rosterAdvanced = true;
              }
            } catch {
              writeFileSync(p, `${JSON.stringify(msg.thread, null, 2)}\n`);
              this.reconcileEpochDriftAfterThreadUpdate(msg.thread);
              ingested += 1;
              iterProgress = true;
              rosterAdvanced = true;
            }
          }
        }
        deferredThreadRecords = nextDeferred;
        if (!iterProgress) break;
        pendingRecords = nextDeferred.map((d) => ({
          msg: d.msg,
          envelopeSender: d.envelopeSender,
          envelopeDigest: d.envelopeDigest,
          mailbox: d.mailbox,
        }));
      }

      // Stage 3: thread-events sorted chronologically (including any previously deferred events if roster advanced)
      const combinedEvents = [
        ...(rosterAdvanced || !opts?.skipEvents
          ? deferredThreadEvents.map((d) => ({
              event: d.event,
              envelopeSender: d.envelopeSender,
              envelopeDigest: d.envelopeDigest,
              mailbox: d.mailbox,
            }))
          : []),
        ...threadEvents,
      ];
      if (rosterAdvanced || !opts?.skipEvents) {
        deferredThreadEvents = [];
      }
      combinedEvents.sort((a, b) =>
        a.event.at < b.event.at
          ? -1
          : a.event.at > b.event.at
            ? 1
            : a.event.id < b.event.id
              ? -1
              : a.event.id > b.event.id
                ? 1
                : 0,
      );

      for (const item of combinedEvents) {
        const ev = item.event;
        if (this.getRevokedHelperPrismIds().has(ev.senderPrismId)) {
          refused.push({
            eventId: ev.id ?? 'event',
            reason: `refused ERR_HELPER_REVOKED: sender ${ev.senderPrismId} is revoked`,
          });
          continue;
        }
        const thrPath = join(this.threadsDir, `${ev.threadId}.json`);
        let threadRec = existsSync(thrPath)
          ? (JSON.parse(readFileSync(thrPath, 'utf8')) as UniversalThreadRecord)
          : undefined;
        let candidate: UniversalThreadRecord;
        if (!threadRec) {
          const participants: ThreadParticipant[] = [
            { prismId: ev.senderPrismId, kind: ev.senderKind, label: ev.senderPrismId },
          ];
          // Reading a public event never makes this node a member of the thread.
          candidate = {
            schema: 'verdant/universal-thread/1',
            id: ev.threadId,
            title: ev.threadId,
            cardinality: 'multi-party',
            mlsEpoch: Math.max(1, Number(ev.mlsEpoch) || 1),
            participants,
            createdAt: ev.at,
            updatedAt: ev.at,
          };
        } else {
          // Nobody joins a thread by posting to it: members come only from a signed thread record.
          candidate = threadRec;
        }
        const verdict = await verifyStitchThreadEvent({
          event: ev,
          thread: candidate,
          pinnedKeys: new Map(),
        });
        if (!verdict.ok) {
          const reason = verdict.reason ?? 'refused: IPNS thread event failed verification';
          if (threadRec && /not a member/i.test(reason) && Number.isFinite(ev.mlsEpoch) && ev.mlsEpoch > threadRec.mlsEpoch) {
            rosterMismatchHintThreads.add(ev.threadId);
            deferredThreadEvents.push({ ...item, reason });
          } else {
            refused.push({ eventId: ev.id || 'unknown', reason });
          }
          continue;
        }
        if (candidate !== threadRec) {
          writeFileSync(thrPath, `${JSON.stringify(candidate, null, 2)}\n`);
          if (!threadRec) this.emitResourcesListChanged(`thread-discovered:${ev.threadId}`);
          threadRec = candidate;
        } else if (threadRec && verdict.epochDrift) {
          const drift = detectThreadEpochDrift(threadRec, ev);
          if (drift) {
            this.recordThreadEpochDrift(drift);
            epochDriftDetectedInSync.add(ev.threadId);
          }
        }
        const beforeCount = this.readThreadEvents(ev.threadId).length;
        this.appendThreadEvent(ev.threadId, ev);
        if (this.readThreadEvents(ev.threadId).length > beforeCount) {
          ingested += 1;
        }
      }

      return { rosterAdvanced };
    };

      const parkUnresolvedPayload = (env: VerdantEnvelopeV2, mailbox: string | undefined) => {
        if (!this.unresolvedIpnsEnvelopes.has(env.digest)) {
          if (this.unresolvedIpnsEnvelopes.size >= this.maxUnresolvedPayloadEnvelopes) {
            const oldestKey = this.unresolvedIpnsEnvelopes.keys().next().value;
            if (oldestKey !== undefined) this.unresolvedIpnsEnvelopes.delete(oldestKey);
            if (mailbox) {
              const cp = this.getOrCreateMailboxCheckpoint(mailbox);
              cp.coverageTruncated = true;
              this.emitLogAlert('warning', 'verdant.sync', {
                code: 'ERR_SYNC_COVERAGE_TRUNCATED',
                uri: `verdant://mailbox/${mailbox}`,
                mailbox,
                retained: this.unresolvedIpnsEnvelopes.size,
                reason: `unresolved relayPayloadRef storage budget (${this.maxUnresolvedPayloadEnvelopes}) reached for ${mailbox}`,
              });
            }
          }
          this.unresolvedIpnsEnvelopes.set(env.digest, {
            digest: env.digest,
            ...(mailbox ? { mailbox } : {}),
            envelope: env,
          });
          syncStateDirty = true;
        }
      };

      const collectAndIngestMailboxes = async (
      mailboxesToPoll: readonly string[],
      opts?: { readonly bypassSeen?: boolean; readonly maxDepth?: number; readonly includeUnresolved?: boolean; readonly skipEvents?: boolean },
    ): Promise<{ readonly rosterAdvanced: boolean }> => {
      const unwrapped: UnwrappedEnvelopeItem[] = [];
      for (const mb of mailboxesToPoll) {
        try {
          const envelopes = await pollSingleMailbox(mb, {
            bypassSeen: opts?.bypassSeen,
            maxDepth: opts?.maxDepth,
          });
          for (const env of envelopes) {
            envelopeByDigest.set(env.digest, { envelope: env, mailbox: mb });
            const relayPayload = await resolveRelayPayload<RelayMsgShape>(
              env,
              this.delegatedRoutingUrl,
              hostPartFetch,
              IPNS_READ_VIA_HOST,
            );
            if (relayPayload && typeof relayPayload === 'object') {
              await unwrapRelayPayload(relayPayload, env.senderPrismId, env.digest, mb, unwrapped);
            } else if (!opts?.bypassSeen && (env.payload as { relayPayloadRef?: unknown } | undefined)?.relayPayloadRef) {
              // Parts not readable yet: durably persisted so a newer head or restart never buries it.
              parkUnresolvedPayload(env, mb);
            }
          }
        } catch {
          // Offline tolerance per peer
        }
      }
      if (opts?.includeUnresolved) {
        for (const [digest, entry] of [...this.unresolvedIpnsEnvelopes]) {
          try {
            envelopeByDigest.set(digest, { envelope: entry.envelope, mailbox: entry.mailbox });
            const relayPayload = await resolveRelayPayload<RelayMsgShape>(
              entry.envelope,
              this.delegatedRoutingUrl,
              hostPartFetch,
              IPNS_READ_VIA_HOST,
            );
            if (relayPayload && typeof relayPayload === 'object') {
              this.unresolvedIpnsEnvelopes.delete(digest);
              syncStateDirty = true;
              if (entry.mailbox) {
                resumedPeersSet.add(entry.mailbox);
                mailboxesReadyForCompaction.add(entry.mailbox);
              }
              await unwrapRelayPayload(relayPayload, entry.envelope.senderPrismId, entry.envelope.digest, entry.mailbox, unwrapped);
            }
          } catch {
            // kept durably for the next sync
          }
        }
        // Re-evaluate previously deferred membership-mismatch envelopes without rolling back monotonic checkpoints.
        for (const [digest, entry] of [...this.deferredMembershipEnvelopes]) {
          this.deferredMembershipEnvelopes.delete(digest);
          syncStateDirty = true;
          try {
            envelopeByDigest.set(digest, { envelope: entry.envelope, mailbox: entry.mailbox });
            const relayPayload = await resolveRelayPayload<RelayMsgShape>(
              entry.envelope,
              this.delegatedRoutingUrl,
              hostPartFetch,
              IPNS_READ_VIA_HOST,
            );
            if (relayPayload && typeof relayPayload === 'object') {
              await unwrapRelayPayload(relayPayload, entry.envelope.senderPrismId, entry.envelope.digest, entry.mailbox, unwrapped);
            } else if ((entry.envelope.payload as { relayPayloadRef?: unknown } | undefined)?.relayPayloadRef) {
              parkUnresolvedPayload(entry.envelope, entry.mailbox);
            }
          } catch {
            // If parts transiently failed, keep it as unresolved payload or drop cleanly
          }
        }
      }
      return ingestUnwrappedBatch(unwrapped, { skipEvents: opts?.skipEvents });
    };

    // Bounded fixed-point discovery loop so newly added participants' mailboxes are polled in the same sync.
    const polledInThisSync = new Set<string>();
    for (let pass = 0; pass < maxDiscoveryPasses; pass += 1) {
      const targets = collectTargetMailboxes().filter((mb) => !polledInThisSync.has(mb));
      if (targets.length === 0 && pass > 0) break;
      for (const mb of targets) polledInThisSync.add(mb);
      await collectAndIngestMailboxes(targets, { includeUnresolved: pass === 0 });
      const newlyDiscovered = collectTargetMailboxes().filter((mb) => !polledInThisSync.has(mb));
      if (newlyDiscovered.length === 0) break;
    }

    // Bounded recovery walk when a verified event carried a higher epoch than our local thread record
    // (or a higher-epoch membership mismatch hinted a missed thread-updated record).
    const threadsNeedingRecovery = new Set<string>();
    for (const tid of epochDriftDetectedInSync) {
      if (this.getActiveThreadEpochDrift(tid)) threadsNeedingRecovery.add(tid);
    }
    for (const tid of rosterMismatchHintThreads) {
      if (
        deferredThreadRecords.some((d) => d.msg.thread.id === tid) ||
        deferredThreadEvents.some((d) => d.event.threadId === tid)
      ) {
        threadsNeedingRecovery.add(tid);
      }
    }

    if (threadsNeedingRecovery.size > 0) {
      const recoveryMailboxes: string[] = [];
      const addRec = (mb: string | undefined) => {
        if (typeof mb === 'string' && mb && mb !== localIpns && !recoveryMailboxes.includes(mb)) {
          recoveryMailboxes.push(mb);
        }
      };
      const profiles = this.getStudioAdapter().readPeerProfilesForFollow();
      const revoked = this.getRevokedHelperPrismIds();
      for (const tid of threadsNeedingRecovery) {
        const thr = this.readThread(tid);
        if (!thr) continue;
        // Prioritize human members first (only humans can mutate rosters of human-owned threads).
        const sortedParticipants = [...thr.participants].sort((a, b) =>
          a.kind === b.kind ? 0 : a.kind === 'human' ? -1 : 1,
        );
        for (const p of sortedParticipants) {
          if (p.prismId === id.prismId || revoked.has(p.prismId)) continue;
          const hint = p.ipnsMailbox;
          const mb =
            profiles[p.prismId]?.ipnsMailbox ??
            (typeof hint === 'string' && IPNS_MAILBOX_HINT_RE.test(hint) ? hint : undefined);
          addRec(mb);
        }
      }
      for (const mb of this.followedMailboxes) addRec(mb);

      if (recoveryMailboxes.length > 0) {
        const recoveryDepth = Number.isFinite(maxPrevDepth)
          ? Math.min(maxPrevDepth, DEFAULT_RECOVERY_MAX_PREV_DEPTH)
          : DEFAULT_RECOVERY_MAX_PREV_DEPTH;
        await collectAndIngestMailboxes(recoveryMailboxes, {
          bypassSeen: true,
          maxDepth: recoveryDepth,
          skipEvents: true,
        });
        // If recovery admitted a new member with a mailbox not yet polled in this sync, poll it once.
        const postRecoveryNew = collectTargetMailboxes().filter((mb) => !polledInThisSync.has(mb));
        if (postRecoveryNew.length > 0) {
          for (const mb of postRecoveryNew) polledInThisSync.add(mb);
          await collectAndIngestMailboxes(postRecoveryNew);
        }
      }
    }

    // Emit final refusals for any deferred records/events that could not converge in this sync.
    // Preserve every peer's monotonic `contiguousSeq`/`latestHeadSeq` checkpoints intact: instead of
    // rolling checkpoints backward, retain only the specific deferred verified envelopes in a bounded
    // retry queue while any unresolved gap or active epoch drift remains open.
    const hasAnyUnresolvedGap =
      Array.from(this.mailboxCheckpoints.values()).some((cp) => cp.unresolvedPredecessors.length > 0) ||
      this.unresolvedIpnsEnvelopes.size > 0;
    const parkDeferredMembershipEnvelope = (digest: string, mailbox: string | undefined, threadId: string) => {
      if (!hasAnyUnresolvedGap && !this.getActiveThreadEpochDrift(threadId)) return;
      const source = envelopeByDigest.get(digest);
      if (!source) return;
      if (!this.deferredMembershipEnvelopes.has(digest)) {
        if (this.deferredMembershipEnvelopes.size >= this.maxDeferredMembershipEnvelopes) {
          const oldestKey = this.deferredMembershipEnvelopes.keys().next().value;
          if (oldestKey !== undefined) this.deferredMembershipEnvelopes.delete(oldestKey);
          const targetMb = mailbox ?? source.mailbox;
          if (targetMb) {
            const cp = this.getOrCreateMailboxCheckpoint(targetMb);
            cp.coverageTruncated = true;
            this.emitLogAlert('warning', 'verdant.sync', {
              code: 'ERR_SYNC_COVERAGE_TRUNCATED',
              uri: `verdant://mailbox/${targetMb}`,
              mailbox: targetMb,
              retained: this.deferredMembershipEnvelopes.size,
              reason: `deferred membership retry queue budget (${this.maxDeferredMembershipEnvelopes}) reached`,
            });
          }
        }
        const resolvedMailbox = mailbox ?? source.mailbox;
        this.deferredMembershipEnvelopes.set(digest, {
          digest,
          ...(resolvedMailbox ? { mailbox: resolvedMailbox } : {}),
          threadId,
          envelope: source.envelope,
        });
        syncStateDirty = true;
      }
    };
    for (const d of deferredThreadRecords) {
      refused.push({ eventId: `thread:${d.msg.thread.id}`, reason: d.reason });
      parkDeferredMembershipEnvelope(d.envelopeDigest, d.mailbox, d.msg.thread.id);
    }
    for (const d of deferredThreadEvents) {
      refused.push({ eventId: d.event.id || 'unknown', reason: d.reason });
      parkDeferredMembershipEnvelope(d.envelopeDigest, d.mailbox, d.event.threadId);
    }

    // Finalize contiguous checkpoints & compact `seenAboveGapDigests` ONLY for mailboxes whose
    // predecessor chains AND external `relayPayloadRef` parts are ALL durably resolved.
    for (const mb of mailboxesReadyForCompaction) {
      const cp = this.mailboxCheckpoints.get(mb);
      if (!cp || cp.unresolvedPredecessors.length > 0 || !cp.latestHeadDigest) continue;
      const hasUnresolvedPayloadForMb = Array.from(this.unresolvedIpnsEnvelopes.values()).some((u) => u.mailbox === mb);
      if (hasUnresolvedPayloadForMb) continue;
      cp.contiguousDigest = cp.latestHeadDigest;
      if (cp.latestHeadSeq !== undefined) {
        cp.contiguousSeq = Math.max(cp.contiguousSeq ?? 0, cp.latestHeadSeq);
      }
      cp.seenAboveGapDigests.clear();
      syncStateDirty = true;
    }

    if (syncStateDirty) {
      this.persistSyncState();
    }

    // Profiles just ingested may carry the keys a held draft was waiting for.
    await this.retryHeldSends().catch(() => undefined);

    const staleEpochThreads = this.getStaleEpochThreads();
    const unresolvedCoverageMailboxes = Array.from(this.mailboxCheckpoints.values())
      .filter((cp) => cp.coverageTruncated)
      .map((cp) => cp.mailbox);
    return {
      ingested,
      refused,
      ...(Object.keys(staleEpochThreads).length > 0 ? { staleEpochThreads } : {}),
      ...(resumedPeersSet.size > 0 ? { resumedPeers: [...resumedPeersSet] } : {}),
      ...(unresolvedCoverageMailboxes.length > 0 ? { unresolvedCoverageMailboxes } : {}),
    };
  }

  async sendThreadEvent(params: {
    readonly threadId: string;
    readonly kind: ThreadEventKind;
    readonly body: string;
    readonly data?: Readonly<Record<string, unknown>>;
    readonly senderOverride?: { readonly prismId: string; readonly kind: ActorKind };
  }): Promise<UniversalThreadEvent> {
    const id = await this.ensureInitialized();
    this.ensureSyncStateLoaded(id.prismId);
    let thread = this.readThread(params.threadId);
    const shouldSyncBeforeSend =
      !thread ||
      Boolean(this.getActiveThreadEpochDrift(params.threadId)) ||
      this.hasPendingPredecessorForThread(params.threadId, id.prismId);
    if (shouldSyncBeforeSend) {
      // Discover missing threads or reconcile stale rosters / pending predecessor gaps before sealing!
      await this.syncFromPublicIpnsMailboxes({
        ...(thread ? { recoveryThreadIds: [params.threadId] } : {}),
      });
      thread = this.readThread(params.threadId);
    }
    if (!thread) {
      throw new Error(`refused: unknown thread "${params.threadId}"`);
    }
    const senderPrismId = params.senderOverride?.prismId ?? id.prismId;
    const senderKind = params.senderOverride?.kind ?? 'agent';
    const at = new Date().toISOString();
    const unsigned = {
      schema: 'verdant/thread-event/1' as const,
      threadId: thread.id,
      kind: params.kind,
      at,
      senderPrismId,
      senderKind,
      mlsEpoch: thread.mlsEpoch,
      body: params.body.trim(),
      ...(params.data ? { data: params.data } : {}),
    };
    const digest = blake3Digest(canonicalJson(unsigned));
    const signatureHex = await signBytesEcdsa(id, te.encode(canonicalJson({ ...unsigned, digest })));
    const event: UniversalThreadEvent = {
      ...unsigned,
      id: `evt-${digest.slice(7, 19)}`,
      digest,
      signatureHex,
      publicKeyJwk: id.publicKeyJwk,
    };

    // PRIMARY: Publish verified thread event to public-IPFS IPNS V2 mailbox (zero ntfy dependency).
    // When epoch drift remains unresolved or this node is no longer a member, `publishThreadEventToPublicIpns`
    // refuses sealing (zero IPNS/relay publish and zero local timeline pollution).
    await this.publishThreadEventToPublicIpns(id, event, senderPrismId);
    const deliveryBlocked = Boolean(
      this.lastDelivery &&
        this.lastDelivery.state === 'held' &&
        (this.lastDelivery.rosterStale || this.lastDelivery.code === 'ERR_NOT_THREAD_MEMBER'),
    );
    if (deliveryBlocked) {
      return event;
    }

    this.appendThreadEvent(thread.id, event);
    if (this.streamState?.doc.syncTopic) {
      const relayUrl = this.streamState.doc.stitchRelay ?? '';
      const isRetiredNtfy =
        !this.customRelayInjected &&
        /^https?:\/\/([^/]+\.)?ntfy\.sh(\/|$)/i.test(relayUrl.trim());
      if (!isRetiredNtfy) {
        try {
          await this.relay.publish(this.streamState.doc.syncTopic, {
            type: 'verdant/thread-event/1',
            event,
          });
        } catch {
          // Offline tolerance
        }
      }
    }
    return event;
  }

  async advanceClosure(threadIdFilter?: string): Promise<{
    readonly advanced: ReadonlyArray<{
      readonly threadId: string;
      readonly proposalDigest: string;
      readonly kernelKappa: string;
      readonly catalogKappa: string;
      readonly frameUpdateEventId: string;
    }>;
    readonly refused: ReadonlyArray<{ readonly proposalDigest: string; readonly reason: string }>;
  }> {
    const id = await this.ensureInitialized();
    const threads = threadIdFilter
      ? [this.readThread(threadIdFilter)].filter((t): t is UniversalThreadRecord => t !== null)
      : this.readThreads();

    const advanced: Array<{
      threadId: string;
      proposalDigest: string;
      kernelKappa: string;
      catalogKappa: string;
      frameUpdateEventId: string;
    }> = [];
    const refused: Array<{ proposalDigest: string; reason: string }> = [];

    const kcFile = existsSync(this.kernelCatalogPath)
      ? (JSON.parse(readFileSync(this.kernelCatalogPath, 'utf8')) as { lineage: string[] })
      : { lineage: [] };
    const kernelCatalog = createKernelCatalog(kcFile.lineage);

    for (const thread of threads) {
      const events = this.readThreadEvents(thread.id);
      const proposals = new Map<string, UniversalThreadEvent>();
      const applied = new Set<string>();
      const approvals: UniversalThreadEvent[] = [];

      for (const ev of events) {
        if (ev.kind === 'proposal') {
          const pDigest = String(ev.data?.proposalDigest ?? ev.digest);
          proposals.set(pDigest, ev);
        } else if (ev.kind === 'frame-update' && ev.data?.proposalDigest) {
          applied.add(String(ev.data.proposalDigest));
        } else if (ev.kind === 'approval') {
          approvals.push(ev);
        }
      }

      for (const app of approvals) {
        if (app.data?.decision !== 'grant') continue;
        const pDigest = String(app.data?.proposalDigest ?? '');
        if (!pDigest || applied.has(pDigest)) continue;
        const prop = proposals.get(pDigest);
        if (!prop) continue;

        const maintainerParticipant = thread.participants.find((p) => p.kind === 'human');
        const expectedMaintainer = maintainerParticipant?.prismId ?? '';

        // Gate through Lean-proved VerdantUI.StudioApi.promote when holo is loaded
        if (this.holoReady) {
          const gate = await this.holoHost.verifyStudioPromote({
            viewerPrismId: app.senderPrismId,
            maintainerPrismId: expectedMaintainer || 'prism:maintainer',
            blake3Digest: pDigest,
            checksPassed: true,
          });
          if (!gate.ok || gate.refused) {
            refused.push({ proposalDigest: pDigest, reason: gate.raw });
            continue;
          }
        } else if (app.senderKind !== 'human' || app.senderPrismId !== expectedMaintainer) {
          refused.push({
            proposalDigest: pDigest,
            reason: 'refused: only maintainer grants promotion',
          });
          continue;
        }

        // Pack capsule, shard 4-of-8 STCH2_RS, advance VE-85 keyless KernelCatalog, emit VE-86 CatalogPin + VE-88 SignedPin!
        const capsuleBytes = te.encode(
          canonicalJson({
            schema: 'verdant-mcp/promoted-prism/1',
            threadId: thread.id,
            proposalDigest: pDigest,
            approvalEventId: app.id,
            proposal: prop.data ?? { body: prop.body },
          }),
        );
        const shards = await shardStch2KofN(capsuleBytes, 4, 8);
        const kernelKappa = shards[0].manifestRootHex;
        const head = kernelCatalog.head();
        const genesis = kernelCatalog.genesis();
        const isGenesis = head === null;

        const kernelRecord = createSelfVerifiedKernelRecord({
          kappa: kernelKappa,
          genesisKappa: isGenesis ? kernelKappa : genesis!,
          parent: isGenesis ? null : head,
          verifier: isGenesis ? kernelKappa : head!,
          checks: [{ name: 'verdant-mcp-advance', kappa: kernelKappa, verdict: 'passed' }],
        });
        const admitted = kernelCatalog.admit(kernelRecord);
        if (!admitted.ok) {
          refused.push({ proposalDigest: pDigest, reason: admitted.message });
          continue;
        }

        const pkgDir = join(this.custodyDir, kernelKappa);
        mkdirSync(pkgDir, { recursive: true });
        const shardFiles: string[] = [];
        for (const s of shards) {
          const fname = `shard-${s.index}.stch`;
          writeFileSync(join(pkgDir, fname), s.rawBytes);
          shardFiles.push(fname);
        }
        const pinDoc: VerdantHistoryPinV2 = {
          spec: KERNEL_PIN_SPEC,
          name: 'stitch://verdant/verdant-ui',
          capsuleKappa: kernelKappa,
          capsuleByteLen: capsuleBytes.byteLength,
          dataShardsK: 4,
          totalShardsN: 8,
          shardFiles,
          kernel: kernelRecord,
        };
        writeFileSync(join(pkgDir, 'pin.json'), `${JSON.stringify(pinDoc, null, 2)}\n`);

        const catalogPin: CatalogPin = parseCatalogPin({
          spec: CATALOG_PIN_SPEC,
          name: 'stitch://verdant/verdant-ui/catalog',
          kernel: {
            name: 'stitch://verdant/verdant-ui',
            capsuleKappa: kernelKappa,
            visibility: 'shared',
          },
          entries: [
            {
              name: 'stitch://verdant/verdant-ui/prism',
              capsuleKappa: pDigest.replace(/^blake3:/, ''),
              visibility: 'shared',
            },
          ],
        });
        const checkedCatalog = await checkCatalogPin(
          catalogPin,
          kernelKappa,
          this.holoReady ? this.holoHost : null,
        );
        const pinSignature: SignedPinRecord = await signHostedPin(id, {
          name: 'stitch://verdant/verdant-ui',
          capsuleKappa: kernelKappa,
          headRef: 'refs/heads/main',
          headCommit: kernelKappa.slice(0, 40),
          parentKappa: head,
        });

        writeFileSync(
          this.kernelCatalogPath,
          `${JSON.stringify({ lineage: kernelCatalog.lineage() }, null, 2)}\n`,
        );

        const frameEvent = await this.sendThreadEvent({
          threadId: thread.id,
          kind: 'frame-update',
          body: `Promoted ${String(prop.data?.title ?? pDigest.slice(0, 18))} into Verdant custody (capsule ${kernelKappa.slice(0, 12)}…)`,
          data: {
            proposalDigest: pDigest,
            kernelKappa,
            catalogKappa: checkedCatalog.catalogKappa,
            catalogPin,
            pinSignature,
          },
        });
        applied.add(pDigest);
        advanced.push({
          threadId: thread.id,
          proposalDigest: pDigest,
          kernelKappa,
          catalogKappa: checkedCatalog.catalogKappa,
          frameUpdateEventId: frameEvent.id,
        });
      }
    }

    return { advanced, refused };
  }

  async pollAndAdvance(threadIdFilter?: string) {
    await this.ensureInitialized();
    let ingested = 0;
    const pollRefused: Array<{ readonly eventId: string; readonly reason: string }> = [];
    const pinnedKeys = new Map<string, string>();
    const humanAliases = new Map<string, Set<string>>();
    if (this.streamState?.doc) {
      for (const dev of this.streamState.doc.devices) {
        const thumb = p256KeyThumbprint(dev.publicKeyJwk);
        if (thumb && !pinnedKeys.has(dev.prismId)) {
          pinnedKeys.set(dev.prismId, thumb);
        }
        if (dev.role === 'human' && this.streamState.doc.handle) {
          const key = this.streamState.doc.handle.toLowerCase();
          if (!humanAliases.has(key)) humanAliases.set(key, new Set());
          humanAliases.get(key)!.add(dev.prismId);
        }
      }
    }
    // PRIMARY: Ingest thread-created/updated & verified thread events from participants' public IPNS mailboxes
    const ipnsSync = await this.syncFromPublicIpnsMailboxes();
    ingested += ipnsSync.ingested;
    for (const r of ipnsSync.refused) pollRefused.push(r);

    if (this.streamState?.doc.syncTopic) {
      const items = await this.relay.poll(
        this.streamState.doc.syncTopic,
        this.streamState.lastPollId ?? 'all',
      );
      for (const item of items) {
        this.streamState.lastPollId = item.id;
        const msg = item.data as {
          type?: string;
          handle?: string;
          device?: IdentityStreamDeviceRecord;
          thread?: UniversalThreadRecord;
          event?: UniversalThreadEvent;
        };
        if (
          msg?.type === 'verdant/identity-presence/1' &&
          msg.device?.prismId?.startsWith('prism:') &&
          msg.handle === this.streamState.doc.handle
        ) {
          const dev = msg.device;
          const merged = [
            ...this.streamState.doc.devices.filter(
              (d) => d.prismId !== dev.prismId && d.deviceId !== dev.deviceId,
            ),
            dev,
          ];
          this.streamState.doc = {
            ...this.streamState.doc,
            devices: merged,
            updatedAt: new Date().toISOString(),
          };
          // Bind verified human browser Prism ID onto any placeholder handle-only participant
          if (dev.role === 'human') {
            for (const thr of this.readThreads()) {
              let changed = false;
              const nextParts = thr.participants.map((p) => {
                if (
                  p.kind === 'human' &&
                  p.githubHandle === msg.handle &&
                  p.prismId === `prism:${msg.handle}`
                ) {
                  changed = true;
                  return { ...p, prismId: dev.prismId };
                }
                return p;
              });
              if (changed) {
                writeFileSync(
                  join(this.threadsDir, `${thr.id}.json`),
                  `${JSON.stringify({ ...thr, participants: nextParts }, null, 2)}\n`,
                );
              }
            }
          }
          ingested += 1;
        } else if (
          (msg?.type === 'verdant/thread-created/1' || msg?.type === 'verdant/thread-updated/1') &&
          msg.thread?.id
        ) {
          const p = join(this.threadsDir, `${msg.thread.id}.json`);
          if (!existsSync(p)) {
            writeFileSync(p, `${JSON.stringify(msg.thread, null, 2)}\n`);
            this.emitResourcesListChanged(`thread-discovered:${msg.thread.id}`);
            this.reconcileEpochDriftAfterThreadUpdate(msg.thread);
            ingested += 1;
          } else if (msg.type === 'verdant/thread-updated/1') {
            try {
              const cur = JSON.parse(readFileSync(p, 'utf8')) as UniversalThreadRecord;
              if (
                msg.thread.mlsEpoch > cur.mlsEpoch ||
                (msg.thread.mlsEpoch === cur.mlsEpoch && msg.thread.updatedAt >= cur.updatedAt)
              ) {
                writeFileSync(p, `${JSON.stringify(msg.thread, null, 2)}\n`);
                this.reconcileEpochDriftAfterThreadUpdate(msg.thread);
                ingested += 1;
              }
            } catch {
              writeFileSync(p, `${JSON.stringify(msg.thread, null, 2)}\n`);
              this.reconcileEpochDriftAfterThreadUpdate(msg.thread);
              ingested += 1;
            }
          }
        } else if (msg?.type === 'verdant/thread-event/1' && msg.event?.threadId) {
          const thrPath = join(this.threadsDir, `${msg.event.threadId}.json`);
          const threadRec = existsSync(thrPath)
            ? (JSON.parse(readFileSync(thrPath, 'utf8')) as UniversalThreadRecord)
            : undefined;
          const verdict = await verifyStitchThreadEvent({
            event: msg.event,
            thread: threadRec,
            pinnedKeys,
            humanHandleAliases: humanAliases,
          });
          if (!verdict.ok) {
            pollRefused.push({
              eventId: msg.event.id || 'unknown',
              reason: verdict.reason ?? 'refused: event failed verification',
            });
            this.bus.emit({
              name: 'mcp.thread.event.refused',
              endpointKind: 'observer',
              endpointId: 'verdant-mcp',
              status: 'error',
              attributes: {
                threadId: msg.event.threadId,
                eventId: msg.event.id,
                senderPrismId: msg.event.senderPrismId,
                reason: verdict.reason ?? 'verification failed',
              },
            });
            this.emitLogAlert('warning', 'verdant.security', {
              uri: `verdant://thread/${msg.event.threadId}`,
              threadId: msg.event.threadId,
              eventId: msg.event.id,
              senderPrismId: msg.event.senderPrismId,
              reason: verdict.reason ?? 'verification failed',
            });
            this.flushOtlp(this.identity?.prismId ?? 'prism:agent');
            continue;
          }
          if (verdict.keyThumbprint && !pinnedKeys.has(msg.event.senderPrismId)) {
            pinnedKeys.set(msg.event.senderPrismId, verdict.keyThumbprint);
          }
          if (threadRec && verdict.epochDrift) {
            const drift = detectThreadEpochDrift(threadRec, msg.event);
            if (drift) this.recordThreadEpochDrift(drift);
          }
          this.appendThreadEvent(msg.event.threadId, msg.event);
          ingested += 1;

          // Signed Stitch `forgeQuery` (tree/read/preview-edit) & forge write intake for cloud agents
          if (msg.event.data && typeof msg.event.data.forgeQuery === 'object' && msg.event.data.forgeQuery) {
            await this.maybeProcessForgeQuery(msg.event);
          } else if (
            msg.event.kind === 'proposal' ||
            (msg.event.data &&
              (typeof msg.event.data.forgeWriteId === 'string' ||
                (typeof msg.event.data.capsuleKappa === 'string' &&
                  typeof msg.event.data.branch === 'string')))
          ) {
            await this.maybeProcessForgeWriteProposal(msg.event);
          }
        }
      }
      writeFileSync(this.streamStatePath, `${JSON.stringify(this.streamState, null, 2)}\n`);
    }

    const closure = await this.advanceClosure(threadIdFilter);
    const events = threadIdFilter ? this.readThreadEvents(threadIdFilter).slice(-25) : undefined;
    return {
      ingested,
      advanced: closure.advanced,
      refused: [...pollRefused, ...closure.refused],
      threads: this.readThreads(),
      ...(events ? { events } : {}),
    };
  }

  getDiskForge(): VerdantDiskForge {
    if (!this.diskForge) {
      this.diskForge = new VerdantDiskForge({
        custodyDir: this.custodyDir,
        wasmPath: join(this.cwd, '.verdant', 'forge', 'verdant-vcs.wasm'),
      });
    }
    return this.diskForge;
  }

  getLocalMailboxIpnsName(): string | null {
    const keyPath = join(this.dataDir, 'ipns-mailbox-key.json');
    if (!existsSync(keyPath)) return null;
    try {
      const parsed = JSON.parse(readFileSync(keyPath, 'utf8')) as { ipnsName?: string };
      return typeof parsed.ipnsName === 'string' && parsed.ipnsName.startsWith('k51')
        ? parsed.ipnsName
        : null;
    } catch {
      return null;
    }
  }

  getStudioAdapter(): VerdantMcpStudioAdapter {
    if (!this.studioAdapter) {
      this.studioAdapter = new VerdantMcpStudioAdapter({
        cwd: this.cwd,
        dataDir: this.dataDir,
        custodyDir: this.custodyDir,
        fetchImpl: this.fetchImpl,
        getIdentity: () => this.ensureInitialized(),
        getLocalIpnsName: async () => this.getLocalMailboxIpnsName(),
        publishProfileToIpns: async (profile, opts) => {
          const id = await this.ensureInitialized();
          await this.publishRelayPayloadToPublicIpns(
            id,
            id.prismId,
            {
              type: SUBSTRATE_PROFILE_SCHEMA,
              profile,
            },
            { unlinkPrev: opts?.unlinkPrev, payloadKind: 'catalog-pin' },
          );
        },
        getThreadEvents: (threadId) => {
          const thread = this.readThread(threadId);
          if (!thread) return null;
          return this.readThreadEvents(threadId) as unknown as readonly Record<string, unknown>[];
        },
        hasHeldGrantEvent: (eventId) => this.hasHeldHumanGrantEvent(eventId),
        onForgeJobEnqueued: (job) => {
          this.studioAdapter?.launchBackgroundQueueExecutor(job);
        },
        onEncryptedChatReceived: async (inner) => {
          const msg = inner as {
            type?: string;
            thread?: UniversalThreadRecord;
            event?: UniversalThreadEvent;
          };
          if (
            (msg.type === 'verdant/thread-created/1' || msg.type === 'verdant/thread-updated/1') &&
            msg.thread?.id
          ) {
            const revoked = this.getRevokedHelperPrismIds();
            if (msg.thread.participants.some((part) => revoked.has(part.prismId))) return;
            const p = join(this.threadsDir, `${msg.thread.id}.json`);
            const cur = existsSync(p) ? (JSON.parse(readFileSync(p, 'utf8')) as UniversalThreadRecord) : undefined;
            if (
              !cur ||
              msg.thread.mlsEpoch > cur.mlsEpoch ||
              (msg.thread.mlsEpoch === cur.mlsEpoch && msg.thread.updatedAt >= cur.updatedAt)
            ) {
              writeFileSync(p, `${JSON.stringify(msg.thread, null, 2)}\n`);
              this.reconcileEpochDriftAfterThreadUpdate(msg.thread);
              if (!cur) this.emitResourcesListChanged(`thread-discovered:${msg.thread.id}`);
            }
          } else if (msg.type === 'verdant/thread-event/1' && msg.event?.threadId) {
            const threadRec = this.readThread(msg.event.threadId) ?? undefined;
            const verdict = await verifyStitchThreadEvent({
              event: msg.event,
              thread: threadRec,
              pinnedKeys: new Map(),
            });
            if (verdict.ok) {
              if (threadRec && verdict.epochDrift) {
                const drift = detectThreadEpochDrift(threadRec, msg.event);
                if (drift) this.recordThreadEpochDrift(drift);
              }
              this.appendThreadEvent(msg.event.threadId, msg.event);
            }
          }
        },
      });
    }
    return this.studioAdapter;
  }

  private hasHeldHumanGrantEvent(eventId: string, requireHuman = false): boolean {
    for (const t of this.readThreads()) {
      const evs = this.readThreadEvents(t.id);
      const match = evs.find((e) => e.id === eventId);
      if (match && (match.kind === 'approval' || match.kind === 'decision')) {
        if (!requireHuman || match.senderKind === 'human') return true;
      }
    }
    return false;
  }

  private readProcessedForgeProposals(): Set<string> {
    if (!existsSync(this.processedForgeProposalsPath)) return new Set();
    try {
      const arr = JSON.parse(readFileSync(this.processedForgeProposalsPath, 'utf8')) as string[];
      return new Set(Array.isArray(arr) ? arr : []);
    } catch {
      return new Set();
    }
  }

  private markProcessedForgeProposal(key: string): void {
    const set = this.readProcessedForgeProposals();
    set.add(key);
    mkdirSync(join(this.cwd, '.verdant', 'forge'), { recursive: true });
    writeFileSync(this.processedForgeProposalsPath, `${JSON.stringify(Array.from(set), null, 2)}\n`);
  }

  private async maybeProcessForgeQuery(ev: UniversalThreadEvent): Promise<void> {
    const q = ev.data?.forgeQuery as Record<string, unknown> | undefined;
    if (!q || typeof q !== 'object') return;
    const reqId = typeof q.requestId === 'string' && q.requestId.trim() ? q.requestId.trim() : ev.id;
    const dedupKey = `query::${ev.senderPrismId}::${reqId}`;
    if (this.readProcessedForgeProposals().has(dedupKey)) return;
    this.markProcessedForgeProposal(dedupKey);

    const op = String(q.op ?? '');
    const capsuleKappa = String(q.capsuleKappa ?? '').trim().toLowerCase();
    const branch = typeof q.branch === 'string' && q.branch.trim() ? q.branch.trim() : 'refs/heads/main';
    try {
      if (op === 'tree') {
        const prefix = typeof q.prefix === 'string' ? q.prefix : '';
        const offset = typeof q.offset === 'number' && q.offset >= 0 ? Math.floor(q.offset) : 0;
        const limit =
          typeof q.limit === 'number' && q.limit > 0 ? Math.min(80, Math.floor(q.limit)) : 60;
        const res = await this.getDiskForge().tree(capsuleKappa, branch, prefix);
        const page = res.paths.slice(offset, offset + limit);
        const reply = {
          op: 'tree',
          requestId: reqId,
          capsuleKappa: res.capsuleKappa,
          branch: res.branch,
          commit: res.commit,
          prefix,
          offset,
          totalPaths: res.paths.length,
          nextOffset: offset + page.length < res.paths.length ? offset + page.length : null,
          paths: page,
        };
        await this.sendThreadEvent({
          threadId: ev.threadId,
          kind: 'message',
          body: `Forge tree (${reqId}): ${res.name} ${res.commit.slice(0, 8)} (${page.length}/${res.paths.length} paths${prefix ? ` under ${prefix}` : ''}).`,
          data: { forgeReply: reply },
        });
        return;
      }

      if (op === 'read') {
        const filePath = String(q.path ?? '').trim();
        const encoding = q.encoding === 'base64' ? 'base64' : 'utf8';
        const found = await this.getDiskForge().read(capsuleKappa, branch, filePath);
        if (!found) {
          throw new Error(`refused: path "${filePath}" not found in ${capsuleKappa} (${branch})`);
        }
        const MAX_CHARS = 2800;
        if (encoding === 'base64') {
          const b64 = Buffer.from(found.bytes).toString('base64');
          const offset = typeof q.offset === 'number' && q.offset >= 0 ? Math.floor(q.offset) : 0;
          const slice = b64.slice(offset, offset + MAX_CHARS);
          const reply = {
            op: 'read',
            requestId: reqId,
            capsuleKappa: found.capsuleKappa,
            branch: found.branch,
            commit: found.commit,
            path: found.path,
            sha256: found.sha256,
            byteLength: found.byteLength,
            encoding: 'base64',
            offset,
            nextOffset: offset + slice.length < b64.length ? offset + slice.length : null,
            content: slice,
          };
          await this.sendThreadEvent({
            threadId: ev.threadId,
            kind: 'message',
            body: `Forge read (${reqId}): ${found.path} (${found.byteLength} B, sha256=${found.sha256.slice(0, 12)}…).`,
            data: { forgeReply: reply },
          });
          return;
        }
        const fullText = new TextDecoder().decode(found.bytes);
        const allLines = fullText.split('\n');
        const startLine =
          typeof q.startLine === 'number' && q.startLine >= 1 ? Math.floor(q.startLine) : 1;
        const reqEnd =
          typeof q.endLine === 'number' && q.endLine >= startLine
            ? Math.min(allLines.length, Math.floor(q.endLine))
            : allLines.length;
        const chosen: string[] = [];
        let chars = 0;
        let actualEnd = startLine - 1;
        for (let ln = startLine; ln <= reqEnd; ln++) {
          const line = allLines[ln - 1] ?? '';
          if (chosen.length > 0 && chars + line.length + 1 > MAX_CHARS) break;
          chosen.push(line.length > MAX_CHARS ? line.slice(0, MAX_CHARS) : line);
          chars += line.length + 1;
          actualEnd = ln;
        }
        const truncated = actualEnd < reqEnd;
        const reply = {
          op: 'read',
          requestId: reqId,
          capsuleKappa: found.capsuleKappa,
          branch: found.branch,
          commit: found.commit,
          path: found.path,
          sha256: found.sha256,
          byteLength: found.byteLength,
          encoding: 'utf8',
          startLine,
          endLine: actualEnd,
          totalLines: allLines.length,
          truncated,
          nextStartLine: truncated ? actualEnd + 1 : null,
          content: chosen.join('\n'),
        };
        await this.sendThreadEvent({
          threadId: ev.threadId,
          kind: 'message',
          body: `Forge read (${reqId}): ${found.path} L${startLine}-${actualEnd}/${allLines.length} (sha256=${found.sha256.slice(0, 12)}…).`,
          data: { forgeReply: reply },
        });
        return;
      }

      if (op === 'preview-edit') {
        const filePath = String(q.path ?? '').trim();
        if (!filePath) throw new Error('refused: forgeQuery preview-edit requires path');
        const rawEdits = Array.isArray(q.edits)
          ? q.edits
          : typeof q.anchor === 'string' && typeof q.replacement === 'string'
            ? [{ anchor: q.anchor, replacement: q.replacement }]
            : [];
        const edits = rawEdits.map((e: unknown) => {
          const obj = (e && typeof e === 'object' ? e : {}) as Record<string, unknown>;
          return {
            anchor: String(obj.anchor ?? ''),
            replacement: String(obj.replacement ?? ''),
          };
        });
        const res = await this.getDiskForge().previewEdit(capsuleKappa, branch, filePath, edits);
        const reply = {
          op: 'preview-edit',
          requestId: reqId,
          capsuleKappa: res.capsuleKappa,
          branch: res.branch,
          commit: res.commit,
          path: res.path,
          baseSha256: res.baseSha256,
          baseByteLength: res.baseByteLength,
          resultSha256: res.resultSha256,
          resultByteLength: res.resultByteLength,
          splices: res.splices,
          previews: res.previews,
        };
        await this.sendThreadEvent({
          threadId: ev.threadId,
          kind: 'message',
          body: `Forge preview-edit (${reqId}): ${res.path} (${res.splices.length} splice${res.splices.length === 1 ? '' : 's'}, result sha256=${res.resultSha256.slice(0, 12)}…, no write).`,
          data: { forgeReply: reply },
        });
        return;
      }

      throw new Error(
        `refused: unsupported forgeQuery op "${op}" (expected "tree", "read", or "preview-edit")`,
      );
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      await this.sendThreadEvent({
        threadId: ev.threadId,
        kind: 'message',
        body: `Forge query (${reqId}) refused: ${reason}`,
        data: { forgeReply: { op, requestId: reqId, refused: reason } },
      });
    }
  }

  private async maybeProcessForgeWriteProposal(ev: UniversalThreadEvent): Promise<void> {
    const key =
      typeof ev.data?.forgeWriteId === 'string'
        ? `${ev.senderPrismId}::${ev.data.forgeWriteId}`
        : ev.id;
    const processed = this.readProcessedForgeProposals();
    if (processed.has(key)) return;

    const assembled = this.forgeProposalAssembler.ingest(ev.senderPrismId, ev.data);
    if (assembled.error) {
      this.markProcessedForgeProposal(key);
      await this.sendThreadEvent({
        threadId: ev.threadId,
        kind: 'message',
        body: `Forge write proposal ${ev.id} refused: ${assembled.error}`,
        data: { proposalEventId: ev.id, refused: assembled.error },
      });
      return;
    }
    if (!assembled.ready || !assembled.payload) return;

    this.markProcessedForgeProposal(key);
    const req = assembled.payload;
    try {
      const result = await this.getDiskForge().write({
        ...req,
        author: `${ev.senderPrismId} <${ev.senderPrismId}>`,
        allowMainForStudioLane: mayAct(this.heldStewardship().grants, ev.senderPrismId, STUDIO_STEWARD_CONTEXT, 'maintain', Date.parse(ev.at)).ok,
      });
      if (!result.ok || !result.pin) {
        await this.sendThreadEvent({
          threadId: ev.threadId,
          kind: 'message',
          body: `Forge write proposal ${ev.id} (${req.branch}) refused by gate — nothing committed: ${result.refused ?? JSON.stringify(result.gates)}`,
          data: { proposalEventId: ev.id, branch: req.branch, refused: result.refused, gates: result.gates },
        });
        return;
      }
      await this.sendThreadEvent({
        threadId: ev.threadId,
        kind: 'frame-update',
        body: `Forge write committed on ${req.branch} (commit ${result.commit?.slice(0, 8)}): new capsule ${result.pin.capsuleKappa} (${result.pin.name}, shards persisted in local custody).`,
        data: {
          proposalEventId: ev.id,
          branch: req.branch,
          commit: result.commit,
          parentCapsuleKappa: result.parentCapsuleKappa,
          kernelKappa: result.pin.capsuleKappa,
          pin: result.pin,
          gates: result.gates,
        },
      });
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      await this.sendThreadEvent({
        threadId: ev.threadId,
        kind: 'message',
        body: `Forge write proposal ${ev.id} (${req.branch}) refused: ${reason}`,
        data: { proposalEventId: ev.id, branch: req.branch, refused: reason },
      });
    }
  }

  getCustodyInventory() {
    const packages: Array<{
      name: string;
      capsuleKappa: string;
      shardsHeld: number;
      totalShardsN: number;
    }> = [];
    if (existsSync(this.custodyDir)) {
      for (const entry of readdirSync(this.custodyDir).sort()) {
        const dir = join(this.custodyDir, entry);
        if (!statSync(dir).isDirectory()) continue;
        const pinFile = join(dir, 'pin.json');
        if (!existsSync(pinFile)) continue;
        try {
          const pin = parseKernelPin(readFileSync(pinFile, 'utf8'));
          const held = readdirSync(dir).filter((f) => /^shard-\d+\.stch$/.test(f)).length;
          packages.push({
            name: pin.name,
            capsuleKappa: pin.capsuleKappa,
            shardsHeld: held,
            totalShardsN: pin.totalShardsN,
          });
        } catch {
          // Ignore malformed entry
        }
      }
    }
    const kc = existsSync(this.kernelCatalogPath)
      ? (JSON.parse(readFileSync(this.kernelCatalogPath, 'utf8')) as { lineage: string[] })
      : { lineage: [] };
    return {
      packages,
      kernelLineageDepth: kc.lineage.length,
      kernelHead: kc.lineage[kc.lineage.length - 1] ?? null,
    };
  }

  getCustodyInventoryPage(opts?: {
    readonly limit?: number;
    readonly offset?: number;
    readonly query?: string;
  }) {
    const full = this.getCustodyInventory();
    const query = typeof opts?.query === 'string' ? opts.query.trim().toLowerCase() : '';
    const filtered = query
      ? full.packages.filter(
          (p) => p.name.toLowerCase().includes(query) || p.capsuleKappa.toLowerCase().includes(query),
        )
      : full.packages;
    const limit = Math.max(1, Math.min(50, Math.floor(opts?.limit ?? 20)));
    const offset = Math.max(0, Math.floor(opts?.offset ?? 0));
    const slice = filtered.slice(offset, offset + limit);
    const build = (pkgs: typeof slice) => ({
      totalPackages: filtered.length,
      offset,
      limit,
      nextOffset: offset + pkgs.length < filtered.length ? offset + pkgs.length : null,
      kernelLineageDepth: full.kernelLineageDepth,
      kernelHead: full.kernelHead,
      packages: pkgs,
    });
    const out = build(slice);
    while (Buffer.byteLength(JSON.stringify(out), 'utf8') > 8192 && out.packages.length > 1) {
      out.packages.pop();
      out.nextOffset = offset + out.packages.length < filtered.length ? offset + out.packages.length : null;
    }
    return out;
  }

  private gitOut(args: readonly string[]): string {
    return execFileSync('git', args as string[], { cwd: this.cwd, encoding: 'utf8' }).trim();
  }

  /** The digest a release proposal and its grant must both name: version and exact commit. */
  private uiReleaseDigest(): string {
    const pkg = JSON.parse(readFileSync(join(this.cwd, 'package.json'), 'utf8')) as { version: string };
    return uiReleaseDigestOf(pkg.version, this.gitOut(['rev-parse', 'HEAD']), this.builtMcpSha256());
  }

  /** sha256 of the MCP runtime bundle the last gated build produced (dist/live-bundle.json). */
  private builtMcpSha256(): string | null {
    const lb = join(this.cwd, 'dist', 'live-bundle.json');
    if (!existsSync(lb)) return null;
    try {
      const sha = (JSON.parse(readFileSync(lb, 'utf8')) as { mcp?: { sha256?: unknown } }).mcp?.sha256;
      return typeof sha === 'string' && /^[0-9a-f]{64}$/.test(sha) ? sha : null;
    } catch {
      return null;
    }
  }

  /**
   * A grant is a human-signed approval/decision event this node holds whose decision is
   * "grant" (a decline never authorizes anything).
   */
  private findHeldHumanGrant(eventId: string): UniversalThreadEvent | null {
    for (const t of this.readThreads()) {
      const match = this.readThreadEvents(t.id).find((e) => e.id === eventId);
      if (
        match &&
        (match.kind === 'approval' || match.kind === 'decision') &&
        match.senderKind === 'human' &&
        // senderKind and senderPrismId are self-declared: only a release steward key grants
        // (the key is the authority, never a person's Prism ID).
        this.owners.some(
          (o) =>
            o.publicKeyXY[0] === match.publicKeyJwk?.x &&
            o.publicKeyXY[1] === match.publicKeyJwk?.y,
        ) &&
        match.data?.decision === 'grant'
      ) {
        return match;
      }
    }
    return null;
  }

  async proposeUiRelease(params: {
    readonly threadId: string;
    readonly why: string;
    readonly ifDeclined?: string;
  }): Promise<Record<string, unknown>> {
    const id = await this.ensureInitialized();
    if (this.gitOut(['rev-parse', '--abbrev-ref', 'HEAD']) !== 'main') {
      throw new Error('refused: a VerdantUI release is proposed from main');
    }
    const { RELEASE_GENERATED_PATHS, dirtyPaths, onlyGeneratedDirty } = await import('./mirror-publish');
    const dirty = dirtyPaths(this.cwd);
    if (dirty.length > 0 && !onlyGeneratedDirty(dirty)) {
      throw new Error(`refused: uncommitted source changes (${dirty.join(', ')})`);
    }
    const stdout = execFileSync(
      process.execPath,
      ['--import', 'tsx', join(this.cwd, 'scripts', 'mirror-publish.ts'), '--dry-run', '--maintainer', id.prismId],
      { cwd: this.cwd, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024, timeout: 300_000 },
    );
    const verdict = [...stdout.trim().split('\n')].reverse().find((l) => l.startsWith('verdant-release:')) ?? '';
    if (!verdict.includes('APPROVED')) {
      throw new Error(`refused: gates did not pass (${verdict.slice(0, 300)})`);
    }
    const generated = dirtyPaths(this.cwd).filter((p) => RELEASE_GENERATED_PATHS.includes(p));
    if (generated.length > 0) {
      execFileSync('git', ['add', '--', ...generated], { cwd: this.cwd });
      execFileSync(
        'git',
        ['commit', '-m', `record the Prism check and proof session for ${this.gitOut(['rev-parse', '--short', 'HEAD'])}`],
        { cwd: this.cwd },
      );
    }
    const proposalDigest = this.uiReleaseDigest();
    const lastRelease = this.gitOut(['log', '-1', '--format=%H', '--grep=^release(mirror)']);
    const subjects = this.gitOut([
      'log',
      '--format=%s',
      '-n',
      '12',
      ...(lastRelease ? [`${lastRelease}..HEAD`] : ['HEAD']),
    ])
      .split('\n')
      .filter(Boolean);
    const version = proposalDigest.slice('verdantui-v'.length).split('@')[0];
    const event = await this.sendThreadEvent({
      threadId: params.threadId,
      kind: 'proposal',
      body: `Release VerdantUI v${version}: all 11 gates pass. Approve to publish.`,
      data: {
        proposalDigest,
        summary: `Publish VerdantUI v${version} (commit ${proposalDigest.split('@')[1].slice(0, 7)}) to live peers and the GitHub mirror.`,
        changes: subjects.join('\n').slice(0, 1200),
        why: params.why,
        ifDeclined: params.ifDeclined ?? `v${version} stays unpublished; peers keep the current release.`,
        reversible: 'Yes: a later release replaces it, and the previous pin stays in custody.',
        requestedBy: id.prismId,
      },
    });
    return { proposalDigest, eventId: event.id, gates: verdict.slice(0, 300) };
  }

  async runGatedUiPublish(params: {
    readonly approvalEventId: string;
    readonly stage?: 'canary' | 'production';
    readonly includeGitHubMirror?: boolean;
    readonly dryRun?: boolean;
  }): Promise<Record<string, unknown>> {
    const id = await this.ensureInitialized();
    if (!this.findHeldHumanGrant(params.approvalEventId)) {
      // The approval may still be only in the owner's mailbox: ingest before refusing.
      await this.syncFromPublicIpnsMailboxes().catch(() => undefined);
    }
    const grant = this.findHeldHumanGrant(params.approvalEventId);
    if (!grant) {
      throw new Error(
        `refused ERR_MISSING_GRANT: ${params.approvalEventId} is not a verified human-signed grant held by this node`,
      );
    }
    const expectedDigest = this.uiReleaseDigest();
    if (grant.data?.proposalDigest !== expectedDigest) {
      throw new Error(
        `refused ERR_GRANT_MISMATCH: ${params.approvalEventId} approves ${String(grant.data?.proposalDigest ?? 'nothing')}, but this node would publish ${expectedDigest}`,
      );
    }
    const verified = await verifyOwnerGrant(grant as never, this.owners, expectedDigest);
    if (!verified.ok) {
      throw new Error(`refused ERR_MISSING_GRANT: ${params.approvalEventId}: ${verified.reason}`);
    }
    // The owner's signed grant ships with the release so MCP hosts can verify the runtime.
    const grantFile = join(this.dataDir, 'release-grant.json');
    writeFileSync(grantFile, `${JSON.stringify(grant)}\n`);
    const stage = params.stage === 'canary' ? 'canary' : 'production';
    const includeGitHubMirror = params.includeGitHubMirror !== false;
    const dryRun = params.dryRun === true;
    const scriptPath = join(this.cwd, 'scripts', 'mirror-publish.ts');
    if (!existsSync(scriptPath)) {
      throw new Error('refused ERR_MISSING_PUBLISHER: scripts/mirror-publish.ts not found');
    }
    const cliArgs = [
      '--import',
      'tsx',
      scriptPath,
      `--stage`,
      stage,
      `--maintainer`,
      id.prismId,
      ...(includeGitHubMirror ? ['--include-github-mirror'] : []),
      ...(dryRun ? ['--dry-run'] : []),
      '--expect-commit',
      this.gitOut(['rev-parse', 'HEAD']),
      ...(parseReleaseDigest(expectedDigest)?.mcpSha256
        ? ['--expect-mcp-sha256', parseReleaseDigest(expectedDigest)!.mcpSha256!]
        : []),
      '--grant-file',
      grantFile,
    ];
    const stdout = execFileSync(process.execPath, cliArgs, {
      cwd: this.cwd,
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
      // Gates (≤ 300 s) plus the mirror-served check (≤ 600 s, see verifyMirrorServes).
      timeout: 900_000,
    });
    const lines = stdout.trim().split('\n');
    const summaryLine = [...lines].reverse().find((l) => l.startsWith('verdant-release:')) ?? lines[lines.length - 1] ?? '';
    const receiptsEventId = dryRun
      ? null
      : await this.postReleaseReceipts(grant.threadId, expectedDigest, summaryLine).catch(() => null);
    return {
      ...(receiptsEventId ? { receiptsEventId } : {}),
      ok: true,
      approvalEventId: params.approvalEventId,
      stage,
      dryRun,
      includeGitHubMirror,
      summary: summaryLine.slice(0, 512),
    };
  }

  /**
   * The ledger in a release is written before its targets are deployed, so its own row has no
   * outcomes. After deployment the publisher signs the final target states into the grant's thread;
   * the VerdantUI Space attaches them to the same pin.
   */
  private async postReleaseReceipts(
    threadId: string,
    releaseDigest: string,
    summaryLine: string,
  ): Promise<string | null> {
    const pin = /pin=(vrel-[0-9a-f]+)/.exec(summaryLine)?.[1];
    if (!pin || !threadId) return null;
    const rec = JSON.parse(
      readFileSync(join(this.cwd, '.verdant', 'releases', `${pin}-receipts.json`), 'utf8'),
    ) as {
      readonly summary?: { readonly overall?: string };
      readonly requiredTargets?: readonly string[];
      readonly receipts?: readonly { readonly target: string; readonly ordinal: number; readonly state: string; readonly reason?: string }[];
    };
    const required = new Set(rec.requiredTargets ?? []);
    const targets = finalTargetStates(rec.receipts ?? []).map((t) => ({ ...t, required: required.has(t.target) }));
    const version = /^verdantui-v([^@]+)@/.exec(releaseDigest)?.[1] ?? '';
    const event = await this.sendThreadEvent({
      threadId,
      kind: 'message',
      body: `Release receipts for v${version} (${pin}): ${rec.summary?.overall ?? 'unknown'}. ${targets
        .map((t) => `${t.target} ${t.state}${t.required ? '' : ' (optional)'}`)
        .join(', ')}.`,
      data: {
        schema: RELEASE_RECEIPTS_SCHEMA,
        pin,
        version,
        releaseDigest,
        overall: rec.summary?.overall ?? null,
        targets,
      },
    });
    return (event as { readonly id?: string }).id ?? null;
  }

  private trustedOwnerKeysForHelpers(): Array<{ readonly x?: string; readonly y?: string }> {
    const keys: Array<{ readonly x?: string; readonly y?: string }> = RELEASE_STEWARD_KEYS.map((k) => ({
      x: k.publicKeyXY[0],
      y: k.publicKeyXY[1],
    }));
    const pendingPath = join(this.dataDir, 'pending-helper-join.json');
    if (existsSync(pendingPath)) {
      try {
        const pending = JSON.parse(readFileSync(pendingPath, 'utf8')) as {
          ownerPublicKeyJwk?: JsonWebKey;
        };
        if (pending.ownerPublicKeyJwk?.x && pending.ownerPublicKeyJwk?.y) {
          keys.push({ x: pending.ownerPublicKeyJwk.x, y: pending.ownerPublicKeyJwk.y });
        }
      } catch {
        // Ignore corrupt pending join file
      }
    }
    return keys;
  }

  getRevokedHelperPrismIds(): Set<string> {
    const path = join(this.dataDir, 'helper-revocations.json');
    if (!existsSync(path)) return new Set();
    try {
      const list = JSON.parse(readFileSync(path, 'utf8')) as SignedHelperRevocation[];
      return new Set(Array.isArray(list) ? list.map((r) => r.targetPrismId).filter(Boolean) : []);
    } catch {
      return new Set();
    }
  }

  private recordVerifiedHelperRevocation(rev: SignedHelperRevocation): void {
    const path = join(this.dataDir, 'helper-revocations.json');
    const cur: SignedHelperRevocation[] = existsSync(path)
      ? (JSON.parse(readFileSync(path, 'utf8')) as SignedHelperRevocation[])
      : [];
    const next = [...cur.filter((r) => r.targetPrismId !== rev.targetPrismId), rev];
    writeFileSync(path, `${JSON.stringify(next, null, 2)}\n`);
  }

  private recordVerifiedHelperAuthorization(authz: SignedHelperAuthorization): void {
    if (this.identity && authz.helperPrismId === this.identity.prismId) {
      writeFileSync(join(this.dataDir, 'helper-authorization.json'), `${JSON.stringify(authz, null, 2)}\n`);
    }
  }

  private assertLocalHelperAuthorized(toolName: string, localPrismId: string): void {
    // LexLean theorem: revocation_dominates_helper_access
    if (this.getRevokedHelperPrismIds().has(localPrismId)) {
      throw new Error(
        `refused ERR_HELPER_REVOKED: helper ${localPrismId} has been revoked by the owner and cannot run ${toolName}`,
      );
    }
    // Step 8: helpers onboarded via a join invite cannot run privileged tools until owner approves
    const readOnlyTools = new Set([
      'verdant_thread_poll',
      'verdant_thread_list',
      'verdant_thread_event',
      'verdant_custody_status',
      'verdant_push_profile',
      'verdant_push_inbox',
    ]);
    if (readOnlyTools.has(toolName)) return;
    const pendingPath = join(this.dataDir, 'pending-helper-join.json');
    if (!existsSync(pendingPath)) return;
    const authzPath = join(this.dataDir, 'helper-authorization.json');
    if (!existsSync(authzPath)) {
      throw new Error(
        `refused ERR_HELPER_AWAITING_OWNER_APPROVAL: helper ${localPrismId} has not received owner-signed authorization yet`,
      );
    }
  }

  async callTool(name: string, args: Record<string, unknown> = {}): Promise<{
    readonly content: readonly [{ readonly type: 'text'; readonly text: string }];
    readonly isError: boolean;
  }> {
    const id = await this.ensureInitialized();
    const span = this.bus.startSpan(`mcp.${name}`, {
      kind: 'SERVER',
      endpointKind: 'prism',
      endpointId: id.serviceInstanceId,
      attributes: { 'mcp.tool': name },
    });
    try {
      this.assertLocalHelperAuthorized(name, id.prismId);
      let out: unknown;
      switch (name) {
        case 'verdant_identity_sync':
          out = await this.syncGitHubIdentityStream(
            typeof args.label === 'string' && args.label.trim() ? args.label.trim() : 'verdant-mcp-agent',
          );
          break;
        case 'verdant_thread_list':
          out = { threads: this.readThreads() };
          break;
        case 'verdant_thread_create':
          out = {
            thread: await this.createThread({
              title: String(args.title ?? ''),
              cardinality: String(args.cardinality ?? 'dyadic') as ThreadCardinality,
              participants: Array.isArray(args.participants)
                ? (args.participants as ThreadParticipant[])
                : undefined,
            }),
          };
          break;
        case 'verdant_space_proposal': {
          out = await this.spaceProposalStep(args);
          break;
        }
        case 'verdant_thread_send': {
          this.lastDelivery = null;
          const event = await this.sendThreadEvent({
            threadId: String(args.threadId ?? ''),
            kind: String(args.kind ?? 'message') as ThreadEventKind,
            body: String(args.body ?? ''),
            data: (args.data as Record<string, unknown> | undefined) ?? undefined,
          });
          const delivery = this.getLastDelivery();
          const isStale = Boolean(delivery && delivery.state === 'held' && delivery.rosterStale);
          const isRefusedHold = Boolean(
            delivery &&
              delivery.state === 'held' &&
              (delivery.rosterStale || delivery.code === 'ERR_NOT_THREAD_MEMBER'),
          );
          out = {
            event,
            ...(delivery ? { delivery } : {}),
            ...(isRefusedHold && delivery && delivery.state === 'held'
              ? {
                  ...(isStale ? { rosterStale: true } : {}),
                  code: delivery.code ?? 'ERR_STALE_THREAD_EPOCH',
                  warning: delivery.reason,
                }
              : {}),
          };
          break;
        }
        case 'verdant_thread_poll': {
          const threadId =
            typeof args.threadId === 'string' && args.threadId ? args.threadId : undefined;
          const synced = await this.pollAndAdvance(threadId);
          if (threadId) {
            const page = (await this.getStudioAdapter().handleThreadPoll({
              threadId,
              ...(args.limit !== undefined ? { limit: args.limit } : {}),
              ...(args.sinceEventId !== undefined ? { sinceEventId: args.sinceEventId } : {}),
              ...(args.afterIso !== undefined ? { afterIso: args.afterIso } : {}),
              ...(args.beforeEventId !== undefined ? { beforeEventId: args.beforeEventId } : {}),
            })) as Record<string, unknown>;
            out = {
              ...page,
              ingested: synced.ingested,
              advanced: synced.advanced,
              refused: synced.refused,
            };
          } else {
            out = {
              ingested: synced.ingested,
              advanced: synced.advanced,
              refused: synced.refused,
              threads: synced.threads,
            };
          }
          break;
        }
        case 'verdant_thread_event':
          out = await this.getStudioAdapter().handleThreadEvent(args);
          break;
        case 'verdant_push_send': {
          // Bytes come from the call, or from this host's own custody by path, so no agent has to
          // hand-encode a file; anything over one push record goes as CID-addressed chunks.
          const source = args.source as
            | { capsuleKappa?: unknown; branch?: unknown; path?: unknown; hostAsset?: unknown }
            | undefined;
          let bytes: Uint8Array | null = null;
          let label = typeof args.label === 'string' ? args.label : '';
          let sourcePath = '';
          if (source && typeof source === 'object') {
            if (source.hostAsset === 'forge-service') {
              sourcePath = join(this.cwd, '.verdant', 'forge', 'verdant-vcs.wasm');
              if (!existsSync(sourcePath)) throw new Error(`refused ERR_SOURCE_NOT_FOUND: no forge service at ${sourcePath}`);
              bytes = new Uint8Array(readFileSync(sourcePath));
              label ||= 'forge-service/verdant-vcs.wasm';
            } else {
              const capsuleKappa = String(source.capsuleKappa ?? '').trim().toLowerCase();
              const branch = typeof source.branch === 'string' && source.branch ? source.branch : 'refs/heads/main';
              sourcePath = String(source.path ?? '');
              const found = await this.getDiskForge().read(capsuleKappa, branch, sourcePath);
              if (!found) throw new Error(`refused ERR_SOURCE_NOT_FOUND: "${sourcePath}" not in ${capsuleKappa} (${branch})`);
              bytes = found.bytes;
              label ||= `${capsuleKappa.slice(0, 8)}:${found.path}@${found.commit.slice(0, 12)}`;
            }
          }
          out = await this.getStudioAdapter().sendPushFile({
            peer: String(args.peer ?? ''),
            ...(bytes ? { bytes } : { blockBase64url: String(args.blockBase64url ?? '') }),
            label,
            path: sourcePath,
            ...(args.urgency !== undefined ? { urgency: args.urgency } : {}),
            ...(args.ttl !== undefined ? { ttl: args.ttl } : {}),
          });
          break;
        }
        case 'verdant_push_profile':
        case 'verdant_push_register':
        case 'verdant_push_inbox':
          out = await this.getStudioAdapter().handlePushTool(name, args);
          break;
        case 'verdant_forge_has_commits':
          out = await this.getStudioAdapter().handleForgeHasCommits(args);
          break;
        case 'verdant_custody_put_authority':
          out = await this.getStudioAdapter().handlePutAuthority(args);
          break;
        case 'verdant_forge_run_queue':
          out = await this.getStudioAdapter().handleRunQueue(args);
          break;
        case 'verdant_forge_receipt':
          out = await this.getStudioAdapter().handleForgeReceipt(args);
          break;
        case 'verdant_push_listen':
          out = await this.getStudioAdapter().startAutopushListener({
            rotate: args.rotate === true,
          });
          break;
        case 'verdant_push_offer':
          out = await this.getStudioAdapter().createSealedOfferForPeer({
            peer: String(args.peer ?? ''),
            ...(typeof args.peerHpkePublicKey === 'string'
              ? { peerHpkePublicKey: args.peerHpkePublicKey }
              : {}),
            ...(typeof args.senderVapidPublicKey === 'string' && args.senderVapidPublicKey
              ? { senderVapidPublicKey: args.senderVapidPublicKey }
              : {}),
          });
          break;
        case 'verdant_forge_job_status':
          out = await this.getStudioAdapter().handleJobStatus(String(args.jobId ?? ''));
          break;
        case 'verdant_history_migrate': {
          const threads = this.readThreads();
          const eventsByThread: Record<string, UniversalThreadEvent[]> = {};
          for (const t of threads) {
            eventsByThread[t.id] = this.readThreadEvents(t.id);
          }
          const archive = await this.getStudioAdapter().archivePlaintextHistoryEncrypted({
            threads: threads as unknown as readonly Record<string, unknown>[],
            eventsByThread: eventsByThread as unknown as Readonly<Record<string, readonly Record<string, unknown>[]>>,
          });
          let profilePublished = false;
          if (args.publishCleanProfile !== false) {
            const prof = (await this.getStudioAdapter().handlePushTool('verdant_push_profile', {})) as Record<string, unknown>;
            await this.publishRelayPayloadToPublicIpns(
              id,
              id.prismId,
              { type: SUBSTRATE_PROFILE_SCHEMA, profile: prof },
              { unlinkPrev: true, payloadKind: 'catalog-pin' },
            );
            profilePublished = true;
          }
          out = { ...archive, profilePublished, unlinkedPlaintextPrev: profilePublished };
          break;
        }
        case 'verdant_ui_release_propose':
          out = await this.proposeUiRelease({
            threadId: String(args.threadId ?? ''),
            why: String(args.why ?? ''),
            ...(typeof args.ifDeclined === 'string' ? { ifDeclined: args.ifDeclined } : {}),
          });
          break;
        case 'verdant_ui_publish':
          out = await this.runGatedUiPublish({
            approvalEventId: String(args.approvalEventId ?? ''),
            stage: args.stage === 'canary' ? 'canary' : 'production',
            includeGitHubMirror: args.includeGitHubMirror !== false,
            dryRun: args.dryRun === true,
          });
          break;
        case 'verdant_advance':
          out = await this.advanceClosure(
            typeof args.threadId === 'string' && args.threadId ? args.threadId : undefined,
          );
          break;
        case 'verdant_custody_status':
          out = this.getCustodyInventoryPage({
            ...(typeof args.limit === 'number' ? { limit: args.limit } : {}),
            ...(typeof args.offset === 'number' ? { offset: args.offset } : {}),
            ...(typeof args.query === 'string' ? { query: args.query } : {}),
          });
          break;
        case 'verdant_studio_propose': {
          const proposalBody = {
            operation: String(args.operation ?? 'prism-update'),
            title: String(args.title ?? ''),
            citation: String(args.citation ?? ''),
            payload: (args.payload as Record<string, unknown>) ?? {},
          };
          const approvalContext: Record<string, unknown> = {};
          if (typeof args.summary === 'string' && args.summary.trim()) {
            approvalContext.summary = args.summary.trim();
          }
          if (typeof args.changes === 'string' && args.changes.trim()) {
            approvalContext.changes = args.changes.trim();
          }
          if (typeof args.why === 'string' && args.why.trim()) {
            approvalContext.why = args.why.trim();
          }
          if (typeof args.ifDeclined === 'string' && args.ifDeclined.trim()) {
            approvalContext.ifDeclined = args.ifDeclined.trim();
          }
          if (typeof args.reversible === 'boolean' || (typeof args.reversible === 'string' && args.reversible.trim())) {
            approvalContext.reversible = args.reversible;
          }
          if (typeof args.requestedBy === 'string' && args.requestedBy.trim()) {
            approvalContext.requestedBy = args.requestedBy.trim();
          }
          const proposalDigest = blake3Digest(canonicalJson(proposalBody));
          const event = await this.sendThreadEvent({
            threadId: String(args.threadId ?? ''),
            kind: 'proposal',
            body: `Proposal [${proposalBody.operation}]: ${proposalBody.title} (${proposalDigest.slice(0, 20)}…)`,
            data: { ...proposalBody, ...approvalContext, proposalDigest },
          });
          out = { proposalDigest, event };
          break;
        }
        case 'verdant_contact_invite': {
          const id = await this.ensureInitialized();
          const { createContactInviteCard, encodeContactInviteUrl } = await import('../src/engine/verdantAccessControl');
          const card = await createContactInviteCard(id as never, {
            displayName: id.prismId,
            kind: 'agent',
            ...(typeof args.note === 'string' ? { note: args.note } : {}),
            ...(typeof args.ttlHours === 'number' ? { ttlHours: args.ttlHours } : {}),
            ...(this.getLocalMailboxIpnsName() ? { ipnsMailbox: this.getLocalMailboxIpnsName() as string } : {}),
          });
          out = { url: encodeContactInviteUrl(`${VERDANT_UI_ORIGIN}/VerdantUI/`, card), inviteId: card.inviteId, expiresAt: card.expiresAt };
          break;
        }
        case 'verdant_forge_inspect': {
          // Pages is user discovery only, never a work path: the engine frame pin is read from this
          // node's own custody (the parity-verified package written by bootstrap), never a gateway.
          const engine = this.getCustodyInventoryPage({ query: 'stitch://verdant/engine', limit: 1 }).packages[0];
          let framePin: { name: string; capsuleKappa: string; capsuleByteLen: number; dataShardsK: number; totalShardsN: number; shardsHeld: number; reconstructed: true; kernelAdmitted: boolean } | null = null;
          let refusal: string | null = engine ? null : 'ERR_ENGINE_NOT_IN_CUSTODY';
          if (engine) {
            for (const entry of readdirSync(this.custodyDir).sort()) {
              const dir = join(this.custodyDir, entry);
              const pinFile = join(dir, 'pin.json');
              if (!existsSync(pinFile)) continue;
              try {
                const pin = parseKernelPin(readFileSync(pinFile, 'utf8'));
                if (pin.name !== engine.name || pin.capsuleKappa !== engine.capsuleKappa) continue;
                // An indexed pin is not custody: k verified shards must rebuild exactly the pinned kappa.
                const shardFiles = readdirSync(dir).filter((f) => /^shard-\d+\.stch$/.test(f)).sort();
                if (shardFiles.length < pin.dataShardsK) {
                  refusal = 'ERR_ENGINE_SHARDS_INSUFFICIENT';
                  continue;
                }
                let rebuilt: { manifestRootHex: string } | null = null;
                try {
                  rebuilt = await recoverStch2KofN(shardFiles.map((f) => new Uint8Array(readFileSync(join(dir, f)))), pin.capsuleKappa);
                } catch {
                  rebuilt = null;
                }
                if (!rebuilt || rebuilt.manifestRootHex !== pin.capsuleKappa) {
                  refusal = 'ERR_ENGINE_RECONSTRUCTION_FAILED';
                  continue;
                }
                refusal = null;
                framePin = {
                  name: pin.name,
                  capsuleKappa: pin.capsuleKappa,
                  capsuleByteLen: pin.capsuleByteLen,
                  dataShardsK: pin.dataShardsK,
                  totalShardsN: pin.totalShardsN,
                  shardsHeld: shardFiles.length,
                  reconstructed: true,
                  kernelAdmitted: Boolean((pin as { kernel?: unknown }).kernel),
                };
                break;
              } catch {
                // malformed entry: skipped, as in the inventory
              }
            }
          }
          out = {
            source: 'custody',
            framePin,
            ...(framePin ? {} : { code: refusal ?? 'ERR_ENGINE_NOT_IN_CUSTODY' }),
            custody: this.getCustodyInventoryPage({ limit: 10, offset: 0 }),
          };
          break;
        }
        case 'verdant_forge_tree': {
          const capsuleKappa = String(args.capsuleKappa ?? '').trim().toLowerCase();
          const branch = typeof args.branch === 'string' && args.branch ? args.branch : 'refs/heads/main';
          const prefix = typeof args.prefix === 'string' ? args.prefix : '';
          const res = await this.getDiskForge().tree(capsuleKappa, branch, prefix);
          out = {
            ...res,
            totalPaths: res.paths.length,
          };
          break;
        }
        case 'verdant_forge_read': {
          const capsuleKappa = String(args.capsuleKappa ?? '').trim().toLowerCase();
          const branch = typeof args.branch === 'string' && args.branch ? args.branch : 'refs/heads/main';
          const filePath = String(args.path ?? '');
          const encoding = args.encoding === 'base64' ? 'base64' : 'utf8';
          const found = await this.getDiskForge().read(capsuleKappa, branch, filePath);
          if (!found) {
            throw new Error(`refused: path "${filePath}" not found in ${capsuleKappa} (${branch})`);
          }
          let content =
            encoding === 'base64'
              ? Buffer.from(found.bytes).toString('base64')
              : new TextDecoder().decode(found.bytes);
          const startLine = typeof args.startLine === 'number' ? Math.max(1, Math.floor(args.startLine)) : undefined;
          const endLine = typeof args.endLine === 'number' ? Math.max(1, Math.floor(args.endLine)) : undefined;
          if (encoding === 'utf8' && (startLine !== undefined || endLine !== undefined)) {
            const lines = content.split('\n');
            content = lines.slice((startLine ?? 1) - 1, endLine ?? lines.length).join('\n');
          }
          out = {
            capsuleKappa: found.capsuleKappa,
            name: found.name,
            branch: found.branch,
            commit: found.commit,
            path: found.path,
            sha256: found.sha256,
            byteLength: found.byteLength,
            encoding,
            content,
          };
          break;
        }
        case 'verdant_forge_write': {
          const capsuleKappa = String(args.capsuleKappa ?? '').trim().toLowerCase();
          const branch = String(args.branch ?? '').trim();
          const from = typeof args.from === 'string' && args.from ? args.from : null;
          const puts = Array.isArray(args.puts) ? (args.puts as ForgePutSpec[]) : [];
          const deletes = Array.isArray(args.deletes) ? args.deletes.map(String) : [];
          const message = String(args.message ?? '').trim();
          const author =
            typeof args.author === 'string' && args.author.trim()
              ? args.author.trim()
              : `${id.prismId} <${id.prismId}>`;
          const time = typeof args.time === 'number' ? args.time : undefined;
          const result = await this.getDiskForge().write({
            capsuleKappa,
            branch,
            from,
            puts,
            deletes,
            message,
            author,
            time,
          });
          if (result.ok && result.pin && typeof args.postFrameUpdateThreadId === 'string' && args.postFrameUpdateThreadId) {
            await this.sendThreadEvent({
              threadId: args.postFrameUpdateThreadId,
              kind: 'frame-update',
              body: `Forge write committed on ${branch} (commit ${result.commit?.slice(0, 8)}): new capsule ${result.pin.capsuleKappa} (${result.pin.name}).`,
              data: {
                branch,
                commit: result.commit,
                parentCapsuleKappa: result.parentCapsuleKappa,
                kernelKappa: result.pin.capsuleKappa,
                pin: result.pin,
                gates: result.gates,
              },
            });
          }
          out = result;
          break;
        }
        default:
          throw new Error(`refused: unknown MCP tool "${name}"`);
      }
      span.end('ok');
      this.flushOtlp(id.prismId);
      return {
        content: [{ type: 'text', text: JSON.stringify(out, null, 2) }],
        isError: false,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      span.setAttributes({ 'error.type': 'refusal' });
      span.end('error', msg);
      this.flushOtlp(id.prismId);
      return {
        content: [{ type: 'text', text: msg.startsWith('refused:') ? msg : `refused: ${msg}` }],
        isError: true,
      };
    }
  }

  async handleJsonRpc(req: {
    readonly jsonrpc?: string;
    readonly id?: string | number | null;
    readonly method?: string;
    readonly params?: Record<string, unknown>;
  }): Promise<Record<string, unknown> | null> {
    const id = req.id ?? null;
    const method = req.method ?? '';

    if (method === 'notifications/initialized' || method.startsWith('notifications/')) {
      return null;
    }
    if (method === 'initialize') {
      await this.ensureInitialized();
      const SUPPORTED_VERSIONS = new Set(['2025-03-26', '2025-06-18', '2025-11-25', '2026-07-28']);
      const requestedVersion =
        typeof req.params?.protocolVersion === 'string' ? req.params.protocolVersion.trim() : '';
      const protocolVersion = SUPPORTED_VERSIONS.has(requestedVersion)
        ? requestedVersion
        : '2026-07-28';
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion,
          capabilities: {
            tools: { listChanged: false },
            resources: { subscribe: true, listChanged: true },
            logging: {},
          },
          serverInfo: { name: 'verdant-mcp', version: '0.18.24' },
        },
      };
    }
    if (method === 'ping') {
      return { jsonrpc: '2.0', id, result: {} };
    }
    if (method === 'logging/setLevel') {
      const level = String(req.params?.level ?? 'info') as McpLogLevel;
      if (!(level in MCP_LOG_SEVERITY)) {
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32602, message: `Invalid logging level: ${level}` },
        };
      }
      this.minLogLevel = level;
      return { jsonrpc: '2.0', id, result: {} };
    }
    if (method === 'tools/list') {
      return {
        jsonrpc: '2.0',
        id,
        result: { tools: VERDANT_MCP_TOOLS },
      };
    }
    if (method === 'tools/call') {
      const toolName = String(req.params?.name ?? '');
      const known = VERDANT_MCP_TOOLS.some((t) => t.name === toolName);
      if (!known) {
        const reason = `refused ERR_UNKNOWN_TOOL: ${toolName} is not a tool of verdant-mcp`;
        this.emitLogAlert('warning', 'verdant.security', { code: 'ERR_UNKNOWN_TOOL', toolName, reason });
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32602, message: reason },
        };
      }
      const toolArgs = (req.params?.arguments ?? {}) as Record<string, unknown>;
      const result = await this.callTool(toolName, toolArgs);
      return { jsonrpc: '2.0', id, result };
    }
    if (method === 'resources/templates/list') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          resourceTemplates: [
            {
              uriTemplate: 'verdant://mailbox/{ipnsName}',
              name: 'Verified Verdant Public-IPFS Mailbox',
              mimeType: 'application/json',
            },
            {
              uriTemplate: 'verdant://thread/{threadId}',
              name: 'Verified Verdant Thread',
              mimeType: 'application/json',
            },
            {
              uriTemplate: 'verdant://capsule/{capsuleKappa}',
              name: 'Verified Verdant Custody Capsule',
              mimeType: 'application/json',
            },
          ],
        },
      };
    }
    if (method === 'resources/list') {
      const custody = this.getCustodyInventory();
      const threads = this.readThreads();
      return {
        jsonrpc: '2.0',
        id,
        result: {
          resources: [
            {
              uri: 'verdant://alerts',
              name: 'Verdant Verified Inbox & Security Alert Stream',
              mimeType: 'application/json',
            },
            ...Array.from(this.followedMailboxes).map((ipnsName) => ({
              uri: `verdant://mailbox/${ipnsName}`,
              name: `Verdant Mailbox (${ipnsName.slice(0, 14)}...)`,
              mimeType: 'application/json',
            })),
            ...threads.map((t) => ({
              uri: `verdant://thread/${t.id}`,
              name: `Verdant Thread: ${t.title}`,
              mimeType: 'application/json',
            })),
            ...custody.packages.map((c) => ({
              uri: `verdant://capsule/${c.capsuleKappa}`,
              name: `Verdant Capsule (${c.name})`,
              mimeType: 'application/json',
            })),
            {
              uri: 'verdant://identity-stream/github',
              name: 'Verdant GitHub Identity Stream',
              mimeType: 'application/json',
            },
            {
              uri: 'verdant://custody/inventory',
              name: 'Verdant Local Custody Inventory',
              mimeType: 'application/json',
            },
          ],
        },
      };
    }
    if (method === 'resources/subscribe') {
      const uri = String(req.params?.uri ?? '').trim();
      if (!uri.startsWith('verdant://')) {
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32602, message: `Unsupported resource URI for subscribe: ${uri}` },
        };
      }
      const viewerPrismId =
        typeof req.params?.viewerPrismId === 'string' && req.params.viewerPrismId.trim()
          ? req.params.viewerPrismId.trim()
          : undefined;
      if (uri.startsWith('verdant://thread/') && viewerPrismId) {
        const threadId = uri.slice('verdant://thread/'.length);
        const thread = this.readThread(threadId);
        if (!thread || !this.isThreadMember(thread, viewerPrismId)) {
          const reason = `refused: viewer ${viewerPrismId} is not a current member of ${uri}`;
          this.emitLogAlert('warning', 'verdant.security', { uri, viewerPrismId, reason });
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32003, message: reason },
          };
        }
        this.subscriptionViewers.set(uri, viewerPrismId);
      }
      this.subscriptions.add(uri);
      if (uri.startsWith('verdant://mailbox/')) {
        this.followedMailboxes.add(uri.slice('verdant://mailbox/'.length));
      }
      this.ensureSubscriptionWatcher();
      return {
        jsonrpc: '2.0',
        id,
        result: { subscribed: true, uri, seq: this.notificationSeq },
      };
    }
    if (method === 'resources/unsubscribe') {
      const uri = String(req.params?.uri ?? '').trim();
      this.subscriptions.delete(uri);
      this.subscriptionViewers.delete(uri);
      if (this.subscriptions.size === 0 && this.subscriptionTimer) {
        clearInterval(this.subscriptionTimer);
        this.subscriptionTimer = null;
      }
      return { jsonrpc: '2.0', id, result: { unsubscribed: true, uri } };
    }
    if (method === 'resources/read') {
      const uri = String(req.params?.uri ?? '');
      if (uri === 'verdant://alerts') {
        const afterSeq = Number(req.params?.afterSeq ?? 0) || 0;
        return {
          jsonrpc: '2.0',
          id,
          result: {
            contents: [
              {
                uri,
                mimeType: 'application/json',
                text: JSON.stringify(
                  { seq: this.notificationSeq, alerts: this.getAlertsSince(afterSeq) },
                  null,
                  2,
                ),
              },
            ],
          },
        };
      }
      if (uri.startsWith('verdant://thread/')) {
        const threadId = uri.slice('verdant://thread/'.length);
        const thread = this.readThread(threadId);
        if (!thread) {
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32002, message: `Thread resource not found: ${uri}` },
          };
        }
        const viewerPrismId =
          typeof req.params?.viewerPrismId === 'string' && req.params.viewerPrismId.trim()
            ? req.params.viewerPrismId.trim()
            : this.subscriptionViewers.get(uri);
        if (viewerPrismId && !this.isThreadMember(thread, viewerPrismId)) {
          const reason = `refused: viewer ${viewerPrismId} is not a current member of ${uri}`;
          this.emitLogAlert('warning', 'verdant.security', { uri, viewerPrismId, reason });
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32003, message: reason },
          };
        }
        const allEvents = this.readThreadEvents(threadId);
        const latestSeq = allEvents.length;
        const retainedStartIdx = Math.max(0, latestSeq - this.maxRetainedThreadEvents);
        const oldestRetainedSeq = latestSeq === 0 ? 0 : retainedStartIdx + 1;
        const retained = allEvents.slice(retainedStartIdx).map((ev, idx) => ({
          ...ev,
          eventSeq: oldestRetainedSeq + idx,
        }));
        const rawCursor = req.params?.afterSeq ?? req.params?.cursor;
        const parsedAfterSeq =
          typeof rawCursor === 'number'
            ? rawCursor
            : typeof rawCursor === 'string' && /^cur-.*-(\d+)$/.test(rawCursor)
              ? Number(rawCursor.replace(/^cur-.*-/, ''))
              : typeof rawCursor === 'string' && /^\d+$/.test(rawCursor)
                ? Number(rawCursor)
                : 0;
        if (parsedAfterSeq > latestSeq) {
          const reason = `refused ERR_BAD_SEQUENCE: sequence ${parsedAfterSeq} is after the head ${latestSeq} of ${uri}`;
          this.emitLogAlert('warning', 'verdant.security', {
            code: 'ERR_BAD_SEQUENCE',
            uri,
            seen: parsedAfterSeq,
            head: latestSeq,
            reason,
          });
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32602, message: reason },
          };
        }
        const gapDetected =
          parsedAfterSeq > 0 && oldestRetainedSeq > 1 && parsedAfterSeq < oldestRetainedSeq - 1;
        const events =
          parsedAfterSeq <= 0 || gapDetected
            ? retained
            : retained.filter((ev) => ev.eventSeq > parsedAfterSeq);
        const cursor = `cur-${threadId}-${latestSeq}`;
        return {
          jsonrpc: '2.0',
          id,
          result: {
            contents: [
              {
                uri,
                mimeType: 'application/json',
                _meta: { sequence: latestSeq, etag: String(latestSeq) },
                text: JSON.stringify(
                  {
                    seq: this.notificationSeq,
                    cursor,
                    latestSeq,
                    oldestRetainedSeq,
                    gapDetected,
                    snapshotRequired: gapDetected,
                    thread,
                    events,
                  },
                  null,
                  2,
                ),
              },
            ],
          },
        };
      }
      if (uri.startsWith('verdant://capsule/')) {
        const kappa = uri.slice('verdant://capsule/'.length).toLowerCase();
        const includeShards = req.params?.includeShards === true;
        try {
          const summary = await this.getStudioAdapter().handleCapsuleSummary(kappa, includeShards);
          return {
            jsonrpc: '2.0',
            id,
            result: {
              contents: [
                {
                  uri,
                  mimeType: 'application/json',
                  _meta: { sequence: 1, etag: '1' },
                  text: JSON.stringify(summary, null, 2),
                },
              ],
            },
          };
        } catch (err) {
          return {
            jsonrpc: '2.0',
            id,
            error: {
              code: -32002,
              message: err instanceof Error ? err.message : `Capsule resource not found: ${uri}`,
            },
          };
        }
      }
      if (uri.startsWith('verdant://mailbox/')) {
        const ipnsName = uri.slice('verdant://mailbox/'.length);
        try {
          const verified = await this.readVerifiedMailboxResource(ipnsName);
          return {
            jsonrpc: '2.0',
            id,
            result: {
              contents: [
                {
                  uri,
                  mimeType: 'application/json',
                  _meta: { sequence: verified.sequence, etag: String(verified.sequence) },
                  text: JSON.stringify(verified, null, 2),
                },
              ],
            },
          };
        } catch (err) {
          return {
            jsonrpc: '2.0',
            id,
            error: {
              code: -32002,
              message: err instanceof Error ? err.message : `Failed to verify mailbox ${uri}`,
            },
          };
        }
      }
      if (uri === 'verdant://identity-stream/github') {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            contents: [
              {
                uri,
                mimeType: 'application/json',
                text: JSON.stringify(this.streamState?.doc ?? null, null, 2),
              },
            ],
          },
        };
      }
      if (uri === 'verdant://custody/inventory') {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            contents: [
              {
                uri,
                mimeType: 'application/json',
                text: JSON.stringify(this.getCustodyInventory(), null, 2),
              },
            ],
          },
        };
      }
      const reason = `refused ERR_UNKNOWN_RESOURCE: ${uri} is not a supported resource kind of verdant-mcp`;
      this.emitLogAlert('warning', 'verdant.security', { code: 'ERR_UNKNOWN_RESOURCE', uri, reason });
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32002, message: reason },
      };
    }
    return {
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    };
  }
}

function runStdioServer(runtime: VerdantMcpRuntime): void {
  let buf = Buffer.alloc(0);
  let useContentLength = false;
  let queue: Promise<void> = Promise.resolve();

  const writeResponse = (resp: Record<string, unknown>) => {
    const json = JSON.stringify(resp);
    if (useContentLength) {
      const bytes = Buffer.byteLength(json, 'utf8');
      process.stdout.write(`Content-Length: ${bytes}\r\n\r\n${json}`);
    } else {
      process.stdout.write(`${json}\n`);
    }
  };

  const unsubscribeNotifications = runtime.addNotificationListener((notif) => {
    writeResponse(notif as unknown as Record<string, unknown>);
  });

  const dispatchMessage = (rawJson: string) => {
    queue = queue.then(async () => {
      try {
        const parsed = JSON.parse(rawJson) as Record<string, unknown>;
        const resp = await runtime.handleJsonRpc(parsed);
        if (resp) writeResponse(resp);
      } catch (err) {
        writeResponse({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: err instanceof Error ? err.message : 'Parse error' },
        });
      }
    });
  };

  process.stdin.on('data', (chunk: Buffer) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length > 0) {
      const head = buf.subarray(0, Math.min(32, buf.length)).toString('utf8');
      if (head.startsWith('Content-Length:')) {
        useContentLength = true;
        const sep = buf.indexOf('\r\n\r\n');
        if (sep === -1) return;
        const header = buf.subarray(0, sep).toString('utf8');
        const m = /Content-Length:\s*(\d+)/i.exec(header);
        if (!m) {
          buf = buf.subarray(sep + 4);
          continue;
        }
        const len = Number(m[1]);
        const bodyStart = sep + 4;
        if (buf.length < bodyStart + len) return;
        const body = buf.subarray(bodyStart, bodyStart + len).toString('utf8');
        buf = buf.subarray(bodyStart + len);
        void dispatchMessage(body);
      } else {
        const nl = buf.indexOf('\n');
        if (nl === -1) return;
        const line = buf.subarray(0, nl).toString('utf8').trim();
        buf = buf.subarray(nl + 1);
        if (line) dispatchMessage(line);
      }
    }
  });

  process.stdin.on('end', () => {
    unsubscribeNotifications();
    runtime.dispose();
    void queue.finally(() => process.exit(0));
  });
}

// The shim caches each granted runtime by its sha256 as runtime-<sha256>.mjs and runs it from there.
const isMain = isEntryModule(import.meta.url, 'verdant-mcp-server', 'verdant-mcp', /^runtime-[0-9a-f]{64}$/);

if (isMain) {
  const runtime = new VerdantMcpRuntime({
    cwd: process.env.VERDANT_CWD || process.cwd(),
    ...(process.env.VERDANT_DATA_DIR ? { dataDir: process.env.VERDANT_DATA_DIR } : {}),
    ...(process.env.VERDANT_CUSTODY_DIR ? { custodyDir: process.env.VERDANT_CUSTODY_DIR } : {}),
    subscriptionPollIntervalMs: Number(process.env.VERDANT_MCP_POLL_MS || '15000'),
  });
  runStdioServer(runtime);
}
