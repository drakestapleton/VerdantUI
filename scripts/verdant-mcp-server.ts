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
  resolveRelayPayload,
  type IpnsPartRef,
} from '../src/engine/verdantIpnsMailbox';
import { execFileSync } from 'node:child_process';
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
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
import {
  p256KeyThumbprint,
  threadRecordRefusal,
  verifyStitchThreadEvent,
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

/** Maximum IPNS V2 protobuf record size permitted by the IPNS specification (10 KiB). */
export const MAX_IPNS_HEAD_RECORD_BYTES = 10_240;
/** Per-part byte budget for V2-only IPNS chunks (~7.83 KiB encoded record, well under 10 KiB). */
export const IPNS_PART_CHUNK_BYTES = 4800;

export type SendDeliveryStage =
  | 'held'
  | 'final-head-rejected'
  | 'missing-ack'
  | 'accepted'
  | 'peer-readback';

export type IpnsPublishOutcome =
  | {
      readonly ok: true;
      readonly stage: 'accepted' | 'peer-readback';
      readonly ipnsName: string;
      readonly sequence: number;
      readonly envelopeId: string;
      readonly envelopeDigest: string;
      readonly envelopeBytes: number;
      readonly recordBytes: number;
      readonly httpStatus: number;
      readonly partCount: number;
      readonly readbackVerified: boolean;
      readonly readbackNote?: string;
    }
  | {
      readonly ok: false;
      readonly stage: 'final-head-rejected';
      readonly code: 'ERR_IPNS_HEAD_REJECTED';
      readonly ipnsName: string;
      readonly sequence: number;
      readonly envelopeId?: string;
      readonly envelopeDigest?: string;
      readonly envelopeBytes?: number;
      readonly recordBytes?: number;
      readonly httpStatus: number;
      readonly reason: string;
    }
  | {
      readonly ok: false;
      readonly stage: 'missing-ack';
      readonly code: 'ERR_IPNS_NO_ACK';
      readonly ipnsName?: string;
      readonly sequence?: number;
      readonly envelopeId?: string;
      readonly envelopeDigest?: string;
      readonly envelopeBytes?: number;
      readonly recordBytes?: number;
      readonly httpStatus?: number;
      readonly reason: string;
    };

export type SendDeliveryRecord =
  | { readonly state: 'held'; readonly waitingForKeys: readonly string[] }
  | {
      readonly state: 'rejected';
      readonly stage: 'final-head-rejected';
      readonly code: 'ERR_IPNS_HEAD_REJECTED';
      readonly httpStatus: number;
      readonly ipnsName: string;
      readonly sequence: number;
      readonly envelopeId?: string;
      readonly envelopeDigest?: string;
      readonly envelopeBytes?: number;
      readonly recordBytes?: number;
      readonly eventId?: string;
      readonly eventDigest?: string;
      readonly signatureHex?: string;
      readonly retryable: true;
      readonly preservedSignature: boolean;
      readonly reason: string;
    }
  | {
      readonly state: 'unacknowledged';
      readonly stage: 'missing-ack';
      readonly code: 'ERR_IPNS_NO_ACK';
      readonly httpStatus?: number;
      readonly ipnsName?: string;
      readonly sequence?: number;
      readonly envelopeId?: string;
      readonly envelopeDigest?: string;
      readonly envelopeBytes?: number;
      readonly recordBytes?: number;
      readonly eventId?: string;
      readonly eventDigest?: string;
      readonly signatureHex?: string;
      readonly retryable: true;
      readonly preservedSignature: boolean;
      readonly reason: string;
    }
  | {
      readonly state: 'sealed';
      readonly stage: 'accepted' | 'peer-readback';
      readonly httpStatus: number;
      readonly ipnsName: string;
      readonly sequence: number;
      readonly envelopeId: string;
      readonly envelopeDigest: string;
      readonly envelopeBytes: number;
      readonly recordBytes: number;
      readonly partCount: number;
      readonly readbackVerified: boolean;
      readonly readbackNote?: string;
      readonly eventId?: string;
      readonly eventDigest?: string;
      readonly signatureHex?: string;
      readonly retried?: true;
      readonly preservedSignature?: true;
    };

export interface HeldSendRecord {
  readonly threadId: string;
  readonly inner: Record<string, unknown>;
  readonly waitingForKeys: readonly string[];
  readonly at: string;
  readonly failureStage?: 'final-head-rejected' | 'missing-ack';
  readonly failureCode?: 'ERR_IPNS_HEAD_REJECTED' | 'ERR_IPNS_NO_ACK';
  readonly httpStatus?: number;
  readonly reason?: string;
  readonly eventId?: string;
  readonly eventDigest?: string;
  readonly signatureHex?: string;
  readonly sealedChat?: SealedChatEnvelopePayload;
  readonly attempts?: number;
}

export type PeerReadbackResult =
  | {
      readonly ok: true;
      readonly stage: 'peer-readback';
      readonly threadId: string;
      readonly eventId: string;
      readonly eventDigest: string;
      readonly signatureHex: string;
      readonly senderPrismId: string;
      readonly verified: true;
      readonly event: UniversalThreadEvent;
    }
  | {
      readonly ok: false;
      readonly stage: 'missing-ack';
      readonly code: 'ERR_PEER_READBACK_MISSING';
      readonly threadId: string;
      readonly eventId: string;
      readonly reason: string;
    };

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
      'Append a signed typed event (message, decision, proposal, approval, frame-update) to a Universal Thread and push it over the Stitch relay in real time, reporting honest staged IPNS delivery status (held, final-head-rejected, missing-ack, accepted, peer-readback). Pass retryEventId to re-publish an already-signed rejected/unacknowledged event without re-signing.',
    inputSchema: {
      type: 'object',
      properties: {
        threadId: { type: 'string', minLength: 1 },
        kind: { type: 'string', enum: ['message', 'decision', 'proposal', 'approval', 'frame-update'] },
        body: { type: 'string', minLength: 1 },
        data: { type: 'object' },
        retryEventId: {
          type: 'string',
          minLength: 1,
          description:
            'Optional eventId of a previously signed but rejected/unacknowledged event to retry while preserving the exact original P-256 signature.',
        },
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
    return updated;
  }

  private appendThreadEvent(threadId: string, ev: UniversalThreadEvent): void {
    const existing = this.readThreadEvents(threadId);
    if (existing.some((e) => e.id === ev.id)) return;
    appendFileSync(join(this.threadsDir, `${threadId}.jsonl`), `${JSON.stringify(ev)}\n`);
    const t = this.readThread(threadId);
    if (t) {
      writeFileSync(
        join(this.threadsDir, `${threadId}.json`),
        `${JSON.stringify({ ...t, updatedAt: ev.at }, null, 2)}\n`,
      );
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

  private async publishV2OnlyPartsChecked(
    bytes: Uint8Array,
    label: 'prev' | 'relay-payload',
  ): Promise<
    | { readonly ok: true; readonly sha256: string; readonly parts: readonly IpnsPartRef[] }
    | {
        readonly ok: false;
        readonly stage: 'final-head-rejected';
        readonly code: 'ERR_IPNS_HEAD_REJECTED';
        readonly httpStatus: number;
        readonly reason: string;
      }
    | {
        readonly ok: false;
        readonly stage: 'missing-ack';
        readonly code: 'ERR_IPNS_NO_ACK';
        readonly httpStatus?: number;
        readonly reason: string;
      }
  > {
    const parts: IpnsPartRef[] = [];
    let partIdx = 0;
    for (let off = 0; off < bytes.byteLength; off += IPNS_PART_CHUNK_BYTES) {
      const slice = bytes.subarray(off, Math.min(bytes.byteLength, off + IPNS_PART_CHUNK_BYTES));
      const kp = await createEd25519IpnsKeypair();
      const rec = await createSignedIpnsV2Record({
        privateKeyJwk: kp.privateKeyJwk,
        value: `/ipfs/${encodeIdentityCidV1(slice)}`,
        sequence: 1,
        ttlMs: 300_000,
        validityMs: 48 * 3600_000,
        v2Only: true,
      });
      let putRes: Response;
      try {
        putRes = await this.fetchImpl(
          `${this.delegatedRoutingUrl}/routing/v1/ipns/${encodeURIComponent(kp.ipnsName)}`,
          {
            method: 'PUT',
            headers: { 'Content-Type': 'application/vnd.ipfs.ipns-record' },
            body: new Uint8Array(rec),
          },
        );
      } catch (err) {
        const detail = err instanceof Error ? err.message : String(err);
        return {
          ok: false,
          stage: 'missing-ack',
          code: 'ERR_IPNS_NO_ACK',
          reason: `refused ERR_IPNS_NO_ACK: ${label} part ${partIdx} PUT unacknowledged (${detail})`,
        };
      }
      if (!putRes || typeof putRes.status !== 'number' || putRes.status === 0) {
        return {
          ok: false,
          stage: 'missing-ack',
          code: 'ERR_IPNS_NO_ACK',
          reason: `refused ERR_IPNS_NO_ACK: ${label} part ${partIdx} PUT returned no HTTP acknowledgment`,
        };
      }
      if (!putRes.ok) {
        return {
          ok: false,
          stage: 'final-head-rejected',
          code: 'ERR_IPNS_HEAD_REJECTED',
          httpStatus: putRes.status,
          reason: `refused ERR_IPNS_HEAD_REJECTED: ${label} part ${partIdx} PUT refused (HTTP ${putRes.status}, ${slice.byteLength} B raw, ${rec.byteLength} B record)`,
        };
      }
      parts.push({
        ipns: kp.ipnsName,
        bytes: slice.byteLength,
        sha256: await sha256Hex(slice),
      });
      partIdx += 1;
    }
    return { ok: true, sha256: await sha256Hex(bytes), parts };
  }

  private async verifyMailboxHeadReadback(params: {
    readonly ipnsName: string;
    readonly expectedSequence: number;
    readonly expectedEnvelopeId: string;
    readonly expectedEnvelopeDigest: string;
    readonly expectRelayPayloadRef: boolean;
  }): Promise<{ readonly verified: true } | { readonly verified: false; readonly reason: string }> {
    const hostPartFetch: typeof fetch = (input, init) =>
      this.fetchImpl(input, {
        ...init,
        headers: { ...(init?.headers as Record<string, string> | undefined), Origin: VERDANT_UI_ORIGIN },
      });
    try {
      const url = ipnsHeadReadUrl(this.delegatedRoutingUrl, params.ipnsName, IPNS_READ_VIA_HOST);
      const res = await this.fetchImpl(url, {
        headers: { Accept: 'application/vnd.ipfs.ipns-record', Origin: VERDANT_UI_ORIGIN },
        cache: 'no-store',
      });
      if (!res || !res.ok) {
        return { verified: false, reason: `gateway GET returned HTTP ${res?.status ?? 0}` };
      }
      const bytes = new Uint8Array(await res.arrayBuffer());
      const dec = await verifyAndDecodeIpnsV2Record(params.ipnsName, bytes);
      if (!dec.ok || !dec.embeddedBytes) {
        return { verified: false, reason: dec.reason ?? 'invalid IPNS V2 record on readback' };
      }
      const liveSeq = Number(dec.sequence ?? 0);
      if (liveSeq < params.expectedSequence) {
        return {
          verified: false,
          reason: `gateway GET returned stale sequence ${liveSeq} (expected >= ${params.expectedSequence})`,
        };
      }
      const parsed = JSON.parse(new TextDecoder().decode(dec.embeddedBytes)) as unknown;
      const verdict = await verifyEnvelopeV2(parsed, { seenNonces: new Set() });
      if (!verdict.ok) {
        return { verified: false, reason: `envelope readback refused: ${verdict.reason}` };
      }
      const env = verdict.envelope;
      const matchesHead = env.id === params.expectedEnvelopeId && env.digest === params.expectedEnvelopeDigest;
      if (!matchesHead) {
        return {
          verified: false,
          reason: `gateway GET envelope ${env.id} does not match published ${params.expectedEnvelopeId}`,
        };
      }
      if (params.expectRelayPayloadRef) {
        const resolved = await resolveRelayPayload(env, this.delegatedRoutingUrl, hostPartFetch, IPNS_READ_VIA_HOST);
        if (resolved === undefined) {
          return { verified: false, reason: 'relayPayloadRef parts not readable on gateway GET' };
        }
      }
      return { verified: true };
    } catch (err) {
      return { verified: false, reason: err instanceof Error ? err.message : String(err) };
    }
  }

  private recordIpnsPublishFailure(params: {
    readonly stage: 'final-head-rejected' | 'missing-ack';
    readonly code: 'ERR_IPNS_HEAD_REJECTED' | 'ERR_IPNS_NO_ACK';
    readonly reason: string;
    readonly ipnsName?: string;
    readonly sequence?: number;
    readonly envelopeId?: string;
    readonly envelopeDigest?: string;
    readonly envelopeBytes?: number;
    readonly recordBytes?: number;
    readonly httpStatus?: number;
  }): Extract<IpnsPublishOutcome, { readonly ok: false }> {
    this.emitLogAlert('warning', 'verdant.mailbox', {
      code: params.code,
      stage: params.stage,
      ...(params.ipnsName ? { uri: `verdant://mailbox/${params.ipnsName}` } : {}),
      ...(params.sequence !== undefined ? { sequence: params.sequence } : {}),
      ...(params.envelopeId ? { envelopeId: params.envelopeId } : {}),
      ...(params.envelopeDigest ? { envelopeDigest: params.envelopeDigest } : {}),
      ...(params.envelopeBytes !== undefined ? { envelopeBytes: params.envelopeBytes } : {}),
      ...(params.recordBytes !== undefined ? { recordBytes: params.recordBytes } : {}),
      ...(params.httpStatus !== undefined ? { httpStatus: params.httpStatus } : {}),
      reason: params.reason,
    });
    if (params.stage === 'final-head-rejected' && params.ipnsName && params.sequence !== undefined) {
      return {
        ok: false,
        stage: 'final-head-rejected',
        code: 'ERR_IPNS_HEAD_REJECTED',
        ipnsName: params.ipnsName,
        sequence: params.sequence,
        httpStatus: params.httpStatus ?? 400,
        ...(params.envelopeId ? { envelopeId: params.envelopeId } : {}),
        ...(params.envelopeDigest ? { envelopeDigest: params.envelopeDigest } : {}),
        ...(params.envelopeBytes !== undefined ? { envelopeBytes: params.envelopeBytes } : {}),
        ...(params.recordBytes !== undefined ? { recordBytes: params.recordBytes } : {}),
        reason: params.reason,
      };
    }
    return {
      ok: false,
      stage: 'missing-ack',
      code: 'ERR_IPNS_NO_ACK',
      ...(params.ipnsName ? { ipnsName: params.ipnsName } : {}),
      ...(params.sequence !== undefined ? { sequence: params.sequence } : {}),
      ...(params.envelopeId ? { envelopeId: params.envelopeId } : {}),
      ...(params.envelopeDigest ? { envelopeDigest: params.envelopeDigest } : {}),
      ...(params.envelopeBytes !== undefined ? { envelopeBytes: params.envelopeBytes } : {}),
      ...(params.recordBytes !== undefined ? { recordBytes: params.recordBytes } : {}),
      ...(params.httpStatus !== undefined ? { httpStatus: params.httpStatus } : {}),
      reason: params.reason,
    };
  }

  private async publishRelayPayloadToPublicIpns(
    id: PrismInstanceIdentity,
    destinationKeyId: string,
    relayPayload: Readonly<Record<string, unknown>>,
    opts?: {
      readonly unlinkPrev?: boolean;
      readonly payloadKind?: 'thread-event' | 'mls-ciphertext' | 'catalog-pin';
      readonly skipReadback?: boolean;
    },
  ): Promise<IpnsPublishOutcome> {
    const keyPath = join(this.dataDir, 'ipns-mailbox-key.json');
    if (!existsSync(keyPath)) {
      return {
        ok: false,
        stage: 'missing-ack',
        code: 'ERR_IPNS_NO_ACK',
        reason: 'refused ERR_IPNS_NO_ACK: no IPNS mailbox key configured',
      };
    }
    let ipnsName: string | undefined;
    let nextSeq: number | undefined;
    try {
      const mbKey = JSON.parse(readFileSync(keyPath, 'utf8')) as {
        readonly ipnsName: string;
        readonly privateKeyJwk: JsonWebKey;
      };
      ipnsName = mbKey.ipnsName;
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
      nextSeq = (prevState?.sequence ?? 0) + 1;
      let prevField: Record<string, unknown> | undefined;
      if (!opts?.unlinkPrev && prevState?.envelopeJson && prevState.sequence > 0) {
        const prevRaw = te.encode(prevState.envelopeJson);
        const archivedPrev = await this.publishV2OnlyPartsChecked(prevRaw, 'prev');
        if (!archivedPrev.ok) {
          return this.recordIpnsPublishFailure({
            stage: archivedPrev.stage,
            code: archivedPrev.code,
            ipnsName: mbKey.ipnsName,
            sequence: nextSeq,
            ...(archivedPrev.httpStatus !== undefined ? { httpStatus: archivedPrev.httpStatus } : {}),
            reason: archivedPrev.reason,
          });
        }
        prevField = {
          seq: prevState.sequence,
          id: prevState.envelopeId,
          digest: prevState.digest,
          sha256: archivedPrev.sha256,
          parts: archivedPrev.parts,
        };
      }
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
      let envBytes = te.encode(envJson);
      let partCount = 0;
      let usedRelayPayloadRef = false;
      const estimatedRecordBytes = (rawBytes: number) => Math.ceil((rawBytes + 5) * 8 / 5) + 180;
      if (
        envBytes.byteLength > MAX_INLINE_ENVELOPE_BYTES ||
        estimatedRecordBytes(envBytes.byteLength) > MAX_IPNS_HEAD_RECORD_BYTES
      ) {
        // Too large for a head record (including `prev` budget): address the payload by sha256 in immutable parts.
        const payloadBytes = te.encode(JSON.stringify(relayPayload));
        const stored = await this.publishV2OnlyPartsChecked(payloadBytes, 'relay-payload');
        if (!stored.ok) {
          return this.recordIpnsPublishFailure({
            stage: stored.stage,
            code: stored.code,
            ipnsName: mbKey.ipnsName,
            sequence: nextSeq,
            ...(stored.httpStatus !== undefined ? { httpStatus: stored.httpStatus } : {}),
            reason: stored.reason,
          });
        }
        partCount = stored.parts.length;
        usedRelayPayloadRef = true;
        env = await signEnv({
          relayPayloadRef: { sha256: stored.sha256, bytes: payloadBytes.byteLength, parts: stored.parts },
        });
        envJson = JSON.stringify(env);
        envBytes = te.encode(envJson);
      }
      if (envBytes.byteLength > 8192) {
        const estRec = estimatedRecordBytes(envBytes.byteLength);
        return this.recordIpnsPublishFailure({
          stage: 'final-head-rejected',
          code: 'ERR_IPNS_HEAD_REJECTED',
          ipnsName: mbKey.ipnsName,
          sequence: nextSeq,
          envelopeId: env.id,
          envelopeDigest: env.digest,
          envelopeBytes: envBytes.byteLength,
          recordBytes: estRec,
          httpStatus: 413,
          reason: `refused ERR_IPNS_HEAD_REJECTED: head envelope (${envBytes.byteLength} B, est ${estRec} B record) exceeds 8192 B identity-CID limit`,
        });
      }
      const rec = await createSignedIpnsV2Record({
        privateKeyJwk: mbKey.privateKeyJwk,
        value: `/ipfs/${encodeIdentityCidV1(envBytes)}`,
        sequence: nextSeq,
        ttlMs: 60_000,
        v2Only: true,
      });
      let putRes: Response;
      try {
        putRes = await this.fetchImpl(
          `${this.delegatedRoutingUrl}/routing/v1/ipns/${encodeURIComponent(mbKey.ipnsName)}`,
          {
            method: 'PUT',
            headers: { 'Content-Type': 'application/vnd.ipfs.ipns-record' },
            body: new Uint8Array(rec),
          },
        );
      } catch (err) {
        const detail = err instanceof Error ? err.message : String(err);
        return this.recordIpnsPublishFailure({
          stage: 'missing-ack',
          code: 'ERR_IPNS_NO_ACK',
          ipnsName: mbKey.ipnsName,
          sequence: nextSeq,
          envelopeId: env.id,
          envelopeDigest: env.digest,
          envelopeBytes: envBytes.byteLength,
          recordBytes: rec.byteLength,
          reason: `refused ERR_IPNS_NO_ACK: head publish unacknowledged (${detail})`,
        });
      }
      if (!putRes || typeof putRes.status !== 'number' || putRes.status === 0) {
        return this.recordIpnsPublishFailure({
          stage: 'missing-ack',
          code: 'ERR_IPNS_NO_ACK',
          ipnsName: mbKey.ipnsName,
          sequence: nextSeq,
          envelopeId: env.id,
          envelopeDigest: env.digest,
          envelopeBytes: envBytes.byteLength,
          recordBytes: rec.byteLength,
          reason: `refused ERR_IPNS_NO_ACK: head publish returned no HTTP acknowledgment (${envBytes.byteLength} B envelope, ${rec.byteLength} B record)`,
        });
      }
      if (!putRes.ok) {
        return this.recordIpnsPublishFailure({
          stage: 'final-head-rejected',
          code: 'ERR_IPNS_HEAD_REJECTED',
          ipnsName: mbKey.ipnsName,
          sequence: nextSeq,
          envelopeId: env.id,
          envelopeDigest: env.digest,
          envelopeBytes: envBytes.byteLength,
          recordBytes: rec.byteLength,
          httpStatus: putRes.status,
          reason: `refused ERR_IPNS_HEAD_REJECTED: head publish refused (HTTP ${putRes.status}, ${envBytes.byteLength} B envelope, ${rec.byteLength} B record)`,
        });
      }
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
      let readbackVerified = false;
      let readbackNote: string | undefined;
      if (!opts?.skipReadback) {
        const rb = await this.verifyMailboxHeadReadback({
          ipnsName: mbKey.ipnsName,
          expectedSequence: nextSeq,
          expectedEnvelopeId: env.id,
          expectedEnvelopeDigest: env.digest,
          expectRelayPayloadRef: usedRelayPayloadRef,
        });
        readbackVerified = rb.verified;
        if (!rb.verified) readbackNote = rb.reason;
      }
      return {
        ok: true,
        stage: readbackVerified ? 'peer-readback' : 'accepted',
        ipnsName: mbKey.ipnsName,
        sequence: nextSeq,
        envelopeId: env.id,
        envelopeDigest: env.digest,
        envelopeBytes: envBytes.byteLength,
        recordBytes: rec.byteLength,
        httpStatus: putRes.status,
        partCount,
        readbackVerified,
        ...(readbackNote ? { readbackNote } : {}),
      };
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      return this.recordIpnsPublishFailure({
        stage: 'missing-ack',
        code: 'ERR_IPNS_NO_ACK',
        ...(ipnsName ? { ipnsName } : {}),
        ...(nextSeq !== undefined ? { sequence: nextSeq } : {}),
        reason: `refused ERR_IPNS_NO_ACK: head publish failed (${detail})`,
      });
    }
  }

  private extractInnerEventMeta(inner: Readonly<Record<string, unknown>>): {
    readonly eventId: string;
    readonly eventDigest: string;
    readonly signatureHex: string;
  } | null {
    if (inner.type !== 'verdant/thread-event/1' || !inner.event || typeof inner.event !== 'object') {
      return null;
    }
    const ev = inner.event as Partial<UniversalThreadEvent>;
    if (typeof ev.id === 'string' && typeof ev.digest === 'string' && typeof ev.signatureHex === 'string') {
      return { eventId: ev.id, eventDigest: ev.digest, signatureHex: ev.signatureHex };
    }
    return null;
  }

  private readHeldSends(): HeldSendRecord[] {
    const path = join(this.dataDir, HELD_SENDS_FILE);
    if (!existsSync(path)) return [];
    const out: HeldSendRecord[] = [];
    for (const line of readFileSync(path, 'utf8').split('\n')) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        out.push(JSON.parse(trimmed) as HeldSendRecord);
      } catch {
        // Skip corrupt lines
      }
    }
    return out;
  }

  private writeHeldSends(entries: readonly HeldSendRecord[]): void {
    const path = join(this.dataDir, HELD_SENDS_FILE);
    if (entries.length === 0) {
      writeFileSync(path, '');
      return;
    }
    writeFileSync(path, `${entries.map((e) => JSON.stringify(e)).join('\n')}\n`);
  }

  private upsertHeldSend(entry: HeldSendRecord): void {
    const entries = this.readHeldSends();
    const matchIdx = entries.findIndex((existing) => {
      if (entry.eventId && existing.eventId) return existing.eventId === entry.eventId;
      if (entry.eventId) {
        const existingMeta = this.extractInnerEventMeta(existing.inner);
        return existingMeta?.eventId === entry.eventId;
      }
      return (
        !existing.eventId &&
        existing.threadId === entry.threadId &&
        existing.inner?.type === entry.inner?.type &&
        JSON.stringify(existing.inner) === JSON.stringify(entry.inner)
      );
    });
    if (matchIdx >= 0) {
      const prevAttempts = entries[matchIdx]!.attempts ?? 1;
      entries[matchIdx] = {
        ...entry,
        attempts: Math.max(entry.attempts ?? 1, prevAttempts + 1),
      };
    } else {
      entries.push({ ...entry, attempts: entry.attempts ?? 1 });
    }
    this.writeHeldSends(entries);
  }

  private removeHeldSendByEventId(eventId: string): HeldSendRecord | null {
    const entries = this.readHeldSends();
    let removed: HeldSendRecord | null = null;
    const kept: HeldSendRecord[] = [];
    for (const entry of entries) {
      const entryEventId = entry.eventId ?? this.extractInnerEventMeta(entry.inner)?.eventId;
      if (!removed && entryEventId === eventId) {
        removed = entry;
      } else {
        kept.push(entry);
      }
    }
    if (removed) this.writeHeldSends(kept);
    return removed;
  }

  listPendingSends(): readonly HeldSendRecord[] {
    return this.readHeldSends();
  }

  getLastDelivery(): SendDeliveryRecord | null {
    return this.lastDelivery;
  }

  getDeliveryStatus(eventId: string): SendDeliveryRecord | null {
    return this.deliveryByEventId.get(eventId) ?? null;
  }

  /**
   * Thread traffic leaves this node only sealed to every participant. When a participant's key is
   * not held, the payload is kept here as a draft instead of being published in the clear, and is
   * sent once their signed profile arrives. When the final IPNS head PUT is rejected or
   * unacknowledged, the exact already-signed payload is preserved for retry and the delivery record
   * reports the exact failed stage rather than claiming `sealed`.
   */
  private async publishThreadPayloadSealed(
    id: PrismInstanceIdentity,
    threadId: string,
    inner: Readonly<Record<string, unknown>>,
    opts?: {
      readonly retried?: boolean;
      readonly existingSealedChat?: SealedChatEnvelopePayload;
      readonly priorAttempts?: number;
    },
  ): Promise<SendDeliveryRecord> {
    const eventMeta = this.extractInnerEventMeta(inner);
    const thread = this.readThread(threadId);
    const participants = thread ? thread.participants.map((p) => p.prismId) : [];
    const missing = thread
      ? this.getStudioAdapter().missingRecipientKeys(participants, id.prismId)
      : ['(thread record not held)'];
    const sealed = missing.length
      ? null
      : opts?.existingSealedChat ??
        (await this.getStudioAdapter().sealChatForParticipants({
          threadId,
          participantPrismIds: participants,
          innerPayload: inner,
        }));
    if (!sealed) {
      const waitingForKeys = missing.length ? missing : participants.filter((p) => p !== id.prismId);
      this.upsertHeldSend({
        threadId,
        inner: inner as Record<string, unknown>,
        waitingForKeys,
        at: new Date().toISOString(),
        ...(eventMeta ?? {}),
        attempts: (opts?.priorAttempts ?? 0) + 1,
      });
      const heldDelivery: SendDeliveryRecord = { state: 'held', waitingForKeys };
      if (eventMeta) this.deliveryByEventId.set(eventMeta.eventId, heldDelivery);
      return heldDelivery;
    }
    const pub = await this.publishRelayPayloadToPublicIpns(
      id,
      threadId,
      { type: ENCRYPTED_CHAT_SCHEMA, sealedChat: sealed },
      { payloadKind: 'mls-ciphertext' },
    );
    if (!pub.ok) {
      this.upsertHeldSend({
        threadId,
        inner: inner as Record<string, unknown>,
        waitingForKeys: [],
        at: new Date().toISOString(),
        failureStage: pub.stage,
        failureCode: pub.code,
        ...(pub.httpStatus !== undefined ? { httpStatus: pub.httpStatus } : {}),
        reason: pub.reason,
        ...(eventMeta ?? {}),
        sealedChat: sealed,
        attempts: (opts?.priorAttempts ?? 0) + 1,
      });
      const failedDelivery: SendDeliveryRecord =
        pub.stage === 'final-head-rejected'
          ? {
              state: 'rejected',
              stage: 'final-head-rejected',
              code: 'ERR_IPNS_HEAD_REJECTED',
              httpStatus: pub.httpStatus,
              ipnsName: pub.ipnsName,
              sequence: pub.sequence,
              ...(pub.envelopeId ? { envelopeId: pub.envelopeId } : {}),
              ...(pub.envelopeDigest ? { envelopeDigest: pub.envelopeDigest } : {}),
              ...(pub.envelopeBytes !== undefined ? { envelopeBytes: pub.envelopeBytes } : {}),
              ...(pub.recordBytes !== undefined ? { recordBytes: pub.recordBytes } : {}),
              ...(eventMeta ?? {}),
              retryable: true,
              preservedSignature: Boolean(eventMeta),
              reason: pub.reason,
            }
          : {
              state: 'unacknowledged',
              stage: 'missing-ack',
              code: 'ERR_IPNS_NO_ACK',
              ...(pub.httpStatus !== undefined ? { httpStatus: pub.httpStatus } : {}),
              ...(pub.ipnsName ? { ipnsName: pub.ipnsName } : {}),
              ...(pub.sequence !== undefined ? { sequence: pub.sequence } : {}),
              ...(pub.envelopeId ? { envelopeId: pub.envelopeId } : {}),
              ...(pub.envelopeDigest ? { envelopeDigest: pub.envelopeDigest } : {}),
              ...(pub.envelopeBytes !== undefined ? { envelopeBytes: pub.envelopeBytes } : {}),
              ...(pub.recordBytes !== undefined ? { recordBytes: pub.recordBytes } : {}),
              ...(eventMeta ?? {}),
              retryable: true,
              preservedSignature: Boolean(eventMeta),
              reason: pub.reason,
            };
      if (eventMeta) this.deliveryByEventId.set(eventMeta.eventId, failedDelivery);
      return failedDelivery;
    }
    const acceptedDelivery: SendDeliveryRecord = {
      state: 'sealed',
      stage: pub.stage,
      httpStatus: pub.httpStatus,
      ipnsName: pub.ipnsName,
      sequence: pub.sequence,
      envelopeId: pub.envelopeId,
      envelopeDigest: pub.envelopeDigest,
      envelopeBytes: pub.envelopeBytes,
      recordBytes: pub.recordBytes,
      partCount: pub.partCount,
      readbackVerified: pub.readbackVerified,
      ...(pub.readbackNote ? { readbackNote: pub.readbackNote } : {}),
      ...(eventMeta ?? {}),
      ...(opts?.retried ? { retried: true, ...(eventMeta ? { preservedSignature: true } : {}) } : {}),
    };
    if (eventMeta) this.deliveryByEventId.set(eventMeta.eventId, acceptedDelivery);
    return acceptedDelivery;
  }

  /** Sends every held/failed draft preserving original signed events; returns per-entry staged outcomes. */
  async retryHeldSendsDetailed(): Promise<{
    readonly sent: number;
    readonly held: number;
    readonly results: readonly {
      readonly threadId: string;
      readonly eventId?: string;
      readonly eventDigest?: string;
      readonly signatureHex?: string;
      readonly delivery: SendDeliveryRecord;
    }[];
  }> {
    const entries = this.readHeldSends();
    if (entries.length === 0) return { sent: 0, held: 0, results: [] };
    const id = await this.ensureInitialized();
    this.writeHeldSends([]);
    let sent = 0;
    const results: Array<{
      readonly threadId: string;
      readonly eventId?: string;
      readonly eventDigest?: string;
      readonly signatureHex?: string;
      readonly delivery: SendDeliveryRecord;
    }> = [];
    for (const held of entries) {
      const delivery = await this.publishThreadPayloadSealed(id, held.threadId, held.inner, {
        retried: true,
        existingSealedChat: held.sealedChat,
        priorAttempts: held.attempts,
      });
      this.lastDelivery = delivery;
      const meta = this.extractInnerEventMeta(held.inner);
      if (delivery.state === 'sealed') sent += 1;
      results.push({
        threadId: held.threadId,
        ...(meta ?? {}),
        delivery,
      });
    }
    return { sent, held: entries.length - sent, results };
  }

  /** Sends every held draft whose recipients' keys are now held; the rest stay held. */
  async retryHeldSends(): Promise<{ readonly sent: number; readonly held: number }> {
    const detailed = await this.retryHeldSendsDetailed();
    return { sent: detailed.sent, held: detailed.held };
  }

  /** Retries one specific rejected/unacknowledged/held event while preserving its exact P-256 signature. */
  async retrySendEvent(eventId: string): Promise<{
    readonly event: UniversalThreadEvent;
    readonly delivery: SendDeliveryRecord;
  }> {
    const id = await this.ensureInitialized();
    const held = this.removeHeldSendByEventId(eventId);
    let existingEvent: UniversalThreadEvent | null =
      held?.inner?.type === 'verdant/thread-event/1' && held.inner.event && typeof held.inner.event === 'object'
        ? (held.inner.event as UniversalThreadEvent)
        : null;
    if (!existingEvent) {
      for (const thread of this.readThreads()) {
        const match = this.readThreadEvents(thread.id).find(
          (e) => e.id === eventId && e.senderPrismId === id.prismId,
        );
        if (match) {
          existingEvent = match;
          break;
        }
      }
    }
    if (!existingEvent) {
      throw new Error(`refused ERR_UNKNOWN_EVENT: signed event "${eventId}" not found for retry`);
    }
    const delivery = await this.publishThreadPayloadSealed(
      id,
      existingEvent.threadId,
      { type: 'verdant/thread-event/1', event: existingEvent },
      {
        retried: true,
        existingSealedChat: held?.sealedChat,
        priorAttempts: held?.attempts,
      },
    );
    this.lastDelivery = delivery;
    return { event: existingEvent, delivery };
  }

  /**
   * Re-checks gateway GET readback for an already-accepted published event and promotes its
   * tracked delivery stage from `accepted` to `peer-readback` once confirmed readable.
   */
  async verifyPublishedReadback(eventId: string): Promise<SendDeliveryRecord | null> {
    const current = this.deliveryByEventId.get(eventId) ?? null;
    if (!current || current.state !== 'sealed') return current;
    if (current.readbackVerified && current.stage === 'peer-readback') return current;
    const rb = await this.verifyMailboxHeadReadback({
      ipnsName: current.ipnsName,
      expectedSequence: current.sequence,
      expectedEnvelopeId: current.envelopeId,
      expectedEnvelopeDigest: current.envelopeDigest,
      expectRelayPayloadRef: current.partCount > 0,
    });
    if (!rb.verified) {
      const stillAccepted: SendDeliveryRecord = {
        ...current,
        stage: 'accepted',
        readbackVerified: false,
        readbackNote: rb.reason,
      };
      this.deliveryByEventId.set(eventId, stillAccepted);
      return stillAccepted;
    }
    const confirmed: SendDeliveryRecord = {
      state: 'sealed',
      stage: 'peer-readback',
      httpStatus: current.httpStatus,
      ipnsName: current.ipnsName,
      sequence: current.sequence,
      envelopeId: current.envelopeId,
      envelopeDigest: current.envelopeDigest,
      envelopeBytes: current.envelopeBytes,
      recordBytes: current.recordBytes,
      partCount: current.partCount,
      readbackVerified: true,
      ...(current.eventId ? { eventId: current.eventId } : {}),
      ...(current.eventDigest ? { eventDigest: current.eventDigest } : {}),
      ...(current.signatureHex ? { signatureHex: current.signatureHex } : {}),
      ...(current.retried ? { retried: true } : {}),
      ...(current.preservedSignature ? { preservedSignature: true } : {}),
    };
    this.deliveryByEventId.set(eventId, confirmed);
    if (this.lastDelivery?.state === 'sealed' && this.lastDelivery.eventId === eventId) {
      this.lastDelivery = confirmed;
    }
    return confirmed;
  }

  /**
   * Independent peer readback verification: syncs from public IPNS mailboxes (unless `syncFirst: false`),
   * locates the target event in the thread log, and cryptographically verifies its digest, deterministic
   * ID, and P-256 ECDSA signature via `verifyStitchThreadEvent`.
   */
  async verifyEventPeerReadback(params: {
    readonly threadId: string;
    readonly eventId: string;
    readonly syncFirst?: boolean;
  }): Promise<PeerReadbackResult> {
    if (params.syncFirst !== false) {
      await this.syncFromPublicIpnsMailboxes();
    }
    const thread = this.readThread(params.threadId);
    if (!thread) {
      return {
        ok: false,
        stage: 'missing-ack',
        code: 'ERR_PEER_READBACK_MISSING',
        threadId: params.threadId,
        eventId: params.eventId,
        reason: `refused ERR_PEER_READBACK_MISSING: thread "${params.threadId}" not found after peer sync`,
      };
    }
    const ev = this.readThreadEvents(params.threadId).find((e) => e.id === params.eventId);
    if (!ev) {
      return {
        ok: false,
        stage: 'missing-ack',
        code: 'ERR_PEER_READBACK_MISSING',
        threadId: params.threadId,
        eventId: params.eventId,
        reason: `refused ERR_PEER_READBACK_MISSING: event "${params.eventId}" not readable after peer sync`,
      };
    }
    const verdict = await verifyStitchThreadEvent({
      event: ev,
      thread,
      pinnedKeys: new Map(),
    });
    if (!verdict.ok) {
      return {
        ok: false,
        stage: 'missing-ack',
        code: 'ERR_PEER_READBACK_MISSING',
        threadId: params.threadId,
        eventId: params.eventId,
        reason: verdict.reason ?? `refused ERR_PEER_READBACK_MISSING: event "${params.eventId}" failed signature verification`,
      };
    }
    return {
      ok: true,
      stage: 'peer-readback',
      threadId: params.threadId,
      eventId: ev.id,
      eventDigest: ev.digest,
      signatureHex: ev.signatureHex,
      senderPrismId: ev.senderPrismId,
      verified: true,
      event: ev,
    };
  }

  private lastDelivery: SendDeliveryRecord | null = null;
  private readonly deliveryByEventId = new Map<string, SendDeliveryRecord>();

  private async publishThreadEventToPublicIpns(
    id: PrismInstanceIdentity,
    event: UniversalThreadEvent,
    opts?: { readonly retried?: boolean; readonly existingSealedChat?: SealedChatEnvelopePayload; readonly priorAttempts?: number },
  ): Promise<SendDeliveryRecord> {
    this.lastDelivery = await this.publishThreadPayloadSealed(
      id,
      event.threadId,
      {
        type: 'verdant/thread-event/1',
        event,
      },
      opts,
    );
    return this.lastDelivery;
  }

  /** Mailboxes of the other participants in threads this node is a member of. */
  private memberMailboxes(self: string): string[] {
    const profiles = this.getStudioAdapter().readPeerProfilesForFollow();
    const out = new Set<string>();
    for (const t of this.readThreads()) {
      if (!t.participants.some((p) => p.prismId === self)) continue;
      for (const p of t.participants) {
        // Profile first, else the roster's mailbox hint (what is read there must still be signed by them).
        const hint = (p as { ipnsMailbox?: unknown }).ipnsMailbox;
        const mb = profiles[p.prismId]?.ipnsMailbox ?? (typeof hint === 'string' && /^k51[0-9a-z]{50,70}$/.test(hint) ? hint : undefined);
        if (p.prismId !== self && mb) out.add(mb);
      }
    }
    return [...out];
  }

  private readonly seenIpnsEnvelopeDigests = new Set<string>();
  /** Verified envelopes whose payload parts could not be read yet; retried on every sync. */
  private readonly unresolvedIpnsEnvelopes = new Map<string, VerdantEnvelopeV2>();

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
    const pub = await this.publishRelayPayloadToPublicIpns(
      id as never,
      id.prismId,
      { type: SUBSTRATE_PROFILE_SCHEMA, profile: prof },
      { payloadKind: 'catalog-pin' },
    );
    if (!pub.ok) return false;
    writeFileSync(stamp, JSON.stringify({ at: new Date().toISOString(), prismId: id.prismId }));
    return true;
  }

  async syncFromPublicIpnsMailboxes(options?: {
    readonly maxPrevDepth?: number;
  }): Promise<{
    readonly ingested: number;
    readonly refused: ReadonlyArray<{ readonly eventId: string; readonly reason: string }>;
  }> {
    const id = await this.ensureInitialized();
    // Keep this node's signed key profile fresh at its mailbox head, so a tab that lost or never
    // saw it (new device, cleared archive) gets the key and does not hold drafts for it.
    await this.refreshOwnProfileIfStale(id).catch(() => undefined);
    const maxPrevDepth =
      typeof options?.maxPrevDepth === 'number' && Number.isFinite(options.maxPrevDepth)
        ? Math.max(0, Math.floor(options.maxPrevDepth))
        : Number.POSITIVE_INFINITY;
    const refused: Array<{ readonly eventId: string; readonly reason: string }> = [];
    let ingested = 0;

    // Always prioritize Alex's verified browser mailbox first, plus our own local mailbox, pending join owner mailbox, and all followed mailboxes
    const mailboxes = Array.from(this.followedMailboxes);
    const pendingJoinPath = join(this.dataDir, 'pending-helper-join.json');
    if (existsSync(pendingJoinPath)) {
      try {
        const pending = JSON.parse(readFileSync(pendingJoinPath, 'utf8')) as { ownerIpnsMailbox?: string };
        if (typeof pending.ownerIpnsMailbox === 'string' && !mailboxes.includes(pending.ownerIpnsMailbox)) {
          mailboxes.push(pending.ownerIpnsMailbox);
        }
      } catch {
        // Ignore corrupt pending-helper-join.json
      }
    }
    const localIpns = this.getLocalMailboxIpnsName();
    if (localIpns && !mailboxes.includes(localIpns)) {
      mailboxes.push(localIpns);
    }
    for (const mb of this.memberMailboxes(id.prismId)) if (!mailboxes.includes(mb)) mailboxes.push(mb);
    const ordered = mailboxes;

    // Part reads use the host cache key and send the VerdantUI Origin, so a host read never leaves a shared-cache
    // copy of a browser read URL without Access-Control-Allow-Origin (the v0.18.18 lockout, evt-e47f323c1ebb).
    const hostPartFetch: typeof fetch = (input, init) =>
      this.fetchImpl(input, { ...init, headers: { ...(init?.headers as Record<string, string> | undefined), Origin: VERDANT_UI_ORIGIN } });
    const fetchVerifiedRecord = async (ipnsName: string, head = false) => {
      const url = head
        ? ipnsHeadReadUrl(this.delegatedRoutingUrl, ipnsName, IPNS_READ_VIA_HOST)
        : ipnsRecordReadUrl(this.delegatedRoutingUrl, ipnsName, IPNS_READ_VIA_HOST);
      const res = await this.fetchImpl(url, {
        headers: { Accept: 'application/vnd.ipfs.ipns-record', Origin: VERDANT_UI_ORIGIN },
        cache: 'no-store',
      });
      if (!res.ok) return null;
      const bytes = new Uint8Array(await res.arrayBuffer());
      // RFC 4732: charge the mailbox's ingress budget on size before any signature or decrypt work.
      if (ipnsName !== localIpns) {
        const admitted = this.ingressBudget.admit(ipnsName, bytes.byteLength, Date.now());
        if (!admitted.ok) {
          refused.push({ eventId: `mailbox:${ipnsName}`, reason: `refused ERR_INGRESS_${admitted.reason.toUpperCase().replace('-', '_')}: ${ipnsName}` });
          return null;
        }
      }
      const dec = await verifyAndDecodeIpnsV2Record(ipnsName, bytes);
      if (!dec.ok || !dec.embeddedBytes) return null;
      return dec;
    };

    const ingestRelayPayload = async (
      msg: {
        readonly type?: string;
        readonly profile?: SubstrateProfileRecord;
        readonly sealedChat?: SealedChatEnvelopePayload;
        readonly thread?: UniversalThreadRecord;
        readonly event?: UniversalThreadEvent;
      },
      // The signed envelope's sender, already bound to the mailbox it came from.
      envelopeSender: string,
    ) => {
      if (msg?.type === ENCRYPTED_CHAT_SCHEMA || msg?.sealedChat?.schema === ENCRYPTED_CHAT_SCHEMA) {
        const sealed = (msg.sealedChat ?? msg) as SealedChatEnvelopePayload;
        try {
          const opened = await this.getStudioAdapter().tryOpenEncryptedChat(sealed);
          if (opened) {
            await ingestRelayPayload(opened as typeof msg, envelopeSender);
          }
        } catch {
          // Not addressed to this node
        }
        return;
      }
      if (msg?.type === HELPER_REVOCATION_SCHEMA && (msg as { helperRevocation?: SignedHelperRevocation }).helperRevocation?.targetPrismId) {
        const rev = (msg as { helperRevocation: SignedHelperRevocation }).helperRevocation;
        const trustedOwners = this.trustedOwnerKeysForHelpers();
        const verdict = await verifyHelperRevocation({ revocation: rev, trustedOwnerKeys: trustedOwners });
        if (!verdict.ok) {
          refused.push({ eventId: `revocation:${rev.targetPrismId}`, reason: verdict.reason });
          return;
        }
        this.recordVerifiedHelperRevocation(rev);
        ingested += 1;
        return;
      }
      if (msg?.type === HELPER_AUTHORIZATION_SCHEMA && (msg as { helperAuthorization?: SignedHelperAuthorization }).helperAuthorization?.helperPrismId) {
        const authz = (msg as { helperAuthorization: SignedHelperAuthorization }).helperAuthorization;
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
          return;
        }
        this.recordVerifiedHelperAuthorization(authz);
        ingested += 1;
        return;
      }
      if (msg?.type === SUBSTRATE_PROFILE_SCHEMA && msg.profile?.prismId) {
        if (this.getRevokedHelperPrismIds().has(msg.profile.prismId)) {
          refused.push({
            eventId: `profile:${msg.profile.prismId}`,
            reason: `refused ERR_HELPER_REVOKED: profile for revoked helper ${msg.profile.prismId}`,
          });
          return;
        }
        this.getStudioAdapter().storePeerProfile(msg.profile);
        return;
      }
      if (
        (msg?.type === 'verdant/thread-created/1' || msg?.type === 'verdant/thread-updated/1') &&
        msg.thread?.id
      ) {
        const p = join(this.threadsDir, `${msg.thread.id}.json`);
        // Membership changes only from an authorized owner/member, and never involving a revoked helper
        // (LexLean: non_owner_cannot_mutate_roster, revoked_target_never_readmitted).
        const held = existsSync(p) ? (JSON.parse(readFileSync(p, 'utf8')) as UniversalThreadRecord) : undefined;
        const refusal = threadRecordRefusal(held, msg.thread, envelopeSender, this.getRevokedHelperPrismIds());
        if (refusal) {
          refused.push({
            eventId: `thread:${msg.thread.id}`,
            reason: refusal,
          });
          return;
        }
        if (!existsSync(p)) {
          writeFileSync(p, `${JSON.stringify(msg.thread, null, 2)}\n`);
          this.emitResourcesListChanged(`thread-discovered:${msg.thread.id}`);
          ingested += 1;
        } else if (msg.type === 'verdant/thread-updated/1') {
          try {
            const cur = JSON.parse(readFileSync(p, 'utf8')) as UniversalThreadRecord;
            if (
              msg.thread.mlsEpoch > cur.mlsEpoch ||
              (msg.thread.mlsEpoch === cur.mlsEpoch && msg.thread.updatedAt >= cur.updatedAt)
            ) {
              writeFileSync(p, `${JSON.stringify(msg.thread, null, 2)}\n`);
              ingested += 1;
            }
          } catch {
            writeFileSync(p, `${JSON.stringify(msg.thread, null, 2)}\n`);
            ingested += 1;
          }
        }
      } else if (msg?.type === 'verdant/thread-event/1' && msg.event?.threadId) {
        if (this.getRevokedHelperPrismIds().has(msg.event.senderPrismId)) {
          refused.push({
            eventId: msg.event.id ?? 'event',
            reason: `refused ERR_HELPER_REVOKED: sender ${msg.event.senderPrismId} is revoked`,
          });
          return;
        }
        const thrPath = join(this.threadsDir, `${msg.event.threadId}.json`);
        let threadRec = existsSync(thrPath)
          ? (JSON.parse(readFileSync(thrPath, 'utf8')) as UniversalThreadRecord)
          : undefined;
        // Two-pass discovery (as VerdantUI's StitchSync): an active thread is joined from a signed thread-event even
        // when its thread-created record is out of reach, and a sender missing from the participant list is added. The
        // event is verified (digest, deterministic id, P-256 signature) against that candidate record BEFORE anything
        // is written, so an unverified event never materializes a thread or a participant.
        const ev = msg.event;
        let candidate: UniversalThreadRecord;
        if (!threadRec) {
          const participants: ThreadParticipant[] = [
            { prismId: ev.senderPrismId, kind: ev.senderKind, label: ev.senderPrismId },
          ];
          // Reading a public event never makes this node a member of the thread.
          candidate = {
            schema: 'verdant/universal-thread/1',
            id: ev.threadId,
            title:
              ev.threadId,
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
          refused.push({
            eventId: ev.id || 'unknown',
            reason: verdict.reason ?? 'refused: IPNS thread event failed verification',
          });
          return;
        }
        if (candidate !== threadRec) {
          writeFileSync(thrPath, `${JSON.stringify(candidate, null, 2)}\n`);
          if (!threadRec) this.emitResourcesListChanged(`thread-discovered:${ev.threadId}`);
          threadRec = candidate;
        }
        const beforeCount = this.readThreadEvents(msg.event.threadId).length;
        this.appendThreadEvent(msg.event.threadId, msg.event);
        if (this.readThreadEvents(msg.event.threadId).length > beforeCount) {
          ingested += 1;
        }
      }
    };

    for (const mb of ordered) {
      try {
        const head = await fetchVerifiedRecord(mb, true);
        if (!head?.embeddedBytes) continue;
        const collected: VerdantEnvelopeV2[] = [];
        const anchorOwner: string | undefined = undefined;
        const parseAndVerifyEnv = async (raw: Uint8Array): Promise<VerdantEnvelopeV2 | null> => {
          let parsed: unknown;
          try {
            parsed = JSON.parse(new TextDecoder().decode(raw));
          } catch {
            return null;
          }
          const v = await verifyEnvelopeV2(parsed, { seenNonces: new Set() });
          if (!v.ok) return null;
          // An anchored mailbox speaks only for its own Prism ID.
          if (anchorOwner && v.envelope.senderPrismId !== anchorOwner) return null;
          if (this.seenIpnsEnvelopeDigests.has(v.envelope.digest)) return null;
          this.seenIpnsEnvelopeDigests.add(v.envelope.digest);
          return v.envelope;
        };

        const headEnv = await parseAndVerifyEnv(head.embeddedBytes);
        if (!headEnv) continue;
        collected.push(headEnv);

        // Walk `prev` chain to recover earlier thread-created / thread-event envelopes
        let cursor = (headEnv.payload as {
          prev?: {
            readonly sha256?: string;
            readonly digest?: string;
            readonly parts?: ReadonlyArray<{ readonly ipns: string; readonly bytes: number; readonly sha256: string }>;
          };
        })?.prev;
        let depth = 0;
        while (cursor?.parts?.length && depth < maxPrevDepth) {
          if (cursor.digest && this.seenIpnsEnvelopeDigests.has(cursor.digest)) break;
          depth += 1;
          try {
            const chunks: Uint8Array[] = [];
            let okParts = true;
            for (const part of cursor.parts) {
              const pDec = await fetchVerifiedRecord(part.ipns);
              if (!pDec?.embeddedBytes) {
                okParts = false;
                break;
              }
              const pSha = await sha256Hex(pDec.embeddedBytes);
              if (pDec.embeddedBytes.byteLength !== part.bytes || pSha !== part.sha256) {
                okParts = false;
                break;
              }
              chunks.push(pDec.embeddedBytes);
            }
            if (!okParts) break;
            const whole = new Uint8Array(chunks.reduce((s, c) => s + c.byteLength, 0));
            let off = 0;
            for (const c of chunks) {
              whole.set(c, off);
              off += c.byteLength;
            }
            if (cursor.sha256 && (await sha256Hex(whole)) !== cursor.sha256) break;
            const prevEnv = await parseAndVerifyEnv(whole);
            if (!prevEnv) break;
            collected.push(prevEnv);
            cursor = (prevEnv.payload as { prev?: typeof cursor })?.prev;
          } catch {
            break;
          }
        }

        // Apply oldest -> newest so thread-created runs before thread-events
        collected.reverse();
        for (const env of collected) {
          const relayPayload = await resolveRelayPayload<{
            type?: string;
            thread?: UniversalThreadRecord;
            event?: UniversalThreadEvent;
          }>(env, this.delegatedRoutingUrl, hostPartFetch, IPNS_READ_VIA_HOST);
          if (relayPayload && typeof relayPayload === 'object') {
            await ingestRelayPayload(relayPayload, env.senderPrismId);
          } else if ((env.payload as { relayPayloadRef?: unknown } | undefined)?.relayPayloadRef) {
            // Parts not readable yet: kept, so a newer head never buries it (receive-liveness gate).
            this.unresolvedIpnsEnvelopes.set(env.digest, env);
          }
        }
      } catch {
        // Offline tolerance per peer
      }
    }
    for (const [digest, env] of [...this.unresolvedIpnsEnvelopes]) {
      try {
        const relayPayload = await resolveRelayPayload<{
          type?: string;
          thread?: UniversalThreadRecord;
          event?: UniversalThreadEvent;
        }>(env, this.delegatedRoutingUrl, hostPartFetch, IPNS_READ_VIA_HOST);
        if (relayPayload && typeof relayPayload === 'object') {
          this.unresolvedIpnsEnvelopes.delete(digest);
          await ingestRelayPayload(relayPayload, env.senderPrismId);
        }
      } catch {
        // kept for the next sync
      }
    }

    // Profiles just ingested may carry the keys a held draft was waiting for.
    await this.retryHeldSends().catch(() => undefined);
    return { ingested, refused };
  }

  async sendThreadEvent(params: {
    readonly threadId: string;
    readonly kind: ThreadEventKind;
    readonly body: string;
    readonly data?: Readonly<Record<string, unknown>>;
    readonly senderOverride?: { readonly prismId: string; readonly kind: ActorKind };
    readonly retryEventId?: string;
  }): Promise<UniversalThreadEvent> {
    const id = await this.ensureInitialized();
    let thread = this.readThread(params.threadId);
    if (!thread) {
      // Discover threads from participants' public IPNS mailboxes before refusing unknown thread!
      await this.syncFromPublicIpnsMailboxes();
      thread = this.readThread(params.threadId);
    }
    if (!thread) {
      throw new Error(`refused: unknown thread "${params.threadId}"`);
    }
    let event: UniversalThreadEvent;
    let retryOpts:
      | { readonly retried: true; readonly existingSealedChat?: SealedChatEnvelopePayload; readonly priorAttempts?: number }
      | undefined;
    if (params.retryEventId) {
      const held = this.removeHeldSendByEventId(params.retryEventId);
      let existingEvent: UniversalThreadEvent | null =
        held?.threadId === thread.id &&
        held.inner?.type === 'verdant/thread-event/1' &&
        held.inner.event &&
        typeof held.inner.event === 'object'
          ? (held.inner.event as UniversalThreadEvent)
          : null;
      if (!existingEvent) {
        existingEvent =
          this.readThreadEvents(thread.id).find(
            (e) => e.id === params.retryEventId && e.senderPrismId === (params.senderOverride?.prismId ?? id.prismId),
          ) ?? null;
      }
      if (!existingEvent) {
        if (held) this.upsertHeldSend(held);
        throw new Error(
          `refused ERR_UNKNOWN_EVENT: signed event "${params.retryEventId}" not found for retry in thread "${thread.id}"`,
        );
      }
      event = existingEvent;
      retryOpts = {
        retried: true,
        existingSealedChat: held?.sealedChat,
        priorAttempts: held?.attempts,
      };
    } else {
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
      event = {
        ...unsigned,
        id: `evt-${digest.slice(7, 19)}`,
        digest,
        signatureHex,
        publicKeyJwk: id.publicKeyJwk,
      };
    }

    this.appendThreadEvent(thread.id, event);
    // PRIMARY: Publish verified thread event to public-IPFS IPNS V2 mailbox (zero ntfy dependency)
    await this.publishThreadEventToPublicIpns(id, event, retryOpts);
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
            ingested += 1;
          } else if (msg.type === 'verdant/thread-updated/1') {
            try {
              const cur = JSON.parse(readFileSync(p, 'utf8')) as UniversalThreadRecord;
              if (
                msg.thread.mlsEpoch > cur.mlsEpoch ||
                (msg.thread.mlsEpoch === cur.mlsEpoch && msg.thread.updatedAt >= cur.updatedAt)
              ) {
                writeFileSync(p, `${JSON.stringify(msg.thread, null, 2)}\n`);
                ingested += 1;
              }
            } catch {
              writeFileSync(p, `${JSON.stringify(msg.thread, null, 2)}\n`);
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
            writeFileSync(
              join(this.threadsDir, `${msg.thread.id}.json`),
              `${JSON.stringify(msg.thread, null, 2)}\n`,
            );
            this.emitResourcesListChanged(`thread-discovered:${msg.thread.id}`);
          } else if (msg.type === 'verdant/thread-event/1' && msg.event?.threadId) {
            const threadRec = this.readThread(msg.event.threadId) ?? undefined;
            const verdict = await verifyStitchThreadEvent({
              event: msg.event,
              thread: threadRec,
              pinnedKeys: new Map(),
            });
            if (verdict.ok) {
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
          const retryEventId =
            typeof args.retryEventId === 'string' && args.retryEventId.trim()
              ? args.retryEventId.trim()
              : undefined;
          const event = await this.sendThreadEvent({
            threadId: String(args.threadId ?? ''),
            kind: String(args.kind ?? 'message') as ThreadEventKind,
            body: String(args.body ?? ''),
            data: (args.data as Record<string, unknown> | undefined) ?? undefined,
            ...(retryEventId ? { retryEventId } : {}),
          });
          out = { event, ...(this.lastDelivery ? { delivery: this.lastDelivery } : {}) };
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
            const pub = await this.publishRelayPayloadToPublicIpns(
              id,
              id.prismId,
              { type: SUBSTRATE_PROFILE_SCHEMA, profile: prof },
              { unlinkPrev: true, payloadKind: 'catalog-pin' },
            );
            profilePublished = pub.ok;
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
