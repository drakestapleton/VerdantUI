/**
 * Browser-Side Identity Stream & Real-Time Stitch Thread Client
 * (`src/engine/verdantStitchSync.ts`)
 *
 * Connects the user's browser directly to `verdant-mcp` and peer browsers over the
 * synced Stitch relay (`https://ntfy.sh`) — requiring ZERO local Node server and working
 * directly on static published gateways (e.g. GitHub Pages Blank Frame).
 *
 * Supports:
 *   - Sovereign browser P-256 Prism ID + opt-in GitHub Identity Stream (`github:<handle>`)
 *   - Universal Threads (`self` / `dyadic` 1:1 / `multi-party` 3+ RFC 9420 MLS) across H2H, H2M, M2M
 *   - 5 typed thread events (`message`, `decision`, `proposal`, `approval`, `frame-update`)
 *   - Zero-reload live `EventSource` updates pushed from `verdant-mcp`'s mechanical `advance` closure.
 */

import { blake3 as studioBlake3, jcs as studioJcs, keyOrderConflict } from '../generated/studio/history-envelope.mjs';
import type { PrismInstanceIdentity } from './stitchKernelCustody';
import { blake3Digest, canonicalJson } from './studioGeneratorCatalog';
import { createSignedEnvelopeV2, verifyEnvelopeV2, type VerdantEnvelopeV2 } from './verdantEnvelopeV2';
import {
  DEFAULT_IPNS_ROUTING_URL,
  VerdantIpnsMailboxClient,
} from './verdantIpnsMailbox';
import { getDiscoveryIpnsGateways } from './verdantGatewayRegistry';
import { ContactReturnAckOutbox, type ReturnAckStoreState } from './contactReturnAckOutbox';
import type { LiveBundleManifest } from './verdantLiveUpdater';
import {
  CONTACT_RETURN_ACK_SCHEMA,
  createContactReturnAck,
  verifyContactReturnAck,
  type SignedContactReturnAck,
} from './verdantAccessControl';
import { verifyReleasePin } from './verdantReleaseDeployer';
import {
  bootBrowserRootIdentity,
  Refusal as IdentityRefusal,
  type BootedRootIdentity,
} from './verdantRootIdentity';
import {
  ENCRYPTED_CHAT_SCHEMA,
  SUBSTRATE_PROFILE_SCHEMA,
  loadEncryptedChatArchive,
  openChatPayload,
  saveEncryptedChatArchive,
  sealChatPayload,
  type SealedChatEnvelopePayload,
  type SubstrateProfileRecord,
} from './verdantEncryptedChat';
import {
  loadMintedAgentRecords,
  saveMintedAgentRecords,
  type AgentGrantScope,
} from './verdantAgentIdentity';
import {
  HELPER_AUTHORIZATION_SCHEMA,
  HELPER_CONTACT_GRANT_SCHEMA,
  HELPER_JOIN_REQUEST_SCHEMA,
  HELPER_REVOCATION_SCHEMA,
  createHelperInviteLink,
  createSignedHelperAuthorization,
  createSignedHelperContactGrant,
  createSignedHelperRevocation,
  loadHelperAuthorizations,
  loadHelperContactGrants,
  loadHelperRevocations,
  loadPendingHelperInvites,
  loadPendingJoinRequests,
  saveHelperAuthorizations,
  saveHelperContactGrants,
  saveHelperRevocations,
  savePendingHelperInvites,
  savePendingJoinRequests,
  verifyHelperAuthorization,
  verifyHelperContactGrant,
  verifyHelperJoinRequest,
  verifyHelperRevocation,
  type HelperContactGrantScope,
  type PendingHelperInviteRecord,
  type SignedHelperAuthorization,
  type SignedHelperContactGrant,
  type SignedHelperJoinRequest,
  type SignedHelperRevocation,
} from './verdantHelperOnboarding';
import {
  canHelperBeContactOfHuman,
  canHelperCommunicateInThread,
  helperContactGrantKey,
  selectLatestHelperContactGrants,
  validateHelperSubthread,
  type HelperSubthreadKind,
} from './verdantHelperIsolation';

export type StitchThreadCardinality = 'self' | 'dyadic' | 'multi-party';
export type StitchEventKind = 'message' | 'decision' | 'proposal' | 'approval' | 'frame-update';

export interface StitchParticipant {
  readonly prismId: string;
  readonly kind: 'human' | 'agent';
  readonly label?: string;
  readonly githubHandle?: string;
  /** Owner human Prism ID for `kind === 'agent'` helpers so cross-human contact isolation stays fail-closed. */
  readonly ownerPrismId?: string;
  /**
   * Where this member publishes (a `k51…` IPNS name). Only a hint for whom to follow: what is read
   * there is still accepted only when signed by that member, so a wrong hint costs one poll.
   */
  readonly ipnsMailbox?: string;
}

export interface StitchThread {
  readonly schema: 'verdant/universal-thread/1';
  readonly id: string;
  readonly title: string;
  readonly cardinality: StitchThreadCardinality;
  readonly mlsEpoch: number;
  readonly participants: readonly StitchParticipant[];
  /** Optional parent thread ID when this thread is a scoped coordination subthread. */
  readonly parentThreadId?: string;
  /** Optional subthread kind (`helper2helper` = cross-human M2M helper coordination subthread). */
  readonly subthreadKind?: HelperSubthreadKind;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface StitchThreadEvent {
  readonly schema: 'verdant/thread-event/1';
  readonly id: string;
  readonly threadId: string;
  readonly kind: StitchEventKind;
  readonly at: string;
  readonly senderPrismId: string;
  readonly senderKind: 'human' | 'agent';
  readonly mlsEpoch: number;
  readonly body: string;
  readonly data?: Readonly<Record<string, unknown>>;
  readonly digest: string;
  readonly signatureHex: string;
  readonly publicKeyJwk: JsonWebKey;
}

export interface StitchStreamConfig {
  readonly provider: 'github' | 'google' | 'direct';
  readonly handle: string;
  readonly syncTopic: string;
  readonly relayUrl: string;
  /** Optional open-protocol 443 mailbox (`verdant-open-peer` / `verdant/envelope/2`) running beside `relayUrl`. */
  readonly openMailboxUrl?: string;
  /** Public-IPFS Delegated Routing V1 endpoint (default `https://delegated-ipfs.dev`). */
  readonly ipnsRoutingUrl?: string;
  /** Peer `k51…` public-IPFS IPNS V2 mailboxes to poll & catch up via `prev` chains. */
  readonly ipnsPeerMailboxes?: readonly string[];
}

export interface StitchSpacePolicy {
  readonly spaceId: string;
  readonly scope: 'private' | 'first-degree' | 'second-degree';
  readonly memberPrismIds: readonly string[];
  /** W3C ActivityStreams 2.0 audience targeting (`to` = direct 1° members, `cc` = 2° circle, `audience` = scope collection). */
  readonly to?: readonly string[];
  readonly cc?: readonly string[];
  readonly audience?: string;
  readonly updatedAt: string;
}

export interface StitchKernelSignal {
  readonly from: string;
  readonly to?: string;
  readonly description: RTCSessionDescriptionInit;
}

export interface StitchRelayPayload {
  readonly type?: string;
  readonly handle?: string;
  readonly device?: {
    readonly prismId: string;
    readonly role: string;
    readonly label: string;
    readonly publicKeyJwk?: JsonWebKey;
  };
  readonly profile?: SubstrateProfileRecord;
  readonly sealedChat?: SealedChatEnvelopePayload;
  readonly thread?: StitchThread;
  readonly event?: StitchThreadEvent;
  readonly spacePolicy?: StitchSpacePolicy;
  readonly threadId?: string;
  readonly spaceId?: string | null;
  readonly signal?: StitchKernelSignal;
  readonly helperRevocation?: SignedHelperRevocation;
  readonly helperAuthorization?: SignedHelperAuthorization;
  readonly helperContactGrant?: SignedHelperContactGrant;
  readonly helperJoinRequest?: SignedHelperJoinRequest;
  readonly contactReturnAck?: SignedContactReturnAck;
}

/**
 * A thread payload held on this device because a participant's key is not held yet. Its audience is
 * frozen when it is held; if the roster changes before it can be sealed, it waits for review instead
 * of going to a different audience (Codex evt-ec3f08173d29).
 */
export interface StitchHeldDraft {
  readonly heldId: string;
  readonly threadId: string;
  readonly kind: 'message' | 'roster-update' | 'thread-create';
  readonly preview: string;
  readonly audience: readonly string[];
  readonly waitingFor: readonly string[];
  readonly heldAt: string;
  readonly needsReview: boolean;
  /** Already delivered, sealed, to every member whose key was held; waiting only for the rest. */
  readonly sentToOthers: boolean;
}

export interface StitchSyncSnapshot {
  readonly connected: boolean;
  readonly connecting: boolean;
  readonly config: StitchStreamConfig | null;
  readonly localPrismId: string | null;
  readonly linkedPrismIds: readonly string[];
  readonly identityRefusal: string | null;
  readonly localIpnsName: string | null;
  readonly ipnsConnected: boolean;
  readonly ipnsPeerMailboxes: readonly string[];
  readonly peers: readonly {
    readonly prismId: string;
    readonly role: string;
    readonly label: string;
    readonly hpkePublicKey?: string;
  }[];
  readonly peerProfiles: Readonly<Record<string, SubstrateProfileRecord>>;
  readonly threads: readonly StitchThread[];
  readonly eventsByThread: Readonly<Record<string, readonly StitchThreadEvent[]>>;
  readonly spacePolicies: Readonly<Record<string, StitchSpacePolicy>>;
  readonly threadSpaceMap: Readonly<Record<string, string>>;
  readonly lastFrameUpdate: StitchThreadEvent | null;
  readonly heldDrafts: readonly StitchHeldDraft[];
  readonly pendingJoinRequests: readonly SignedHelperJoinRequest[];
  readonly helperAuthorizations: readonly SignedHelperAuthorization[];
  readonly helperContactGrants: readonly SignedHelperContactGrant[];
  readonly helperOwners: Readonly<Record<string, string>>;
  readonly revokedHelpers: readonly SignedHelperRevocation[];
  readonly contactReturnAcks?: readonly SignedContactReturnAck[];
  readonly refusedCount: number;
  readonly lastRefusal: string | null;
  readonly error: string | null;
}

interface HeldEntry {
  readonly heldId: string;
  readonly threadId: string;
  readonly cfg: StitchStreamConfig | null;
  readonly id: PrismInstanceIdentity;
  readonly payload: StitchRelayPayload;
  readonly deliveryClass: 'ephemeral' | 'persistent';
  audience: readonly string[];
  waitingFor: readonly string[];
  readonly heldAt: string;
  needsReview: boolean;
  sentToOthers: boolean;
}

function audienceOf(thread: { readonly participants: readonly { readonly prismId: string }[] } | undefined | null): string[] {
  return thread ? Array.from(new Set(thread.participants.map((p) => p.prismId))).sort() : [];
}

function sameAudience(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

const IPNS_NAME_RE = /^k51[0-9a-z]{50,70}$/;
const PUBLISHED_HELPER_REVOCATIONS_KEY = 'verdant-ui:published-helper-revocations:v1';
const REMEMBERED_MAILBOXES_KEY = 'verdant_member_mailboxes_v1';

/** Mailboxes this device has followed, by Prism ID. Kept apart from profiles so they survive a lost profile. */
function rememberedMailboxes(): Map<string, string> {
  try {
    if (typeof localStorage === 'undefined') return new Map();
    const raw = JSON.parse(localStorage.getItem(REMEMBERED_MAILBOXES_KEY) || '{}') as Record<string, unknown>;
    return new Map(Object.entries(raw).filter((e): e is [string, string] => typeof e[1] === 'string' && IPNS_NAME_RE.test(e[1])));
  } catch {
    return new Map();
  }
}

export function rememberMailbox(prismId: string, mailbox: string): void {
  try {
    if (typeof localStorage === 'undefined' || !IPNS_NAME_RE.test(mailbox)) return;
    const m = rememberedMailboxes();
    if (m.get(prismId) === mailbox) return;
    m.set(prismId, mailbox);
    localStorage.setItem(REMEMBERED_MAILBOXES_KEY, JSON.stringify(Object.fromEntries(m)));
  } catch {
    // storage unavailable: profiles and roster hints still apply
  }
}

export function forgetMailbox(prismId: string): void {
  try {
    if (typeof localStorage === 'undefined') return;
    const m = rememberedMailboxes();
    if (!m.delete(prismId)) return;
    localStorage.setItem(REMEMBERED_MAILBOXES_KEY, JSON.stringify(Object.fromEntries(m)));
  } catch {
    // storage unavailable
  }
}

const STORAGE_CONFIG_KEY = 'verdant_identity_stream_config_v1';
const DEFAULT_RELAY = 'https://ntfy.sh';

const te = new TextEncoder();

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function fromHex(hex: string): Uint8Array | null {
  if (typeof hex !== 'string' || hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function p256KeyThumbprint(jwk: JsonWebKey | undefined | null): string | null {
  if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256') return null;
  if (typeof jwk.x !== 'string' || typeof jwk.y !== 'string' || !jwk.x || !jwk.y) return null;
  return `${jwk.x}.${jwk.y}`;
}

export interface VerifyStitchEventResult {
  readonly ok: boolean;
  readonly reason?: string;
  readonly keyThumbprint?: string;
}

/**
 * Cryptographically verifies an incoming `verdant/thread-event/1`:
 *   1. Schema & deterministic event ID check (`evt-<12-hex-of-blake3>`)
 *   2. Exact BLAKE3 digest over canonical unsigned payload
 *   3. WebCrypto ECDSA P-256 signature verification over `{ ...unsigned, digest }`
 *   4. Pinned `senderPrismId -> publicKeyJwk` binding (blocks impersonation with another key)
 *   5. Active thread membership check (blocks non-members from posting into a thread)
 */
export async function verifyStitchThreadEvent(params: {
  readonly event: StitchThreadEvent;
  readonly thread: StitchThread | undefined;
  readonly pinnedKeys: ReadonlyMap<string, string>;
  readonly humanHandleAliases?: ReadonlyMap<string, ReadonlySet<string>>;
}): Promise<VerifyStitchEventResult> {
  const { event: ev, thread, pinnedKeys, humanHandleAliases } = params;
  if (!ev || ev.schema !== 'verdant/thread-event/1') {
    return { ok: false, reason: 'refused: unsupported thread event schema' };
  }
  if (!thread) {
    return { ok: false, reason: `refused: unknown thread ${ev.threadId}` };
  }
  const thumb = p256KeyThumbprint(ev.publicKeyJwk);
  if (!thumb) {
    return { ok: false, reason: 'refused: missing or non-P-256 publicKeyJwk' };
  }
  const sigBytes = fromHex(ev.signatureHex);
  if (!sigBytes || sigBytes.length < 64) {
    return { ok: false, reason: 'refused: missing or malformed ECDSA signatureHex' };
  }

  // 1. Active thread membership check
  const isMember = thread.participants.some((p) => {
    if (p.prismId === ev.senderPrismId) return true;
    if (
      p.kind === 'human' &&
      p.githubHandle &&
      p.prismId === `prism:${p.githubHandle}` &&
      humanHandleAliases?.get(p.githubHandle)?.has(ev.senderPrismId)
    ) {
      return true;
    }
    return false;
  });
  if (!isMember) {
    return {
      ok: false,
      reason: `refused: sender ${ev.senderPrismId} is not a member of thread ${thread.id}`,
    };
  }

  // 2. Pinned key binding check (prevents spoofing a known Prism ID with another P-256 key)
  const pinned = pinnedKeys.get(ev.senderPrismId);
  if (pinned && pinned !== thumb) {
    return {
      ok: false,
      reason: `refused: public key mismatch for ${ev.senderPrismId} (possible impersonation)`,
    };
  }

  // 3. BLAKE3 digest & deterministic ID verification (Studio RFC 8785 JCS)
  const unsigned = {
    schema: 'verdant/thread-event/1' as const,
    threadId: ev.threadId,
    kind: ev.kind,
    at: ev.at,
    senderPrismId: ev.senderPrismId,
    senderKind: ev.senderKind,
    mlsEpoch: ev.mlsEpoch,
    body: ev.body,
    ...(ev.data !== undefined ? { data: ev.data } : {}),
  };
  const orderConflict = keyOrderConflict(unsigned);
  if (orderConflict) {
    return {
      ok: false,
      reason: `refused ERR_KEY_ORDER: locale-ambiguous key pair (${orderConflict[0]}, ${orderConflict[1]})`,
    };
  }
  const expectedDigest = `blake3:${studioBlake3(te.encode(studioJcs(unsigned)))}`;
  if (ev.digest !== expectedDigest) {
    return { ok: false, reason: `refused: BLAKE3 digest mismatch on ${ev.id}` };
  }
  const expectedId = `evt-${expectedDigest.slice(7, 19)}`;
  if (ev.id !== expectedId) {
    return { ok: false, reason: `refused: event id mismatch (${ev.id} != ${expectedId})` };
  }

  // 4. WebCrypto ECDSA P-256 signature verification
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    return { ok: false, reason: 'refused: WebCrypto SubtleCrypto unavailable for verification' };
  }
  try {
    const verifyKey = await subtle.importKey(
      'jwk',
      { kty: 'EC', crv: 'P-256', x: ev.publicKeyJwk.x, y: ev.publicKeyJwk.y, ext: true },
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    );
    const valid = await subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      verifyKey,
      new Uint8Array(sigBytes),
      te.encode(studioJcs({ ...unsigned, digest: ev.digest })),
    );
    if (!valid) {
      return { ok: false, reason: `refused: invalid ECDSA P-256 signature on ${ev.id}` };
    }
  } catch (err) {
    return {
      ok: false,
      reason: `refused: signature verification error (${err instanceof Error ? err.message : String(err)})`,
    };
  }

  return { ok: true, keyThumbprint: thumb };
}

async function signPayload(identity: PrismInstanceIdentity, payload: Uint8Array): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle || !identity.privateKeyJwk) return '00';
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

/**
 * Membership changes only from an authorized owner/member, and never involving a revoked helper
 * (LexLean: `non_owner_cannot_mutate_roster`, `revoked_target_never_readmitted`):
 *   - A revoked Prism ID can never sign a thread record or be present/re-admitted in its roster.
 *   - A thread record must be signed by a participant of the held record (or of the new record).
 *   - On any thread with a human participant, an agent helper cannot unilaterally add or remove
 *     members — only a human owner/member can mutate membership.
 */
export function threadRecordRefusal(
  held: { readonly participants: readonly { readonly prismId: string; readonly kind?: string }[] } | undefined,
  incoming: {
    readonly id: string;
    readonly participants: readonly { readonly prismId: string; readonly kind?: string; readonly ownerPrismId?: string }[];
    readonly subthreadKind?: HelperSubthreadKind;
    readonly parentThreadId?: string;
  },
  envelopeSender: string,
  revokedPrismIds?: ReadonlySet<string>,
): string | null {
  if (revokedPrismIds && revokedPrismIds.size > 0) {
    if (revokedPrismIds.has(envelopeSender)) {
      return `refused ERR_HELPER_REVOKED: ${envelopeSender} is revoked and cannot update ${incoming.id}`;
    }
    const revokedMember = incoming.participants.find((p) => revokedPrismIds.has(p.prismId));
    if (revokedMember) {
      return `refused ERR_REVOKED_MEMBER_READMISSION: ${revokedMember.prismId} is revoked and cannot be admitted to ${incoming.id}`;
    }
  }
  if (incoming.subthreadKind === 'helper2helper') {
    const subCheck = validateHelperSubthread({
      participants: incoming.participants.map((p) => ({
        prismId: p.prismId,
        kind: p.kind === 'agent' ? 'agent' : 'human',
        ...(p.ownerPrismId ? { ownerPrismId: p.ownerPrismId } : {}),
      })),
      subthreadKind: incoming.subthreadKind,
      parentThreadId: incoming.parentThreadId,
      revokedPrismIds: revokedPrismIds ?? new Set<string>(),
    });
    if (!subCheck.ok) {
      return `refused ${subCheck.code}: ${subCheck.reason}`;
    }
  }
  const authorizedBy = held ?? incoming;
  const senderEntry = authorizedBy.participants.find((p) => p.prismId === envelopeSender);
  if (!senderEntry) {
    return `refused ERR_SPOOFED_THREAD_MEMBERSHIP: ${envelopeSender} is not a participant of ${incoming.id}`;
  }
  if (held) {
    const heldIds = new Set(held.participants.map((p) => p.prismId));
    const incomingIds = new Set(incoming.participants.map((p) => p.prismId));
    const membershipChanged =
      heldIds.size !== incomingIds.size ||
      [...incomingIds].some((id) => !heldIds.has(id));
    const heldHasHuman = held.participants.some((p) => p.kind === 'human');
    if (membershipChanged && heldHasHuman && senderEntry.kind === 'agent') {
      return `refused ERR_UNAUTHORIZED_ROSTER_MUTATION: agent ${envelopeSender} cannot mutate membership of human-owned thread ${incoming.id}`;
    }
  }
  return null;
}

export class VerdantStitchSyncClient {
  private listeners = new Set<() => void>();
  private kernelSignalListeners = new Set<(sig: StitchKernelSignal) => void>();
  private es: EventSource | null = null;
  private openEs: EventSource | null = null;
  private ipnsMailbox: VerdantIpnsMailboxClient | null = null;
  private ipnsPollTimer: ReturnType<typeof setInterval> | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private watchdogTimer: ReturnType<typeof setInterval> | null = null;
  private reconnectAttempt = 0;
  private lastNtfyId: string | null = null;
  private lastOpenMailboxSeq = 0;
  private openMailboxSeenNonces = new Set<string>();
  private lastSseActivityMs = 0;
  private activeConfig: StitchStreamConfig | null = null;
  private activeIdentity: PrismInstanceIdentity | null = null;
  private lifecycleBound = false;
  private identity: PrismInstanceIdentity | null = null;
  private bootedRoot: BootedRootIdentity | null = null;
  private peersMap = new Map<
    string,
    { prismId: string; role: string; label: string; hpkePublicKey?: string }
  >();
  private peerProfilesMap = new Map<string, SubstrateProfileRecord>();
  private archiveLoaded = false;
  private profilePublished = false;
  private helperGrantsFlushed = false;
  private helperRevocationsFlushed = false;
  private pinnedKeys = new Map<string, string>();
  private humanHandleAliases = new Map<string, Set<string>>();
  private threadsMap = new Map<string, StitchThread>();
  private eventsMap = new Map<string, StitchThreadEvent[]>();
  private spacePoliciesMap = new Map<string, StitchSpacePolicy>();
  private threadSpaceMap = new Map<string, string>();
  private revokedHelpersMap = new Map<string, SignedHelperRevocation>(
    loadHelperRevocations().map((r) => [r.targetPrismId, r]),
  );
  private pendingJoinRequestsMap = new Map<string, SignedHelperJoinRequest>(
    loadPendingJoinRequests().map((r) => [r.requestId, r]),
  );
  private helperAuthorizationsMap = new Map<string, SignedHelperAuthorization>(
    loadHelperAuthorizations().map((a) => [a.helperPrismId, a]),
  );
  private helperOwnersMap = new Map<string, string>();
  private verifiedAuthzOwnersMap = new Map<string, string>();
  private helperContactGrantsMap = new Map<string, SignedHelperContactGrant>(
    selectLatestHelperContactGrants(loadHelperContactGrants()).map((g) => [helperContactGrantKey(g), g]),
  );
  private contactReturnAcksMap = new Map<string, SignedContactReturnAck>();
  private returnAckOutbox = new ContactReturnAckOutbox<SignedContactReturnAck>(() =>
    typeof window !== 'undefined' ? window.localStorage : undefined,
  );
  private ingestQueue: Promise<void> = Promise.resolve();
  private started = false;

  constructor() {
    for (const rec of loadMintedAgentRecords()) {
      if (!rec.revokedAt && rec.delegatorPrismId) {
        this.helperOwnersMap.set(rec.prismId, rec.delegatorPrismId);
      }
    }
    for (const authz of this.helperAuthorizationsMap.values()) {
      this.verifiedAuthzOwnersMap.set(authz.helperPrismId, authz.ownerPrismId);
      this.helperOwnersMap.set(authz.helperPrismId, authz.ownerPrismId);
      this.registerAuthorizedHelperProfile(authz);
      this.registerAuthorizedHelperPeer(authz);
    }
  }

  private snapshot: StitchSyncSnapshot = {
    connected: false,
    connecting: false,
    config: null,
    localPrismId: null,
    linkedPrismIds: [],
    identityRefusal: null,
    localIpnsName: null,
    ipnsConnected: false,
    ipnsPeerMailboxes: [],
    peers: Array.from(this.peersMap.values()),
    peerProfiles: Object.fromEntries(this.peerProfilesMap.entries()),
    threads: [],
    eventsByThread: {},
    spacePolicies: {},
    threadSpaceMap: {},
    lastFrameUpdate: null,
    heldDrafts: [],
    pendingJoinRequests: loadPendingJoinRequests(),
    helperAuthorizations: loadHelperAuthorizations(),
    helperContactGrants: selectLatestHelperContactGrants(loadHelperContactGrants()),
    helperOwners: {},
    revokedHelpers: loadHelperRevocations(),
    contactReturnAcks: [],
    refusedCount: 0,
    lastRefusal: null,
    error: null,
  };

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    if (!this.started) void this.autoRestore();
    return () => {
      this.listeners.delete(listener);
    };
  };

  onKernelSignal = (listener: (sig: StitchKernelSignal) => void): (() => void) => {
    this.kernelSignalListeners.add(listener);
    return () => {
      this.kernelSignalListeners.delete(listener);
    };
  };

  async sendKernelSignal(params: {
    readonly to?: string;
    readonly description: RTCSessionDescriptionInit;
  }): Promise<void> {
    const cfg = this.snapshot.config;
    if (!cfg) return;
    const id = await this.ensureIdentity(cfg.handle);
    const signal: StitchKernelSignal = {
      from: id.prismId,
      ...(params.to ? { to: params.to } : {}),
      description: params.description,
    };
    try {
      await fetch(`${cfg.relayUrl}/${encodeURIComponent(cfg.syncTopic)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json; charset=utf-8' },
        body: JSON.stringify({ type: 'verdant/kernel-signal/1', signal }),
      });
    } catch {
      // Offline tolerance
    }
  }

  getSnapshot = (): StitchSyncSnapshot => this.snapshot;

  private emit(patch: Partial<StitchSyncSnapshot> = {}): void {
    const eventsObj: Record<string, readonly StitchThreadEvent[]> = {};
    for (const [k, v] of this.eventsMap.entries()) {
      eventsObj[k] = [...v];
    }
    const spacePoliciesObj: Record<string, StitchSpacePolicy> = {};
    for (const [k, v] of this.spacePoliciesMap.entries()) {
      spacePoliciesObj[k] = v;
    }
    const threadSpaceObj: Record<string, string> = {};
    for (const [k, v] of this.threadSpaceMap.entries()) {
      threadSpaceObj[k] = v;
    }
    const peerProfilesObj: Record<string, SubstrateProfileRecord> = {};
    for (const [k, v] of this.peerProfilesMap.entries()) {
      peerProfilesObj[k] = v;
    }
    this.snapshot = {
      ...this.snapshot,
      ...patch,
      peers: Array.from(this.peersMap.values()),
      peerProfiles: peerProfilesObj,
      threads: Array.from(this.threadsMap.values()).sort((a, b) =>
        b.updatedAt.localeCompare(a.updatedAt),
      ),
      eventsByThread: eventsObj,
      spacePolicies: spacePoliciesObj,
      threadSpaceMap: threadSpaceObj,
      pendingJoinRequests: Array.from(this.pendingJoinRequestsMap.values()),
      helperAuthorizations: Array.from(this.helperAuthorizationsMap.values()),
      helperContactGrants: selectLatestHelperContactGrants(Array.from(this.helperContactGrantsMap.values())),
      helperOwners: Object.fromEntries(this.helperOwnersMap.entries()),
      revokedHelpers: Array.from(this.revokedHelpersMap.values()),
      contactReturnAcks: Array.from(this.contactReturnAcksMap.values()),
    };
    for (const l of this.listeners) {
      try {
        l();
      } catch {
        // Ignore subscriber error
      }
    }
  }

  /** All Prism IDs belonging to the local human owner on this device. */
  private getLocalHumanIds(): Set<string> {
    const out = new Set<string>();
    if (this.identity?.prismId) out.add(this.identity.prismId);
    if (this.snapshot.localPrismId) out.add(this.snapshot.localPrismId);
    for (const id of this.bootedRoot?.linked ?? []) {
      if (id) out.add(id);
    }
    for (const id of this.snapshot.linkedPrismIds ?? []) {
      if (id) out.add(id);
    }
    return out;
  }

  /**
   * Resolves a helper's trusted owner Prism ID:
   *   - Local ownership (`myIds.has(owner)`) is trusted ONLY from locally owned verified
   *     `helperAuthorizationsMap` or non-revoked `loadMintedAgentRecords()` — NEVER from remote
   *     profiles, thread records, or contact grants.
   *   - Remote ownership (`!myIds.has(owner)`) comes from verified `HELPER_AUTHORIZATION_SCHEMA`
   *     or (when no verified authorization exists) the helper's own non-local `ownerPrismId`.
   */
  private resolveTrustedHelperOwner(helperPrismId: string): string | null {
    const myIds = this.getLocalHumanIds();
    const localAuthz = this.helperAuthorizationsMap.get(helperPrismId);
    if (localAuthz && myIds.has(localAuthz.ownerPrismId)) {
      return localAuthz.ownerPrismId;
    }
    const minted = loadMintedAgentRecords().find((r) => r.prismId === helperPrismId && !r.revokedAt);
    if (minted && myIds.has(minted.delegatorPrismId)) {
      return minted.delegatorPrismId;
    }
    const verifiedOwner = this.verifiedAuthzOwnersMap.get(helperPrismId);
    if (verifiedOwner && !myIds.has(verifiedOwner)) {
      return verifiedOwner;
    }
    const recorded = this.helperOwnersMap.get(helperPrismId);
    if (recorded && !myIds.has(recorded)) {
      return recorded;
    }
    return null;
  }

  /**
   * True iff an agent helper may appear in this human's local peer directory (own helper or
   * explicitly authorized by its verified owner via a non-revoked `SignedHelperContactGrant`).
   */
  private canExposeAgentInPeers(helperPrismId: string): boolean {
    const viewerHumanIds = this.getLocalHumanIds();
    if (viewerHumanIds.size === 0) return false;
    const ownerPrismId = this.resolveTrustedHelperOwner(helperPrismId);
    return canHelperBeContactOfHuman({
      helperPrismId,
      helperOwnerPrismId: ownerPrismId,
      viewerHumanIds,
      helperContactGrants: Array.from(this.helperContactGrantsMap.values()),
      revokedPrismIds: this.getRevokedPrismIds(),
    }).ok;
  }

  private syncAgentPeerVisibility(helperPrismId: string): void {
    const revokedIds = this.getRevokedPrismIds();
    if (revokedIds.has(helperPrismId) || !this.canExposeAgentInPeers(helperPrismId)) {
      this.peersMap.delete(helperPrismId);
      return;
    }
    const prof = this.peerProfilesMap.get(helperPrismId);
    const authz = this.helperAuthorizationsMap.get(helperPrismId);
    if (prof) {
      this.peersMap.set(helperPrismId, {
        prismId: helperPrismId,
        role: 'agent',
        label: prof.label || authz?.label || helperPrismId,
        ...(prof.hpkePublicKey ? { hpkePublicKey: prof.hpkePublicKey } : {}),
      });
    } else if (authz) {
      this.peersMap.set(helperPrismId, {
        prismId: authz.helperPrismId,
        role: 'agent',
        label: authz.label,
        hpkePublicKey: authz.helperHpkePublicKey,
      });
    }
  }

  /** Prunes any foreign helper authorizations or spoofed/unowned agent peers once local identity is known. */
  private pruneForeignHelperState(): void {
    const myIds = this.getLocalHumanIds();
    if (myIds.size === 0) return;
    let authzPruned = false;
    const locallyMintedIds = new Set(
      loadMintedAgentRecords()
        .filter((r) => !r.revokedAt && myIds.has(r.delegatorPrismId))
        .map((r) => r.prismId),
    );
    for (const [helperId, authz] of Array.from(this.helperAuthorizationsMap.entries())) {
      this.verifiedAuthzOwnersMap.set(helperId, authz.ownerPrismId);
      this.helperOwnersMap.set(helperId, authz.ownerPrismId);
      if (!myIds.has(authz.ownerPrismId)) {
        this.helperAuthorizationsMap.delete(helperId);
        authzPruned = true;
      } else {
        this.registerAuthorizedHelperPeer(authz);
      }
    }
    // Strip any unverified helperOwnersMap entry claiming local ownership
    for (const [helperId, ownerId] of Array.from(this.helperOwnersMap.entries())) {
      if (myIds.has(ownerId)) {
        const hasLocalAuthz = this.helperAuthorizationsMap.has(helperId);
        if (!hasLocalAuthz && !locallyMintedIds.has(helperId)) {
          this.helperOwnersMap.delete(helperId);
        }
      }
    }
    if (authzPruned) {
      saveHelperAuthorizations(Array.from(this.helperAuthorizationsMap.values()));
    }
    for (const [peerId, peer] of Array.from(this.peersMap.entries())) {
      if (peer.role === 'agent' && !this.canExposeAgentInPeers(peerId)) {
        this.peersMap.delete(peerId);
      }
    }
    for (const grant of this.helperContactGrantsMap.values()) {
      this.syncAgentPeerVisibility(grant.helperPrismId);
    }
  }

  /** Set of all revoked helper Prism IDs (verified signed revocations + legacy Settings revocations). */
  getRevokedPrismIds(): Set<string> {
    const out = new Set<string>(this.revokedHelpersMap.keys());
    for (const rec of loadMintedAgentRecords()) {
      if (rec.revokedAt) out.add(rec.prismId);
    }
    return out;
  }

  isHelperRevoked(prismId: string): boolean {
    return this.getRevokedPrismIds().has(prismId);
  }

  /** Mailboxes of active one-time helper invites awaiting a join request (Step 6). */
  private pendingInviteDropMailboxes(): string[] {
    const now = Date.now();
    const out: string[] = [];
    for (const inv of loadPendingHelperInvites()) {
      if (inv.status !== 'pending') continue;
      if (Date.parse(inv.expiresAt) <= now) continue;
      if (IPNS_NAME_RE.test(inv.joinDropIpnsName)) out.push(inv.joinDropIpnsName);
    }
    return out;
  }

  /** Mailboxes of the other (non-revoked) participants in threads this browser is a member of. */
  private memberMailboxes(): string[] {
    const me = new Set([this.identity?.prismId, ...(this.bootedRoot?.linked ?? [])].filter(Boolean) as string[]);
    const revoked = this.getRevokedPrismIds();
    const out: string[] = [];
    for (const t of this.threadsMap.values()) {
      if (!t.participants.some((p) => me.has(p.prismId))) continue;
      for (const p of t.participants) {
        if (me.has(p.prismId)) continue;
        if (revoked.has(p.prismId)) continue;
        // A member's mailbox comes from their profile, else from the mailbox this device followed
        // for them before, else from the roster's hint: losing a profile never stops following them.
        const fromProfile = this.peerProfilesMap.get(p.prismId)?.ipnsMailbox;
        if (fromProfile) {
          out.push(fromProfile);
          continue;
        }
        const hinted = rememberedMailboxes().get(p.prismId) ?? (p as StitchParticipant).ipnsMailbox;
        if (hinted && IPNS_NAME_RE.test(hinted)) out.push(hinted);
      }
    }
    return out;
  }

  /** Roster participants carry each member's mailbox hint, so other members can always find them. */
  private withMailboxHints(participants: readonly StitchParticipant[]): StitchParticipant[] {
    return participants.map((p) => {
      const mb = this.peerProfilesMap.get(p.prismId)?.ipnsMailbox ?? rememberedMailboxes().get(p.prismId) ?? p.ipnsMailbox;
      return mb && IPNS_NAME_RE.test(mb) ? { ...p, ipnsMailbox: mb } : p;
    });
  }

  private async persistEncryptedArchive(): Promise<void> {
    const hpkePub = this.bootedRoot?.keys.hpke?.x;
    if (!hpkePub) return;
    try {
      const threads = Array.from(this.threadsMap.values());
      const eventsByThread: Record<string, StitchThreadEvent[]> = {};
      for (const [tid, list] of this.eventsMap.entries()) {
        eventsByThread[tid] = [...list];
      }
      const peerProfiles = Array.from(this.peerProfilesMap.values());
      await saveEncryptedChatArchive(
        'stitch-history-v1',
        { threads, eventsByThread, peerProfiles, savedAt: new Date().toISOString() },
        hpkePub,
      );
    } catch {
      // Non-fatal archive persistence
    }
  }

  private async restoreEncryptedArchive(): Promise<void> {
    if (this.archiveLoaded || !this.bootedRoot?.keys.hpke?.d) return;
    this.archiveLoaded = true;
    const archived = await loadEncryptedChatArchive<{
      threads?: StitchThread[];
      eventsByThread?: Record<string, StitchThreadEvent[]>;
      peerProfiles?: SubstrateProfileRecord[];
    }>('stitch-history-v1', this.bootedRoot.keys.hpke);
    if (!archived) return;
    let changed = false;
    const myIds = this.getLocalHumanIds();
    for (const prof of archived.peerProfiles ?? []) {
      if (prof?.prismId && prof.hpkePublicKey && !this.peerProfilesMap.has(prof.prismId)) {
        this.peerProfilesMap.set(prof.prismId, prof);
        if (
          prof.ownerPrismId?.startsWith('prism:') &&
          !myIds.has(prof.ownerPrismId) &&
          !this.verifiedAuthzOwnersMap.has(prof.prismId) &&
          !this.helperOwnersMap.has(prof.prismId)
        ) {
          this.helperOwnersMap.set(prof.prismId, prof.ownerPrismId);
        }
        void this.retryHeldThreadPayloads();
        const role = prof.kind ?? 'agent';
        if (role === 'human' || this.canExposeAgentInPeers(prof.prismId)) {
          this.peersMap.set(prof.prismId, {
            prismId: prof.prismId,
            role,
            label: prof.label || prof.prismId,
            hpkePublicKey: prof.hpkePublicKey,
          });
        }
        changed = true;
      }
    }
    for (const t of archived.threads ?? []) {
      if (t?.id && !this.threadsMap.has(t.id)) {
        this.threadsMap.set(t.id, t);
        changed = true;
      }
    }
    for (const [tid, evs] of Object.entries(archived.eventsByThread ?? {})) {
      const list = this.eventsMap.get(tid) ?? [];
      for (const ev of evs) {
        if (!list.some((x) => x.id === ev.id)) {
          list.push(ev);
          changed = true;
        }
      }
      list.sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
      this.eventsMap.set(tid, list);
    }
    if (changed) this.emit();
  }

  async ensureIdentity(handle = ''): Promise<PrismInstanceIdentity> {
    if (this.identity && this.bootedRoot) return this.identity;
    const slug = handle.replace(/[^a-z0-9-]/gi, '').toLowerCase();
    try {
      const booted = await bootBrowserRootIdentity({
        ...(slug ? { slug } : {}),
        routingUrl: this.activeConfig?.ipnsRoutingUrl || DEFAULT_IPNS_ROUTING_URL,
      });
      this.bootedRoot = booted;
      this.identity = booted.instanceIdentity;
      await this.restoreEncryptedArchive();
      this.pruneForeignHelperState();
      if (
        this.snapshot.localPrismId !== booted.prismId ||
        this.snapshot.linkedPrismIds.length !== booted.linked.length ||
        this.snapshot.identityRefusal !== null
      ) {
        this.emit({
          localPrismId: booted.prismId,
          linkedPrismIds: booted.linked,
          localIpnsName: booted.mailboxKeypair.ipnsName,
          identityRefusal: null,
        });
      }
      return booted.instanceIdentity;
    } catch (err) {
      const msg =
        err instanceof IdentityRefusal || err instanceof Error ? err.message : String(err);
      this.emit({ identityRefusal: msg, error: msg });
      throw err;
    }
  }

  /**
   * Publishes this browser profile's signed `verdant/substrate-profile/1` (public Prism ID +
   * HKDF-derived HPKE X25519 key — zero plaintext chat, zero push secrets) to its IPNS mailbox.
   */
  async publishOwnProfile(opts?: { readonly unlinkPrev?: boolean }): Promise<boolean> {
    const id = await this.ensureIdentity();
    const root = this.bootedRoot;
    if (!root?.keys.hpke?.x) return false;
    if (!this.ipnsMailbox) {
      this.ipnsMailbox = new VerdantIpnsMailboxClient({
        routingUrl: this.activeConfig?.ipnsRoutingUrl || DEFAULT_IPNS_ROUTING_URL,
        readGateways: getDiscoveryIpnsGateways(),
      });
    }
    const profile: SubstrateProfileRecord = {
      schema: SUBSTRATE_PROFILE_SCHEMA,
      prismId: root.prismId,
      peerId: id.serviceInstanceId,
      ...(this.activeConfig?.handle ? { label: this.activeConfig.handle } : {}),
      kind: 'human',
      substrates: ['web-push', 'ipns-v2'],
      transports: ['https-443'],
      inboundReach: 'push',
      hpkePublicKey: root.keys.hpke.x,
      ipnsMailbox: root.mailboxKeypair.ipnsName,
      publicKeyJwk: id.publicKeyJwk,
      updatedAt: new Date().toISOString(),
    };
    try {
      await this.ipnsMailbox.publishEnvelope(id, {
        destinationKeyId: root.prismId,
        payloadKind: 'catalog-pin',
        unlinkPrev: opts?.unlinkPrev,
        payload: {
          relayPayload: {
            type: SUBSTRATE_PROFILE_SCHEMA,
            profile,
          },
        },
      });
      this.profilePublished = true;
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Publishes a signed `verdant/contact-return-ack/1` record to this user's own IPNS mailbox
   * when accepting a peer's matching return card (`inReplyTo`). The peer polls this mailbox
   * and promotes `awaiting-return` to `connected` only after verifying this signed ack (`T4`).
   */
  async queueContactReturnAck(
    params: { readonly peerPrismId: string; readonly inviteId: string; readonly returnInviteId: string },
    persistent: boolean,
    owner?: string,
  ): Promise<SignedContactReturnAck> {
    const id = this.identity ?? (await this.ensureIdentity(this.activeConfig?.handle || ''));
    if (owner && id.prismId !== owner) throw new Error('Contact invite belongs to another profile.');
    const ack = await createContactReturnAck(id, params);
    return this.returnAckOutbox.stage(ack, persistent);
  }

  commitContactReturnAck(ack: SignedContactReturnAck, state: ReturnAckStoreState, persistent: boolean): void {
    this.returnAckOutbox.commit(ack, state, persistent);
  }

  forgetPendingContactReturnAcks(owner: string, peer: string): void {
    this.returnAckOutbox.removePeer(owner, peer);
  }

  async publishContactReturnAck(params: {
    readonly peerPrismId: string;
    readonly inviteId: string;
    readonly returnInviteId: string;
  }): Promise<boolean> {
    const id = this.identity ?? (await this.ensureIdentity(this.activeConfig?.handle || ''));
    return this.sendSignedContactReturnAck(await createContactReturnAck(id, params));
  }

  async flushContactReturnAcks(): Promise<void> {
    const id = this.identity ?? (await this.ensureIdentity(this.activeConfig?.handle || ''));
    await this.returnAckOutbox.flush(id.prismId, ack => this.sendSignedContactReturnAck(ack));
  }

  private async sendSignedContactReturnAck(ack: SignedContactReturnAck): Promise<boolean> {
    const id = this.identity ?? (await this.ensureIdentity(this.activeConfig?.handle || ''));
    if (ack.issuerPrismId !== id.prismId || this.isHelperRevoked(ack.peerPrismId)) return false;
    const checked = await verifyContactReturnAck(ack);
    if (!checked.ok) return false;
    try {
      if (!this.ipnsMailbox) {
        this.ipnsMailbox = new VerdantIpnsMailboxClient({
          routingUrl: this.activeConfig?.ipnsRoutingUrl || DEFAULT_IPNS_ROUTING_URL,
          readGateways: getDiscoveryIpnsGateways(),
        });
      }
      await this.ipnsMailbox.publishEnvelope(id, {
        destinationKeyId: id.prismId,
        payloadKind: 'ack',
        payload: {
          relayPayload: {
            type: CONTACT_RETURN_ACK_SCHEMA,
            contactReturnAck: ack,
          },
        },
      });
      this.contactReturnAcksMap.set(`${ack.issuerPrismId}::${ack.inviteId}::${ack.returnInviteId}`, ack);
      this.emit();
      return true;
    } catch {
      return false;
    }
  }

  async ensureLocalIpnsName(routingUrl = DEFAULT_IPNS_ROUTING_URL): Promise<string> {
    if (!this.ipnsMailbox) {
      this.ipnsMailbox = new VerdantIpnsMailboxClient({
        routingUrl,
        readGateways: getDiscoveryIpnsGateways(),
      });
    }
    const st = await this.ipnsMailbox.ensureMailboxState();
    if (this.snapshot.localIpnsName !== st.keypair.ipnsName) {
      this.emit({ localIpnsName: st.keypair.ipnsName });
    }
    return st.keypair.ipnsName;
  }

  refreshGatewayDiscovery(): void {
    const readGateways = getDiscoveryIpnsGateways();
    if (this.ipnsMailbox) {
      this.ipnsMailbox.setReadGateways(readGateways);
    }
    void this.pollIpnsMailboxesNow();
  }

  async pollIpnsMailboxesNow(): Promise<number> {
    const routingUrl = this.activeConfig?.ipnsRoutingUrl || DEFAULT_IPNS_ROUTING_URL;
    const readGateways = getDiscoveryIpnsGateways();
    if (!this.ipnsMailbox) {
      this.ipnsMailbox = new VerdantIpnsMailboxClient({ routingUrl, readGateways });
    } else {
      this.ipnsMailbox.setReadGateways(readGateways);
    }
    // A browser follows only mailboxes it was given (an invite or share), active invite drop
    // mailboxes awaiting a helper join request, and the mailboxes of non-revoked thread peers.
    const revokedMailboxes = new Set<string>(
      Array.from(this.revokedHelpersMap.values())
        .map((r) => r.targetIpnsMailbox)
        .filter((x): x is string => Boolean(x)),
    );
    for (const rec of loadMintedAgentRecords()) {
      if (rec.revokedAt && rec.ipnsName) revokedMailboxes.add(rec.ipnsName);
    }
    const revokedIds = this.getRevokedPrismIds();
    const authorizedHelperMailboxes = Array.from(this.helperAuthorizationsMap.values())
      .filter((a) => !revokedIds.has(a.helperPrismId))
      .map((a) => a.helperIpnsMailbox)
      .filter((mb) => IPNS_NAME_RE.test(mb));
    const rememberedContactMailboxes = Array.from(rememberedMailboxes().entries())
      .filter(([pid, mb]) => !revokedIds.has(pid) && IPNS_NAME_RE.test(mb))
      .map(([, mb]) => mb);
    const configuredPeers = [
      ...new Set([
        ...(this.activeConfig?.ipnsPeerMailboxes ?? []),
        ...this.memberMailboxes(),
        ...this.pendingInviteDropMailboxes(),
        ...authorizedHelperMailboxes,
        ...rememberedContactMailboxes,
      ]),
    ].filter((mb) => !revokedMailboxes.has(mb));
    // Always include our own local mailbox so the user's own sent history is recovered on refresh!
    const selfIpns = this.ipnsMailbox.getLocalIpnsName() ?? this.snapshot.localIpnsName;
    const peers =
      selfIpns && !configuredPeers.includes(selfIpns)
        ? [selfIpns, ...configuredPeers]
        : [...configuredPeers];
    const collected: Array<{ readonly envelope: VerdantEnvelopeV2; readonly relayPayload?: StitchRelayPayload; readonly releasePin?: unknown }> = [];
    let anyOk = false;
    for (const peerName of peers) {
      try {
        const res = await this.ipnsMailbox.pollPeerMailbox(peerName);
        if (res.headSeq > 0) anyOk = true;
        for (const env of res.envelopes) {
          const payloadObj = env.payload as {
            relayPayload?: StitchRelayPayload;
            releasePin?: unknown;
          };
          collected.push({
            envelope: env,
            relayPayload:
              payloadObj?.relayPayload ??
              (await this.ipnsMailbox.resolveRelayPayloadOrKeep<StitchRelayPayload>(env)),
            releasePin: payloadObj?.releasePin,
          });
        }
      } catch {
        // Offline tolerance
      }
    }
    // Envelopes an earlier poll verified but could not read the payload parts of: delivered once they read.
    try {
      for (const r of await this.ipnsMailbox.retryUnresolvedRelayPayloads<StitchRelayPayload>()) {
        collected.push({ envelope: r.envelope, relayPayload: r.relayPayload });
      }
    } catch {
      // Offline tolerance: kept for the next poll
    }

    // Two-pass IPNS ingestion:
    //   Pass 1: decrypt sealed encrypted-chat payloads addressed to us + ingest ALL profiles,
    //           thread-created/updated manifests, presence, space policies, and release pins FIRST!
    //   Pass 2: chronologically sort & verify all thread-event payloads across all mailboxes.
    const deferredEvents: Array<{ readonly envelope: VerdantEnvelopeV2; readonly payload: StitchRelayPayload }> = [];
    let ingested = 0;

    const handleUnwrapped = async (envelope: VerdantEnvelopeV2, rp: StitchRelayPayload) => {
      if (rp.type === ENCRYPTED_CHAT_SCHEMA || rp.sealedChat?.schema === ENCRYPTED_CHAT_SCHEMA) {
        const sealed = (rp.sealedChat ?? rp) as SealedChatEnvelopePayload;
        const hpkeJwk = this.bootedRoot?.keys.hpke;
        const myIds = this.bootedRoot?.linked ?? (this.identity ? [this.identity.prismId] : []);
        if (hpkeJwk?.d && myIds.length > 0) {
          try {
            const opened = await openChatPayload<StitchRelayPayload>({
              sealed,
              recipientPrismIds: myIds,
              hpkePrivateJwk: hpkeJwk,
            });
            if (opened && typeof opened === 'object') {
              await handleUnwrapped(envelope, opened);
            }
          } catch {
            // Ciphertext not addressed to us or tampered
          }
        }
        return;
      }
      if (rp.type === SUBSTRATE_PROFILE_SCHEMA && rp.profile?.prismId) {
        // Cryptographic sender binding: profile.prismId MUST match outer signed envelope senderPrismId
        if (envelope.senderPrismId === rp.profile.prismId) {
          await this.ingestRelayMessage(rp);
          ingested += 1;
        }
        return;
      }
      if (rp.type === 'verdant/thread-event/1' && rp.event?.threadId) {
        deferredEvents.push({ envelope, payload: rp });
        return;
      }
      if ((rp.type === 'verdant/thread-created/1' || rp.type === 'verdant/thread-updated/1') && rp.thread?.id) {
        const reason = threadRecordRefusal(
          this.threadsMap.get(rp.thread.id),
          rp.thread,
          envelope.senderPrismId,
          this.getRevokedPrismIds(),
        );
        if (reason) {
          this.emit({ refusedCount: this.snapshot.refusedCount + 1, lastRefusal: reason });
          return;
        }
      }
      await this.ingestRelayMessage(rp);
      ingested += 1;
    };

    for (const item of collected) {
      if (item.relayPayload && typeof item.relayPayload === 'object') {
        await handleUnwrapped(item.envelope, item.relayPayload);
      }
      if (item.releasePin && typeof item.releasePin === 'object') {
        try {
          const verifiedPin = await verifyReleasePin(item.releasePin);
          const updater = (
            globalThis as {
              __VERDANT_UPDATER__?: {
                applyVerifiedManifest?: (manifest: LiveBundleManifest) => Promise<boolean>;
              };
            }
          ).__VERDANT_UPDATER__;
          if (updater?.applyVerifiedManifest) {
            await updater.applyVerifiedManifest(verifiedPin.bundle);
            ingested += 1;
          }
        } catch {
          // Refused tampered or QA-incomplete Release Pin
        }
      }
    }

    // Pass 2: sort deferred thread events chronologically across all mailboxes
    deferredEvents.sort((a, b) => {
      const ta = a.payload.event?.at ?? '';
      const tb = b.payload.event?.at ?? '';
      return ta < tb ? -1 : ta > tb ? 1 : 0;
    });
    for (const item of deferredEvents) {
      const ev = item.payload.event;
      if (ev && !this.threadsMap.has(ev.threadId) && !this.getRevokedPrismIds().has(ev.senderPrismId)) {
        // Materialize thread metadata for cryptographically verified legacy IPNS events
        // whose original thread-created predated IPNS retention (strict signature verified right after!)
        const senderParticipants: StitchParticipant[] = [
          { prismId: ev.senderPrismId, kind: ev.senderKind, label: this.peersMap.get(ev.senderPrismId)?.label ?? ev.senderPrismId },
        ];
        // Reading a public event never makes this browser a member: membership comes only from a
        // thread record signed by a member that names this browser's Prism ID.
        const synthetic: StitchThread = {
          schema: 'verdant/universal-thread/1',
          id: ev.threadId,
          title:
            ev.threadId,
          cardinality: 'multi-party',
          mlsEpoch: Math.max(1, Number(ev.mlsEpoch) || 1),
          participants: senderParticipants,
          createdAt: ev.at,
          updatedAt: ev.at,
        };
        const preCheck = await verifyStitchThreadEvent({
          event: ev,
          thread: synthetic,
          pinnedKeys: this.pinnedKeys,
          humanHandleAliases: this.humanHandleAliases,
        });
        if (preCheck.ok) {
          this.threadsMap.set(ev.threadId, synthetic);
        }
      }
      // Never auto-admit a non-member or revoked sender into an existing thread just because
      // they posted an event: membership changes come solely from authorized thread records.
      await this.ingestRelayMessage(item.payload);
      ingested += 1;
    }

    if (ingested > 0) {
      void this.persistEncryptedArchive();
    }
    if (anyOk && !this.snapshot.ipnsConnected) {
      this.emit({ ipnsConnected: true, ipnsPeerMailboxes: peers });
    }
    // Publish our own signed substrate profile (public HPKE key only, zero plaintext chat) once online,
    // then flush any locally signed helper authorizations sequentially on the IPNS mailbox queue.
    const shouldPublishProfile = !this.profilePublished && Boolean(this.bootedRoot?.keys.hpke?.x) && anyOk;
    const shouldFlushGrants = !this.helperGrantsFlushed && anyOk && this.helperAuthorizationsMap.size > 0;
    if (shouldFlushGrants) this.helperGrantsFlushed = true;
    const shouldFlushRevocations = !this.helperRevocationsFlushed && anyOk && this.revokedHelpersMap.size > 0;
    if (shouldFlushRevocations) this.helperRevocationsFlushed = true;
    if (shouldPublishProfile || shouldFlushGrants || shouldFlushRevocations || anyOk) {
      void (async () => {
        if (shouldPublishProfile) await this.publishOwnProfile().catch(() => {});
        if (shouldFlushGrants) await this.flushUnpublishedHelperGrants().catch(() => {});
        if (shouldFlushRevocations) await this.flushUnpublishedHelperRevocations().catch(() => {});
        if (anyOk) await this.flushContactReturnAcks().catch(() => undefined);
      })();
    }
    return ingested;
  }

  private startIpnsPolling(): void {
    if (this.ipnsPollTimer || typeof window === 'undefined') return;
    void this.ensureLocalIpnsName(this.activeConfig?.ipnsRoutingUrl || DEFAULT_IPNS_ROUTING_URL)
      .then(() => this.pollIpnsMailboxesNow())
      .catch(() => {});
    this.ipnsPollTimer = setInterval(() => {
      if (typeof document !== 'undefined' && document.visibilityState !== 'visible') return;
      void this.pollIpnsMailboxesNow();
    }, 10_000);
  }

  async autoRestore(): Promise<void> {
    if (this.started || typeof window === 'undefined') return;
    this.started = true;
    // Boot single durable root identity first (migrating legacy split localStorage keys cleanly)
    await this.ensureIdentity().catch(() => {});
    this.startIpnsPolling();

    // 1. Check URL hash params (`#sync=prism-sync-...&handle=...&mailbox=https://...`) for 1-click pairing
    const hashParams = new URLSearchParams(window.location.hash.replace(/^#/, ''));
    const hashTopic = hashParams.get('sync');
    const hashHandle = hashParams.get('handle') || '';
    const hashMailbox = hashParams.get('mailbox') || undefined;
    if (hashTopic && /^prism-sync-[0-9a-f]{12,64}$/.test(hashTopic)) {
      await this.connect({
        provider: hashMailbox ? 'direct' : 'github',
        handle: hashHandle,
        syncTopic: hashTopic,
        relayUrl: DEFAULT_RELAY,
        ...(hashMailbox ? { openMailboxUrl: hashMailbox } : {}),
      });
      return;
    }

    // 2. Restore saved Identity Stream config from localStorage
    if (typeof localStorage !== 'undefined') {
      try {
        const saved = JSON.parse(localStorage.getItem(STORAGE_CONFIG_KEY) || 'null') as StitchStreamConfig | null;
        if (saved?.syncTopic) {
          await this.connect(saved);
        }
      } catch {
        // Ignore corrupt config
      }
    }
  }

  async connect(config: StitchStreamConfig): Promise<void> {
    const cleanTopic = config.syncTopic.trim();
    if (!cleanTopic) {
      this.emit({ error: 'Sync channel code is required.' });
      return;
    }
    const normalized: StitchStreamConfig = {
      provider: config.provider,
      handle: config.handle.trim(),
      syncTopic: cleanTopic,
      relayUrl: (config.relayUrl || DEFAULT_RELAY).replace(/\/+$/, ''),
      ...(config.openMailboxUrl?.trim()
        ? { openMailboxUrl: config.openMailboxUrl.trim().replace(/\/+$/, '') }
        : {}),
    };
    const id = await this.ensureIdentity(normalized.handle);
    const localThumb = p256KeyThumbprint(id.publicKeyJwk);
    if (localThumb) {
      this.pinnedKeys.set(id.prismId, localThumb);
    }
    this.registerHumanHandleAlias(normalized.handle, id.prismId);
    if (typeof localStorage !== 'undefined') {
      try {
        localStorage.setItem(STORAGE_CONFIG_KEY, JSON.stringify(normalized));
      } catch {
        // Ignore
      }
    }

    this.activeConfig = normalized;
    this.activeIdentity = id;
    this.reconnectAttempt = 0;
    this.clearTimers();
    this.es?.close();
    this.es = null;
    this.openEs?.close();
    this.openEs = null;
    this.emit({
      connecting: true,
      connected: false,
      config: normalized,
      localPrismId: id.prismId,
      error: null,
    });

    this.bindLifecycleListeners();
    this.startIpnsPolling();
    this.openEventStream(normalized, id, true);
  }

  private clearTimers(): void {
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.watchdogTimer) {
      clearInterval(this.watchdogTimer);
      this.watchdogTimer = null;
    }
    // The IPNS mailbox poll is the live-update path; (re)opening a relay stream must never stop
    // it. Only disconnect() stops polling.
  }

  private stopIpnsPolling(): void {
    if (this.ipnsPollTimer) {
      clearInterval(this.ipnsPollTimer);
      this.ipnsPollTimer = null;
    }
  }

  /** True while the IPNS live-update poll is scheduled (for tests and diagnostics). */
  isIpnsPolling(): boolean {
    return this.ipnsPollTimer !== null;
  }

  private bindLifecycleListeners(): void {
    if (this.lifecycleBound || typeof window === 'undefined') return;
    this.lifecycleBound = true;
    const onResume = () => {
      if (typeof document !== 'undefined' && document.visibilityState !== 'visible') return;
      if (!this.activeConfig || !this.activeIdentity) return;
      void this.pollCatchUp();
      void this.pollIpnsMailboxesNow();
      const stale = this.lastSseActivityMs > 0 && Date.now() - this.lastSseActivityMs > 50_000;
      if (!this.es || this.es.readyState === EventSource.CLOSED || stale) {
        this.openEventStream(this.activeConfig, this.activeIdentity, false);
      }
    };
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', onResume);
    }
    window.addEventListener('online', onResume);
  }

  private async pollCatchUp(): Promise<void> {
    const cfg = this.activeConfig;
    if (!cfg || typeof fetch === 'undefined') return;
    const since = this.lastNtfyId || '15m';
    try {
      const url = `${cfg.relayUrl}/${encodeURIComponent(cfg.syncTopic)}/json?poll=1&since=${encodeURIComponent(since)}`;
      const res = await fetch(url, { cache: 'no-store' });
      if (!res.ok) return;
      const text = (await res.text()).trim();
      if (!text) return;
      for (const line of text.split('\n')) {
        try {
          const envelope = JSON.parse(line) as { id?: string; event?: string; message?: string };
          if (envelope.id) this.lastNtfyId = envelope.id;
          if (envelope.event !== 'message' || !envelope.message) continue;
          const payload = JSON.parse(envelope.message) as StitchRelayPayload;
          this.ingestQueue = this.ingestQueue
            .then(async () => {
              // An unsigned relay frame can never change thread membership.
              if (payload.type === 'verdant/thread-created/1' || payload.type === 'verdant/thread-updated/1') return;
              await this.ingestRelayMessage(payload);
            })
            .catch(() => {});
        } catch {
          // Ignore malformed line
        }
      }
    } catch {
      // Offline tolerance
    }

    // Dual-transport catch-up: also poll open-protocol verdant/envelope/2 mailbox if configured
    if (cfg.openMailboxUrl) {
      try {
        const mUrl = `${cfg.openMailboxUrl}/mailbox/${encodeURIComponent(cfg.syncTopic)}?since=${this.lastOpenMailboxSeq}`;
        const mRes = await fetch(mUrl, { cache: 'no-store' });
        if (mRes.ok) {
          const data = (await mRes.json()) as {
            records?: Array<{ seq?: number; envelope?: VerdantEnvelopeV2 }>;
          };
          for (const rec of data.records ?? []) {
            if (typeof rec.seq === 'number' && rec.seq > this.lastOpenMailboxSeq) {
              this.lastOpenMailboxSeq = rec.seq;
            }
            if (!rec.envelope) continue;
            const env = rec.envelope;
            this.ingestQueue = this.ingestQueue
              .then(async () => {
                await this.ingestOpenMailboxEnvelope(env);
              })
              .catch(() => {});
          }
        }
      } catch {
        // Offline tolerance
      }
    }
  }

  private async ingestOpenMailboxEnvelope(rawEnvelope: unknown): Promise<void> {
    const verdict = await verifyEnvelopeV2(rawEnvelope, {
      seenNonces: this.openMailboxSeenNonces,
    });
    if (!verdict.ok) {
      this.emit({
        refusedCount: this.snapshot.refusedCount + 1,
        lastRefusal: `open-mailbox(${verdict.code}): ${verdict.reason}`,
      });
      return;
    }
    const relayPayload = (verdict.envelope.payload as { relayPayload?: StitchRelayPayload })
      ?.relayPayload;
    if (relayPayload && typeof relayPayload === 'object') {
      if ((relayPayload.type === 'verdant/thread-created/1' || relayPayload.type === 'verdant/thread-updated/1') && relayPayload.thread?.id) {
        const reason = threadRecordRefusal(
          this.threadsMap.get(relayPayload.thread.id),
          relayPayload.thread,
          verdict.envelope.senderPrismId,
        );
        if (reason) {
          this.emit({ refusedCount: this.snapshot.refusedCount + 1, lastRefusal: reason });
          return;
        }
      }
      await this.ingestRelayMessage(relayPayload);
    }
  }

  private heldThreadPayloads: HeldEntry[] = [];

  private emitHeld(): void {
    this.emit({
      heldDrafts: this.heldThreadPayloads.map((h) => {
        const p = h.payload;
        const kind: StitchHeldDraft['kind'] =
          p.type === 'verdant/thread-event/1' ? 'message' : p.type === 'verdant/thread-updated/1' ? 'roster-update' : 'thread-create';
        const preview =
          p.type === 'verdant/thread-event/1'
            ? String(p.event?.body ?? '').slice(0, 140)
            : `Members: ${(p.thread?.participants ?? []).map((x) => x.label || x.prismId).join(', ')}`;
        return {
          heldId: h.heldId,
          threadId: h.threadId,
          kind,
          preview,
          audience: h.audience,
          waitingFor: h.waitingFor,
          heldAt: h.heldAt,
          needsReview: h.needsReview,
          sentToOthers: h.sentToOthers,
        };
      }),
    });
  }

  /** Sends held thread payloads whose participants' keys have arrived; the rest stay held. */
  private async retryHeldThreadPayloads(): Promise<void> {
    const held = this.heldThreadPayloads;
    this.heldThreadPayloads = [];
    for (const h of held) {
      if (h.needsReview) {
        this.heldThreadPayloads.push(h);
        continue;
      }
      await this.publishToTransports(h.cfg, h.id, h.payload, h.deliveryClass, h);
    }
    this.emitHeld();
  }

  /** Discards a held draft: it is never sent. */
  cancelHeldDraft(heldId: string): boolean {
    const before = this.heldThreadPayloads.length;
    this.heldThreadPayloads = this.heldThreadPayloads.filter((h) => h.heldId !== heldId);
    this.emitHeld();
    return this.heldThreadPayloads.length < before;
  }

  /** The person reviewed a held draft against the current roster: it may now go to that roster. */
  async approveHeldDraft(heldId: string): Promise<boolean> {
    const h = this.heldThreadPayloads.find((x) => x.heldId === heldId);
    if (!h) return false;
    const t = this.threadsMap.get(h.threadId);
    h.audience = audienceOf(h.payload.type === 'verdant/thread-event/1' ? t : (h.payload.thread ?? t));
    h.needsReview = false;
    await this.retryHeldThreadPayloads();
    return true;
  }

  private async publishToTransports(
    cfg: StitchStreamConfig | null,
    id: PrismInstanceIdentity,
    payload: StitchRelayPayload,
    deliveryClass: 'ephemeral' | 'persistent' = 'persistent',
    retry?: HeldEntry,
  ): Promise<{ readonly ok: boolean; readonly error?: string }> {
    const tasks: Array<Promise<{ ok: boolean; err?: string }>> = [];

    // Seal thread traffic end-to-end with HPKE (RFC 9180) whenever participant HPKE public keys are held!
    let wirePayload: StitchRelayPayload = payload;
    let wirePayloadKind: 'thread-event' | 'mls-ciphertext' = 'thread-event';
    if (
      payload.type === 'verdant/thread-event/1' ||
      payload.type === 'verdant/thread-created/1' ||
      payload.type === 'verdant/thread-updated/1'
    ) {
      const targetThreadId =
        payload.type === 'verdant/thread-event/1' ? payload.event?.threadId : payload.thread?.id;
      const targetThread =
        payload.thread ?? (targetThreadId ? this.threadsMap.get(targetThreadId) : undefined);
      const myHpkePub = this.bootedRoot?.keys.hpke?.x;
      // A held payload goes only to the audience frozen when it was held.
      if (retry && targetThread && !sameAudience(retry.audience, audienceOf(targetThread))) {
        retry.needsReview = true;
        this.heldThreadPayloads.push(retry);
        return { ok: false, error: 'Held as a draft: the members changed since you pressed Send; review it before it goes out' };
      }
      const missingKeys = targetThread
        ? targetThread.participants
            .map((p) => p.prismId)
            .filter((pid) => pid !== id.prismId && !this.peerProfilesMap.get(pid)?.hpkePublicKey)
        : [];
      // An earlier partial send already reached everyone whose key was held: it goes out again
      // (receivers deduplicate by event digest) only once every remaining key has arrived.
      if (retry?.sentToOthers && missingKeys.length > 0) {
        retry.waitingFor = missingKeys;
        this.heldThreadPayloads.push(retry);
        return { ok: true };
      }
      const recipientKeys: Record<string, string> = myHpkePub ? { [id.prismId]: myHpkePub } : {};
      if (targetThread) {
        for (const p of targetThread.participants) {
          if (p.prismId === id.prismId) continue;
          const pk = this.peerProfilesMap.get(p.prismId)?.hpkePublicKey;
          if (pk) recipientKeys[p.prismId] = pk;
        }
      }
      // Sealed to every key held, this device's own included when it has one. Only a device that
      // holds no key at all for this thread (no identity loaded, nobody's profile) has to wait.
      if (targetThread && Object.keys(recipientKeys).length > 0) {
        const sealed = await sealChatPayload({
          threadId: targetThread.id,
          senderPrismId: id.prismId,
          innerPayload: payload as unknown as Record<string, unknown>,
          recipientHpkeKeys: recipientKeys,
        });
        wirePayload = { type: ENCRYPTED_CHAT_SCHEMA, sealedChat: sealed };
        wirePayloadKind = 'mls-ciphertext';
        // A member without a key never holds the message for everyone else: it goes out sealed to
        // every key held now, and to the rest when their signed profile arrives.
        if (missingKeys.length > 0) {
          if (retry) {
            retry.waitingFor = missingKeys;
            retry.sentToOthers = true;
            this.heldThreadPayloads.push(retry);
          } else {
            this.heldThreadPayloads.push({
              heldId: `held-${Date.now().toString(36)}-${Math.random().toString(16).slice(2, 8)}`,
              threadId: targetThread.id,
              cfg,
              id,
              payload,
              deliveryClass,
              audience: audienceOf(targetThread),
              waitingFor: missingKeys,
              heldAt: new Date().toISOString(),
              needsReview: false,
              sentToOthers: true,
            });
          }
          this.emitHeld();
        }
      }
      // Thread traffic never leaves this browser in the clear. Without this device's own key or the
      // thread record, the payload waits here and goes out sealed once they are available.
      if (wirePayloadKind !== 'mls-ciphertext') {
        const waitingForKeys = missingKeys;
        if (retry) {
          retry.waitingFor = waitingForKeys;
          this.heldThreadPayloads.push(retry);
        } else {
          this.heldThreadPayloads.push({
            heldId: `held-${Date.now().toString(36)}-${Math.random().toString(16).slice(2, 8)}`,
            threadId: targetThread?.id ?? targetThreadId ?? '',
            cfg,
            id,
            payload,
            deliveryClass,
            audience: audienceOf(targetThread),
            waitingFor: waitingForKeys,
            heldAt: new Date().toISOString(),
            needsReview: false,
            sentToOthers: false,
          });
          this.emitHeld();
        }
        return {
          ok: false,
          error: targetThread
            ? 'Held as a draft: this device holds no message key for anyone in this conversation yet'
            : 'Held as a draft: this thread is not open on this device yet',
        };
      }
    }

    // 1. PRIMARY: Public-IPFS IPNS V2 mailbox publish (ciphertext-only when HPKE keys are held!)
    const isThreadTraffic =
      payload.type === 'verdant/thread-event/1' ||
      payload.type === 'verdant/thread-created/1' ||
      payload.type === 'verdant/thread-updated/1';
    const isHelperControl =
      payload.type === HELPER_AUTHORIZATION_SCHEMA ||
      payload.type === HELPER_REVOCATION_SCHEMA ||
      payload.type === HELPER_CONTACT_GRANT_SCHEMA;
    if (isThreadTraffic || isHelperControl) {
      if (!this.ipnsMailbox) {
        this.ipnsMailbox = new VerdantIpnsMailboxClient({
          routingUrl: cfg?.ipnsRoutingUrl || DEFAULT_IPNS_ROUTING_URL,
          readGateways: getDiscoveryIpnsGateways(),
        });
      }
      // SECURITY: Never write the private syncTopic into a public IPNS record!
      const publicDestinationId =
        (payload.type === 'verdant/thread-event/1'
          ? payload.event?.threadId
          : payload.type === HELPER_AUTHORIZATION_SCHEMA
            ? payload.helperAuthorization?.helperPrismId
            : payload.type === HELPER_REVOCATION_SCHEMA
              ? payload.helperRevocation?.targetPrismId
              : payload.type === HELPER_CONTACT_GRANT_SCHEMA
                ? (payload.helperContactGrant?.recipientPrismId ?? payload.helperContactGrant?.helperPrismId)
                : payload.thread?.id) ?? 'verdant-public';
      const envelopeKind = isHelperControl ? 'catalog-pin' : wirePayloadKind;
      tasks.push(
        this.ipnsMailbox
          .publishEnvelope(id, {
            destinationKeyId: publicDestinationId,
            payloadKind: envelopeKind,
            payload: { relayPayload: wirePayload },
          })
          .then(() => ({ ok: true }))
          .catch((e: unknown) => ({ ok: false, err: e instanceof Error ? e.message : 'IPNS publish failed' })),
      );
    }

    // 2. Open-protocol peer mailbox if explicitly configured
    if (cfg?.openMailboxUrl) {
      tasks.push(
        createSignedEnvelopeV2(id, {
          destinationKeyId: cfg.syncTopic,
          payloadKind: payload.type === 'verdant/kernel-signal/1' ? 'jsep-offer' : wirePayloadKind,
          deliveryClass,
          payload: { relayPayload: wirePayload },
        })
          .then((envelope) =>
            fetch(`${cfg.openMailboxUrl}/mailbox/envelope`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json; charset=utf-8' },
              body: JSON.stringify(envelope),
            }),
          )
          .then((res) => (res.ok ? { ok: true } : { ok: false, err: `Open mailbox HTTP ${res.status}` }))
          .catch((e: unknown) => ({ ok: false, err: e instanceof Error ? e.message : 'Open mailbox failed' })),
      );
    }

    // 3. Legacy HTTP relay ONLY for non-ntfy custom endpoints (ntfy.sh is retired for chat)
    const isRetiredNtfy =
      typeof cfg?.relayUrl === 'string' &&
      /^https?:\/\/([^/]+\.)?ntfy\.sh(\/|$)/i.test(cfg.relayUrl.trim());
    if (cfg?.relayUrl && !isRetiredNtfy) {
      tasks.push(
        fetch(`${cfg.relayUrl}/${encodeURIComponent(cfg.syncTopic)}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json; charset=utf-8' },
          body: JSON.stringify(wirePayload),
        })
          .then((res) => (res.ok ? { ok: true } : { ok: false, err: `Relay HTTP ${res.status}` }))
          .catch((e: unknown) => ({ ok: false, err: e instanceof Error ? e.message : 'Relay send failed' })),
      );
    }

    if (tasks.length === 0) return { ok: false, error: 'No transport configured.' };
    const results = await Promise.all(tasks);
    if (results.some((r) => r.ok)) return { ok: true };
    return { ok: false, error: results.map((r) => r.err).filter(Boolean).join('; ') || 'Send failed.' };
  }

  private scheduleReconnect(): void {
    if (this.reconnectTimer || !this.activeConfig || !this.activeIdentity) return;
    const delayMs = Math.min(15_000, 1_500 * Math.pow(2, Math.min(this.reconnectAttempt, 4)));
    this.reconnectAttempt += 1;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this.activeConfig && this.activeIdentity) {
        this.openEventStream(this.activeConfig, this.activeIdentity, false);
      }
    }, delayMs);
  }

  private openEventStream(
    normalized: StitchStreamConfig,
    id: PrismInstanceIdentity,
    initialFullReplay: boolean,
  ): void {
    if (typeof EventSource === 'undefined') return;
    this.clearTimers();
    this.es?.close();
    const since = initialFullReplay || !this.lastNtfyId ? 'all' : this.lastNtfyId;
    const sseUrl = `${normalized.relayUrl}/${encodeURIComponent(normalized.syncTopic)}/sse?since=${encodeURIComponent(since)}`;
    const es = new EventSource(sseUrl);
    this.es = es;
    this.lastSseActivityMs = Date.now();

    es.onopen = () => {
      this.reconnectAttempt = 0;
      this.lastSseActivityMs = Date.now();
      this.emit({ connected: true, connecting: false, error: null });
      if (initialFullReplay) {
        void this.announcePresence(normalized, id);
      }
    };

    const handleFrame = (raw: string) => {
      this.lastSseActivityMs = Date.now();
      try {
        const envelope = JSON.parse(raw) as { id?: string; event?: string; message?: string };
        if (envelope.id) this.lastNtfyId = envelope.id;
        if (envelope.event !== 'message' || !envelope.message) return;
        const payload = JSON.parse(envelope.message) as StitchRelayPayload;
        this.ingestQueue = this.ingestQueue
          .then(async () => {
            // An unsigned relay frame can never change thread membership.
            if (payload.type === 'verdant/thread-created/1' || payload.type === 'verdant/thread-updated/1') return;
            await this.ingestRelayMessage(payload);
          })
          .catch(() => {});
      } catch {
        // Ignore non-JSON keepalive frames
      }
    };

    es.onmessage = (evt: MessageEvent<string>) => handleFrame(evt.data);
    // ntfy.sh sends named `open` and `keepalive` SSE events every ~30s
    es.addEventListener('open', () => {
      this.lastSseActivityMs = Date.now();
    });
    es.addEventListener('keepalive', () => {
      this.lastSseActivityMs = Date.now();
    });

    es.onerror = () => {
      this.emit({ connected: false, connecting: false });
      if (es.readyState === EventSource.CLOSED) {
        this.es = null;
        this.scheduleReconnect();
      }
    };

    // Open-protocol verdant/envelope/2 mailbox live SSE stream beside ntfy
    this.openEs?.close();
    this.openEs = null;
    if (normalized.openMailboxUrl) {
      const openUrl = `${normalized.openMailboxUrl}/mailbox/${encodeURIComponent(normalized.syncTopic)}/stream?since=${this.lastOpenMailboxSeq}`;
      const openEs = new EventSource(openUrl);
      this.openEs = openEs;
      openEs.onopen = () => {
        this.lastSseActivityMs = Date.now();
        this.emit({ connected: true, connecting: false, error: null });
      };
      openEs.onmessage = (evt: MessageEvent<string>) => {
        this.lastSseActivityMs = Date.now();
        try {
          const rec = JSON.parse(evt.data) as { seq?: number; envelope?: VerdantEnvelopeV2 };
          if (typeof rec.seq === 'number' && rec.seq > this.lastOpenMailboxSeq) {
            this.lastOpenMailboxSeq = rec.seq;
          }
          if (!rec.envelope) return;
          const env = rec.envelope;
          this.ingestQueue = this.ingestQueue
            .then(async () => {
              await this.ingestOpenMailboxEnvelope(env);
            })
            .catch(() => {});
        } catch {
          // Ignore non-JSON frames
        }
      };
    }

    // Keepalive watchdog: ntfy sends keepalive every ~30s; if silent > 65s while visible, reconnect cleanly
    this.watchdogTimer = setInterval(() => {
      if (typeof document !== 'undefined' && document.visibilityState !== 'visible') return;
      if (Date.now() - this.lastSseActivityMs > 65_000 && this.activeConfig && this.activeIdentity) {
        void this.pollCatchUp();
      void this.pollIpnsMailboxesNow();
        this.openEventStream(this.activeConfig, this.activeIdentity, false);
      }
    }, 20_000);
  }

  disconnect(): void {
    this.clearTimers();
    this.stopIpnsPolling();
    this.activeConfig = null;
    this.activeIdentity = null;
    this.lastNtfyId = null;
    this.lastOpenMailboxSeq = 0;
    this.openMailboxSeenNonces.clear();
    this.es?.close();
    this.es = null;
    this.openEs?.close();
    this.openEs = null;
    if (typeof localStorage !== 'undefined') {
      localStorage.removeItem(STORAGE_CONFIG_KEY);
    }
    this.emit({ connected: false, connecting: false, config: null });
  }

  /** Preserves the live SSE stream across zero-reload hot-swaps so ZERO messages are dropped. */
  suspendForHotSwap(): void {
    // Listeners are cleanly unsubscribed by each component/store's dispose(); keep SSE alive!
  }

  private async announcePresence(config: StitchStreamConfig, id: PrismInstanceIdentity): Promise<void> {
    try {
      await fetch(`${config.relayUrl}/${encodeURIComponent(config.syncTopic)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json; charset=utf-8' },
        body: JSON.stringify({
          type: 'verdant/identity-presence/1',
          handle: config.handle,
          device: {
            prismId: id.prismId,
            role: 'human',
            label: `${config.handle} (browser)`,
            deviceId: id.serviceInstanceId,
            publicKeyJwk: id.publicKeyJwk,
            updatedAt: new Date().toISOString(),
          },
        }),
      });
    } catch {
      // Offline tolerance
    }
  }

  private registerHumanHandleAlias(handle: string, prismId: string): void {
    const clean = handle.trim().toLowerCase();
    if (!clean || !prismId.startsWith('prism:')) return;
    let set = this.humanHandleAliases.get(clean);
    if (!set) {
      set = new Set();
      this.humanHandleAliases.set(clean, set);
    }
    set.add(prismId);
  }

  /**
   * Processes a single relay frame with strict cryptographic & membership verification
   * (public for deterministic unit testing of forged/tampered/non-member refusals).
   */
  async ingestRelayMessage(payload: StitchRelayPayload): Promise<{ readonly accepted: boolean; readonly reason?: string }> {
    const revokedIds = this.getRevokedPrismIds();

    if (payload.type === HELPER_REVOCATION_SCHEMA && payload.helperRevocation?.targetPrismId) {
      const rev = payload.helperRevocation;
      const myPub = this.identity?.publicKeyJwk;
      const verdict = await verifyHelperRevocation({
        revocation: rev,
        trustedOwnerKeys: myPub ? [{ x: myPub.x, y: myPub.y }] : undefined,
      });
      if (!verdict.ok) {
        this.emit({ refusedCount: this.snapshot.refusedCount + 1, lastRefusal: verdict.reason });
        return { accepted: false, reason: verdict.reason };
      }
      this.revokedHelpersMap.set(rev.targetPrismId, rev);
      saveHelperRevocations(Array.from(this.revokedHelpersMap.values()));
      this.helperAuthorizationsMap.delete(rev.targetPrismId);
      saveHelperAuthorizations(Array.from(this.helperAuthorizationsMap.values()));
      let contactGrantsChanged = false;
      for (const [k, g] of Array.from(this.helperContactGrantsMap.entries())) {
        if (g.helperPrismId === rev.targetPrismId) {
          this.helperContactGrantsMap.delete(k);
          contactGrantsChanged = true;
        }
      }
      if (contactGrantsChanged) {
        saveHelperContactGrants(Array.from(this.helperContactGrantsMap.values()));
      }
      this.peerProfilesMap.delete(rev.targetPrismId);
      this.peersMap.delete(rev.targetPrismId);
      forgetMailbox(rev.targetPrismId);
      for (const [reqId, req] of this.pendingJoinRequestsMap.entries()) {
        if (req.helperPrismId === rev.targetPrismId) this.pendingJoinRequestsMap.delete(reqId);
      }
      savePendingJoinRequests(Array.from(this.pendingJoinRequestsMap.values()));
      this.emit();
      return { accepted: true };
    }

    if (payload.type === HELPER_JOIN_REQUEST_SCHEMA && payload.helperJoinRequest?.requestId) {
      const req = payload.helperJoinRequest;
      const invites = loadPendingHelperInvites();
      const matchingInvite = invites.find((i) => i.inviteId === req.inviteId) ?? null;
      if (!matchingInvite) {
        const reason = `ERR_UNKNOWN_HELPER_INVITE: invite ${req.inviteId} not issued by this owner`;
        this.emit({ refusedCount: this.snapshot.refusedCount + 1, lastRefusal: reason });
        return { accepted: false, reason };
      }
      const verdict = await verifyHelperJoinRequest({
        request: req,
        activeInvite: matchingInvite,
        revokedPrismIds: revokedIds,
      });
      if (!verdict.ok) {
        this.emit({ refusedCount: this.snapshot.refusedCount + 1, lastRefusal: verdict.reason });
        return { accepted: false, reason: verdict.reason };
      }
      if (!this.pendingJoinRequestsMap.has(req.requestId)) {
        this.pendingJoinRequestsMap.set(req.requestId, req);
        savePendingJoinRequests(Array.from(this.pendingJoinRequestsMap.values()));
        this.emit();
      }
      return { accepted: true };
    }

    if (payload.type === HELPER_AUTHORIZATION_SCHEMA && payload.helperAuthorization?.helperPrismId) {
      const authz = payload.helperAuthorization;
      const verdict = await verifyHelperAuthorization({
        authz,
        revokedPrismIds: revokedIds,
      });
      if (!verdict.ok) {
        this.emit({ refusedCount: this.snapshot.refusedCount + 1, lastRefusal: verdict.reason });
        return { accepted: false, reason: verdict.reason };
      }
      // Always record verified helper ownership & HPKE profile (required for shared-thread sealing),
      // but ONLY admit into local owned helperAuthorizationsMap / peersMap if owned by THIS human!
      this.verifiedAuthzOwnersMap.set(authz.helperPrismId, authz.ownerPrismId);
      this.helperOwnersMap.set(authz.helperPrismId, authz.ownerPrismId);
      this.registerAuthorizedHelperProfile(authz);
      const myIds = this.getLocalHumanIds();
      if (myIds.has(authz.ownerPrismId)) {
        this.helperAuthorizationsMap.set(authz.helperPrismId, authz);
        saveHelperAuthorizations(Array.from(this.helperAuthorizationsMap.values()));
        rememberMailbox(authz.helperPrismId, authz.helperIpnsMailbox);
        this.registerAuthorizedHelperPeer(authz);
      } else {
        this.syncAgentPeerVisibility(authz.helperPrismId);
      }
      this.emit();
      return { accepted: true };
    }

    if (payload.type === HELPER_CONTACT_GRANT_SCHEMA && payload.helperContactGrant?.grantId) {
      const grant = payload.helperContactGrant;
      const knownOwner = this.resolveTrustedHelperOwner(grant.helperPrismId);
      if (!knownOwner) {
        const reason = `ERR_CONTACT_GRANT_UNKNOWN_HELPER_OWNER: helper ${grant.helperPrismId} has no verified owner; contact grant refused`;
        this.emit({ refusedCount: this.snapshot.refusedCount + 1, lastRefusal: reason });
        return { accepted: false, reason };
      }
      const verdict = await verifyHelperContactGrant({
        grant,
        expectedOwnerPrismId: knownOwner,
        revokedPrismIds: revokedIds,
        allowRevokedRecord: Boolean(grant.revokedAt),
      });
      if (!verdict.ok) {
        this.emit({ refusedCount: this.snapshot.refusedCount + 1, lastRefusal: verdict.reason });
        return { accepted: false, reason: verdict.reason };
      }
      const merged = selectLatestHelperContactGrants([
        ...Array.from(this.helperContactGrantsMap.values()),
        grant,
      ]);
      this.helperContactGrantsMap = new Map(merged.map((g) => [helperContactGrantKey(g), g]));
      saveHelperContactGrants(merged);
      this.syncAgentPeerVisibility(grant.helperPrismId);
      this.emit();
      return { accepted: true };
    }

    if (payload.type === CONTACT_RETURN_ACK_SCHEMA && payload.contactReturnAck) {
      const verdict = await verifyContactReturnAck(payload.contactReturnAck);
      if (!verdict.ok) {
        this.emit({ refusedCount: this.snapshot.refusedCount + 1, lastRefusal: verdict.reason });
        return { accepted: false, reason: verdict.reason };
      }
      if (revokedIds.has(verdict.ack.issuerPrismId)) {
        const reason = `refused ERR_HELPER_REVOKED: contact return ack from revoked identity ${verdict.ack.issuerPrismId}`;
        this.emit({ refusedCount: this.snapshot.refusedCount + 1, lastRefusal: reason });
        return { accepted: false, reason };
      }
      this.contactReturnAcksMap.set(`${verdict.ack.issuerPrismId}::${verdict.ack.inviteId}::${verdict.ack.returnInviteId}`, verdict.ack);
      this.emit();
      return { accepted: true };
    }

    if (payload.type === SUBSTRATE_PROFILE_SCHEMA && payload.profile?.prismId) {
      const prof = payload.profile;
      if (revokedIds.has(prof.prismId)) {
        const reason = `refused ERR_HELPER_REVOKED: substrate profile for revoked helper ${prof.prismId}`;
        this.emit({ refusedCount: this.snapshot.refusedCount + 1, lastRefusal: reason });
        return { accepted: false, reason };
      }
      const thumb = p256KeyThumbprint(prof.publicKeyJwk);
      const existingPin = this.pinnedKeys.get(prof.prismId);
      if (existingPin && thumb && existingPin !== thumb) {
        const reason = `refused: substrate profile key mismatch for ${prof.prismId}`;
        this.emit({ refusedCount: this.snapshot.refusedCount + 1, lastRefusal: reason });
        return { accepted: false, reason };
      }
      if (thumb && !existingPin) {
        this.pinnedKeys.set(prof.prismId, thumb);
      }
      const prevProf = this.peerProfilesMap.get(prof.prismId);
      if (!prevProf || prof.updatedAt >= prevProf.updatedAt) {
        this.peerProfilesMap.set(prof.prismId, prof);
        if (typeof prof.ipnsMailbox === 'string') rememberMailbox(prof.prismId, prof.ipnsMailbox);
        void this.retryHeldThreadPayloads();
      }
      const myIds = this.getLocalHumanIds();
      // A remote profile can NEVER claim local ownership (`myIds.has(prof.ownerPrismId)`) or override
      // an already-verified `SignedHelperAuthorization`.
      if (
        prof.ownerPrismId?.startsWith('prism:') &&
        !myIds.has(prof.ownerPrismId) &&
        !this.verifiedAuthzOwnersMap.has(prof.prismId) &&
        !this.helperOwnersMap.has(prof.prismId)
      ) {
        this.helperOwnersMap.set(prof.prismId, prof.ownerPrismId);
      }
      const role = prof.kind ?? 'agent';
      if (!myIds.has(prof.prismId)) {
        if (role === 'human' || this.canExposeAgentInPeers(prof.prismId)) {
          this.peersMap.set(prof.prismId, {
            prismId: prof.prismId,
            role,
            label: prof.label || prof.prismId,
            ...(prof.hpkePublicKey ? { hpkePublicKey: prof.hpkePublicKey } : {}),
          });
        } else {
          this.peersMap.delete(prof.prismId);
        }
      }
      this.emit();
      return { accepted: true };
    }
    if (payload.type === 'verdant/identity-presence/1' && payload.device?.prismId) {
      const dev = payload.device;
      const thumb = p256KeyThumbprint(dev.publicKeyJwk);
      const existingPin = this.pinnedKeys.get(dev.prismId);
      if (existingPin && thumb && existingPin !== thumb) {
        const reason = `refused: presence key mismatch for ${dev.prismId}`;
        this.emit({ refusedCount: this.snapshot.refusedCount + 1, lastRefusal: reason });
        return { accepted: false, reason };
      }
      if (thumb && !existingPin) {
        this.pinnedKeys.set(dev.prismId, thumb);
      }
      if (dev.role === 'human' && payload.handle) {
        this.registerHumanHandleAlias(payload.handle, dev.prismId);
      }
      if (dev.role !== 'agent' || this.canExposeAgentInPeers(dev.prismId)) {
        this.peersMap.set(dev.prismId, {
          prismId: dev.prismId,
          role: dev.role,
          label: dev.label,
        });
      }
      this.emit();
      return { accepted: true };
    }
    if (payload.type === 'verdant/kernel-signal/1' && payload.signal?.description) {
      for (const l of this.kernelSignalListeners) {
        try {
          l(payload.signal);
        } catch {
          // Ignore listener error
        }
      }
      return { accepted: true };
    }
    if (payload.type === 'verdant/space-policy/1' && payload.spacePolicy?.spaceId) {
      const existing = this.spacePoliciesMap.get(payload.spacePolicy.spaceId);
      if (!existing || payload.spacePolicy.updatedAt >= existing.updatedAt) {
        this.spacePoliciesMap.set(payload.spacePolicy.spaceId, payload.spacePolicy);
        this.emit();
      }
      return { accepted: true };
    }
    if (payload.type === 'verdant/thread-space/1' && payload.threadId) {
      if (payload.spaceId) {
        this.threadSpaceMap.set(payload.threadId, payload.spaceId);
      } else {
        this.threadSpaceMap.delete(payload.threadId);
      }
      this.emit();
      return { accepted: true };
    }
    if (
      (payload.type === 'verdant/thread-created/1' || payload.type === 'verdant/thread-updated/1') &&
      payload.thread?.id
    ) {
      const revokedInRoster = payload.thread.participants.find((p) => revokedIds.has(p.prismId));
      if (revokedInRoster) {
        const reason = `refused ERR_REVOKED_MEMBER_READMISSION: ${revokedInRoster.prismId} is revoked and cannot be admitted to ${payload.thread.id}`;
        this.emit({ refusedCount: this.snapshot.refusedCount + 1, lastRefusal: reason });
        return { accepted: false, reason };
      }
      if (payload.thread.subthreadKind === 'helper2helper') {
        const subCheck = validateHelperSubthread({
          participants: payload.thread.participants,
          subthreadKind: payload.thread.subthreadKind,
          parentThreadId: payload.thread.parentThreadId,
          revokedPrismIds: revokedIds,
        });
        if (!subCheck.ok) {
          const reason = `refused ${subCheck.code}: ${subCheck.reason}`;
          this.emit({ refusedCount: this.snapshot.refusedCount + 1, lastRefusal: reason });
          return { accepted: false, reason };
        }
      }
      const existing = this.threadsMap.get(payload.thread.id);
      if (
        !existing ||
        payload.thread.mlsEpoch > existing.mlsEpoch ||
        (payload.thread.mlsEpoch === existing.mlsEpoch &&
          payload.thread.updatedAt >= existing.updatedAt)
      ) {
        this.threadsMap.set(payload.thread.id, payload.thread);
        this.emit();
      }
      return { accepted: true };
    }
    if (payload.type === 'verdant/thread-event/1' && payload.event?.threadId) {
      const ev = payload.event;
      if (revokedIds.has(ev.senderPrismId)) {
        const reason = `refused ERR_HELPER_REVOKED: event ${ev.id} from revoked helper ${ev.senderPrismId}`;
        this.emit({ refusedCount: this.snapshot.refusedCount + 1, lastRefusal: reason });
        return { accepted: false, reason };
      }
      const thread = this.threadsMap.get(ev.threadId);
      // Sidecar / channel topology gate FIRST: contact permission alone NEVER authorizes a helper
      // post in a human-only channel (`contact_grant_never_admits_human_only_channel`).
      if (
        ev.senderKind === 'agent' &&
        thread &&
        thread.participants.some((p) => p.kind === 'human') &&
        thread.participants.every((p) => p.kind === 'human')
      ) {
        const reason = `refused ERR_HELPER_HUMAN_ONLY_CHANNEL: helper ${ev.senderPrismId} cannot post in human-only channel ${thread.id}`;
        this.emit({ refusedCount: this.snapshot.refusedCount + 1, lastRefusal: reason });
        return { accepted: false, reason };
      }
      const verdict = await verifyStitchThreadEvent({
        event: ev,
        thread,
        pinnedKeys: this.pinnedKeys,
        humanHandleAliases: this.humanHandleAliases,
      });
      if (!verdict.ok) {
        const reason = verdict.reason ?? 'refused: thread event failed verification';
        this.emit({ refusedCount: this.snapshot.refusedCount + 1, lastRefusal: reason });
        return { accepted: false, reason };
      }
      if (ev.senderKind === 'agent' && thread) {
        const knownOwner = this.resolveTrustedHelperOwner(ev.senderPrismId);
        if (knownOwner) {
          const effectiveEpoch = Math.max(thread.mlsEpoch, Number(ev.mlsEpoch) || thread.mlsEpoch);
          const channelCheck = canHelperCommunicateInThread({
            helperPrismId: ev.senderPrismId,
            helperOwnerPrismId: knownOwner,
            thread: { ...thread, mlsEpoch: effectiveEpoch },
            helperContactGrants: Array.from(this.helperContactGrantsMap.values()),
            revokedPrismIds: revokedIds,
          });
          if (!channelCheck.ok) {
            const reason = `refused ${channelCheck.code}: ${channelCheck.reason}`;
            this.emit({ refusedCount: this.snapshot.refusedCount + 1, lastRefusal: reason });
            return { accepted: false, reason };
          }
        }
      }
      if (verdict.keyThumbprint && !this.pinnedKeys.has(ev.senderPrismId)) {
        this.pinnedKeys.set(ev.senderPrismId, verdict.keyThumbprint);
      }

      const list = this.eventsMap.get(ev.threadId) ?? [];
      if (!list.some((x) => x.id === ev.id)) {
        list.push(ev);
        list.sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
        this.eventsMap.set(ev.threadId, list);
      }
      if (thread) {
        const latestAt = list.length > 0 ? list[list.length - 1].at : ev.at;
        this.threadsMap.set(ev.threadId, {
          ...thread,
          updatedAt: latestAt >= thread.updatedAt ? latestAt : thread.updatedAt,
        });
      }
      if (ev.kind === 'frame-update') {
        this.emit({ lastFrameUpdate: ev });
        return { accepted: true };
      }
      this.emit();
      return { accepted: true };
    }
    return { accepted: false, reason: 'refused: unrecognized relay payload' };
  }

  getInviteUrl(): string | null {
    const cfg = this.snapshot.config;
    if (!cfg || typeof window === 'undefined') return null;
    return `${window.location.origin}${window.location.pathname}#sync=${encodeURIComponent(cfg.syncTopic)}&handle=${encodeURIComponent(cfg.handle)}`;
  }

  async createThread(params: {
    readonly title: string;
    readonly participants: readonly StitchParticipant[];
    readonly parentThreadId?: string;
    readonly subthreadKind?: HelperSubthreadKind;
  }): Promise<{ readonly ok: boolean; readonly thread?: StitchThread; readonly error?: string }> {
    const subCheck = validateHelperSubthread({
      participants: params.participants,
      subthreadKind: params.subthreadKind,
      parentThreadId: params.parentThreadId,
      revokedPrismIds: this.getRevokedPrismIds(),
    });
    if (!subCheck.ok) {
      return { ok: false, error: `refused ${subCheck.code}: ${subCheck.reason}` };
    }
    const cfg = this.snapshot.config;
    const id = await this.ensureIdentity(cfg?.handle || '');
    const now = new Date().toISOString();
    const cardinality: StitchThreadCardinality =
      params.participants.length <= 1
        ? 'self'
        : params.participants.length === 2
          ? 'dyadic'
          : 'multi-party';
    const digest = blake3Digest(
      canonicalJson({
        title: params.title,
        participants: params.participants,
        ...(params.parentThreadId ? { parentThreadId: params.parentThreadId } : {}),
        ...(params.subthreadKind ? { subthreadKind: params.subthreadKind } : {}),
        now,
      }),
    );
    const thread: StitchThread = {
      schema: 'verdant/universal-thread/1',
      id: `thr-${digest.slice(7, 19)}`,
      title: params.title,
      cardinality,
      mlsEpoch: 1,
      participants: this.withMailboxHints(params.participants),
      ...(params.parentThreadId ? { parentThreadId: params.parentThreadId } : {}),
      ...(params.subthreadKind ? { subthreadKind: params.subthreadKind } : {}),
      createdAt: now,
      updatedAt: now,
    };
    try {
      const pub = await this.publishToTransports(cfg, id, {
        type: 'verdant/thread-created/1',
        thread,
      });
      if (!pub.ok) return { ok: false, error: pub.error ?? 'Thread creation failed.' };
      await this.ingestRelayMessage({ type: 'verdant/thread-created/1', thread });
      void this.persistEncryptedArchive();
      return { ok: true, thread };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : 'Thread creation failed.' };
    }
  }

  async publishSpacePolicy(spacePolicy: StitchSpacePolicy): Promise<void> {
    const cfg = this.snapshot.config;
    if (!cfg) return;
    try {
      await fetch(`${cfg.relayUrl}/${encodeURIComponent(cfg.syncTopic)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json; charset=utf-8' },
        body: JSON.stringify({ type: 'verdant/space-policy/1', spacePolicy }),
      });
      await this.ingestRelayMessage({ type: 'verdant/space-policy/1', spacePolicy });
    } catch {
      // Offline tolerance
    }
  }

  async publishThreadSpace(threadId: string, spaceId: string | null): Promise<void> {
    const cfg = this.snapshot.config;
    if (!cfg) return;
    try {
      await fetch(`${cfg.relayUrl}/${encodeURIComponent(cfg.syncTopic)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json; charset=utf-8' },
        body: JSON.stringify({ type: 'verdant/thread-space/1', threadId, spaceId }),
      });
      await this.ingestRelayMessage({ type: 'verdant/thread-space/1', threadId, spaceId });
    } catch {
      // Offline tolerance
    }
  }

  async updateThread(
    thread: StitchThread,
  ): Promise<{ readonly ok: boolean; readonly error?: string }> {
    const cfg = this.snapshot.config;
    const id = await this.ensureIdentity(cfg?.handle || '');
    thread = { ...thread, participants: this.withMailboxHints(thread.participants) };
    try {
      const pub = await this.publishToTransports(cfg, id, {
        type: 'verdant/thread-updated/1',
        thread,
      });
      if (!pub.ok) return { ok: false, error: pub.error ?? 'Thread update failed.' };
      await this.ingestRelayMessage({ type: 'verdant/thread-updated/1', thread });
      void this.persistEncryptedArchive();
      // A roster change moves drafts held for this thread to review (their audience was frozen).
      if (this.heldThreadPayloads.some((h) => h.threadId === thread.id)) void this.retryHeldThreadPayloads();
      return { ok: true };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : 'Thread update failed.' };
    }
  }

  async sendEvent(params: {
    readonly threadId: string;
    readonly kind: StitchEventKind;
    readonly body: string;
    readonly data?: Readonly<Record<string, unknown>>;
    readonly senderOverride?: { readonly prismId: string; readonly kind: 'human' | 'agent' };
  }): Promise<{ readonly ok: boolean; readonly error?: string; readonly event?: StitchThreadEvent }> {
    const cfg = this.snapshot.config;
    const id = await this.ensureIdentity(cfg?.handle || '');
    const thread = this.threadsMap.get(params.threadId);
    const unsigned = {
      schema: 'verdant/thread-event/1' as const,
      threadId: params.threadId,
      kind: params.kind,
      at: new Date().toISOString(),
      senderPrismId: params.senderOverride?.prismId ?? id.prismId,
      senderKind: params.senderOverride?.kind ?? ('human' as const),
      mlsEpoch: thread?.mlsEpoch ?? 1,
      body: params.body.trim(),
      ...(params.data ? { data: params.data } : {}),
    };
    const digest = blake3Digest(canonicalJson(unsigned));
    const signatureHex = await signPayload(id, te.encode(canonicalJson({ ...unsigned, digest })));
    const event: StitchThreadEvent = {
      ...unsigned,
      id: `evt-${digest.slice(7, 19)}`,
      digest,
      signatureHex,
      publicKeyJwk: id.publicKeyJwk,
    };

    try {
      const pub = await this.publishToTransports(cfg, id, { type: 'verdant/thread-event/1', event });
      if (!pub.ok) return { ok: false, error: pub.error ?? 'Message send failed.' };
      await this.ingestRelayMessage({ type: 'verdant/thread-event/1', event });
      void this.persistEncryptedArchive();
      return { ok: true, event };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : 'Send failed.' };
    }
  }

  /** Step 1: Owner generates a one-time signed helper invite link (zero owner private keys). */
  async createHelperInvite(params: {
    readonly label: string;
    readonly scopes?: readonly AgentGrantScope[];
    readonly releaseSourceUrl?: string;
    readonly expectedMcpSha256?: string;
    readonly baseUrl?: string;
  }): Promise<{ readonly url: string; readonly record: PendingHelperInviteRecord }> {
    const cfg = this.snapshot.config;
    const ownerIdentity = await this.ensureIdentity(cfg?.handle || '');
    const ownerIpnsMailbox = this.ipnsMailbox?.getLocalIpnsName() ?? this.snapshot.localIpnsName;
    if (!ownerIpnsMailbox) {
      throw new Error('Local IPNS mailbox is not initialized yet.');
    }
    const baseUrl =
      params.baseUrl ??
      (typeof window !== 'undefined'
        ? `${window.location.origin}${window.location.pathname}`
        : 'https://afflom.github.io/VerdantUI/');
    const releaseSourceUrl = params.releaseSourceUrl ?? baseUrl;
    const { url, record } = await createHelperInviteLink({
      ownerIdentity,
      ownerIpnsMailbox,
      ownerHpkePublicKey: this.bootedRoot?.keys.hpke?.x,
      label: params.label,
      scopes: params.scopes,
      releaseSourceUrl,
      expectedMcpSha256: params.expectedMcpSha256,
      baseUrl,
    });
    const existing = loadPendingHelperInvites().filter((i) => i.inviteId !== record.inviteId);
    savePendingHelperInvites([record, ...existing]);
    this.emit();
    void this.pollIpnsMailboxesNow().catch(() => {});
    return { url, record };
  }

  /** Step 7: Owner explicitly approves a pending helper join request and publishes authorization. */
  async approveHelperJoinRequest(
    requestId: string,
    scopes?: readonly AgentGrantScope[],
  ): Promise<{ readonly ok: boolean; readonly authorization?: SignedHelperAuthorization; readonly error?: string }> {
    const req = this.pendingJoinRequestsMap.get(requestId);
    if (!req) return { ok: false, error: 'Join request not found.' };
    const revokedIds = this.getRevokedPrismIds();
    if (revokedIds.has(req.helperPrismId)) {
      return { ok: false, error: `ERR_HELPER_REVOKED: ${req.helperPrismId} is revoked.` };
    }
    const invites = loadPendingHelperInvites();
    const inv = invites.find((i) => i.inviteId === req.inviteId);
    if (!inv || inv.status !== 'pending') {
      return { ok: false, error: 'Invite is no longer pending (already used, rejected, or revoked).' };
    }
    const cfg = this.snapshot.config;
    const ownerIdentity = await this.ensureIdentity(cfg?.handle || '');
    const authorization = await createSignedHelperAuthorization({
      ownerIdentity,
      joinRequest: req,
      scopes: scopes ?? req.scopes,
      revokedPrismIds: revokedIds,
    });
    const now = new Date().toISOString();
    savePendingHelperInvites(
      invites.map((i) =>
        i.inviteId === req.inviteId
          ? { ...i, status: 'approved', consumedAt: now, helperPrismId: req.helperPrismId }
          : i,
      ),
    );
    this.pendingJoinRequestsMap.delete(requestId);
    savePendingJoinRequests(Array.from(this.pendingJoinRequestsMap.values()));
    this.helperAuthorizationsMap.set(authorization.helperPrismId, authorization);
    saveHelperAuthorizations(Array.from(this.helperAuthorizationsMap.values()));
    rememberMailbox(authorization.helperPrismId, authorization.helperIpnsMailbox);
    this.registerAuthorizedHelperPeer(authorization);
    // Immediately update UI so the Join banner dismisses and Authorized Helpers + Contacts update right away.
    this.emit();
    const pub = await this.publishToTransports(cfg, ownerIdentity, {
      type: HELPER_AUTHORIZATION_SCHEMA,
      helperAuthorization: authorization,
    });
    if (!pub.ok) {
      return { ok: false, error: pub.error ?? 'Could not publish helper authorization.' };
    }
    this.markHelperGrantPublished(authorization.grantId);
    void this.pollIpnsMailboxesNow().catch(() => {});
    return { ok: true, authorization };
  }

  private registerAuthorizedHelperProfile(authz: SignedHelperAuthorization): void {
    if (this.revokedHelpersMap.has(authz.helperPrismId)) return;
    const rec = loadMintedAgentRecords().find((a) => a.prismId === authz.helperPrismId);
    if (rec?.revokedAt) return;
    if (!this.peerProfilesMap.has(authz.helperPrismId)) {
      this.peerProfilesMap.set(authz.helperPrismId, {
        schema: SUBSTRATE_PROFILE_SCHEMA,
        prismId: authz.helperPrismId,
        peerId: authz.helperPrismId,
        label: authz.label,
        kind: 'agent',
        ownerPrismId: authz.ownerPrismId,
        substrates: ['ipns-v2'],
        transports: ['https-443'],
        inboundReach: 'direct',
        hpkePublicKey: authz.helperHpkePublicKey,
        ipnsMailbox: authz.helperIpnsMailbox,
        publicKeyJwk: authz.helperPublicKeyJwk,
        updatedAt: authz.issuedAt,
      });
    }
    const thumb = p256KeyThumbprint(authz.helperPublicKeyJwk);
    if (thumb && !this.pinnedKeys.has(authz.helperPrismId)) {
      this.pinnedKeys.set(authz.helperPrismId, thumb);
    }
  }

  private registerAuthorizedHelperPeer(authz: SignedHelperAuthorization): void {
    if (this.revokedHelpersMap.has(authz.helperPrismId)) return;
    const rec = loadMintedAgentRecords().find((a) => a.prismId === authz.helperPrismId);
    if (rec?.revokedAt) return;
    this.verifiedAuthzOwnersMap.set(authz.helperPrismId, authz.ownerPrismId);
    this.helperOwnersMap.set(authz.helperPrismId, authz.ownerPrismId);
    this.registerAuthorizedHelperProfile(authz);
    const myIds = this.getLocalHumanIds();
    if (myIds.size > 0 && !myIds.has(authz.ownerPrismId)) return;
    this.peersMap.set(authz.helperPrismId, {
      prismId: authz.helperPrismId,
      role: 'agent',
      label: authz.label,
      hpkePublicKey: authz.helperHpkePublicKey,
    });
  }

  /**
   * Owner action: explicitly authorizes another human (`recipientPrismId`) to interact with one of
   * this owner's helpers (`helperPrismId`):
   *   - `scope: 'contact'` (default): authorizes Address Book admission & direct messaging.
   *   - `scope: 'thread'` (requires `threadId`, optional `notAfterEpoch`): authorizes ONLY covered
   *     exchanges inside `threadId` while leaving the helper absent from `recipientPrismId`'s
   *     Address Book with zero DM or second-thread permission.
   */
  async grantHelperContactToHuman(params: {
    readonly helperPrismId: string;
    readonly recipientPrismId: string;
    readonly scope?: HelperContactGrantScope;
    readonly threadId?: string;
    readonly notAfterEpoch?: number;
    readonly expiresAt?: string;
  }): Promise<{ readonly ok: boolean; readonly grant?: SignedHelperContactGrant; readonly error?: string }> {
    const cfg = this.snapshot.config;
    const ownerIdentity = await this.ensureIdentity(cfg?.handle || '');
    const myIds = this.getLocalHumanIds();
    myIds.add(ownerIdentity.prismId);
    const revokedIds = this.getRevokedPrismIds();
    if (revokedIds.has(params.helperPrismId)) {
      return { ok: false, error: `ERR_HELPER_REVOKED: ${params.helperPrismId} is revoked.` };
    }
    const ownerOfHelper =
      this.helperAuthorizationsMap.get(params.helperPrismId)?.ownerPrismId ??
      loadMintedAgentRecords().find((r) => r.prismId === params.helperPrismId && !r.revokedAt)?.delegatorPrismId;
    if (!ownerOfHelper || !myIds.has(ownerOfHelper)) {
      return {
        ok: false,
        error: `ERR_NOT_HELPER_OWNER: only the owner of ${params.helperPrismId} can authorize cross-human contact.`,
      };
    }
    const grant = await createSignedHelperContactGrant({
      ownerIdentity,
      helperPrismId: params.helperPrismId,
      recipientPrismId: params.recipientPrismId,
      scope: params.scope,
      threadId: params.threadId,
      notAfterEpoch: params.notAfterEpoch,
      expiresAt: params.expiresAt,
      revokedPrismIds: revokedIds,
    });
    const merged = selectLatestHelperContactGrants([
      ...Array.from(this.helperContactGrantsMap.values()),
      grant,
    ]);
    this.helperContactGrantsMap = new Map(merged.map((g) => [helperContactGrantKey(g), g]));
    saveHelperContactGrants(merged);
    this.emit();
    const pub = await this.publishToTransports(cfg, ownerIdentity, {
      type: HELPER_CONTACT_GRANT_SCHEMA,
      helperContactGrant: grant,
    });
    if (!pub.ok) {
      return { ok: true, grant, error: pub.error };
    }
    return { ok: true, grant };
  }

  /**
   * Owner action: signs & publishes a revoked `SignedHelperContactGrant` ending ONLY the targeted
   * grant (`grantId`/`targetGrantId`) or exact `(helperPrismId, recipientPrismId, scope, threadId)`
   * scope without removing rights held under any separate still-valid grant.
   */
  async revokeHelperContactGrant(params: {
    readonly helperPrismId: string;
    readonly recipientPrismId: string;
    readonly scope?: HelperContactGrantScope;
    readonly threadId?: string;
    readonly grantId?: string;
    readonly targetGrantId?: string;
  }): Promise<{ readonly ok: boolean; readonly grant?: SignedHelperContactGrant; readonly error?: string }> {
    const cfg = this.snapshot.config;
    const ownerIdentity = await this.ensureIdentity(cfg?.handle || '');
    const myIds = this.getLocalHumanIds();
    myIds.add(ownerIdentity.prismId);
    const ownerOfHelper =
      this.helperAuthorizationsMap.get(params.helperPrismId)?.ownerPrismId ??
      loadMintedAgentRecords().find((r) => r.prismId === params.helperPrismId)?.delegatorPrismId;
    if (!ownerOfHelper || !myIds.has(ownerOfHelper)) {
      return {
        ok: false,
        error: `ERR_NOT_HELPER_OWNER: only the owner of ${params.helperPrismId} can revoke cross-human contact.`,
      };
    }
    const grant = await createSignedHelperContactGrant({
      ownerIdentity,
      helperPrismId: params.helperPrismId,
      recipientPrismId: params.recipientPrismId,
      scope: params.scope,
      threadId: params.threadId,
      grantId: params.grantId,
      targetGrantId: params.targetGrantId,
      revokedAt: new Date().toISOString(),
    });
    const merged = selectLatestHelperContactGrants([
      ...Array.from(this.helperContactGrantsMap.values()),
      grant,
    ]);
    this.helperContactGrantsMap = new Map(merged.map((g) => [helperContactGrantKey(g), g]));
    saveHelperContactGrants(merged);
    this.syncAgentPeerVisibility(params.helperPrismId);
    this.emit();
    const pub = await this.publishToTransports(cfg, ownerIdentity, {
      type: HELPER_CONTACT_GRANT_SCHEMA,
      helperContactGrant: grant,
    });
    if (!pub.ok) {
      return { ok: true, grant, error: pub.error };
    }
    return { ok: true, grant };
  }

  private publishedHelperGrants(): Set<string> {
    if (typeof window === 'undefined' || !window.localStorage) return new Set();
    try {
      const raw = JSON.parse(window.localStorage.getItem('verdant-ui:published-helper-grants:v2') || '[]');
      return Array.isArray(raw) ? new Set(raw.filter((x): x is string => typeof x === 'string')) : new Set();
    } catch {
      return new Set();
    }
  }

  private markHelperGrantPublished(grantId: string): void {
    if (typeof window === 'undefined' || !window.localStorage) return;
    try {
      const s = this.publishedHelperGrants();
      s.add(grantId);
      window.localStorage.setItem('verdant-ui:published-helper-grants:v2', JSON.stringify([...s]));
    } catch {
      // Non-fatal
    }
  }

  private async flushUnpublishedHelperGrants(): Promise<void> {
    const cfg = this.snapshot.config;
    const ownerIdentity = await this.ensureIdentity(cfg?.handle || '');
    const published = this.publishedHelperGrants();
    const revoked = this.getRevokedPrismIds();
    for (const authz of this.helperAuthorizationsMap.values()) {
      if (revoked.has(authz.helperPrismId)) continue;
      if (published.has(authz.grantId)) continue;
      const pub = await this.publishToTransports(cfg, ownerIdentity, {
        type: HELPER_AUTHORIZATION_SCHEMA,
        helperAuthorization: authz,
      });
      if (pub.ok) {
        this.markHelperGrantPublished(authz.grantId);
      }
    }
  }

  private publishedHelperRevocations(): Set<string> {
    if (typeof window === 'undefined' || !window.localStorage) return new Set();
    try {
      const raw = JSON.parse(window.localStorage.getItem(PUBLISHED_HELPER_REVOCATIONS_KEY) || '[]');
      return Array.isArray(raw) ? new Set(raw.filter((x): x is string => typeof x === 'string')) : new Set();
    } catch {
      return new Set();
    }
  }

  private markHelperRevocationPublished(revocationId: string): void {
    if (typeof window === 'undefined' || !window.localStorage) return;
    try {
      const s = this.publishedHelperRevocations();
      s.add(revocationId);
      window.localStorage.setItem(PUBLISHED_HELPER_REVOCATIONS_KEY, JSON.stringify([...s]));
    } catch {
      // Non-fatal
    }
  }

  /**
   * Re-publish owner-signed revocations that never reached the owner's mailbox (e.g. signed while
   * v0.18.26 dropped `verdant/helper-revocation/1` from IPNS). Only revocations this owner signed
   * are re-published; ones merely received from another owner are never re-broadcast as ours.
   */
  private async flushUnpublishedHelperRevocations(): Promise<void> {
    const cfg = this.snapshot.config;
    const ownerIdentity = await this.ensureIdentity(cfg?.handle || '');
    const me = new Set([ownerIdentity.prismId, ...(this.bootedRoot?.linked ?? [])]);
    const published = this.publishedHelperRevocations();
    for (const rev of this.revokedHelpersMap.values()) {
      if (!me.has(rev.ownerPrismId)) continue;
      if (published.has(rev.revocationId)) continue;
      const pub = await this.publishToTransports(cfg, ownerIdentity, {
        type: HELPER_REVOCATION_SCHEMA,
        helperRevocation: rev,
      });
      if (pub.ok) this.markHelperRevocationPublished(rev.revocationId);
    }
  }

  /** Reject a pending helper join request and consume its invite so it cannot be replayed. */
  rejectHelperJoinRequest(requestId: string): void {
    const req = this.pendingJoinRequestsMap.get(requestId);
    if (!req) return;
    const now = new Date().toISOString();
    const invites = loadPendingHelperInvites();
    savePendingHelperInvites(
      invites.map((i) =>
        i.inviteId === req.inviteId ? { ...i, status: 'rejected', consumedAt: now } : i,
      ),
    );
    this.pendingJoinRequestsMap.delete(requestId);
    savePendingJoinRequests(Array.from(this.pendingJoinRequestsMap.values()));
    this.emit();
  }

  /**
   * Cryptographic helper revocation:
   *   1. Signs & publishes `verdant/helper-revocation/1` on the owner's IPNS mailbox.
   *   2. Persists revocation locally & marks any legacy minted record revoked.
   *   3. Purges profile, authorization, pending join requests, and mailbox follow.
   *   4. Evicts the revoked helper from every active thread (bumping `mlsEpoch`).
   */
  async revokeHelper(params: {
    readonly targetPrismId: string;
    readonly targetIpnsMailbox?: string;
    readonly reason?: string;
  }): Promise<{ readonly ok: boolean; readonly revocation?: SignedHelperRevocation; readonly evictedThreads: number; readonly error?: string }> {
    const cfg = this.snapshot.config;
    const ownerIdentity = await this.ensureIdentity(cfg?.handle || '');
    const resolvedMailbox =
      params.targetIpnsMailbox ??
      this.peerProfilesMap.get(params.targetPrismId)?.ipnsMailbox ??
      this.helperAuthorizationsMap.get(params.targetPrismId)?.helperIpnsMailbox ??
      rememberedMailboxes().get(params.targetPrismId);

    const revocation = await createSignedHelperRevocation({
      ownerIdentity,
      targetPrismId: params.targetPrismId,
      targetIpnsMailbox: resolvedMailbox,
      reason: params.reason ?? 'Revoked by owner',
    });

    this.revokedHelpersMap.set(revocation.targetPrismId, revocation);
    saveHelperRevocations(Array.from(this.revokedHelpersMap.values()));
    this.helperAuthorizationsMap.delete(revocation.targetPrismId);
    saveHelperAuthorizations(Array.from(this.helperAuthorizationsMap.values()));
    let contactGrantsPruned = false;
    for (const [k, g] of Array.from(this.helperContactGrantsMap.entries())) {
      if (g.helperPrismId === revocation.targetPrismId) {
        this.helperContactGrantsMap.delete(k);
        contactGrantsPruned = true;
      }
    }
    if (contactGrantsPruned) {
      saveHelperContactGrants(Array.from(this.helperContactGrantsMap.values()));
    }
    this.peerProfilesMap.delete(revocation.targetPrismId);
    this.peersMap.delete(revocation.targetPrismId);
    forgetMailbox(revocation.targetPrismId);

    // Sync legacy minted-agent records and pending invites
    const legacy = loadMintedAgentRecords();
    if (legacy.some((a) => a.prismId === revocation.targetPrismId && !a.revokedAt)) {
      saveMintedAgentRecords(
        legacy.map((a) =>
          a.prismId === revocation.targetPrismId ? { ...a, revokedAt: revocation.revokedAt } : a,
        ),
      );
    }
    const invites = loadPendingHelperInvites();
    if (invites.some((i) => i.helperPrismId === revocation.targetPrismId && i.status !== 'revoked')) {
      savePendingHelperInvites(
        invites.map((i) =>
          i.helperPrismId === revocation.targetPrismId ? { ...i, status: 'revoked' } : i,
        ),
      );
    }
    for (const [reqId, req] of this.pendingJoinRequestsMap.entries()) {
      if (req.helperPrismId === revocation.targetPrismId) this.pendingJoinRequestsMap.delete(reqId);
    }
    savePendingJoinRequests(Array.from(this.pendingJoinRequestsMap.values()));

    // Publish signed revocation to Owner's IPNS mailbox so every peer & MCP enforces it
    const revPub = await this.publishToTransports(cfg, ownerIdentity, {
      type: HELPER_REVOCATION_SCHEMA,
      helperRevocation: revocation,
    });
    if (revPub.ok) this.markHelperRevocationPublished(revocation.revocationId);

    // Evict revoked helper from every thread where owner is a participant (MLS epoch++ for forward secrecy)
    const me = new Set([ownerIdentity.prismId, ...(this.bootedRoot?.linked ?? [])]);
    let evictedThreads = 0;
    const now = new Date().toISOString();
    for (const thread of Array.from(this.threadsMap.values())) {
      if (!thread.participants.some((p) => me.has(p.prismId))) continue;
      if (!thread.participants.some((p) => p.prismId === revocation.targetPrismId)) continue;
      const remaining = thread.participants.filter((p) => p.prismId !== revocation.targetPrismId);
      const nextThread: StitchThread = {
        ...thread,
        cardinality: remaining.length <= 1 ? 'self' : remaining.length === 2 ? 'dyadic' : 'multi-party',
        mlsEpoch: thread.mlsEpoch + 1,
        participants: this.withMailboxHints(remaining),
        updatedAt: now,
      };
      const res = await this.updateThread(nextThread);
      if (res.ok) evictedThreads += 1;
    }

    this.emit();
    return { ok: true, revocation, evictedThreads };
  }
}

let stitchSingleton: VerdantStitchSyncClient | null = null;

export function getVerdantStitchSyncClient(): VerdantStitchSyncClient {
  if (typeof window !== 'undefined') {
    const win = window as unknown as { __VERDANT_STITCH_CLIENT__?: VerdantStitchSyncClient };
    if (win.__VERDANT_STITCH_CLIENT__) {
      stitchSingleton = win.__VERDANT_STITCH_CLIENT__;
      return stitchSingleton;
    }
    if (!stitchSingleton) {
      stitchSingleton = new VerdantStitchSyncClient();
    }
    win.__VERDANT_STITCH_CLIENT__ = stitchSingleton;
    return stitchSingleton;
  }
  if (!stitchSingleton) {
    stitchSingleton = new VerdantStitchSyncClient();
  }
  return stitchSingleton;
}

export function suspendVerdantStitchSyncForHotSwap(): void {
  // Keep the live Stitch SSE connection and in-memory event cache intact across zero-reload
  // UI hot-swaps so incoming messages are never dropped or stalled.
}
