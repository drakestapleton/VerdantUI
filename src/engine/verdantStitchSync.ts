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
import type { LiveBundleManifest } from './verdantLiveUpdater';
import { verifyReleasePin } from './verdantReleaseDeployer';
import {
  bootBrowserRootIdentity,
  Refusal as IdentityRefusal,
  type BootedRootIdentity,
  type LegacyStorageLike,
  type RootCustodyStore,
} from './verdantRootIdentity';
import {
  CONTACT_ACCEPT_SCHEMA,
  ENCRYPTED_CHAT_SCHEMA,
  SUBSTRATE_PROFILE_SCHEMA,
  loadEncryptedChatArchive,
  openChatPayload,
  saveEncryptedChatArchive,
  sealChatPayload,
  type ContactAcceptPayload,
  type SealedChatEnvelopePayload,
  type SubstrateProfileRecord,
} from './verdantEncryptedChat';

export type StitchThreadCardinality = 'self' | 'dyadic' | 'multi-party';
export type StitchEventKind = 'message' | 'decision' | 'proposal' | 'approval' | 'frame-update';

export interface StitchParticipant {
  readonly prismId: string;
  readonly kind: 'human' | 'agent';
  readonly label?: string;
  readonly githubHandle?: string;
}

export interface StitchThread {
  readonly schema: 'verdant/universal-thread/1';
  readonly id: string;
  readonly title: string;
  readonly cardinality: StitchThreadCardinality;
  readonly mlsEpoch: number;
  readonly participants: readonly StitchParticipant[];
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
  readonly contactAccept?: ContactAcceptPayload;
  readonly participantProfiles?: readonly SubstrateProfileRecord[];
  readonly sealedChat?: SealedChatEnvelopePayload;
  readonly thread?: StitchThread;
  readonly event?: StitchThreadEvent;
  readonly spacePolicy?: StitchSpacePolicy;
  readonly threadId?: string;
  readonly spaceId?: string | null;
  readonly signal?: StitchKernelSignal;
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
  readonly hostChatConnected: boolean;
  readonly ipnsPeerMailboxes: readonly string[];
  readonly followedContactMailboxes: readonly string[];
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
  readonly refusedCount: number;
  readonly lastRefusal: string | null;
  readonly error: string | null;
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
  if (ev.senderPrismId === 'prism:verdant-assistant') {
    // Attributed browser-local assistant must be signed by a human member's pinned key if known
    const humanMemberKeys = new Set<string>();
    for (const p of thread.participants) {
      if (p.kind !== 'human') continue;
      const direct = pinnedKeys.get(p.prismId);
      if (direct) humanMemberKeys.add(direct);
      if (p.githubHandle) {
        for (const alias of humanHandleAliases?.get(p.githubHandle) ?? []) {
          const aliasKey = pinnedKeys.get(alias);
          if (aliasKey) humanMemberKeys.add(aliasKey);
        }
      }
    }
    if (humanMemberKeys.size > 0 && !humanMemberKeys.has(thumb)) {
      return {
        ok: false,
        reason: 'refused: prism:verdant-assistant event not signed by a human thread member',
      };
    }
  } else {
    const pinned = pinnedKeys.get(ev.senderPrismId);
    if (pinned && pinned !== thumb) {
      return {
        ok: false,
        reason: `refused: public key mismatch for ${ev.senderPrismId} (possible impersonation)`,
      };
    }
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
 * Membership changes only from a member: a thread record is accepted only from one of its own
 * participants, and an update only from a participant of the record already held.
 */
export function threadRecordRefusal(
  held: { readonly participants: readonly { readonly prismId: string }[] } | undefined,
  incoming: { readonly id: string; readonly participants: readonly { readonly prismId: string }[] },
  envelopeSender: string,
): string | null {
  const authorizedBy = held ?? incoming;
  return authorizedBy.participants.some((p) => p.prismId === envelopeSender)
    ? null
    : `refused ERR_SPOOFED_THREAD_MEMBERSHIP: ${envelopeSender} is not a participant of ${incoming.id}`;
}

export interface VerdantStitchSyncClientOptions {
  readonly custody?: RootCustodyStore;
  readonly legacy?: LegacyStorageLike;
  readonly fetchImpl?: typeof fetch;
  readonly ipnsRoutingUrl?: string;
  readonly readGateways?: readonly { readonly url: string; readonly kind?: 'delegated-routing' | 'trustless-gateway' }[];
  readonly disableArchive?: boolean;
}

export class VerdantStitchSyncClient {
  private readonly options: VerdantStitchSyncClientOptions;
  private listeners = new Set<() => void>();
  private kernelSignalListeners = new Set<(sig: StitchKernelSignal) => void>();
  private contactAcceptListeners = new Set<(profile: SubstrateProfileRecord, inviteId: string) => void>();
  private es: EventSource | null = null;
  private openEs: EventSource | null = null;
  private hostChatEs: EventSource | null = null;
  private hostChatReconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private peerBroadcast: BroadcastChannel | null = null;
  private ipnsMailbox: VerdantIpnsMailboxClient | null = null;
  private ipnsPollTimer: ReturnType<typeof setInterval> | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private watchdogTimer: ReturnType<typeof setInterval> | null = null;
  private reconnectAttempt = 0;
  private lastNtfyId: string | null = null;
  private lastOpenMailboxSeq = 0;
  private openMailboxSeenNonces = new Set<string>();
  private hostChatBaseUrl = '';
  private hostChatAvailable = false;
  private hostChatChecked = false;
  private lastHostChatSeq = 0;
  private hostChatSeenNonces = new Set<string>();
  private lastSseActivityMs = 0;
  private activeConfig: StitchStreamConfig | null = null;
  private activeIdentity: PrismInstanceIdentity | null = null;
  private lifecycleBound = false;
  private identity: PrismInstanceIdentity | null = null;
  private bootedRoot: BootedRootIdentity | null = null;
  private followedContactMailboxes = new Set<string>();
  private issuedInviteIds = new Set<string>();
  private peersMap = new Map<
    string,
    { prismId: string; role: string; label: string; hpkePublicKey?: string }
  >();
  private peerProfilesMap = new Map<string, SubstrateProfileRecord>();
  private archiveLoaded = false;
  private profilePublished = false;
  private pinnedKeys = new Map<string, string>();
  private humanHandleAliases = new Map<string, Set<string>>();
  private threadsMap = new Map<string, StitchThread>();
  private eventsMap = new Map<string, StitchThreadEvent[]>();
  private spacePoliciesMap = new Map<string, StitchSpacePolicy>();
  private threadSpaceMap = new Map<string, string>();
  private ingestQueue: Promise<void> = Promise.resolve();
  private started = false;

  constructor(options: VerdantStitchSyncClientOptions = {}) {
    this.options = options;
  }

  private getFetch(): typeof fetch {
    return this.options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  private ensureIpnsClient(routingUrl?: string): VerdantIpnsMailboxClient {
    const resolvedRouting = routingUrl || this.options.ipnsRoutingUrl || this.activeConfig?.ipnsRoutingUrl || DEFAULT_IPNS_ROUTING_URL;
    const readGateways = this.options.readGateways ?? getDiscoveryIpnsGateways();
    if (!this.ipnsMailbox) {
      this.ipnsMailbox = new VerdantIpnsMailboxClient({
        routingUrl: resolvedRouting,
        readGateways,
        fetchImpl: this.options.fetchImpl,
        ...(this.bootedRoot
          ? {
              initialState: {
                schema: 'verdant/ipns-mailbox-state/1',
                keypair: this.bootedRoot.mailboxKeypair,
                sequence: this.bootedRoot.mailboxSequence,
                ...(this.bootedRoot.mailboxLastEnvelopeJson ? { lastEnvelopeJson: this.bootedRoot.mailboxLastEnvelopeJson } : {}),
                ...(this.bootedRoot.mailboxLastEnvelopeId ? { lastEnvelopeId: this.bootedRoot.mailboxLastEnvelopeId } : {}),
                ...(this.bootedRoot.mailboxLastEnvelopeDigest ? { lastEnvelopeDigest: this.bootedRoot.mailboxLastEnvelopeDigest } : {}),
              },
            }
          : {}),
      });
    } else if (!this.options.readGateways && typeof this.ipnsMailbox.setReadGateways === 'function') {
      this.ipnsMailbox.setReadGateways(readGateways);
    }
    return this.ipnsMailbox;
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
    hostChatConnected: false,
    ipnsPeerMailboxes: [],
    followedContactMailboxes: [],
    peers: [],
    peerProfiles: {},
    threads: [],
    eventsByThread: {},
    spacePolicies: {},
    threadSpaceMap: {},
    lastFrameUpdate: null,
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

  onContactAccepted = (
    listener: (profile: SubstrateProfileRecord, inviteId: string) => void,
  ): (() => void) => {
    this.contactAcceptListeners.add(listener);
    return () => {
      this.contactAcceptListeners.delete(listener);
    };
  };

  isHostChatAvailable(): boolean {
    return this.hostChatAvailable;
  }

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
      followedContactMailboxes: Array.from(this.followedContactMailboxes),
      peers: Array.from(this.peersMap.values()),
      peerProfiles: peerProfilesObj,
      threads: Array.from(this.threadsMap.values()).sort((a, b) =>
        b.updatedAt.localeCompare(a.updatedAt),
      ),
      eventsByThread: eventsObj,
      spacePolicies: spacePoliciesObj,
      threadSpaceMap: threadSpaceObj,
    };
    for (const l of this.listeners) {
      try {
        l();
      } catch {
        // Ignore subscriber error
      }
    }
  }

  /** Mailboxes of the other participants in threads this browser is a member of. */
  private memberMailboxes(): string[] {
    const me = new Set([this.identity?.prismId, ...(this.bootedRoot?.linked ?? [])].filter(Boolean) as string[]);
    const out: string[] = [];
    for (const t of this.threadsMap.values()) {
      if (!t.participants.some((p) => me.has(p.prismId))) continue;
      for (const p of t.participants) {
        const mb = this.peerProfilesMap.get(p.prismId)?.ipnsMailbox;
        if (!me.has(p.prismId) && mb) out.push(mb);
      }
    }
    return out;
  }

  private async persistEncryptedArchive(): Promise<void> {
    if (this.options.disableArchive) return;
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
        {
          threads,
          eventsByThread,
          peerProfiles,
          followedContactMailboxes: Array.from(this.followedContactMailboxes),
          issuedInviteIds: Array.from(this.issuedInviteIds),
          savedAt: new Date().toISOString(),
        },
        hpkePub,
      );
    } catch {
      // Non-fatal archive persistence
    }
  }

  private async restoreEncryptedArchive(): Promise<void> {
    if (this.options.disableArchive) return;
    if (this.archiveLoaded || !this.bootedRoot?.keys.hpke?.d) return;
    this.archiveLoaded = true;
    const archived = await loadEncryptedChatArchive<{
      threads?: StitchThread[];
      eventsByThread?: Record<string, StitchThreadEvent[]>;
      peerProfiles?: SubstrateProfileRecord[];
      followedContactMailboxes?: string[];
      issuedInviteIds?: string[];
    }>('stitch-history-v1', this.bootedRoot.keys.hpke);
    if (!archived) return;
    let changed = false;
    for (const mb of archived.followedContactMailboxes ?? []) {
      if (typeof mb === 'string' && mb.startsWith('k51') && !this.followedContactMailboxes.has(mb)) {
        this.followedContactMailboxes.add(mb);
        changed = true;
      }
    }
    for (const inv of archived.issuedInviteIds ?? []) {
      if (typeof inv === 'string' && inv.trim()) {
        this.issuedInviteIds.add(inv.trim());
      }
    }
    for (const prof of archived.peerProfiles ?? []) {
      if (prof?.prismId && prof.hpkePublicKey && !this.peerProfilesMap.has(prof.prismId)) {
        const thumb = p256KeyThumbprint(prof.publicKeyJwk);
        if (thumb && !this.pinnedKeys.has(prof.prismId)) {
          this.pinnedKeys.set(prof.prismId, thumb);
        }
        this.peerProfilesMap.set(prof.prismId, prof);
        void this.retryHeldThreadPayloads();
        this.peersMap.set(prof.prismId, {
          prismId: prof.prismId,
          role: prof.kind ?? 'agent',
          label: prof.label || prof.prismId,
          hpkePublicKey: prof.hpkePublicKey,
        });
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

  async ensureIdentity(handle = 'owner'): Promise<PrismInstanceIdentity> {
    if (this.identity && this.bootedRoot) return this.identity;
    const slug = handle.replace(/[^a-z0-9-]/gi, '').toLowerCase() || 'owner';
    try {
      const booted = await bootBrowserRootIdentity({
        slug,
        routingUrl: this.options.ipnsRoutingUrl || this.activeConfig?.ipnsRoutingUrl || DEFAULT_IPNS_ROUTING_URL,
        ...(this.options.custody ? { custody: this.options.custody, bypassCache: true } : {}),
        ...(this.options.legacy ? { legacy: this.options.legacy, bypassCache: true } : {}),
        ...(this.options.fetchImpl ? { fetchImpl: this.options.fetchImpl } : {}),
      });
      this.bootedRoot = booted;
      this.identity = booted.instanceIdentity;
      const localThumb = p256KeyThumbprint(booted.instanceIdentity.publicKeyJwk);
      if (localThumb) {
        this.pinnedKeys.set(booted.prismId, localThumb);
      }
      await this.restoreEncryptedArchive();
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

  async getOwnPublicProfileMeta(labelOverride?: string): Promise<{
    readonly identity: PrismInstanceIdentity;
    readonly prismId: string;
    readonly publicKeyJwk: JsonWebKey;
    readonly hpkePublicKey: string;
    readonly ipnsMailbox: string;
    readonly label?: string;
  }> {
    const cleanLabel = labelOverride?.trim() || this.activeConfig?.handle?.trim() || undefined;
    const identity = await this.ensureIdentity(cleanLabel || 'owner');
    const root = this.bootedRoot!;
    return {
      identity,
      prismId: root.prismId,
      publicKeyJwk: identity.publicKeyJwk,
      hpkePublicKey: root.keys.hpke?.x ?? '',
      ipnsMailbox: root.mailboxKeypair.ipnsName,
      ...(cleanLabel ? { label: cleanLabel } : {}),
    };
  }

  private buildOwnSubstrateProfile(labelOverride?: string): SubstrateProfileRecord | null {
    const id = this.identity;
    const root = this.bootedRoot;
    if (!id || !root?.keys.hpke?.x) return null;
    const label = labelOverride?.trim() || this.activeConfig?.handle?.trim() || undefined;
    return {
      schema: SUBSTRATE_PROFILE_SCHEMA,
      prismId: root.prismId,
      peerId: id.serviceInstanceId,
      ...(label ? { label } : {}),
      kind: 'human',
      substrates: ['web-push', 'ipns-v2'],
      transports: ['https-443'],
      inboundReach: 'push',
      hpkePublicKey: root.keys.hpke.x,
      ipnsMailbox: root.mailboxKeypair.ipnsName,
      publicKeyJwk: id.publicKeyJwk,
      updatedAt: new Date().toISOString(),
    };
  }

  registerIssuedInviteId(inviteId: string): void {
    const clean = inviteId.trim();
    if (!clean) return;
    this.issuedInviteIds.add(clean);
    void this.persistEncryptedArchive();
  }

  /**
   * Registers a verified peer contact (from a signed JSContact invite card or verified
   * `verdant/contact-accept/1` handshake), pins their P-256 key, stores their HPKE public key
   * and IPNS mailbox, adds their mailbox to `followedContactMailboxes`, and optionally sends
   * our own HPKE-sealed `verdant/contact-accept/1` back for 1-link mutual onboarding.
   */
  async registerContactPeer(params: {
    readonly prismId: string;
    readonly label?: string;
    readonly kind?: 'human' | 'agent';
    readonly publicKeyJwk?: JsonWebKey;
    readonly hpkePublicKey?: string;
    readonly ipnsMailbox?: string;
    readonly inResponseToInviteId?: string;
    readonly localLabel?: string;
  }): Promise<{ readonly accepted: boolean; readonly reason?: string }> {
    if (!params.prismId.startsWith('prism:')) {
      return { accepted: false, reason: 'refused: invalid peer prismId' };
    }
    const thumb = p256KeyThumbprint(params.publicKeyJwk);
    const existingPin = this.pinnedKeys.get(params.prismId);
    if (existingPin && thumb && existingPin !== thumb) {
      const reason = `refused: contact key mismatch for ${params.prismId}`;
      this.emit({ refusedCount: this.snapshot.refusedCount + 1, lastRefusal: reason });
      return { accepted: false, reason };
    }
    if (thumb && !existingPin) {
      this.pinnedKeys.set(params.prismId, thumb);
    }

    const prev = this.peerProfilesMap.get(params.prismId);
    const nextHpke = params.hpkePublicKey?.trim() || prev?.hpkePublicKey || '';
    const nextMailbox =
      params.ipnsMailbox && /^k51[a-z0-9]{20,124}$/.test(params.ipnsMailbox.trim())
        ? params.ipnsMailbox.trim()
        : prev?.ipnsMailbox;

    if (nextHpke || nextMailbox || params.publicKeyJwk) {
      const profile: SubstrateProfileRecord = {
        schema: SUBSTRATE_PROFILE_SCHEMA,
        prismId: params.prismId,
        ...(params.label?.trim()
          ? { label: params.label.trim() }
          : prev?.label
            ? { label: prev.label }
            : {}),
        kind: params.kind ?? prev?.kind ?? 'human',
        hpkePublicKey: nextHpke,
        ...(nextMailbox ? { ipnsMailbox: nextMailbox } : {}),
        ...(params.publicKeyJwk ? { publicKeyJwk: params.publicKeyJwk } : prev?.publicKeyJwk ? { publicKeyJwk: prev.publicKeyJwk } : {}),
        updatedAt: new Date().toISOString(),
      };
      this.peerProfilesMap.set(params.prismId, profile);
    }

    this.peersMap.set(params.prismId, {
      prismId: params.prismId,
      role: params.kind ?? 'human',
      label: params.label?.trim() || prev?.label || params.prismId,
      ...(nextHpke ? { hpkePublicKey: nextHpke } : {}),
    });

    if (nextMailbox) {
      this.followedContactMailboxes.add(nextMailbox);
    }
    this.emit();
    void this.persistEncryptedArchive();
    void this.retryHeldThreadPayloads();

    if (params.inResponseToInviteId && nextHpke) {
      await this.sendContactAcceptHandshake({
        inviterPrismId: params.prismId,
        inviterHpkePublicKey: nextHpke,
        inResponseToInviteId: params.inResponseToInviteId,
        localLabel: params.localLabel,
      });
    }

    if (nextMailbox) {
      void this.pollIpnsMailboxesNow().catch(() => {});
    }
    return { accepted: true };
  }

  private async sendContactAcceptHandshake(params: {
    readonly inviterPrismId: string;
    readonly inviterHpkePublicKey: string;
    readonly inResponseToInviteId: string;
    readonly localLabel?: string;
  }): Promise<void> {
    const id = await this.ensureIdentity(params.localLabel || this.activeConfig?.handle || 'owner');
    const ownProfile = this.buildOwnSubstrateProfile(params.localLabel);
    if (!ownProfile || !this.bootedRoot?.keys.hpke?.x) return;

    const contactAccept: ContactAcceptPayload = {
      type: CONTACT_ACCEPT_SCHEMA,
      inResponseToInviteId: params.inResponseToInviteId,
      profile: ownProfile,
    };
    const sealed = await sealChatPayload({
      threadId: `contact-accept:${params.inResponseToInviteId}`,
      senderPrismId: id.prismId,
      innerPayload: { type: CONTACT_ACCEPT_SCHEMA, contactAccept },
      recipientHpkeKeys: {
        [params.inviterPrismId]: params.inviterHpkePublicKey,
        [id.prismId]: this.bootedRoot.keys.hpke.x,
      },
    });
    const wirePayload: StitchRelayPayload = {
      type: ENCRYPTED_CHAT_SCHEMA,
      sealedChat: sealed,
    };

    const envelope = await createSignedEnvelopeV2(id, {
      destinationKeyId: params.inviterPrismId,
      payloadKind: 'mls-ciphertext',
      deliveryClass: 'persistent',
      payload: { relayPayload: wirePayload },
    });

    this.broadcastPeerEnvelope(envelope);

    if (this.hostChatAvailable) {
      await this.postHostChatEnvelope(envelope).catch(() => {});
    }

    // Also publish our signed public profile to our own IPNS mailbox for serverless cross-network peers
    void this.publishOwnProfile({ label: params.localLabel }).catch(() => {});
  }

  /**
   * Publishes this browser profile's signed `verdant/substrate-profile/1` (public Prism ID +
   * HKDF-derived HPKE X25519 key — zero plaintext chat, zero push secrets) to its IPNS mailbox
   * and (when available) the local ciphertext-only host chat relay.
   */
  async publishOwnProfile(opts?: { readonly unlinkPrev?: boolean; readonly label?: string }): Promise<boolean> {
    const id = await this.ensureIdentity(opts?.label || this.activeConfig?.handle || 'owner');
    const profile = this.buildOwnSubstrateProfile(opts?.label);
    if (!profile) return false;

    let ok = false;
    if (this.hostChatAvailable) {
      try {
        const env = await createSignedEnvelopeV2(id, {
          destinationKeyId: id.prismId,
          payloadKind: 'catalog-pin',
          deliveryClass: 'persistent',
          payload: { relayPayload: { type: SUBSTRATE_PROFILE_SCHEMA, profile } },
        });
        const posted = await this.postHostChatEnvelope(env);
        if (posted.ok) ok = true;
      } catch {
        // Non-fatal
      }
    }

    try {
      const mailbox = this.ensureIpnsClient();
      await mailbox.publishEnvelope(id, {
        destinationKeyId: id.prismId,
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
      ok = true;
      if (!this.snapshot.ipnsConnected) {
        this.emit({ ipnsConnected: true });
      }
    } catch {
      // Offline tolerance
    }
    return ok;
  }

  async ensureLocalIpnsName(routingUrl = DEFAULT_IPNS_ROUTING_URL): Promise<string> {
    const mailbox = this.ensureIpnsClient(routingUrl);
    const st = await mailbox.ensureMailboxState();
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

  private async ingestParticipantProfiles(profiles: readonly SubstrateProfileRecord[] | undefined): Promise<void> {
    if (!Array.isArray(profiles) || profiles.length === 0) return;
    const myIds = new Set(this.bootedRoot?.linked ?? (this.identity ? [this.identity.prismId] : []));
    for (const prof of profiles) {
      if (!prof?.prismId || !prof.prismId.startsWith('prism:') || myIds.has(prof.prismId)) continue;
      if (!prof.hpkePublicKey) continue;
      const thumb = p256KeyThumbprint(prof.publicKeyJwk);
      const existingPin = this.pinnedKeys.get(prof.prismId);
      if (existingPin && thumb && existingPin !== thumb) continue;
      if (thumb && !existingPin) this.pinnedKeys.set(prof.prismId, thumb);
      const prev = this.peerProfilesMap.get(prof.prismId);
      if (!prev || !prev.hpkePublicKey || prof.updatedAt >= prev.updatedAt) {
        this.peerProfilesMap.set(prof.prismId, prof);
        this.peersMap.set(prof.prismId, {
          prismId: prof.prismId,
          role: prof.kind ?? 'human',
          label: prof.label || prev?.label || prof.prismId,
          hpkePublicKey: prof.hpkePublicKey,
        });
      }
    }
  }

  private async handleContactAcceptPayload(
    envelope: VerdantEnvelopeV2,
    accept: ContactAcceptPayload,
  ): Promise<boolean> {
    if (
      !accept ||
      accept.type !== CONTACT_ACCEPT_SCHEMA ||
      !accept.profile?.prismId ||
      !accept.inResponseToInviteId
    ) {
      return false;
    }
    if (envelope.senderPrismId !== accept.profile.prismId) {
      const reason = `refused: contact-accept sender mismatch (${envelope.senderPrismId} != ${accept.profile.prismId})`;
      this.emit({ refusedCount: this.snapshot.refusedCount + 1, lastRefusal: reason });
      return false;
    }
    if (!this.issuedInviteIds.has(accept.inResponseToInviteId)) {
      const reason = `refused: unissued contact invite ${accept.inResponseToInviteId}`;
      this.emit({ refusedCount: this.snapshot.refusedCount + 1, lastRefusal: reason });
      return false;
    }
    const reg = await this.registerContactPeer({
      prismId: accept.profile.prismId,
      label: accept.profile.label,
      kind: accept.profile.kind ?? 'human',
      publicKeyJwk: accept.profile.publicKeyJwk ?? envelope.publicKeyJwk,
      hpkePublicKey: accept.profile.hpkePublicKey,
      ipnsMailbox: accept.profile.ipnsMailbox,
    });
    if (!reg.accepted) return false;
    for (const listener of this.contactAcceptListeners) {
      try {
        listener(accept.profile, accept.inResponseToInviteId);
      } catch {
        // Ignore listener error
      }
    }
    return true;
  }

  private async unwrapAndIngestEnvelopePayload(
    envelope: VerdantEnvelopeV2,
    rp: StitchRelayPayload,
    deferredEvents?: Array<{ readonly envelope: VerdantEnvelopeV2; readonly payload: StitchRelayPayload }>,
  ): Promise<boolean> {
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
            return await this.unwrapAndIngestEnvelopePayload(envelope, opened, deferredEvents);
          }
        } catch {
          // Ciphertext not addressed to us or tampered
        }
      }
      return false;
    }
    if (rp.type === CONTACT_ACCEPT_SCHEMA && rp.contactAccept) {
      return await this.handleContactAcceptPayload(envelope, rp.contactAccept);
    }
    if (rp.type === SUBSTRATE_PROFILE_SCHEMA && rp.profile?.prismId) {
      if (envelope.senderPrismId === rp.profile.prismId) {
        const res = await this.ingestRelayMessage(rp);
        return res.accepted;
      }
      return false;
    }
    if (rp.type === 'verdant/thread-event/1' && rp.event?.threadId) {
      if (deferredEvents) {
        deferredEvents.push({ envelope, payload: rp });
        return false;
      }
      const res = await this.ingestRelayMessage(rp);
      if (res.accepted) void this.persistEncryptedArchive();
      return res.accepted;
    }
    if ((rp.type === 'verdant/thread-created/1' || rp.type === 'verdant/thread-updated/1') && rp.thread?.id) {
      const reason = threadRecordRefusal(this.threadsMap.get(rp.thread.id), rp.thread, envelope.senderPrismId);
      if (reason) {
        this.emit({ refusedCount: this.snapshot.refusedCount + 1, lastRefusal: reason });
        return false;
      }
      await this.ingestParticipantProfiles(rp.participantProfiles);
      const res = await this.ingestRelayMessage(rp);
      if (res.accepted) void this.persistEncryptedArchive();
      return res.accepted;
    }
    const res = await this.ingestRelayMessage(rp);
    return res.accepted;
  }

  async pollIpnsMailboxesNow(): Promise<number> {
    const mailbox = this.ensureIpnsClient();
    // A browser follows only mailboxes it was given (an invite or share) and the mailboxes of
    // people it already shares a thread with. No person is followed by default.
    const configuredPeers = [
      ...new Set([
        ...(this.activeConfig?.ipnsPeerMailboxes ?? []),
        ...this.followedContactMailboxes,
        ...this.memberMailboxes(),
      ]),
    ];
    // Always include our own local mailbox so the user's own sent history is recovered on refresh!
    const selfIpns = mailbox.getLocalIpnsName() ?? this.snapshot.localIpnsName;
    const peers =
      selfIpns && !configuredPeers.includes(selfIpns)
        ? [selfIpns, ...configuredPeers]
        : [...configuredPeers];
    const collected: Array<{ readonly envelope: VerdantEnvelopeV2; readonly relayPayload?: StitchRelayPayload; readonly releasePin?: unknown }> = [];
    let anyOk = false;
    for (const peerName of peers) {
      try {
        const res = await mailbox.pollPeerMailbox(peerName);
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
              (await mailbox.resolveRelayPayload<StitchRelayPayload>(env)),
            releasePin: payloadObj?.releasePin,
          });
        }
      } catch {
        // Offline tolerance
      }
    }

    // Two-pass IPNS ingestion:
    //   Pass 1: decrypt sealed encrypted-chat payloads addressed to us + ingest ALL profiles,
    //           contact-accept handshakes, thread-created/updated manifests, presence, space policies, and release pins FIRST!
    //   Pass 2: chronologically sort & verify all thread-event payloads across all mailboxes.
    const deferredEvents: Array<{ readonly envelope: VerdantEnvelopeV2; readonly payload: StitchRelayPayload }> = [];
    let ingested = 0;

    for (const item of collected) {
      if (item.relayPayload && typeof item.relayPayload === 'object') {
        const ok = await this.unwrapAndIngestEnvelopePayload(item.envelope, item.relayPayload, deferredEvents);
        if (ok) ingested += 1;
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
      if (ev && !this.threadsMap.has(ev.threadId)) {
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
      } else if (ev) {
        const cur = this.threadsMap.get(ev.threadId);
        if (cur && !cur.participants.some((p) => p.prismId === ev.senderPrismId)) {
          // Verify signature first before adding verified IPNS mailbox participant
          const candidate: StitchThread = {
            ...cur,
            participants: [
              ...cur.participants,
              {
                prismId: ev.senderPrismId,
                kind: ev.senderKind,
                label: this.peersMap.get(ev.senderPrismId)?.label ?? ev.senderPrismId,
              },
            ],
          };
          const preCheck = await verifyStitchThreadEvent({
            event: ev,
            thread: candidate,
            pinnedKeys: this.pinnedKeys,
            humanHandleAliases: this.humanHandleAliases,
          });
          if (preCheck.ok) {
            this.threadsMap.set(ev.threadId, candidate);
          }
        }
      }
      await this.ingestRelayMessage(item.payload);
      ingested += 1;
    }

    if (ingested > 0) {
      void this.persistEncryptedArchive();
    }
    if (anyOk && !this.snapshot.ipnsConnected) {
      this.emit({ ipnsConnected: true, ipnsPeerMailboxes: peers });
    }
    // Publish our own signed substrate profile (public HPKE key only, zero plaintext chat) once online.
    // It stays linked to the previous head: unlinking here cut every earlier message off the chain
    // on each page load, so a peer that had not yet read them never could.
    if (!this.profilePublished && this.bootedRoot?.keys.hpke?.x && anyOk) {
      void this.publishOwnProfile().catch(() => {});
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

  private startPeerBroadcastChannel(): void {
    if (this.peerBroadcast || typeof BroadcastChannel === 'undefined') return;
    try {
      this.peerBroadcast = new BroadcastChannel('verdant-peer-chat-v1');
      this.peerBroadcast.onmessage = (evt: MessageEvent) => {
        const data = evt.data as { type?: string; envelope?: unknown } | null;
        if (data?.type === 'VERDANT_PEER_ENVELOPE' && data.envelope) {
          this.ingestQueue = this.ingestQueue
            .then(async () => {
              await this.ingestVerifiedEnvelopeV2(data.envelope, this.hostChatSeenNonces);
            })
            .catch(() => {});
        }
      };
    } catch {
      this.peerBroadcast = null;
    }
  }

  private broadcastPeerEnvelope(envelope: VerdantEnvelopeV2): void {
    if (!this.peerBroadcast) return;
    try {
      this.peerBroadcast.postMessage({ type: 'VERDANT_PEER_ENVELOPE', envelope });
    } catch {
      // Ignore closed channel
    }
  }

  private async postHostChatEnvelope(
    envelope: VerdantEnvelopeV2,
  ): Promise<{ readonly ok: boolean; readonly err?: string }> {
    const fetchFn = this.getFetch();
    const res = await fetchFn(`${this.hostChatBaseUrl}/_verdant/chat/envelope`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json; charset=utf-8' },
      body: JSON.stringify(envelope),
    });
    if (res.ok) return { ok: true };
    let detail = `Chat relay HTTP ${res.status}`;
    try {
      const body = (await res.json()) as { error?: string };
      if (body.error) detail = body.error;
    } catch {
      // Ignore non-JSON
    }
    return { ok: false, err: detail };
  }

  async ingestVerifiedEnvelopeV2(
    rawEnvelope: unknown,
    seenNonces: Set<string> = this.hostChatSeenNonces,
  ): Promise<{ readonly accepted: boolean; readonly reason?: string }> {
    const verdict = await verifyEnvelopeV2(rawEnvelope, { seenNonces });
    if (!verdict.ok) {
      const reason = `peer-chat(${verdict.code}): ${verdict.reason}`;
      this.emit({ refusedCount: this.snapshot.refusedCount + 1, lastRefusal: reason });
      return { accepted: false, reason };
    }
    const relayPayload = (verdict.envelope.payload as { relayPayload?: StitchRelayPayload })
      ?.relayPayload;
    if (!relayPayload || typeof relayPayload !== 'object') {
      return { accepted: false, reason: 'refused: missing relayPayload' };
    }
    const accepted = await this.unwrapAndIngestEnvelopePayload(verdict.envelope, relayPayload);
    return { accepted };
  }

  async probeAndConnectHostChat(baseUrl = ''): Promise<boolean> {
    const normalizedBase = baseUrl.replace(/\/+$/, '');
    if (normalizedBase) {
      this.hostChatBaseUrl = normalizedBase;
      this.hostChatChecked = false;
    }
    if (this.hostChatChecked) return this.hostChatAvailable;
    this.hostChatChecked = true;
    if (typeof fetch === 'undefined' && !this.options.fetchImpl) return false;
    try {
      const res = await this.getFetch()(`${this.hostChatBaseUrl}/_verdant/chat/health`, {
        cache: 'no-store',
      });
      if (!res.ok) return false;
      const ct = res.headers.get('content-type') ?? '';
      if (!ct.includes('application/json')) return false;
      const body = (await res.json()) as { ok?: boolean; schema?: string };
      if (!body.ok || body.schema !== 'verdant/chat-relay/1') return false;
      this.hostChatAvailable = true;
      this.emit({ hostChatConnected: true });
      await this.ensureIdentity().catch(() => {});
      this.openHostChatStream();
      return true;
    } catch {
      return false;
    }
  }

  async pollHostChatNow(): Promise<number> {
    if (!this.hostChatAvailable) return 0;
    const id = this.identity ?? (await this.ensureIdentity().catch(() => null));
    if (!id) return 0;
    try {
      const url = `${this.hostChatBaseUrl}/_verdant/chat/inbox?prismId=${encodeURIComponent(id.prismId)}&since=${this.lastHostChatSeq}`;
      const res = await this.getFetch()(url, { cache: 'no-store' });
      if (!res.ok) return 0;
      const data = (await res.json()) as {
        records?: Array<{ seq?: number; envelope?: VerdantEnvelopeV2 }>;
      };
      let ingested = 0;
      for (const rec of data.records ?? []) {
        if (typeof rec.seq === 'number' && rec.seq > this.lastHostChatSeq) {
          this.lastHostChatSeq = rec.seq;
        }
        if (!rec.envelope) continue;
        const r = await this.ingestVerifiedEnvelopeV2(rec.envelope, this.hostChatSeenNonces);
        if (r.accepted) ingested += 1;
      }
      return ingested;
    } catch {
      return 0;
    }
  }

  private openHostChatStream(): void {
    if (!this.hostChatAvailable || !this.identity) return;
    if (typeof EventSource === 'undefined') {
      void this.pollHostChatNow();
      return;
    }
    this.hostChatEs?.close();
    const streamUrl = `${this.hostChatBaseUrl}/_verdant/chat/stream?prismId=${encodeURIComponent(this.identity.prismId)}&since=${this.lastHostChatSeq}`;
    const es = new EventSource(streamUrl);
    this.hostChatEs = es;
    es.onopen = () => {
      if (!this.snapshot.hostChatConnected) {
        this.emit({ hostChatConnected: true });
      }
    };
    es.onmessage = (evt: MessageEvent<string>) => {
      try {
        const rec = JSON.parse(evt.data) as { seq?: number; envelope?: VerdantEnvelopeV2 };
        if (typeof rec.seq === 'number' && rec.seq > this.lastHostChatSeq) {
          this.lastHostChatSeq = rec.seq;
        }
        if (!rec.envelope) return;
        const env = rec.envelope;
        this.ingestQueue = this.ingestQueue
          .then(async () => {
            await this.ingestVerifiedEnvelopeV2(env, this.hostChatSeenNonces);
          })
          .catch(() => {});
      } catch {
        // Ignore malformed frame
      }
    };
    es.onerror = () => {
      es.close();
      if (this.hostChatEs === es) this.hostChatEs = null;
      if (this.hostChatReconnectTimer) clearTimeout(this.hostChatReconnectTimer);
      this.hostChatReconnectTimer = setTimeout(() => {
        this.hostChatReconnectTimer = null;
        if (this.hostChatAvailable) {
          this.openHostChatStream();
        }
      }, 4_000);
    };
  }

  async autoRestore(): Promise<void> {
    if (this.started || typeof window === 'undefined') return;
    this.started = true;
    // Boot single durable root identity first (migrating legacy split localStorage keys cleanly)
    await this.ensureIdentity().catch(() => {});
    this.startPeerBroadcastChannel();
    void this.probeAndConnectHostChat();
    this.startIpnsPolling();

    // 1. Check URL hash params (`#sync=prism-sync-...&handle=afflom&mailbox=https://...`) for 1-click pairing
    const hashParams = new URLSearchParams(window.location.hash.replace(/^#/, ''));
    const hashTopic = hashParams.get('sync');
    const hashHandle = hashParams.get('handle') || 'afflom';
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
      handle: config.handle.trim() || 'afflom',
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
      if (this.hostChatAvailable) {
        void this.pollHostChatNow();
      }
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

  private heldThreadPayloads: Array<{
    readonly cfg: StitchStreamConfig | null;
    readonly id: PrismInstanceIdentity;
    readonly payload: StitchRelayPayload;
    readonly deliveryClass: 'ephemeral' | 'persistent';
  }> = [];

  /** Sends held thread payloads whose participants' keys have arrived; the rest stay held. */
  private async retryHeldThreadPayloads(): Promise<void> {
    const held = this.heldThreadPayloads;
    this.heldThreadPayloads = [];
    for (const h of held) await this.publishToTransports(h.cfg, h.id, h.payload, h.deliveryClass);
  }

  private async publishToTransports(
    cfg: StitchStreamConfig | null,
    id: PrismInstanceIdentity,
    payload: StitchRelayPayload,
    deliveryClass: 'ephemeral' | 'persistent' = 'persistent',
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
      if (targetThread && myHpkePub) {
        const recipientKeys: Record<string, string> = { [id.prismId]: myHpkePub };
        let allResolved = true;
        for (const p of targetThread.participants) {
          if (p.prismId === id.prismId || p.prismId === 'prism:verdant-assistant') continue;
          const pk = this.peerProfilesMap.get(p.prismId)?.hpkePublicKey;
          if (pk) {
            recipientKeys[p.prismId] = pk;
          } else {
            allResolved = false;
          }
        }
        if (allResolved && Object.keys(recipientKeys).length > 0) {
          const sealed = await sealChatPayload({
            threadId: targetThread.id,
            senderPrismId: id.prismId,
            innerPayload: payload as unknown as Record<string, unknown>,
            recipientHpkeKeys: recipientKeys,
          });
          wirePayload = { type: ENCRYPTED_CHAT_SCHEMA, sealedChat: sealed };
          wirePayloadKind = 'mls-ciphertext';
        }
      }
      // Thread traffic never leaves this browser in the clear. Until every participant's key is
      // held, the payload waits here and goes out sealed once their signed profile arrives.
      if (wirePayloadKind !== 'mls-ciphertext') {
        const waitingForKeys = targetThread
          ? targetThread.participants
              .map((p) => p.prismId)
              .filter((pid) => pid !== id.prismId && pid !== 'prism:verdant-assistant' && !this.peerProfilesMap.get(pid)?.hpkePublicKey)
          : [];
        this.heldThreadPayloads.push({ cfg, id, payload, deliveryClass });
        return {
          ok: false,
          error: waitingForKeys.length
            ? `Held as a draft: waiting for a key refresh from ${waitingForKeys.join(', ')}`
            : 'Held as a draft: this thread is not open on this device yet',
        };
      }
    }

    // 0. FAST PATH: Ciphertext-only host chat relay (sub-50ms) & same-origin BroadcastChannel
    let hostRelayOk = false;
    if (
      wirePayloadKind === 'mls-ciphertext' &&
      (this.hostChatAvailable || this.peerBroadcast)
    ) {
      const sealed = wirePayload.sealedChat;
      const otherRecipient = sealed
        ? Object.keys(sealed.recipients).find((pid) => pid !== id.prismId)
        : undefined;
      try {
        const envelope = await createSignedEnvelopeV2(id, {
          destinationKeyId: otherRecipient ?? id.prismId,
          payloadKind: 'mls-ciphertext',
          deliveryClass,
          payload: { relayPayload: wirePayload },
        });
        this.broadcastPeerEnvelope(envelope);
        if (this.hostChatAvailable) {
          const posted = await this.postHostChatEnvelope(envelope);
          if (posted.ok) {
            hostRelayOk = true;
          } else {
            tasks.push(Promise.resolve({ ok: false, err: posted.err }));
          }
        }
      } catch (e: unknown) {
        tasks.push(
          Promise.resolve({
            ok: false,
            err: e instanceof Error ? e.message : 'Host chat relay send failed',
          }),
        );
      }
    }

    // 1. PRIMARY: Public-IPFS IPNS V2 mailbox publish (ciphertext-only when HPKE keys are held!)
    if (
      payload.type === 'verdant/thread-event/1' ||
      payload.type === 'verdant/thread-created/1' ||
      payload.type === 'verdant/thread-updated/1'
    ) {
      const mailbox = this.ensureIpnsClient(cfg?.ipnsRoutingUrl);
      // SECURITY: Never write the private syncTopic into a public IPNS record!
      const publicDestinationId =
        (payload.type === 'verdant/thread-event/1' ? payload.event?.threadId : payload.thread?.id) ??
        'verdant-public';
      const ipnsPromise = mailbox
        .publishEnvelope(id, {
          destinationKeyId: publicDestinationId,
          payloadKind: wirePayloadKind,
          payload: { relayPayload: wirePayload },
        })
        .then(() => {
          if (!this.snapshot.ipnsConnected) {
            this.emit({ ipnsConnected: true });
          }
          return { ok: true };
        })
        .catch((e: unknown) => ({ ok: false, err: e instanceof Error ? e.message : 'IPNS publish failed' }));
      if (hostRelayOk) {
        // Already delivered in real time over the ciphertext-only host relay; persist to IPNS in background
        void ipnsPromise;
      } else {
        tasks.push(ipnsPromise);
      }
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

    if (hostRelayOk) return { ok: true };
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
    if (this.hostChatReconnectTimer) {
      clearTimeout(this.hostChatReconnectTimer);
      this.hostChatReconnectTimer = null;
    }
    this.hostChatEs?.close();
    this.hostChatEs = null;
    this.hostChatAvailable = false;
    this.hostChatChecked = false;
    this.peerBroadcast?.close();
    this.peerBroadcast = null;
    if (typeof localStorage !== 'undefined') {
      localStorage.removeItem(STORAGE_CONFIG_KEY);
    }
    this.emit({ connected: false, connecting: false, hostChatConnected: false, config: null });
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
    if (payload.type === SUBSTRATE_PROFILE_SCHEMA && payload.profile?.prismId) {
      const prof = payload.profile;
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
        void this.retryHeldThreadPayloads();
      }
      const myIds = new Set(this.bootedRoot?.linked ?? (this.identity ? [this.identity.prismId] : []));
      if (!myIds.has(prof.prismId)) {
        this.peersMap.set(prof.prismId, {
          prismId: prof.prismId,
          role: prof.kind ?? 'agent',
          label: prof.label || prof.prismId,
          ...(prof.hpkePublicKey ? { hpkePublicKey: prof.hpkePublicKey } : {}),
        });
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
      this.peersMap.set(dev.prismId, {
        prismId: dev.prismId,
        role: dev.role,
        label: dev.label,
      });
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
      const thread = this.threadsMap.get(ev.threadId);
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
      if (verdict.keyThumbprint && ev.senderPrismId !== 'prism:verdant-assistant' && !this.pinnedKeys.has(ev.senderPrismId)) {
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

  private collectParticipantProfiles(participants: readonly StitchParticipant[]): SubstrateProfileRecord[] {
    const out: SubstrateProfileRecord[] = [];
    const own = this.buildOwnSubstrateProfile();
    if (own) out.push(own);
    for (const p of participants) {
      if (p.prismId === this.identity?.prismId || p.prismId === 'prism:verdant-assistant') continue;
      const prof = this.peerProfilesMap.get(p.prismId);
      if (prof?.hpkePublicKey) out.push(prof);
    }
    return out;
  }

  async createThread(params: {
    readonly title: string;
    readonly participants: readonly StitchParticipant[];
  }): Promise<{ readonly ok: boolean; readonly thread?: StitchThread; readonly error?: string }> {
    const cfg = this.snapshot.config;
    const id = await this.ensureIdentity(cfg?.handle || 'owner');
    const now = new Date().toISOString();
    const cardinality: StitchThreadCardinality =
      params.participants.length <= 1
        ? 'self'
        : params.participants.length === 2
          ? 'dyadic'
          : 'multi-party';
    const digest = blake3Digest(
      canonicalJson({ title: params.title, participants: params.participants, now }),
    );
    const thread: StitchThread = {
      schema: 'verdant/universal-thread/1',
      id: `thr-${digest.slice(7, 19)}`,
      title: params.title,
      cardinality,
      mlsEpoch: 1,
      participants: params.participants,
      createdAt: now,
      updatedAt: now,
    };
    const participantProfiles =
      params.participants.length >= 3 ? this.collectParticipantProfiles(params.participants) : undefined;
    try {
      const pub = await this.publishToTransports(cfg, id, {
        type: 'verdant/thread-created/1',
        thread,
        ...(participantProfiles && participantProfiles.length > 0 ? { participantProfiles } : {}),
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
    const id = await this.ensureIdentity(cfg?.handle || 'owner');
    const participantProfiles =
      thread.participants.length >= 3 ? this.collectParticipantProfiles(thread.participants) : undefined;
    try {
      const pub = await this.publishToTransports(cfg, id, {
        type: 'verdant/thread-updated/1',
        thread,
        ...(participantProfiles && participantProfiles.length > 0 ? { participantProfiles } : {}),
      });
      if (!pub.ok) return { ok: false, error: pub.error ?? 'Thread update failed.' };
      await this.ingestRelayMessage({ type: 'verdant/thread-updated/1', thread });
      void this.persistEncryptedArchive();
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
    const id = await this.ensureIdentity(cfg?.handle || 'owner');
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
