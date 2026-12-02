/**
 * Unified Verdant Messaging Store (`src/engine/verdantMessagingStore.ts`)
 *
 * Implements VerdantUI's complete modern messaging platform (`DEC-025`):
 *   - Every party topology:
 *       * `1-way` (single participant — private notes to self)
 *       * `2-way` (dyadic 1:1 — human-to-human, human-to-machine, machine-to-machine)
 *       * `n-way` (multi-party 3+ — RFC 9420 MLS epoch group threads)
 *   - Every actor matrix: `Self`, `H2H`, `H2M`, `M2M`.
 *   - First-class Contacts: VerdantUI Assistant (on-device AI) and synced Stitch/MCP
 *     agents can be added to or removed from ANY thread (local or synced) at any time.
 *   - Full messaging capabilities: live Stitch sync for thread creation & membership
 *     changes, inline thread renaming, unread counters, reply-to quoting, emoji
 *     reactions, file/text attachments, and 1-click invite links.
 */

import { archivedEventIds, isThreadArchiveEvent } from './verdantThreadArchive';
import { spaceOfThreadEvents } from './verdantSpaceProposals';
import {
  createContactInviteCard,
  createSignedPermissionGrant,
  encodeContactInviteUrl,
  evaluateHelperAccess,
  generateFreshDeviceSyncTopic,
  parseContactInviteFromHash,
  parseContactInviteInput,
  type HelperAccessDecision,
  type HelperCapability,
  type ProtectedResourceKind,
  type SignedContactInviteCard,
  type SignedPermissionGrant,
} from './verdantAccessControl';
import {
  getVerdantStitchSyncClient,
  type StitchEventKind,
  type StitchParticipant,
  type StitchSyncSnapshot,
  type StitchThread,
  type StitchThreadCardinality,
  type StitchThreadEvent,
  type VerdantStitchSyncClient,
} from './verdantStitchSync';
import { isThreadVisibleForLinkedIds } from './verdantRootIdentity';

const GENERIC_AGENT_LABEL = 'Verdant Agent';

export type MessagingTopology = '1-way' | '2-way' | 'n-way';
export type ActorMatrix = 'Self' | 'H2H' | 'H2M' | 'M2M';
export type ContactKind = 'human' | 'agent';
export type ContactDegree = 1 | 2;
export type SpaceSharingScope = 'private' | 'first-degree' | 'second-degree';

export interface SpaceContextPolicy {
  readonly spaceId: string;
  readonly scope: SpaceSharingScope;
  readonly memberPrismIds: readonly string[];
  /** W3C ActivityStreams 2.0 audience targeting (`to` = direct 1° members, `cc` = 2° members, `audience` = scope collection). */
  readonly to?: readonly string[];
  readonly cc?: readonly string[];
  readonly audience?: string;
  readonly updatedAt: string;
}

export interface MessagingContact {
  readonly id: string;
  readonly prismId: string;
  readonly name: string;
  readonly kind: ContactKind;
  readonly degree?: ContactDegree;
  readonly introducedBy?: string;
  readonly handle?: string;
  readonly tagline: string;
  readonly builtIn?: boolean;
  readonly online?: boolean;
  readonly hasEncryptionKey?: boolean;
  readonly ipnsMailbox?: string;
  readonly verified?: boolean;
}

export interface MessagingParticipant {
  readonly prismId: string;
  readonly name: string;
  readonly kind: ContactKind;
  readonly handle?: string;
}

export interface MessagingReplyReference {
  readonly id: string;
  readonly senderName: string;
  readonly excerpt: string;
}

export interface MessagingAttachment {
  readonly name: string;
  readonly mimeType: string;
  readonly size: number;
  readonly textPreview?: string;
  readonly dataUrl?: string;
}

export interface ReactionSummary {
  readonly emoji: string;
  readonly count: number;
  readonly reactedByMe: boolean;
}

export interface MessagingEvent {
  readonly id: string;
  readonly threadId: string;
  readonly kind: StitchEventKind;
  readonly at: string;
  readonly senderPrismId: string;
  readonly senderName: string;
  readonly senderKind: ContactKind;
  readonly body: string;
  readonly data?: Readonly<Record<string, unknown>>;
  readonly pending?: boolean;
}

export interface MessagingThread {
  readonly id: string;
  readonly title: string;
  readonly source: 'local' | 'stitch';
  readonly spaceId?: string;
  readonly topology: MessagingTopology;
  readonly actorMatrix: ActorMatrix;
  readonly mlsEpoch: number;
  readonly participants: readonly MessagingParticipant[];
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly unreadCount: number;
  readonly unreadPendingApprovals: number;
  readonly lastPreview: string;
  /** Bootstrap events a member archived; left out of the timeline by default. */
  readonly archivedCount?: number;
}

export interface MessagingSnapshot {
  readonly localUser: MessagingParticipant;
  readonly localDisplayName: string;
  readonly contacts: readonly MessagingContact[];
  readonly threads: readonly MessagingThread[];
  readonly activeThreadId: string;
  readonly activeThread: MessagingThread | null;
  readonly activeEvents: readonly MessagingEvent[];
  readonly reactionsByEventId: Readonly<Record<string, readonly ReactionSummary[]>>;
  readonly spacePolicies: Readonly<Record<string, SpaceContextPolicy>>;
  readonly stitchConnected: boolean;
  readonly hostChatConnected: boolean;
  readonly stitchHandle: string | null;
  readonly inviteUrl: string | null;
  readonly pendingContactInvite: SignedContactInviteCard | null;
  readonly lastAcceptedContact: {
    readonly prismId: string;
    readonly name: string;
    readonly mutualAutoSent: boolean;
  } | null;
  readonly lastSyncError: string | null;
  readonly helperGrants: readonly SignedPermissionGrant[];
  readonly totalUnread: number;
  readonly totalPendingApprovals: number;
}

export const VERDANT_LOCAL_ASSISTANT_PRISM_ID = 'prism:verdant-assistant';

export interface ParticipantInboxThreadInput {
  readonly id: string;
  readonly title: string;
  readonly participants: readonly { readonly prismId: string }[];
}

export interface ParticipantInboxMessageInput {
  readonly id: string;
  readonly threadId: string;
  readonly sender: string;
  readonly [key: string]: unknown;
}

/**
 * Participant-scoped inbox projection (matching Codex `evt-03be16e41af7` `joinedInbox`):
 * projects already-verified inbound messages strictly onto the participant's current
 * thread membership by stable `thread.id`, preventing departed threads or identical
 * display titles from leaking across scopes.
 */
export function projectParticipantInbox<M extends ParticipantInboxMessageInput>(
  participantId: string,
  threads: readonly ParticipantInboxThreadInput[],
  messages: readonly M[],
  threadId?: string,
): {
  readonly threads: readonly { readonly id: string; readonly title: string }[];
  readonly messages: readonly (M & { readonly thread: string })[];
} {
  if (threadId !== undefined && (typeof threadId !== 'string' || !threadId.length)) {
    throw new TypeError('threadId must be a nonempty string');
  }
  const joined = new Map<string, { readonly id: string; readonly title: string }>();
  for (const thread of threads) {
    if (threadId !== undefined && threadId !== thread.id) continue;
    if (thread.participants.some((member) => member.prismId === participantId)) {
      joined.set(thread.id, { id: thread.id, title: thread.title });
    }
  }
  const result: Array<M & { readonly thread: string }> = [];
  for (const message of messages) {
    const thread = joined.get(message.threadId);
    if (thread && message.sender !== participantId) {
      result.push({ ...message, thread: thread.title });
    }
  }
  return { threads: [...joined.values()], messages: result };
}

function isLocalUserCurrentMember(
  threadId: string,
  participants: readonly StitchParticipant[],
  localUser: MessagingParticipant,
  linkedPrismIds: readonly string[] = [],
): boolean {
  const allIds = Array.from(new Set([localUser.prismId, ...linkedPrismIds].filter(Boolean)));
  if (isThreadVisibleForLinkedIds({ id: threadId, participants }, allIds)) {
    return true;
  }
  return participants.some(
    (p) =>
      Boolean(localUser.handle) &&
      p.kind === 'human' &&
      (p.githubHandle === localUser.handle || p.prismId === `prism:${localUser.handle}`),
  );
}

export const BUILTIN_CONTACTS: readonly MessagingContact[] = [
  {
    id: 'contact-verdant-assistant',
    prismId: VERDANT_LOCAL_ASSISTANT_PRISM_ID,
    name: 'VerdantUI Assistant',
    kind: 'agent',
    tagline: 'Private on-device helper — add to any thread for replies and creation.',
    builtIn: true,
    online: true,
  },
];

const STORAGE_KEY = 'verdant_messaging_platform_v1';

interface PersistedState {
  readonly localDisplayName?: string;
  readonly customContacts: readonly MessagingContact[];
  readonly localThreads: readonly {
    readonly id: string;
    readonly title: string;
    readonly spaceId?: string;
    readonly mlsEpoch: number;
    readonly participants: readonly MessagingParticipant[];
    readonly createdAt: string;
    readonly updatedAt: string;
  }[];
  readonly localEvents: Readonly<Record<string, readonly MessagingEvent[]>>;
  readonly activeThreadId: string | null;
  readonly lastReadAtByThread?: Readonly<Record<string, string>>;
  readonly threadSpaceMap?: Readonly<Record<string, string>>;
  readonly spacePolicies?: Readonly<Record<string, SpaceContextPolicy>>;
  readonly helperGrants?: readonly SignedPermissionGrant[];
}

export function isContactEligibleForScope(
  contact: Pick<MessagingContact, 'degree'>,
  scope: SpaceSharingScope,
): boolean {
  if (scope === 'private') return false;
  const deg = contact.degree ?? 1;
  if (scope === 'first-degree') return deg === 1;
  return deg === 1 || deg === 2;
}

export function deriveTopology(participantCount: number): MessagingTopology {
  if (participantCount <= 1) return '1-way';
  if (participantCount === 2) return '2-way';
  return 'n-way';
}

export function deriveActorMatrix(participants: readonly MessagingParticipant[]): ActorMatrix {
  if (participants.length <= 1) return 'Self';
  const hasHuman = participants.some((p) => p.kind === 'human');
  const hasAgent = participants.some((p) => p.kind === 'agent');
  if (hasHuman && hasAgent) return 'H2M';
  if (hasAgent) return 'M2M';
  return 'H2H';
}

function toStitchCardinality(count: number): StitchThreadCardinality {
  if (count <= 1) return 'self';
  if (count === 2) return 'dyadic';
  return 'multi-party';
}

function isReactionControlEvent(ev: MessagingEvent): boolean {
  return (
    ev.kind === 'frame-update' &&
    typeof ev.data?.reaction === 'object' &&
    ev.data.reaction !== null
  );
}

function aggregateReactions(
  events: readonly MessagingEvent[],
  localPrismId: string,
): Record<string, readonly ReactionSummary[]> {
  // targetEventId -> emoji -> Set<actorPrismId>
  const map = new Map<string, Map<string, Set<string>>>();
  for (const ev of events) {
    if (!isReactionControlEvent(ev)) continue;
    const rx = ev.data!.reaction as {
      targetEventId?: string;
      emoji?: string;
      action?: 'add' | 'remove';
      actorPrismId?: string;
    };
    if (!rx.targetEventId || !rx.emoji) continue;
    const actor = rx.actorPrismId || ev.senderPrismId;
    let byEmoji = map.get(rx.targetEventId);
    if (!byEmoji) {
      byEmoji = new Map();
      map.set(rx.targetEventId, byEmoji);
    }
    let actors = byEmoji.get(rx.emoji);
    if (!actors) {
      actors = new Set();
      byEmoji.set(rx.emoji, actors);
    }
    if (rx.action === 'remove') {
      actors.delete(actor);
    } else {
      actors.add(actor);
    }
  }
  const out: Record<string, readonly ReactionSummary[]> = {};
  for (const [targetId, byEmoji] of map.entries()) {
    const list: ReactionSummary[] = [];
    for (const [emoji, actors] of byEmoji.entries()) {
      if (actors.size === 0) continue;
      list.push({
        emoji,
        count: actors.size,
        reactedByMe: actors.has(localPrismId),
      });
    }
    if (list.length > 0) out[targetId] = list;
  }
  return out;
}

function defaultPersistedState(localUser: MessagingParticipant): PersistedState {
  const now = new Date().toISOString();
  const selfId = 'local-notes-self';
  return {
    customContacts: [],
    localThreads: [
      {
        id: selfId,
        title: 'Notes to Self',
        mlsEpoch: 1,
        participants: [localUser],
        createdAt: now,
        updatedAt: now,
      },
    ],
    localEvents: {
      [selfId]: [
        {
          id: 'welcome-self-note',
          threadId: selfId,
          kind: 'message',
          at: now,
          senderPrismId: localUser.prismId,
          senderName: localUser.name,
          senderKind: 'human',
          body: 'Private 1-way space for notes to yourself. Use "+ Add contact" above to invite people or VerdantUI Assistant into any thread.',
        },
      ],
    },
    activeThreadId: selfId,
    lastReadAtByThread: { [selfId]: now },
  };
}

export class VerdantMessagingStore {
  private listeners = new Set<() => void>();
  private state: PersistedState;
  private stitchClient: VerdantStitchSyncClient | null = null;
  private stitchUnsub: (() => void) | null = null;
  private contactAcceptUnsub: (() => void) | null = null;
  private hashChangeHandler: (() => void) | null = null;
  private stitchSnap: StitchSyncSnapshot | null = null;
  private pendingContactInvite: SignedContactInviteCard | null = null;
  private lastAcceptedContact: {
    readonly prismId: string;
    readonly name: string;
    readonly mutualAutoSent: boolean;
  } | null = null;
  private lastSyncError: string | null = null;
  private transientAssistantDrafts = new Map<string, MessagingEvent>();
  private snapshot: MessagingSnapshot;
  private usePersistence: boolean;

  constructor(
    options: {
      readonly persist?: boolean;
      readonly attachStitch?: boolean;
      readonly stitchClient?: VerdantStitchSyncClient;
    } = {},
  ) {
    this.usePersistence = options.persist !== false && typeof localStorage !== 'undefined';
    const initialUser: MessagingParticipant = {
      prismId: 'prism:you',
      name: 'You',
      kind: 'human',
    };
    this.state = this.loadPersisted(initialUser);
    const shouldAttach =
      Boolean(options.stitchClient) || (options.attachStitch !== false && typeof window !== 'undefined');
    if (shouldAttach) {
      const client = options.stitchClient ?? getVerdantStitchSyncClient();
      this.stitchClient = client;
      this.stitchSnap = client.getSnapshot();
      this.stitchUnsub = client.subscribe(() => {
        const prevThreads = this.stitchSnap?.threads.length ?? 0;
        this.stitchSnap = client.getSnapshot();
        if (
          prevThreads === 0 &&
          this.stitchSnap.threads.length > 0 &&
          this.state.activeThreadId === 'local-notes-self'
        ) {
          const localUser = this.resolveLocalUser();
          const linked = this.stitchSnap.linkedPrismIds ?? [];
          const firstVisible = this.stitchSnap.threads.find((t) =>
            isLocalUserCurrentMember(t.id, t.participants, localUser, linked),
          );
          if (firstVisible) {
            this.state = {
              ...this.state,
              activeThreadId: firstVisible.id,
              lastReadAtByThread: {
                ...(this.state.lastReadAtByThread ?? {}),
                [firstVisible.id]: new Date().toISOString(),
              },
            };
            this.savePersisted();
          }
        }
        this.recompute();
      });
      this.contactAcceptUnsub = client.onContactAccepted((profile) => {
        this.addContact({
          name: profile.label || profile.prismId,
          kind: profile.kind ?? 'human',
          degree: 1,
          prismId: profile.prismId,
          hasEncryptionKey: Boolean(profile.hpkePublicKey),
          ipnsMailbox: profile.ipnsMailbox,
          verified: true,
          tagline: profile.hpkePublicKey
            ? 'Connected via your invite — encrypted chat ready.'
            : 'Connected via your invite.',
        });
      });
      if (typeof window !== 'undefined') {
        this.hashChangeHandler = () => {
          if (window.location.hash.includes('contact-invite=')) {
            void this.inspectIncomingContactInviteHash(window.location.hash);
          }
        };
        window.addEventListener('hashchange', this.hashChangeHandler);
        if (window.location.hash.includes('contact-invite=')) {
          void this.inspectIncomingContactInviteHash(window.location.hash);
        }
      }
    }
    this.snapshot = this.buildSnapshot();
  }

  private getStitchClient(): VerdantStitchSyncClient {
    return this.stitchClient ?? getVerdantStitchSyncClient();
  }

  private loadPersisted(fallbackUser: MessagingParticipant): PersistedState {
    if (!this.usePersistence) return defaultPersistedState(fallbackUser);
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return defaultPersistedState(fallbackUser);
      const parsed = JSON.parse(raw) as PersistedState;
      if (Array.isArray(parsed?.localThreads) && parsed.localThreads.length > 0) {
        return parsed;
      }
    } catch {
      // Fall back cleanly
    }
    return defaultPersistedState(fallbackUser);
  }

  private savePersisted(): void {
    if (!this.usePersistence) return;
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(this.state));
    } catch {
      // Storage quota ignored
    }
  }

  private resolveLocalUser(): MessagingParticipant {
    const stitchId = this.stitchSnap?.localPrismId;
    const handle = this.stitchSnap?.config?.handle;
    const display = this.state.localDisplayName?.trim() || handle?.trim() || '';
    return {
      prismId: stitchId || 'prism:you',
      name: display ? `${display} (You)` : 'You',
      kind: 'human',
      ...(handle ? { handle } : {}),
    };
  }

  setLocalDisplayName(name: string): void {
    const clean = name.trim().slice(0, 64);
    this.state = {
      ...this.state,
      localDisplayName: clean || undefined,
    };
    this.savePersisted();
    this.recompute();
    if (this.stitchClient && clean) {
      void this.stitchClient.publishOwnProfile({ label: clean }).catch(() => {});
    }
  }

  clearLastAcceptedContact(): void {
    if (!this.lastAcceptedContact) return;
    this.lastAcceptedContact = null;
    this.recompute();
  }

  clearLastSyncError(): void {
    if (!this.lastSyncError) return;
    this.lastSyncError = null;
    this.recompute();
  }

  private buildContacts(localUser: MessagingParticipant): MessagingContact[] {
    const byPrismId = new Map<string, MessagingContact>();
    const localIds = new Set([localUser.prismId, ...(this.stitchSnap?.linkedPrismIds ?? [])]);
    const isOnline = Boolean(
      this.stitchSnap?.hostChatConnected ||
        this.stitchSnap?.ipnsConnected ||
        this.stitchSnap?.connected,
    );
    for (const c of BUILTIN_CONTACTS) byPrismId.set(c.prismId, c);
    for (const peer of this.stitchSnap?.peers ?? []) {
      if (localIds.has(peer.prismId)) continue;
      const prof = this.stitchSnap?.peerProfiles?.[peer.prismId];
      const hasEncryptedKey = Boolean(peer.hpkePublicKey || prof?.hpkePublicKey);
      byPrismId.set(peer.prismId, {
        id: `peer-${peer.prismId}`,
        prismId: peer.prismId,
        name: this.displayName(peer.prismId, peer.label, peer.role === 'agent' ? 'agent' : 'human'),
        kind: peer.role === 'agent' ? 'agent' : 'human',
        tagline: hasEncryptedKey
          ? 'Encrypted chat ready.'
          : peer.role === 'agent'
            ? 'Connected helper ready for threads.'
            : 'Connected person ready for threads.',
        online: isOnline || hasEncryptedKey,
        hasEncryptionKey: hasEncryptedKey,
        ...(prof?.ipnsMailbox ? { ipnsMailbox: prof.ipnsMailbox } : {}),
        verified: hasEncryptedKey,
      });
    }
    for (const t of this.stitchSnap?.threads ?? []) {
      for (const p of t.participants) {
        if (localIds.has(p.prismId) || byPrismId.has(p.prismId)) continue;
        const prof = this.stitchSnap?.peerProfiles?.[p.prismId];
        const hasEncryptedKey = Boolean(prof?.hpkePublicKey);
        byPrismId.set(p.prismId, {
          id: `thread-peer-${p.prismId}`,
          prismId: p.prismId,
          name: this.displayName(p.prismId, p.label, p.kind),
          kind: p.kind,
          ...(p.githubHandle ? { handle: p.githubHandle } : {}),
          tagline: hasEncryptedKey
            ? 'Encrypted chat ready.'
            : p.kind === 'agent'
              ? 'Connected helper ready for threads.'
              : 'Synced contact.',
          online: isOnline || hasEncryptedKey,
          hasEncryptionKey: hasEncryptedKey,
          ...(prof?.ipnsMailbox ? { ipnsMailbox: prof.ipnsMailbox } : {}),
          verified: hasEncryptedKey,
        });
      }
    }
    for (const custom of this.state.customContacts) {
      if (localIds.has(custom.prismId)) continue;
      const existing = byPrismId.get(custom.prismId);
      const prof = this.stitchSnap?.peerProfiles?.[custom.prismId];
      const hasEncryptedKey = Boolean(
        custom.hasEncryptionKey || existing?.hasEncryptionKey || prof?.hpkePublicKey,
      );
      const ipnsMailbox = custom.ipnsMailbox || existing?.ipnsMailbox || prof?.ipnsMailbox;
      byPrismId.set(custom.prismId, {
        ...existing,
        ...custom,
        hasEncryptionKey: hasEncryptedKey,
        ...(ipnsMailbox ? { ipnsMailbox } : {}),
        verified: Boolean(custom.verified || existing?.verified || hasEncryptedKey),
        online: Boolean(existing?.online || hasEncryptedKey || custom.online),
        tagline: hasEncryptedKey ? 'Encrypted chat ready.' : custom.tagline,
      });
    }
    return Array.from(byPrismId.values());
  }

  /**
   * One display name per Prism ID. A specific label (from the event's participant record or
   * the peer's signed substrate profile) wins; the generic agent label never replaces a
   * specific one. No name is built in.
   */
  private displayName(prismId: string, label: string | undefined, kind: string): string {
    const specific = (l: unknown): string | null =>
      typeof l === 'string' && l.trim() && l.trim() !== GENERIC_AGENT_LABEL ? l.trim() : null;
    const profileLabel = (this.stitchSnap?.peerProfiles?.[prismId] as { label?: unknown } | undefined)?.label;
    return (
      specific(label) ??
      specific(profileLabel) ??
      (kind === 'agent' ? GENERIC_AGENT_LABEL : prismId)
    );
  }

  private mapStitchEvents(
    thread: StitchThread,
    rawEvents: readonly StitchThreadEvent[],
    localUser: MessagingParticipant,
  ): MessagingEvent[] {
    const nameMap = new Map<string, string>();
    nameMap.set(localUser.prismId, localUser.name);
    nameMap.set(VERDANT_LOCAL_ASSISTANT_PRISM_ID, 'VerdantUI Assistant');
    for (const p of thread.participants) {
      nameMap.set(p.prismId, this.displayName(p.prismId, p.label, p.kind));
    }
    const localIds = new Set([localUser.prismId, ...(this.stitchSnap?.linkedPrismIds ?? [])]);
    const mapped: MessagingEvent[] = rawEvents.map((ev) => ({
      id: ev.id,
      threadId: ev.threadId,
      kind: ev.kind,
      at: ev.at,
      senderPrismId: ev.senderPrismId,
      senderName:
        localIds.has(ev.senderPrismId)
          ? 'You'
          : nameMap.get(ev.senderPrismId) ?? this.displayName(ev.senderPrismId, undefined, ev.senderKind),
      senderKind: ev.senderKind,
      body: ev.body,
      data: ev.data,
    }));
    // Append any in-progress local assistant streaming draft for this Stitch thread
    const draft = this.transientAssistantDrafts.get(thread.id);
    if (draft) {
      mapped.push(draft);
    }
    return mapped;
  }

  private countPendingApprovals(events: readonly MessagingEvent[]): number {
    const decided = new Set<string>();
    for (const ev of events) {
      if ((ev.kind === 'approval' || ev.kind === 'frame-update') && typeof ev.data?.proposalDigest === 'string') {
        decided.add(ev.data.proposalDigest);
      }
    }
    let pending = 0;
    for (const ev of events) {
      if (ev.kind === 'proposal') {
        const d = typeof ev.data?.proposalDigest === 'string' ? ev.data.proposalDigest : null;
        if (!d) continue;
        const isDecided = decided.has(d);
        if (isMachineOrPartialProposalEvent(ev, isDecided)) continue;
        if (!isDecided) pending += 1;
      }
    }
    return pending;
  }

  private countUnread(
    threadId: string,
    visibleEvents: readonly MessagingEvent[],
    localPrismId: string,
    activeId: string | null,
  ): number {
    if (threadId === activeId) return 0;
    const lastRead = this.state.lastReadAtByThread?.[threadId];
    let count = 0;
    for (const ev of visibleEvents) {
      if (ev.senderPrismId === localPrismId) continue;
      if (ev.kind === 'frame-update') continue;
      if (!lastRead || ev.at > lastRead) count += 1;
    }
    return count;
  }

  private buildSnapshot(): MessagingSnapshot {
    const localUser = this.resolveLocalUser();
    const contacts = this.buildContacts(localUser);
    const rawEventsLookup = new Map<string, readonly MessagingEvent[]>();
    const visibleEventsLookup = new Map<string, readonly MessagingEvent[]>();
    const threads: MessagingThread[] = [];

    const candidateActiveId = this.state.activeThreadId;

    // 1. Live Stitch threads — participant-scoped projection (Studio threadVisible over linked IDs)
    const linkedPrismIds = this.stitchSnap?.linkedPrismIds ?? [];
    for (const st of this.stitchSnap?.threads ?? []) {
      if (!isLocalUserCurrentMember(st.id, st.participants, localUser, linkedPrismIds)) continue;
      const participants: MessagingParticipant[] = st.participants.map((p) => ({
        prismId: p.prismId,
        name: this.displayName(p.prismId, p.label, p.kind),
        kind: p.kind,
        ...(p.githubHandle ? { handle: p.githubHandle } : {}),
      }));
      const rawEvs = this.mapStitchEvents(st, this.stitchSnap?.eventsByThread[st.id] ?? [], localUser);
      const archived = archivedEventIds(
        this.stitchSnap?.eventsByThread[st.id] ?? [],
        st.participants.map((p) => p.prismId),
      );
      const visibleEvs = rawEvs.filter(
        (ev) => !isReactionControlEvent(ev) && !isThreadArchiveEvent(ev) && !archived.has(ev.id),
      );
      rawEventsLookup.set(st.id, rawEvs);
      visibleEventsLookup.set(st.id, visibleEvs);
      const last = visibleEvs[visibleEvs.length - 1];
      const mappedSpaceId =
        this.stitchSnap?.threadSpaceMap[st.id] ??
        this.state.threadSpaceMap?.[st.id] ??
        spaceOfThreadEvents(rawEvs, participants.map((p) => p.prismId));
      threads.push({
        id: st.id,
        title: st.title,
        source: 'stitch',
        ...(mappedSpaceId ? { spaceId: mappedSpaceId } : {}),
        topology: deriveTopology(participants.length),
        actorMatrix: deriveActorMatrix(participants),
        mlsEpoch: st.mlsEpoch,
        participants,
        createdAt: st.createdAt,
        updatedAt: st.updatedAt,
        unreadCount: this.countUnread(st.id, visibleEvs, localUser.prismId, candidateActiveId),
        unreadPendingApprovals: this.countPendingApprovals(visibleEvs),
        lastPreview: last ? last.body.slice(0, 80) : 'Connected live thread',
        ...(archived.size ? { archivedCount: archived.size } : {}),
      });
    }

    // 2. Local threads
    for (const lt of this.state.localThreads) {
      const rawEvs = this.state.localEvents[lt.id] ?? [];
      const visibleEvs = rawEvs.filter((ev) => !isReactionControlEvent(ev));
      rawEventsLookup.set(lt.id, rawEvs);
      visibleEventsLookup.set(lt.id, visibleEvs);
      const last = visibleEvs[visibleEvs.length - 1];
      const resolvedSpaceId = this.state.threadSpaceMap?.[lt.id] ?? lt.spaceId;
      threads.push({
        id: lt.id,
        title: lt.title,
        source: 'local',
        ...(resolvedSpaceId ? { spaceId: resolvedSpaceId } : {}),
        topology: deriveTopology(lt.participants.length),
        actorMatrix: deriveActorMatrix(lt.participants),
        mlsEpoch: lt.mlsEpoch,
        participants: lt.participants,
        createdAt: lt.createdAt,
        updatedAt: lt.updatedAt,
        unreadCount: this.countUnread(lt.id, visibleEvs, localUser.prismId, candidateActiveId),
        unreadPendingApprovals: this.countPendingApprovals(visibleEvs),
        lastPreview: last ? last.body.slice(0, 80) : 'Empty thread',
      });
    }

    threads.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));

    const activeId =
      (this.state.activeThreadId && threads.some((t) => t.id === this.state.activeThreadId)
        ? this.state.activeThreadId
        : threads[0]?.id) ?? '';
    const activeThread = threads.find((t) => t.id === activeId) ?? null;
    const activeRawEvents = activeThread ? rawEventsLookup.get(activeThread.id) ?? [] : [];
    const activeEvents = activeThread ? visibleEventsLookup.get(activeThread.id) ?? [] : [];
    const reactionsByEventId = aggregateReactions(activeRawEvents, localUser.prismId);
    const totalPendingApprovals = threads.reduce((sum, t) => sum + t.unreadPendingApprovals, 0);
    const totalUnread = threads.reduce((sum, t) => sum + t.unreadCount, 0);
    const inviteUrl =
      typeof window !== 'undefined' && this.stitchSnap?.connected
        ? this.getStitchClient().getInviteUrl()
        : null;

    const mergedSpacePolicies: Record<string, SpaceContextPolicy> = {
      ...(this.state.spacePolicies ?? {}),
    };
    for (const [spId, sp] of Object.entries(this.stitchSnap?.spacePolicies ?? {})) {
      const local = mergedSpacePolicies[spId];
      if (!local || sp.updatedAt >= local.updatedAt) {
        mergedSpacePolicies[spId] = sp;
      }
    }

    return {
      localUser,
      localDisplayName: this.state.localDisplayName?.trim() || this.stitchSnap?.config?.handle || '',
      contacts,
      threads,
      activeThreadId: activeId,
      activeThread,
      activeEvents,
      reactionsByEventId,
      spacePolicies: mergedSpacePolicies,
      stitchConnected: Boolean(
        this.stitchSnap?.connected ||
          this.stitchSnap?.ipnsConnected ||
          this.stitchSnap?.hostChatConnected,
      ),
      hostChatConnected: Boolean(this.stitchSnap?.hostChatConnected),
      stitchHandle: this.stitchSnap?.config?.handle ?? null,
      inviteUrl,
      pendingContactInvite: this.pendingContactInvite,
      lastAcceptedContact: this.lastAcceptedContact,
      lastSyncError: this.lastSyncError,
      helperGrants: this.state.helperGrants ?? [],
      totalUnread,
      totalPendingApprovals,
    };
  }

  private recompute(): void {
    this.snapshot = this.buildSnapshot();
    for (const l of this.listeners) {
      try {
        l();
      } catch {
        // Ignore listener error
      }
    }
  }

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };

  getSnapshot = (): MessagingSnapshot => this.snapshot;

  selectThread(threadId: string): void {
    const now = new Date().toISOString();
    this.state = {
      ...this.state,
      activeThreadId: threadId,
      lastReadAtByThread: {
        ...(this.state.lastReadAtByThread ?? {}),
        [threadId]: now,
      },
    };
    this.savePersisted();
    this.recompute();
  }

  addContact(params: {
    readonly name: string;
    readonly kind: ContactKind;
    readonly degree?: ContactDegree;
    readonly introducedBy?: string;
    readonly handle?: string;
    readonly prismId?: string;
    readonly tagline?: string;
    readonly hasEncryptionKey?: boolean;
    readonly ipnsMailbox?: string;
    readonly verified?: boolean;
  }): MessagingContact {
    const cleanName = params.name.trim();
    if (!cleanName) throw new Error('refused: contact name cannot be empty');
    const slug =
      (params.handle || cleanName)
        .toLowerCase()
        .replace(/[^a-z0-9-]+/g, '-')
        .replace(/^-+|-+$/g, '') || 'contact';
    const prismId = params.prismId?.trim().startsWith('prism:')
      ? params.prismId.trim()
      : `prism:${slug}-${Math.random().toString(16).slice(2, 8)}`;
    const degree: ContactDegree = params.degree === 2 ? 2 : 1;
    const contact: MessagingContact = {
      id: `contact-${prismId}`,
      prismId,
      name: cleanName,
      kind: params.kind,
      degree,
      ...(params.introducedBy?.trim() ? { introducedBy: params.introducedBy.trim() } : {}),
      ...(params.handle?.trim() ? { handle: params.handle.trim() } : {}),
      tagline:
        params.tagline?.trim() ||
        (params.kind === 'agent'
          ? 'Helper contact you can add to any thread.'
          : degree === 2
            ? params.introducedBy?.trim()
              ? `2nd-degree contact via ${params.introducedBy.trim()}.`
              : '2nd-degree contact (contact of a contact).'
            : '1st-degree direct contact.'),
      online: true,
      ...(params.hasEncryptionKey !== undefined ? { hasEncryptionKey: params.hasEncryptionKey } : {}),
      ...(params.ipnsMailbox ? { ipnsMailbox: params.ipnsMailbox } : {}),
      ...(params.verified !== undefined ? { verified: params.verified } : {}),
    };
    this.state = {
      ...this.state,
      customContacts: [
        ...this.state.customContacts.filter((c) => c.prismId !== contact.prismId),
        contact,
      ],
    };
    this.savePersisted();
    this.recompute();
    return contact;
  }

  getSpacePolicy(spaceId: string): SpaceContextPolicy {
    const remote = this.stitchSnap?.spacePolicies[spaceId];
    const local = this.state.spacePolicies?.[spaceId];
    if (remote && (!local || remote.updatedAt >= local.updatedAt)) return remote;
    if (local) return local;
    return {
      spaceId,
      scope: 'private',
      memberPrismIds: [],
      updatedAt: new Date(0).toISOString(),
    };
  }

  getEligibleContactsForSpace(spaceId: string): readonly MessagingContact[] {
    const policy = this.getSpacePolicy(spaceId);
    return this.snapshot.contacts.filter((c) => isContactEligibleForScope(c, policy.scope));
  }

  private buildAs2Audience(
    scope: SpaceSharingScope,
    memberPrismIds: readonly string[],
  ): { readonly to: readonly string[]; readonly cc: readonly string[]; readonly audience: string } {
    const byId = new Map(this.snapshot.contacts.map((c) => [c.prismId, c]));
    const to: string[] = [];
    const cc: string[] = [];
    for (const pid of memberPrismIds) {
      const deg = byId.get(pid)?.degree ?? 1;
      if (deg === 2) cc.push(pid);
      else to.push(pid);
    }
    const audience =
      scope === 'private'
        ? 'urn:verdant:audience:private'
        : scope === 'first-degree'
          ? 'urn:verdant:audience:first-degree'
          : 'urn:verdant:audience:second-degree';
    return { to, cc, audience };
  }

  setSpaceScope(spaceId: string, scope: SpaceSharingScope): SpaceContextPolicy {
    const existing = this.getSpacePolicy(spaceId);
    const contactById = new Map(this.snapshot.contacts.map((c) => [c.prismId, c]));
    // Enforce scope mechanically: drop any member who no longer qualifies under the narrower scope
    const filteredMembers =
      scope === 'private'
        ? []
        : existing.memberPrismIds.filter((pid) => {
            const c = contactById.get(pid);
            return c ? isContactEligibleForScope(c, scope) : scope === 'second-degree';
          });
    const as2 = this.buildAs2Audience(scope, filteredMembers);
    const next: SpaceContextPolicy = {
      spaceId,
      scope,
      memberPrismIds: filteredMembers,
      ...as2,
      updatedAt: new Date().toISOString(),
    };
    this.state = {
      ...this.state,
      spacePolicies: { ...(this.state.spacePolicies ?? {}), [spaceId]: next },
    };
    this.savePersisted();
    this.recompute();
    if (this.stitchSnap?.connected) {
      void getVerdantStitchSyncClient().publishSpacePolicy(next);
    }
    return next;
  }

  toggleSpaceMember(spaceId: string, contactPrismId: string): SpaceContextPolicy {
    const existing = this.getSpacePolicy(spaceId);
    if (existing.scope === 'private') {
      throw new Error('refused: private Space cannot share with external contacts; change scope to 1st-degree or 2nd-degree first');
    }
    const contact = this.snapshot.contacts.find((c) => c.prismId === contactPrismId);
    if (!contact) throw new Error(`refused: unknown contact ${contactPrismId}`);
    if (!isContactEligibleForScope(contact, existing.scope)) {
      throw new Error(
        `refused: ${contact.name} is a ${contact.degree ?? 1}nd-degree contact and outside this Space's ${existing.scope} scope`,
      );
    }
    const already = existing.memberPrismIds.includes(contactPrismId);
    const nextMembers = already
      ? existing.memberPrismIds.filter((id) => id !== contactPrismId)
      : [...existing.memberPrismIds, contactPrismId];
    const as2 = this.buildAs2Audience(existing.scope, nextMembers);
    const next: SpaceContextPolicy = {
      ...existing,
      memberPrismIds: nextMembers,
      ...as2,
      updatedAt: new Date().toISOString(),
    };
    this.state = {
      ...this.state,
      spacePolicies: { ...(this.state.spacePolicies ?? {}), [spaceId]: next },
    };
    this.savePersisted();
    this.recompute();
    if (this.stitchSnap?.connected) {
      void getVerdantStitchSyncClient().publishSpacePolicy(next);
    }
    return next;
  }

  assignThreadToSpace(threadId: string, spaceId: string | null): void {
    const nextMap = { ...(this.state.threadSpaceMap ?? {}) };
    if (spaceId) {
      nextMap[threadId] = spaceId;
    } else {
      delete nextMap[threadId];
    }
    const nextLocalThreads = this.state.localThreads.map((t) =>
      t.id === threadId ? { ...t, spaceId: spaceId ?? undefined } : t,
    );
    this.state = {
      ...this.state,
      threadSpaceMap: nextMap,
      localThreads: nextLocalThreads,
    };
    this.savePersisted();
    this.recompute();
    if (this.stitchSnap?.connected) {
      void getVerdantStitchSyncClient().publishThreadSpace(threadId, spaceId);
    }
  }

  createThread(params: {
    readonly title?: string;
    readonly participants: readonly MessagingParticipant[];
    readonly includeSelf?: boolean;
    readonly syncToStitch?: boolean;
    readonly spaceId?: string;
  }): MessagingThread {
    const localUser = this.resolveLocalUser();
    const list: MessagingParticipant[] = [];
    if (params.includeSelf !== false) {
      list.push(localUser);
    }
    for (const p of params.participants) {
      if (!list.some((x) => x.prismId === p.prismId)) {
        list.push(p);
      }
    }
    if (list.length === 0) {
      list.push(localUser);
    }

    const topology = deriveTopology(list.length);
    const defaultTitle =
      topology === '1-way'
        ? 'Notes to Self'
        : topology === '2-way'
          ? list.find((p) => p.prismId !== localUser.prismId)?.name ??
            list.map((p) => p.name).join(' & ')
          : list
              .map((p) => p.name.replace(/ \(You\)$/, ''))
              .slice(0, 3)
              .join(', ');
    const title = params.title?.trim() || defaultTitle;
    const now = new Date().toISOString();

    const hasEncryptedPeer = list.some(
      (p) =>
        p.prismId !== localUser.prismId &&
        p.prismId !== VERDANT_LOCAL_ASSISTANT_PRISM_ID &&
        Boolean(this.stitchSnap?.peerProfiles?.[p.prismId]?.hpkePublicKey),
    );
    const canSyncLive = Boolean(
      this.stitchSnap?.connected ||
        this.stitchSnap?.ipnsConnected ||
        this.stitchSnap?.hostChatConnected ||
        hasEncryptedPeer,
    );

    // If connected over host relay, IPNS/Push, or legacy stream (or any participant is a verified encrypted peer), publish live
    if ((params.syncToStitch || hasEncryptedPeer) && canSyncLive) {
      const stitchParticipants: StitchParticipant[] = list.map((p) => ({
        prismId: p.prismId,
        kind: p.kind,
        label: p.name.replace(/ \(You\)$/, ''),
        ...(p.handle ? { githubHandle: p.handle } : {}),
      }));
      this.lastSyncError = null;
      void this.getStitchClient()
        .createThread({ title, participants: stitchParticipants })
        .then((res) => {
          if (res.ok && res.thread) {
            if (params.spaceId) {
              this.assignThreadToSpace(res.thread.id, params.spaceId);
            }
            this.selectThread(res.thread.id);
          } else if (!res.ok) {
            this.lastSyncError = res.error ?? 'Could not create encrypted thread.';
            this.recompute();
          }
        });
      // Return optimistic placeholder metadata; Stitch SSE ingests the real thread immediately
      return {
        id: 'pending-stitch-thread',
        title,
        source: 'stitch',
        ...(params.spaceId ? { spaceId: params.spaceId } : {}),
        topology,
        actorMatrix: deriveActorMatrix(list),
        mlsEpoch: 1,
        participants: list,
        createdAt: now,
        updatedAt: now,
        unreadCount: 0,
        unreadPendingApprovals: 0,
        lastPreview: 'Syncing live thread…',
      };
    }

    const id = `thread-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
    this.state = {
      ...this.state,
      localThreads: [
        {
          id,
          title,
          ...(params.spaceId ? { spaceId: params.spaceId } : {}),
          mlsEpoch: 1,
          participants: list,
          createdAt: now,
          updatedAt: now,
        },
        ...this.state.localThreads,
      ],
      localEvents: { ...this.state.localEvents, [id]: [] },
      activeThreadId: id,
      lastReadAtByThread: { ...(this.state.lastReadAtByThread ?? {}), [id]: now },
      ...(params.spaceId
        ? { threadSpaceMap: { ...(this.state.threadSpaceMap ?? {}), [id]: params.spaceId } }
        : {}),
    };
    this.savePersisted();
    this.recompute();
    return this.snapshot.threads.find((t) => t.id === id)!;
  }

  renameThread(threadId: string, nextTitle: string): void {
    const clean = nextTitle.trim();
    if (!clean) return;
    const now = new Date().toISOString();

    const stitchTarget = this.stitchSnap?.threads.find((t) => t.id === threadId);
    if (stitchTarget) {
      void this.getStitchClient().updateThread({
        ...stitchTarget,
        title: clean,
        updatedAt: now,
      });
      return;
    }

    const idx = this.state.localThreads.findIndex((t) => t.id === threadId);
    if (idx === -1) return;
    const nextThreads = [...this.state.localThreads];
    nextThreads[idx] = { ...nextThreads[idx], title: clean, updatedAt: now };
    this.state = { ...this.state, localThreads: nextThreads };
    this.savePersisted();
    this.recompute();
  }

  addParticipantToThread(threadId: string, contact: MessagingContact): void {
    const now = new Date().toISOString();

    // Live Stitch thread membership upgrade (1-way -> 2-way -> N-way with MLS epoch bump)
    const stitchTarget = this.stitchSnap?.threads.find((t) => t.id === threadId);
    if (stitchTarget) {
      if (stitchTarget.participants.some((p) => p.prismId === contact.prismId)) return;
      const nextParticipants: StitchParticipant[] = [
        ...stitchTarget.participants,
        {
          prismId: contact.prismId,
          kind: contact.kind,
          label: contact.name,
          ...(contact.handle ? { githubHandle: contact.handle } : {}),
        },
      ];
      const nextThread: StitchThread = {
        ...stitchTarget,
        participants: nextParticipants,
        cardinality: toStitchCardinality(nextParticipants.length),
        mlsEpoch: stitchTarget.mlsEpoch + 1,
        updatedAt: now,
      };
      const client = this.getStitchClient();
      void client.updateThread(nextThread).then(() =>
        client.sendEvent({
          threadId,
          kind: 'frame-update',
          body: `${contact.name} joined the thread (${deriveTopology(nextParticipants.length)} · epoch ${nextThread.mlsEpoch}).`,
        }),
      );
      return;
    }

    const idx = this.state.localThreads.findIndex((t) => t.id === threadId);
    if (idx === -1) return;
    const target = this.state.localThreads[idx];
    if (target.participants.some((p) => p.prismId === contact.prismId)) return;
    const nextParticipants: MessagingParticipant[] = [
      ...target.participants,
      {
        prismId: contact.prismId,
        name: contact.name,
        kind: contact.kind,
        ...(contact.handle ? { handle: contact.handle } : {}),
      },
    ];
    // Adding a real invited peer contact with an encryption key promotes the conversation to a live encrypted thread.
    if (this.stitchSnap?.peerProfiles?.[contact.prismId]?.hpkePublicKey) {
      this.createThread({
        title: target.title === 'Notes to Self' ? contact.name : target.title,
        participants: nextParticipants,
        includeSelf: false,
        syncToStitch: true,
        ...(target.spaceId ? { spaceId: target.spaceId } : {}),
      });
      return;
    }
    const nextThreads = [...this.state.localThreads];
    nextThreads[idx] = {
      ...target,
      participants: nextParticipants,
      mlsEpoch: target.mlsEpoch + 1,
      updatedAt: now,
    };
    const joinNote: MessagingEvent = {
      id: `evt-join-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`,
      threadId,
      kind: 'frame-update',
      at: now,
      senderPrismId: contact.prismId,
      senderName: contact.name,
      senderKind: contact.kind,
      body: `${contact.name} joined the thread (${deriveTopology(nextParticipants.length)} · ${deriveActorMatrix(nextParticipants)}).`,
    };
    this.state = {
      ...this.state,
      localThreads: nextThreads,
      localEvents: {
        ...this.state.localEvents,
        [threadId]: [...(this.state.localEvents[threadId] ?? []), joinNote],
      },
    };
    this.savePersisted();
    this.recompute();
  }

  removeParticipantFromThread(threadId: string, prismId: string): void {
    const now = new Date().toISOString();

    const stitchTarget = this.stitchSnap?.threads.find((t) => t.id === threadId);
    if (stitchTarget) {
      if (stitchTarget.participants.length <= 1) return;
      const removed = stitchTarget.participants.find((p) => p.prismId === prismId);
      if (!removed) return;
      const nextParticipants = stitchTarget.participants.filter((p) => p.prismId !== prismId);
      const nextThread: StitchThread = {
        ...stitchTarget,
        participants: nextParticipants,
        cardinality: toStitchCardinality(nextParticipants.length),
        mlsEpoch: stitchTarget.mlsEpoch + 1,
        updatedAt: now,
      };
      const client = this.getStitchClient();
      void client.updateThread(nextThread).then(() =>
        client.sendEvent({
          threadId,
          kind: 'frame-update',
          body: `${removed.label || removed.prismId} left the thread (${deriveTopology(nextParticipants.length)} · epoch ${nextThread.mlsEpoch}).`,
        }),
      );
      return;
    }

    const idx = this.state.localThreads.findIndex((t) => t.id === threadId);
    if (idx === -1) return;
    const target = this.state.localThreads[idx];
    if (target.participants.length <= 1) return;
    const removed = target.participants.find((p) => p.prismId === prismId);
    if (!removed) return;
    const nextParticipants = target.participants.filter((p) => p.prismId !== prismId);
    const nextThreads = [...this.state.localThreads];
    nextThreads[idx] = {
      ...target,
      participants: nextParticipants,
      mlsEpoch: target.mlsEpoch + 1,
      updatedAt: now,
    };
    const leaveNote: MessagingEvent = {
      id: `evt-leave-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`,
      threadId,
      kind: 'frame-update',
      at: now,
      senderPrismId: removed.prismId,
      senderName: removed.name,
      senderKind: removed.kind,
      body: `${removed.name} left the thread (${deriveTopology(nextParticipants.length)}).`,
    };
    this.state = {
      ...this.state,
      localThreads: nextThreads,
      localEvents: {
        ...this.state.localEvents,
        [threadId]: [...(this.state.localEvents[threadId] ?? []), leaveNote],
      },
    };
    this.savePersisted();
    this.recompute();
  }

  deleteThread(threadId: string): void {
    const remaining = this.state.localThreads.filter((t) => t.id !== threadId);
    if (remaining.length === this.state.localThreads.length) return;
    const nextEvents = { ...this.state.localEvents };
    delete nextEvents[threadId];
    this.state = {
      ...this.state,
      localThreads: remaining,
      localEvents: nextEvents,
      activeThreadId:
        this.state.activeThreadId === threadId ? remaining[0]?.id ?? null : this.state.activeThreadId,
    };
    this.savePersisted();
    this.recompute();
  }

  setStreamingAssistantDraft(threadId: string, body: string | null): void {
    if (body === null) {
      if (this.transientAssistantDrafts.delete(threadId)) {
        this.recompute();
      }
      return;
    }
    this.transientAssistantDrafts.set(threadId, {
      id: `streaming-assistant-${threadId}`,
      threadId,
      kind: 'message',
      at: new Date().toISOString(),
      senderPrismId: VERDANT_LOCAL_ASSISTANT_PRISM_ID,
      senderName: 'VerdantUI Assistant',
      senderKind: 'agent',
      body,
      pending: true,
    });
    this.recompute();
  }

  async publishAssistantMessage(threadId: string, body: string): Promise<void> {
    this.transientAssistantDrafts.delete(threadId);
    const thread = this.snapshot.threads.find((t) => t.id === threadId);
    if (!thread) return;
    if (thread.source === 'stitch') {
      await this.getStitchClient().sendEvent({
        threadId,
        kind: 'message',
        body,
        senderOverride: {
          prismId: VERDANT_LOCAL_ASSISTANT_PRISM_ID,
          kind: 'agent',
        },
      });
      this.recompute();
      return;
    }
    this.appendLocalEvent(threadId, {
      kind: 'message',
      senderPrismId: VERDANT_LOCAL_ASSISTANT_PRISM_ID,
      senderName: 'VerdantUI Assistant',
      senderKind: 'agent',
      body,
      pending: false,
    });
  }

  appendLocalEvent(
    threadId: string,
    event: Omit<MessagingEvent, 'id' | 'threadId' | 'at'> & {
      readonly id?: string;
      readonly at?: string;
    },
  ): MessagingEvent {
    const now = event.at ?? new Date().toISOString();
    const full: MessagingEvent = {
      ...event,
      id: event.id ?? `msg-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`,
      threadId,
      at: now,
    };
    const nextThreads = this.state.localThreads.map((t) =>
      t.id === threadId ? { ...t, updatedAt: now } : t,
    );
    const existing = this.state.localEvents[threadId] ?? [];
    const nextList = existing.some((e) => e.id === full.id)
      ? existing.map((e) => (e.id === full.id ? full : e))
      : [...existing, full];
    this.state = {
      ...this.state,
      localThreads: nextThreads,
      localEvents: { ...this.state.localEvents, [threadId]: nextList },
    };
    this.savePersisted();
    this.recompute();
    return full;
  }

  async toggleReaction(threadId: string, targetEventId: string, emoji: string): Promise<void> {
    const localUser = this.resolveLocalUser();
    const current = this.snapshot.reactionsByEventId[targetEventId] ?? [];
    const alreadyReacted = current.some((r) => r.emoji === emoji && r.reactedByMe);
    const action: 'add' | 'remove' = alreadyReacted ? 'remove' : 'add';
    await this.sendMessage(threadId, `${emoji}`, 'frame-update', {
      reaction: {
        targetEventId,
        emoji,
        action,
        actorPrismId: localUser.prismId,
      },
    });
  }

  async sendMessage(
    threadId: string,
    body: string,
    kind: StitchEventKind = 'message',
    data?: Readonly<Record<string, unknown>>,
  ): Promise<{ readonly ok: boolean; readonly error?: string; readonly event?: MessagingEvent }> {
    const trimmed = body.trim();
    if (!trimmed) return { ok: false, error: 'Message cannot be empty.' };
    const thread = this.snapshot.threads.find((t) => t.id === threadId);
    if (!thread) return { ok: false, error: 'Thread not found.' };

    const now = new Date().toISOString();
    this.state = {
      ...this.state,
      lastReadAtByThread: { ...(this.state.lastReadAtByThread ?? {}), [threadId]: now },
    };
    this.savePersisted();

    if (thread.source === 'stitch') {
      const res = await this.getStitchClient().sendEvent({
        threadId,
        kind,
        body: trimmed,
        data,
      });
      return { ok: res.ok, error: res.error };
    }

    const localUser = this.resolveLocalUser();
    const ev = this.appendLocalEvent(threadId, {
      kind,
      senderPrismId: localUser.prismId,
      senderName: 'You',
      senderKind: 'human',
      body: trimmed,
      data,
    });
    return { ok: true, event: ev };
  }

  /**
   * Generates a one-time signed JSContact Address Book invite URL (ZERO sync-channel leakage)
   * carrying our public encryption key and public mailbox address for E2EE peer messaging.
   */
  async createAddressBookInviteUrl(note?: string): Promise<string> {
    const localUser = this.resolveLocalUser();
    const displayName =
      this.state.localDisplayName?.trim() ||
      localUser.handle ||
      localUser.name.replace(/ \(You\)$/, '');
    const client = this.getStitchClient();
    const meta = await client.getOwnPublicProfileMeta(displayName);
    const card = await createContactInviteCard(meta.identity, {
      displayName,
      kind: 'human',
      handle: localUser.handle,
      note,
      hpkePublicKey: meta.hpkePublicKey || undefined,
      ipnsMailbox: meta.ipnsMailbox || undefined,
    });
    client.registerIssuedInviteId(card.inviteId);
    void client.publishOwnProfile({ label: displayName }).catch(() => {});
    const baseUrl =
      typeof window !== 'undefined'
        ? `${window.location.origin}${window.location.pathname}`
        : 'verdant://invite';
    return encodeContactInviteUrl(baseUrl, card);
  }

  async inspectIncomingContactInviteHash(hash: string): Promise<boolean> {
    const parsed = await parseContactInviteFromHash(hash);
    if (!parsed || !parsed.ok) return false;
    const localUser = this.resolveLocalUser();
    if (parsed.card.uid === localUser.prismId) return false;
    this.pendingContactInvite = parsed.card;
    this.recompute();
    return true;
  }

  async inspectContactInviteInput(
    raw: string,
  ): Promise<
    | { readonly ok: true; readonly card: SignedContactInviteCard }
    | { readonly ok: false; readonly error: string }
  > {
    const parsed = await parseContactInviteInput(raw);
    if (!parsed.ok) {
      return { ok: false, error: parsed.reason };
    }
    const localUser = this.resolveLocalUser();
    if (parsed.card.uid === localUser.prismId) {
      return {
        ok: false,
        error: 'That is your own invite link — share it with someone else to connect.',
      };
    }
    this.pendingContactInvite = parsed.card;
    this.recompute();
    return { ok: true, card: parsed.card };
  }

  acceptPendingContactInvite(opts?: { readonly startChat?: boolean }): MessagingContact | null {
    const card = this.pendingContactInvite;
    if (!card) return null;
    const hpkePublicKey = card.cryptoKeys.hpke;
    const ipnsMailbox = card.onlineServices?.verdant?.ipnsMailbox;
    const contact = this.addContact({
      name: card.name.full,
      kind: card.kind,
      degree: 1,
      handle: card.handle,
      prismId: card.uid,
      hasEncryptionKey: Boolean(hpkePublicKey),
      ipnsMailbox,
      verified: true,
      tagline: hpkePublicKey
        ? 'Encrypted chat ready.'
        : card.note || 'Added via signed Address Book invite — nothing shared yet.',
    });
    this.pendingContactInvite = null;
    if (typeof window !== 'undefined' && window.location.hash.includes('contact-invite=')) {
      window.history.replaceState(null, '', `${window.location.pathname}${window.location.search}`);
    }
    const localDisplayName =
      this.state.localDisplayName?.trim() ||
      this.resolveLocalUser().handle ||
      this.resolveLocalUser().name.replace(/ \(You\)$/, '');
    const client = this.stitchClient;
    if (client) {
      void client.registerContactPeer({
        prismId: card.uid,
        label: card.name.full,
        kind: card.kind,
        publicKeyJwk: card.cryptoKeys.p256,
        hpkePublicKey,
        ipnsMailbox,
        inResponseToInviteId: card.inviteId,
        localLabel: localDisplayName,
      });
    }
    this.lastAcceptedContact = {
      prismId: contact.prismId,
      name: contact.name,
      mutualAutoSent: Boolean(client?.isHostChatAvailable()),
    };
    this.recompute();

    if (opts?.startChat) {
      const existing = this.snapshot.threads.find(
        (t) =>
          t.topology === '2-way' &&
          t.participants.some((p) => p.prismId === contact.prismId) &&
          t.participants.some((p) => p.prismId === this.snapshot.localUser.prismId),
      );
      if (existing) {
        this.selectThread(existing.id);
      } else {
        this.createThread({
          title: contact.name,
          participants: [
            {
              prismId: contact.prismId,
              name: contact.name,
              kind: contact.kind,
              ...(contact.handle ? { handle: contact.handle } : {}),
            },
          ],
          syncToStitch: Boolean(hpkePublicKey || this.snapshot.stitchConnected),
        });
      }
    }
    return contact;
  }

  dismissPendingContactInvite(): void {
    this.pendingContactInvite = null;
    if (typeof window !== 'undefined' && window.location.hash.includes('contact-invite=')) {
      window.history.replaceState(null, '', `${window.location.pathname}${window.location.search}`);
    }
    this.recompute();
  }

  async setHelperResourceCapabilities(
    delegatePrismId: string,
    resourceKind: ProtectedResourceKind,
    resourceId: string,
    capabilities: readonly HelperCapability[],
  ): Promise<void> {
    const now = new Date().toISOString();
    const prior = this.state.helperGrants ?? [];
    const remaining = prior.map((g) =>
      !g.revokedAt &&
      g.delegatePrismId === delegatePrismId &&
      g.resourceKind === resourceKind &&
      g.resourceId === resourceId
        ? { ...g, revokedAt: now }
        : g,
    );
    if (capabilities.length > 0) {
      const localUser = this.resolveLocalUser();
      const identity = await getVerdantStitchSyncClient().ensureIdentity(
        localUser.handle || localUser.name.replace(/ \(You\)$/, ''),
      );
      const grant = await createSignedPermissionGrant(identity, {
        delegatePrismId,
        resourceKind,
        resourceId,
        capabilities,
      });
      this.state = { ...this.state, helperGrants: [...remaining, grant] };
    } else {
      this.state = { ...this.state, helperGrants: remaining };
    }
    this.savePersisted();
    this.recompute();
  }

  revokeAllHelperGrants(delegatePrismId: string): void {
    const now = new Date().toISOString();
    const updated = (this.state.helperGrants ?? []).map((g) =>
      !g.revokedAt && g.delegatePrismId === delegatePrismId ? { ...g, revokedAt: now } : g,
    );
    this.state = { ...this.state, helperGrants: updated };
    this.savePersisted();
    this.recompute();
  }

  getHelperCapabilities(
    delegatePrismId: string,
    resourceKind: ProtectedResourceKind,
    resourceId: string,
  ): readonly HelperCapability[] {
    const active = (this.state.helperGrants ?? []).filter(
      (g) =>
        !g.revokedAt &&
        g.delegatePrismId === delegatePrismId &&
        g.resourceKind === resourceKind &&
        g.resourceId === resourceId,
    );
    const caps = new Set<HelperCapability>();
    for (const g of active) {
      for (const c of g.capabilities) caps.add(c);
    }
    return Array.from(caps).sort();
  }

  canHelperAccess(
    delegatePrismId: string,
    resourceKind: ProtectedResourceKind,
    resourceId: string,
    capability: HelperCapability,
  ): HelperAccessDecision {
    return evaluateHelperAccess(this.state.helperGrants ?? [], {
      delegatePrismId,
      resourceKind,
      resourceId,
      capability,
    });
  }

  async rotatePersonalSyncChannel(): Promise<string | null> {
    const client = getVerdantStitchSyncClient();
    const cur = client.getSnapshot().config;
    if (!cur) return null;
    const nextTopic = generateFreshDeviceSyncTopic();
    await client.connect({ ...cur, syncTopic: nextTopic });
    return nextTopic;
  }

  dispose(): void {
    this.stitchUnsub?.();
    this.stitchUnsub = null;
    this.contactAcceptUnsub?.();
    this.contactAcceptUnsub = null;
    if (this.hashChangeHandler && typeof window !== 'undefined') {
      window.removeEventListener('hashchange', this.hashChangeHandler);
      this.hashChangeHandler = null;
    }
  }
}

export interface StructuredApprovalDetails {
  readonly summary: string;
  readonly changes: string | null;
  readonly why: string | null;
  readonly ifDeclined: string | null;
  readonly reversible: string | null;
  readonly requestedBy: string;
  readonly operation: string | null;
  readonly extraFields: ReadonlyArray<{ readonly key: string; readonly value: string }>;
}

function readNonEmptyString(val: unknown): string | null {
  if (typeof val === 'string') {
    const trimmed = val.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  return null;
}

function readReversibleValue(val: unknown): string | null {
  if (typeof val === 'boolean') return val ? 'Yes — can be undone' : 'No — permanent';
  return readNonEmptyString(val);
}

/**
 * Extracts the 6 regimented approval-card fields from a `proposal` event (`ev.data`,
 * `ev.data.approval`, and `ev.data.payload`) so maintainers always have full context
 * directly alongside Approve / Decline without inspecting raw JSON.
 */
export function extractApprovalDetails(ev: MessagingEvent): StructuredApprovalDetails {
  const data = (ev.data ?? {}) as Record<string, unknown>;
  const approval = (
    data.approval && typeof data.approval === 'object' ? data.approval : {}
  ) as Record<string, unknown>;
  const payload = (
    data.payload && typeof data.payload === 'object' ? data.payload : {}
  ) as Record<string, unknown>;

  const operation = readNonEmptyString(data.operation) ?? readNonEmptyString(approval.operation);

  const summary =
    readNonEmptyString(data.summary) ??
    readNonEmptyString(approval.summary) ??
    readNonEmptyString(payload.summary) ??
    readNonEmptyString(data.title) ??
    ev.body;

  let changes =
    readNonEmptyString(data.changes) ??
    readNonEmptyString(approval.changes) ??
    readNonEmptyString(payload.changes);
  if (!changes) {
    const parts: string[] = [];
    const scope = readNonEmptyString(payload.scope);
    const branch = readNonEmptyString(payload.branch) ?? readNonEmptyString(data.branch);
    const req = readNonEmptyString(payload.requirement);
    const files = Array.isArray(payload.files)
      ? payload.files.filter((f): f is string => typeof f === 'string' && f.trim().length > 0)
      : [];
    if (scope) parts.push(scope);
    if (req) parts.push(`Requirement: ${req}`);
    if (branch) parts.push(`Target: ${branch}`);
    if (files.length > 0) parts.push(`Files: ${files.join(', ')}`);
    if (parts.length > 0) changes = parts.join(' · ');
  }

  let why =
    readNonEmptyString(data.why) ??
    readNonEmptyString(data.rationale) ??
    readNonEmptyString(approval.why) ??
    readNonEmptyString(payload.why) ??
    readNonEmptyString(payload.basis);
  if (!why) {
    const parts: string[] = [];
    const quote = readNonEmptyString(payload.quote);
    const at = readNonEmptyString(payload.at);
    const citation = readNonEmptyString(data.citation);
    if (quote) parts.push(at ? `"${quote}" (${at})` : `"${quote}"`);
    if (citation) parts.push(`Source: ${citation}`);
    if (parts.length > 0) why = parts.join(' — ');
  }

  const ifDeclined =
    readNonEmptyString(data.ifDeclined) ??
    readNonEmptyString(data.onDecline) ??
    readNonEmptyString(approval.ifDeclined) ??
    readNonEmptyString(payload.ifDeclined);

  const reversible =
    readReversibleValue(data.reversible) ??
    readReversibleValue(data.canUndo) ??
    readReversibleValue(approval.reversible) ??
    readReversibleValue(payload.reversible);

  const requestedBy =
    readNonEmptyString(data.requestedBy) ??
    readNonEmptyString(approval.requestedBy) ??
    readNonEmptyString(payload.requestedBy) ??
    ev.senderName;

  const consumedPayloadKeys = new Set([
    'summary',
    'changes',
    'why',
    'basis',
    'ifDeclined',
    'reversible',
    'requestedBy',
    'scope',
    'branch',
    'requirement',
    'files',
    'quote',
    'at',
  ]);
  const extraFields: Array<{ readonly key: string; readonly value: string }> = [];
  for (const [k, v] of Object.entries(payload)) {
    if (consumedPayloadKeys.has(k) || v === undefined || v === null) continue;
    const formatted = typeof v === 'string' ? v : JSON.stringify(v);
    if (formatted && formatted !== '""' && formatted !== '{}') {
      extraFields.push({ key: k, value: formatted });
    }
  }

  return {
    summary,
    changes,
    why,
    ifDeclined,
    reversible,
    requestedBy,
    operation,
    extraFields,
  };
}

/** True when all 6 DEC-027 approval-card fields are present and non-empty. */
export function isCompleteApprovalDetails(details: StructuredApprovalDetails): boolean {
  return Boolean(
    details.summary &&
      details.changes &&
      details.why &&
      details.ifDeclined &&
      details.reversible &&
      details.requestedBy,
  );
}

/**
 * Classifies whether a thread event is machine/forge transport or a partial/unsubmitted proposal
 * that must NOT clutter the human messaging timeline as an incomplete approval card.
 */
export function isMachineOrPartialProposalEvent(
  ev: MessagingEvent,
  decided = false,
): boolean {
  const data = (ev.data ?? {}) as Record<string, unknown>;
  if (data.forgeQuery || data.forgeReply) return true;
  if (typeof data.forgeWriteId === 'string') return true;
  if (ev.kind !== 'proposal') return false;
  const hasDigest =
    typeof data.proposalDigest === 'string' && data.proposalDigest.trim().length > 0;
  if (!hasDigest) return true;
  if (decided) return false;
  return !isCompleteApprovalDetails(extractApprovalDetails(ev));
}

let messagingSingleton: VerdantMessagingStore | null = null;

export function getVerdantMessagingStore(): VerdantMessagingStore {
  if (!messagingSingleton) {
    messagingSingleton = new VerdantMessagingStore();
  }
  return messagingSingleton;
}

export function disposeVerdantMessagingStore(): void {
  if (!messagingSingleton) return;
  messagingSingleton.dispose();
  messagingSingleton = null;
}
