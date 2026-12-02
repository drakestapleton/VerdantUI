/**
 * Unified Verdant Messaging Store (`src/engine/verdantMessagingStore.ts`)
 *
 * Implements VerdantUI's complete modern messaging platform (`DEC-025`):
 *   - Every party topology:
 *       * `1-way` (single participant — private notes to self)
 *       * `2-way` (dyadic 1:1 — human-to-human, human-to-machine, machine-to-machine)
 *       * `n-way` (multi-party 3+ — RFC 9420 MLS epoch group threads)
 *   - Every actor matrix: `Self`, `H2H`, `H2M`, `M2M`.
 *   - First-class Contacts: human peers and synced Stitch/MCP helpers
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
  prismIdMatchesP256Key,
  prismIdMatchesP256KeySync,
  type SignedContactReturnAck,
  type HelperAccessDecision,
  type HelperCapability,
  type ProtectedResourceKind,
  type SignedContactInviteCard,
  type SignedPermissionGrant,
} from './verdantAccessControl';
import { matchingReturnAck, completeReturn, type PendingContactReturn } from './contactReturnState';
import {
  forgetMailbox,
  getVerdantStitchSyncClient,
  rememberMailbox,
  type StitchEventKind,
  type StitchParticipant,
  type StitchSyncSnapshot,
  type StitchThread,
  type StitchThreadCardinality,
  type StitchThreadEvent,
} from './verdantStitchSync';
import {
  canHelperAccessThreadForHuman,
  canHelperBeContactOfHuman,
  validateHelperSubthread,
  type HelperSubthreadKind,
} from './verdantHelperIsolation';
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
  /** Owner human Prism ID for `kind === 'agent'` helpers. */
  readonly ownerPrismId?: string;
  /** Grant ID when a foreign owner explicitly authorized this helper as a contact. */
  readonly contactGrantId?: string;
  readonly degree?: ContactDegree;
  readonly introducedBy?: string;
  readonly handle?: string;
  readonly tagline: string;
  readonly builtIn?: boolean;
  readonly online?: boolean;
  readonly verified?: boolean;
  readonly mutual?: boolean;
  readonly acceptedInviteExpiresAt?: string;
  readonly pendingContactReturn?: PendingContactReturn;
  readonly acceptedReturnInviteId?: string;
  readonly acceptedReturnAckDigest?: string;
  readonly p256?: JsonWebKey;
  readonly handshake?: 'awaiting-return' | 'connected';
  readonly acceptedInviteId?: string;
  readonly outgoingReturnAckDigests?: readonly string[];
}

export interface MessagingParticipant {
  readonly prismId: string;
  readonly name: string;
  readonly kind: ContactKind;
  readonly handle?: string;
  readonly ownerPrismId?: string;
  readonly contactGrantId?: string;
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
  readonly parentThreadId?: string;
  readonly subthreadKind?: HelperSubthreadKind;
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
  readonly contacts: readonly MessagingContact[];
  readonly threads: readonly MessagingThread[];
  readonly activeThreadId: string;
  readonly activeThread: MessagingThread | null;
  readonly activeEvents: readonly MessagingEvent[];
  readonly reactionsByEventId: Readonly<Record<string, readonly ReactionSummary[]>>;
  readonly spacePolicies: Readonly<Record<string, SpaceContextPolicy>>;
  readonly stitchConnected: boolean;
  readonly stitchHandle: string | null;
  readonly inviteUrl: string | null;
  readonly pendingContactInvite: SignedContactInviteCard | null;
  readonly pendingReturnInvite: {
    readonly contactName: string;
    readonly contactPrismId: string;
    readonly url: string;
  } | null;
  readonly contactInviteNotice: string | null;
  readonly helperGrants: readonly SignedPermissionGrant[];
  readonly totalUnread: number;
  readonly totalPendingApprovals: number;
  readonly spaceUnreadBySpaceId: Readonly<Record<string, number>>;
}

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

export const BUILTIN_CONTACTS: readonly MessagingContact[] = [];

const STORAGE_KEY = 'verdant_messaging_platform_v1';

interface PersistedState {
  readonly customContacts: readonly MessagingContact[];
  readonly localThreads: readonly {
    readonly id: string;
    readonly title: string;
    readonly spaceId?: string;
    readonly parentThreadId?: string;
    readonly subthreadKind?: HelperSubthreadKind;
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
  readonly issuedContactInvites?: readonly { readonly inviteId: string; readonly expiresAt: string }[];
}

export function isUnverifiedPhantomPrismId(prismId: string): boolean {
  return /^prism:[a-z0-9-]+-[0-9a-f]{6}$/.test(prismId);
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

function isSelfPlaceholderName(label: unknown): boolean {
  return typeof label === 'string' && /^you(\s*\(you\))?$/i.test(label.trim());
}

function sanitizeRemoteName(label: unknown, handle: string | undefined, prismId: string): string {
  if (typeof label === 'string') {
    const trimmed = label.replace(/\s*\(You\)$/i, '').trim();
    if (trimmed && !isSelfPlaceholderName(trimmed)) return trimmed;
  }
  return handle?.trim() || prismId;
}

/**
 * A join notice is sent only after the roster update is committed: the update succeeded and the
 * committed thread lists the contact. Its epoch is the committed epoch, never the proposed one, so a
 * held update (for example a recipient key that is missing) never claims a join that did not happen.
 */
export function joinNoticeAfterUpdate(
  res: { readonly ok: boolean },
  committedThreads: readonly { readonly id: string; readonly mlsEpoch: number; readonly participants: readonly { readonly prismId: string }[] }[],
  threadId: string,
  prismId: string,
): { readonly epoch: number; readonly participantCount: number } | null {
  if (!res.ok) return null;
  const t = committedThreads.find((x) => x.id === threadId);
  if (!t || !t.participants.some((p) => p.prismId === prismId)) return null;
  return { epoch: t.mlsEpoch, participantCount: t.participants.length };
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
          body: 'Private 1-way space for notes to yourself. Use "+ Add contact" above to invite people or helpers into any thread.',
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
  private stitchUnsub: (() => void) | null = null;
  private hashChangeHandler: (() => void) | null = null;
  private stitchSnap: StitchSyncSnapshot | null = null;
  private pendingContactInvite: SignedContactInviteCard | null = null;
  private lastAcceptedInviteId: string | null = null;
  private readonly preparingContactReturns = new Map<string, Promise<void>>();
  private pendingReturnInvite: {
    readonly contactName: string;
    readonly contactPrismId: string;
    readonly url: string;
  } | null = null;
  private contactInviteNotice: string | null = null;
  private transientAssistantDrafts = new Map<string, MessagingEvent>();
  private snapshot: MessagingSnapshot;
  private usePersistence: boolean;

  constructor(options: { readonly persist?: boolean; readonly attachStitch?: boolean } = {}) {
    this.usePersistence = options.persist !== false && typeof localStorage !== 'undefined';
    const initialUser: MessagingParticipant = {
      prismId: 'prism:you',
      name: 'You',
      kind: 'human',
    };
    this.state = this.loadPersisted(initialUser);
    if (options.attachStitch !== false && typeof window !== 'undefined') {
      const client = getVerdantStitchSyncClient();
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
    this.snapshot = this.buildSnapshot();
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
    return {
      prismId: stitchId || 'prism:you',
      name: handle ? `${handle} (You)` : 'You',
      kind: 'human',
      ...(handle ? { handle } : {}),
    };
  }

  private getViewerHumanIds(localUser: MessagingParticipant): Set<string> {
    return new Set([localUser.prismId, ...(this.stitchSnap?.linkedPrismIds ?? [])].filter(Boolean));
  }

  private getRevokedPrismIds(): Set<string> {
    const out = new Set<string>();
    for (const r of this.stitchSnap?.revokedHelpers ?? []) {
      if (r.targetPrismId) out.add(r.targetPrismId);
    }
    if (this.stitchUnsub !== null) {
      for (const id of getVerdantStitchSyncClient().getRevokedPrismIds()) {
        out.add(id);
      }
    }
    return out;
  }

  private resolveHelperOwner(
    prismId: string,
    localIds: ReadonlySet<string>,
    foreignHintOwnerPrismId?: string,
  ): string | null {
    // Verified local/owned helper authorization always wins.
    const fromAuthz = this.stitchSnap?.helperAuthorizations?.find(
      (a) => a.helperPrismId === prismId,
    )?.ownerPrismId;
    if (fromAuthz?.startsWith('prism:')) return fromAuthz;
    // Trusted helperOwners map from StitchSync (only populated from verified authorizations,
    // locally minted agents, or non-local helper profiles — never from thread rosters or grants).
    const fromOwners = this.stitchSnap?.helperOwners?.[prismId];
    if (fromOwners?.startsWith('prism:')) return fromOwners;
    // A remote substrate profile can attest a FOREIGN owner (narrowing access), never local ownership.
    const fromProfile = this.stitchSnap?.peerProfiles?.[prismId]?.ownerPrismId;
    if (fromProfile?.startsWith('prism:') && !localIds.has(fromProfile)) return fromProfile;
    // A caller-provided hint can only narrow access to a foreign owner, never elevate to local owner.
    if (foreignHintOwnerPrismId?.startsWith('prism:') && !localIds.has(foreignHintOwnerPrismId)) {
      return foreignHintOwnerPrismId;
    }
    const fromCustom = this.state.customContacts.find((c) => c.prismId === prismId)?.ownerPrismId;
    if (fromCustom?.startsWith('prism:') && (!this.isKnownRemoteAgent(prismId) || !localIds.has(fromCustom))) {
      return fromCustom;
    }
    return null;
  }

  private isKnownRemoteAgent(prismId: string): boolean {
    if (!this.stitchSnap) return false;
    if (this.stitchSnap.peerProfiles?.[prismId]?.kind === 'agent') return true;
    if (this.stitchSnap.peers?.some((p) => p.prismId === prismId && p.role === 'agent')) return true;
    if (this.stitchSnap.helperOwners?.[prismId]) return true;
    if (this.stitchSnap.helperAuthorizations?.some((a) => a.helperPrismId === prismId)) return true;
    for (const t of this.stitchSnap.threads ?? []) {
      if (t.participants.some((p) => p.prismId === prismId && p.kind === 'agent')) return true;
    }
    return false;
  }

  private buildContacts(localUser: MessagingParticipant): MessagingContact[] {
    const byPrismId = new Map<string, MessagingContact>();
    const localIds = this.getViewerHumanIds(localUser);
    const revokedIds = this.getRevokedPrismIds();
    const helperContactGrants = this.stitchSnap?.helperContactGrants ?? [];
    const isOnline = Boolean(this.stitchSnap?.ipnsConnected || this.stitchSnap?.connected);
    for (const c of BUILTIN_CONTACTS) byPrismId.set(c.prismId, c);
    for (const peer of this.stitchSnap?.peers ?? []) {
      if (localIds.has(peer.prismId)) continue;
      const isAgent = peer.role === 'agent';
      let ownerPrismId: string | undefined;
      let contactGrantId: string | undefined;
      if (isAgent) {
        const resolvedOwner = this.resolveHelperOwner(peer.prismId, localIds);
        const decision = canHelperBeContactOfHuman({
          helperPrismId: peer.prismId,
          helperOwnerPrismId: resolvedOwner,
          viewerHumanIds: localIds,
          helperContactGrants,
          revokedPrismIds: revokedIds,
        });
        if (!decision.ok) continue;
        ownerPrismId = resolvedOwner ?? (decision.basis === 'owner-contact-grant' ? decision.ownerPrismId : undefined);
        if (decision.basis === 'owner-contact-grant') contactGrantId = decision.grantId;
      }
      const hasEncryptedKey = Boolean(
        peer.hpkePublicKey || this.stitchSnap?.peerProfiles?.[peer.prismId]?.hpkePublicKey,
      );
      byPrismId.set(peer.prismId, {
        id: `peer-${peer.prismId}`,
        prismId: peer.prismId,
        name: this.displayName(peer.prismId, peer.label, isAgent ? 'agent' : 'human'),
        kind: isAgent ? 'agent' : 'human',
        ...(ownerPrismId ? { ownerPrismId } : {}),
        ...(contactGrantId ? { contactGrantId } : {}),
        tagline: hasEncryptedKey
          ? 'Encrypted messaging ready.'
          : isAgent
            ? 'Connected helper ready for threads.'
            : 'Connected person ready for threads.',
        online: isOnline || hasEncryptedKey,
      });
    }
    for (const t of this.stitchSnap?.threads ?? []) {
      for (const p of t.participants) {
        if (localIds.has(p.prismId) || byPrismId.has(p.prismId)) continue;
        let ownerPrismId: string | undefined;
        let contactGrantId: string | undefined;
        if (p.kind === 'agent') {
          const resolvedOwner = this.resolveHelperOwner(p.prismId, localIds);
          const decision = canHelperBeContactOfHuman({
            helperPrismId: p.prismId,
            helperOwnerPrismId: resolvedOwner,
            viewerHumanIds: localIds,
            helperContactGrants,
            revokedPrismIds: revokedIds,
          });
          if (!decision.ok) continue;
          ownerPrismId = resolvedOwner ?? (decision.basis === 'owner-contact-grant' ? decision.ownerPrismId : undefined);
          if (decision.basis === 'owner-contact-grant') contactGrantId = decision.grantId;
        }
        byPrismId.set(p.prismId, {
          id: `thread-peer-${p.prismId}`,
          prismId: p.prismId,
          name: this.displayName(p.prismId, p.label, p.kind),
          kind: p.kind,
          ...(ownerPrismId ? { ownerPrismId } : {}),
          ...(contactGrantId ? { contactGrantId } : {}),
          ...(p.githubHandle ? { handle: p.githubHandle } : {}),
          tagline:
            p.kind === 'agent'
              ? 'Connected helper ready for threads.'
              : 'Synced contact.',
          online: isOnline,
        });
      }
    }
    for (const grant of helperContactGrants) {
      if (localIds.has(grant.helperPrismId) || byPrismId.has(grant.helperPrismId)) continue;
      // Never pass untrusted grant.ownerPrismId as an owner override; owner must be independently known.
      const resolvedOwner = this.resolveHelperOwner(grant.helperPrismId, localIds);
      const decision = canHelperBeContactOfHuman({
        helperPrismId: grant.helperPrismId,
        helperOwnerPrismId: resolvedOwner,
        viewerHumanIds: localIds,
        helperContactGrants,
        revokedPrismIds: revokedIds,
      });
      if (!decision.ok) continue;
      const hasHpke = Boolean(this.stitchSnap?.peerProfiles?.[grant.helperPrismId]?.hpkePublicKey);
      byPrismId.set(grant.helperPrismId, {
        id: `grant-helper-${grant.helperPrismId}`,
        prismId: grant.helperPrismId,
        name: this.displayName(grant.helperPrismId, undefined, 'agent'),
        kind: 'agent',
        ...(resolvedOwner ? { ownerPrismId: resolvedOwner } : {}),
        ...(decision.basis === 'owner-contact-grant' ? { contactGrantId: decision.grantId } : {}),
        verified: true,
        tagline: hasHpke ? 'Encrypted messaging ready.' : 'Authorized helper contact.',
        online: isOnline || hasHpke,
      });
    }
    for (let custom of this.state.customContacts) {
      if (localIds.has(custom.prismId)) continue;
      if (custom.kind === 'agent') {
        if (revokedIds.has(custom.prismId)) continue;
        const resolvedOwner = this.resolveHelperOwner(custom.prismId, localIds, custom.ownerPrismId);
        const isRemote = this.isKnownRemoteAgent(custom.prismId);
        if ((resolvedOwner && !localIds.has(resolvedOwner)) || isRemote) {
          const decision = canHelperBeContactOfHuman({
            helperPrismId: custom.prismId,
            helperOwnerPrismId: resolvedOwner,
            viewerHumanIds: localIds,
            helperContactGrants,
            revokedPrismIds: revokedIds,
          });
          if (!decision.ok) continue;
        }
      }
      const existing = byPrismId.get(custom.prismId);
      const hasHpke = Boolean(
        this.stitchSnap?.peerProfiles?.[custom.prismId]?.hpkePublicKey ||
          existing?.tagline === 'Encrypted messaging ready.',
      );
      if (custom.handshake === 'awaiting-return' && !custom.pendingContactReturn &&
          custom.acceptedInviteId && custom.acceptedInviteExpiresAt &&
          Date.parse(custom.acceptedInviteExpiresAt) > Date.now()) {
        // Resume if the app closed after saving consent but before the return card finished signing.
        void this.prepareContactReturn(custom.prismId, custom.acceptedInviteId).catch(() => undefined);
      }
      const receipt = matchingReturnAck(custom, localIds, this.stitchSnap?.contactReturnAcks ?? []);
      if (receipt) {
        const previous = custom;
        custom = completeReturn(previous, receipt);
        this.state = {
          ...this.state,
          customContacts: this.state.customContacts.map(item => item === previous ? custom : item),
        };
        this.savePersisted();
      }
      const isMutuallyConnected = Boolean(custom.mutual || custom.handshake === 'connected');
      const isAwaitingReturn = custom.handshake === 'awaiting-return' && !isMutuallyConnected;
      const existingName =
        existing && !isSelfPlaceholderName(existing.name) ? existing.name : undefined;
      const sanitizedName = !isSelfPlaceholderName(custom.name) && custom.name.trim()
        ? custom.name.trim()
        : existingName || custom.handle?.trim() || custom.prismId;
      byPrismId.set(custom.prismId, {
        ...custom,
        name: sanitizedName,
        ...(isMutuallyConnected
          ? {
              verified: true,
              mutual: true,
              handshake: 'connected' as const,
              ...(hasHpke
                ? { tagline: 'Encrypted messaging ready.', online: true }
                : existing?.online
                  ? { online: true }
                  : {}),
            }
          : isAwaitingReturn
            ? {
                handshake: 'awaiting-return' as const,
                mutual: false,
                ...(hasHpke || existing?.online ? { online: true } : {}),
              }
            : isUnverifiedPhantomPrismId(custom.prismId)
              ? {
                  verified: false,
                  tagline: 'Unverified contact (no key) — remove and invite with a signed link.',
                }
              : hasHpke
                ? { tagline: 'Encrypted messaging ready.', online: true }
                : existing?.online
                  ? { online: true }
                  : {}),
      });
    }
    return Array.from(byPrismId.values());
  }

  /**
   * One display name per Prism ID. A specific label (from the event's participant record or
   * the peer's signed substrate profile) wins; generic agent or self placeholder labels never
   * replace a specific one.
   */
  private displayName(prismId: string, label: string | undefined, kind: string): string {
    const specific = (l: unknown): string | null =>
      typeof l === 'string' &&
      l.trim() &&
      l.trim() !== GENERIC_AGENT_LABEL &&
      !isSelfPlaceholderName(l)
        ? l.trim()
        : null;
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
    const parseReleaseSemver = (digest: string): [number, number, number] | null => {
      const m = /^verdantui-v(\d+)\.(\d+)\.(\d+)@/i.exec(digest);
      return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
    };
    const cmpSemver = (a: [number, number, number], b: [number, number, number]): number =>
      a[0] !== b[0] ? a[0] - b[0] : a[1] !== b[1] ? a[1] - b[1] : a[2] - b[2];

    const decided = new Set<string>();
    let latestReleaseSemver: [number, number, number] | null = null;
    for (const ev of events) {
      const d = typeof ev.data?.proposalDigest === 'string' ? ev.data.proposalDigest : null;
      if (d) {
        const sv = parseReleaseSemver(d);
        if (sv && (!latestReleaseSemver || cmpSemver(sv, latestReleaseSemver) > 0)) {
          latestReleaseSemver = sv;
        }
      }
      if ((ev.kind === 'approval' || ev.kind === 'frame-update') && d) {
        decided.add(d);
      }
    }
    const seenPending = new Set<string>();
    for (const ev of events) {
      if (ev.kind === 'proposal') {
        const d = typeof ev.data?.proposalDigest === 'string' ? ev.data.proposalDigest : null;
        if (!d || seenPending.has(d)) continue;
        const isDecided = decided.has(d);
        if (isMachineOrPartialProposalEvent(ev, isDecided)) continue;
        if (isDecided) continue;
        // Older release proposals superseded by a newer release version are no longer pending.
        const sv = parseReleaseSemver(d);
        if (sv && latestReleaseSemver && cmpSemver(sv, latestReleaseSemver) < 0) continue;
        seenPending.add(d);
      }
    }
    return seenPending.size;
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
        ...(p.ownerPrismId ? { ownerPrismId: p.ownerPrismId } : {}),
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
      const localIdSet = new Set([localUser.prismId, ...linkedPrismIds]);
      const localSelfLabels = new Set(
        [localUser.handle, localUser.name.replace(/\s*\(You\)$/i, ''), localUser.name]
          .filter((x): x is string => Boolean(x && x.trim()))
          .map((x) => x.trim().toLowerCase()),
      );
      const otherInTwoWay =
        participants.length === 2
          ? participants.find((p) => !localIdSet.has(p.prismId))
          : undefined;
      const rawTitle = st.title.trim();
      const resolvedTitle =
        otherInTwoWay &&
        (!rawTitle || isSelfPlaceholderName(rawTitle) || localSelfLabels.has(rawTitle.toLowerCase()))
          ? otherInTwoWay.name
          : st.title;
      threads.push({
        id: st.id,
        title: resolvedTitle,
        source: 'stitch',
        ...(mappedSpaceId ? { spaceId: mappedSpaceId } : {}),
        ...(st.parentThreadId ? { parentThreadId: st.parentThreadId } : {}),
        ...(st.subthreadKind ? { subthreadKind: st.subthreadKind } : {}),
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
        ...(lt.parentThreadId ? { parentThreadId: lt.parentThreadId } : {}),
        ...(lt.subthreadKind ? { subthreadKind: lt.subthreadKind } : {}),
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
    // Threads assigned to VerdantUI Space live inside that Space view, not in the Messages list.
    // Scope the Messages badge strictly to visible Messages threads so ghost counts never appear,
    // and surface Space unreads on each Space entry instead.
    const messageListThreads = threads.filter((t) => t.spaceId !== 'verdant-space:verdantui');
    const totalPendingApprovals = messageListThreads.reduce((sum, t) => sum + t.unreadPendingApprovals, 0);
    const totalUnread = messageListThreads.reduce((sum, t) => sum + t.unreadCount, 0);
    const spaceUnreadBySpaceId: Record<string, number> = {};
    for (const t of threads) {
      if (!t.spaceId) continue;
      const c = t.unreadCount + t.unreadPendingApprovals;
      if (c > 0) spaceUnreadBySpaceId[t.spaceId] = (spaceUnreadBySpaceId[t.spaceId] ?? 0) + c;
    }
    const inviteUrl =
      typeof window !== 'undefined' && this.stitchSnap?.connected
        ? getVerdantStitchSyncClient().getInviteUrl()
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
      contacts,
      threads,
      activeThreadId: activeId,
      activeThread,
      activeEvents,
      reactionsByEventId,
      spacePolicies: mergedSpacePolicies,
      stitchConnected: Boolean(this.stitchSnap?.connected || this.stitchSnap?.ipnsConnected),
      stitchHandle: this.stitchSnap?.config?.handle ?? null,
      inviteUrl,
      pendingContactInvite: this.pendingContactInvite,
      pendingReturnInvite: this.returnBanner(),
      contactInviteNotice: this.contactInviteNotice,
      helperGrants: this.state.helperGrants ?? [],
      totalUnread,
      totalPendingApprovals,
      spaceUnreadBySpaceId,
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
    readonly ownerPrismId?: string;
    readonly contactGrantId?: string;
    readonly degree?: ContactDegree;
    readonly introducedBy?: string;
    readonly handle?: string;
    readonly prismId?: string;
    readonly tagline?: string;
    readonly verified?: boolean;
    readonly mutual?: boolean;
    readonly acceptedInviteExpiresAt?: string;
    readonly p256?: JsonWebKey;
    readonly handshake?: 'awaiting-return' | 'connected';
    readonly acceptedInviteId?: string;
    readonly outgoingReturnAck?: SignedContactReturnAck;
  }): MessagingContact {
    const cleanName = params.name.trim();
    if (!cleanName) throw new Error('refused: contact name cannot be empty');
    const explicitId = params.prismId?.trim().startsWith('prism:') ? params.prismId.trim() : null;
    if (params.kind === 'human' && !explicitId) {
      throw new Error(
        'refused: human contact requires a signed Contact Invite card (cannot mint a made-up Prism ID)',
      );
    }
    if (params.kind === 'agent' && explicitId) {
      const localUser = this.resolveLocalUser();
      const localIds = this.getViewerHumanIds(localUser);
      const resolvedOwner = this.resolveHelperOwner(explicitId, localIds, params.ownerPrismId);
      const isRemote = this.isKnownRemoteAgent(explicitId);
      if ((resolvedOwner && !localIds.has(resolvedOwner)) || isRemote) {
        const decision = canHelperBeContactOfHuman({
          helperPrismId: explicitId,
          helperOwnerPrismId: resolvedOwner,
          viewerHumanIds: localIds,
          helperContactGrants: this.stitchSnap?.helperContactGrants ?? [],
          revokedPrismIds: this.getRevokedPrismIds(),
        });
        if (!decision.ok) {
          throw new Error(`refused ${decision.code}: ${decision.reason}`);
        }
      }
    }
    const slug =
      (params.handle || cleanName)
        .toLowerCase()
        .replace(/[^a-z0-9-]+/g, '-')
        .replace(/^-+|-+$/g, '') || 'contact';
    const prismId = explicitId ?? `prism:${slug}-${Math.random().toString(16).slice(2, 8)}`;
    const degree: ContactDegree = params.degree === 2 ? 2 : 1;
    const normalizedHandle = params.handle?.trim().toLowerCase();
    const hasP256 = Boolean(
      params.p256 &&
        typeof params.p256.x === 'string' &&
        params.p256.x.length > 0 &&
        typeof params.p256.y === 'string' &&
        params.p256.y.length > 0,
    );
    // T2: refuse a second entry for a known handle or public key
    for (const existing of this.state.customContacts) {
      if (existing.prismId === prismId) continue;
      if (
        normalizedHandle &&
        !isUnverifiedPhantomPrismId(existing.prismId) &&
        existing.handle?.trim().toLowerCase() === normalizedHandle
      ) {
        throw new Error(`refused: a contact with handle "${params.handle?.trim()}" already exists`);
      }
      if (
        hasP256 &&
        existing.p256?.x &&
        existing.p256?.y &&
        existing.p256.x === params.p256!.x &&
        existing.p256.y === params.p256!.y
      ) {
        throw new Error('refused: a contact with this public key already exists');
      }
    }
    const verified = params.kind === 'human' ? Boolean(params.verified && hasP256) : Boolean(params.verified ?? true);
    const contact: MessagingContact = {
      id: `contact-${prismId}`,
      prismId,
      name: cleanName,
      kind: params.kind,
      ...(params.ownerPrismId ? { ownerPrismId: params.ownerPrismId } : {}),
      ...(params.contactGrantId ? { contactGrantId: params.contactGrantId } : {}),
      degree,
      verified,
      ...(params.mutual !== undefined ? { mutual: params.mutual } : {}),
      ...(hasP256 ? { p256: params.p256 } : {}),
      ...(params.handshake ? { handshake: params.handshake } : {}),
      outgoingReturnAckDigests: [...new Set([
        ...(this.state.customContacts.find(c => c.prismId === prismId)?.outgoingReturnAckDigests ?? []),
        ...(params.outgoingReturnAck ? [params.outgoingReturnAck.digest] : []),
      ])],
      ...(params.acceptedInviteId ? { acceptedInviteId: params.acceptedInviteId } : {}),
      ...(params.acceptedInviteExpiresAt ? { acceptedInviteExpiresAt: params.acceptedInviteExpiresAt } : {}),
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
    };
    const customContacts = [
      ...this.state.customContacts.filter((c) => {
        if (c.prismId === contact.prismId) return false;
        if (
          verified &&
          normalizedHandle &&
          isUnverifiedPhantomPrismId(c.prismId) &&
          c.handle?.trim().toLowerCase() === normalizedHandle
        ) {
          return false;
        }
        return true;
      }),
      contact,
    ];
    if (params.outgoingReturnAck) {
      const ack = params.outgoingReturnAck;
      const next = {
        ...this.state,
        customContacts,
        issuedContactInvites: (this.state.issuedContactInvites ?? []).filter(item => item.inviteId !== ack.inviteId),
      };
      getVerdantStitchSyncClient().commitContactReturnAck(ack, next, this.usePersistence);
      this.state = next;
      this.recompute();
      return contact;
    }
    this.state = {
      ...this.state,
      customContacts,
    };
    this.savePersisted();
    this.recompute();
    return contact;
  }

  removeContact(prismId: string): void {
    forgetMailbox(prismId);
    getVerdantStitchSyncClient().forgetPendingContactReturnAcks(this.resolveLocalUser().prismId, prismId);
    const next = this.state.customContacts.filter((c) => c.prismId !== prismId);
    if (next.length === this.state.customContacts.length) return;
    this.state = { ...this.state, customContacts: next };
    this.savePersisted();
    this.recompute();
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
    readonly parentThreadId?: string;
    readonly subthreadKind?: HelperSubthreadKind;
  }): MessagingThread {
    const localUser = this.resolveLocalUser();
    const localIds = this.getViewerHumanIds(localUser);
    const revokedIds = this.getRevokedPrismIds();
    const helperContactGrants = this.stitchSnap?.helperContactGrants ?? [];
    const list: MessagingParticipant[] = [];
    const includeSelf =
      params.includeSelf !== undefined ? params.includeSelf : params.subthreadKind !== 'helper2helper';
    if (includeSelf) {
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

    const subCheck = validateHelperSubthread({
      participants: list,
      subthreadKind: params.subthreadKind,
      parentThreadId: params.parentThreadId,
      revokedPrismIds: revokedIds,
    });
    if (!subCheck.ok) {
      throw new Error(`refused ${subCheck.code}: ${subCheck.reason}`);
    }

    // Helper-to-human contact isolation: refuse admitting an unauthorized foreign helper into a
    // human-context thread containing localUser (while allowing M2M helper2helper subthreads).
    const hasHuman = list.some((p) => p.kind === 'human');
    if (hasHuman) {
      for (const p of list) {
        if (p.kind !== 'agent') continue;
        const resolvedOwner = this.resolveHelperOwner(p.prismId, localIds, p.ownerPrismId);
        const needsIsolationCheck =
          Boolean(resolvedOwner && !localIds.has(resolvedOwner)) ||
          this.isKnownRemoteAgent(p.prismId);
        if (needsIsolationCheck) {
          const decision = canHelperBeContactOfHuman({
            helperPrismId: p.prismId,
            helperOwnerPrismId: resolvedOwner,
            viewerHumanIds: localIds,
            helperContactGrants,
            revokedPrismIds: revokedIds,
          });
          if (!decision.ok) {
            throw new Error(`refused ${decision.code}: ${decision.reason}`);
          }
        }
      }
    }

    // T3: refuse any remote human participant without a bound key at thread creation
    for (const p of list) {
      if (p.kind !== 'human' || p.prismId === localUser.prismId) continue;
      const stored = this.state.customContacts.find((c) => c.prismId === p.prismId);
      const hasBoundKey =
        Boolean(stored?.p256 && prismIdMatchesP256KeySync(p.prismId, stored.p256)) ||
        Boolean(this.stitchSnap?.peerProfiles?.[p.prismId]?.hpkePublicKey);
      if (!hasBoundKey) {
        throw new Error(
          'refused ERR_UNVERIFIED_CONTACT: human participant has no bound key. Ask them for a signed Contact Invite link first.',
        );
      }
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

    // If connected over IPNS/Push or legacy stream and syncToStitch is enabled, publish live
    if (params.syncToStitch && (this.stitchSnap?.connected || this.stitchSnap?.ipnsConnected)) {
      const stitchParticipants: StitchParticipant[] = list.map((p) => ({
        prismId: p.prismId,
        kind: p.kind,
        label: sanitizeRemoteName(p.name, p.handle, p.prismId),
        ...(p.handle ? { githubHandle: p.handle } : {}),
        ...(p.ownerPrismId ? { ownerPrismId: p.ownerPrismId } : {}),
      }));
      void getVerdantStitchSyncClient()
        .createThread({
          title,
          participants: stitchParticipants,
          ...(params.parentThreadId ? { parentThreadId: params.parentThreadId } : {}),
          ...(params.subthreadKind ? { subthreadKind: params.subthreadKind } : {}),
        })
        .then((res) => {
          if (res.ok && res.thread) {
            if (params.spaceId) {
              this.assignThreadToSpace(res.thread.id, params.spaceId);
            }
            this.selectThread(res.thread.id);
          }
        });
      // Return optimistic placeholder metadata; Stitch SSE ingests the real thread immediately
      return {
        id: 'pending-stitch-thread',
        title,
        source: 'stitch',
        ...(params.spaceId ? { spaceId: params.spaceId } : {}),
        ...(params.parentThreadId ? { parentThreadId: params.parentThreadId } : {}),
        ...(params.subthreadKind ? { subthreadKind: params.subthreadKind } : {}),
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
          ...(params.parentThreadId ? { parentThreadId: params.parentThreadId } : {}),
          ...(params.subthreadKind ? { subthreadKind: params.subthreadKind } : {}),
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
      void getVerdantStitchSyncClient().updateThread({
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

  /**
   * Adds a contact and resolves with the committed result: ok only when the roster update is
   * committed and the committed thread lists the contact. A failed join notice does not undo a
   * committed membership, so the caller never repeats admission.
   */
  async addParticipantToThread(
    threadId: string,
    contact: MessagingContact,
  ): Promise<{ readonly ok: boolean; readonly epoch?: number; readonly error?: string; readonly noticeSent?: boolean }> {
    const now = new Date().toISOString();
    const localUser = this.resolveLocalUser();
    const localIds = this.getViewerHumanIds(localUser);
    const revokedIds = this.getRevokedPrismIds();
    if (revokedIds.has(contact.prismId) || getVerdantStitchSyncClient().isHelperRevoked(contact.prismId)) {
      return {
        ok: false,
        error: `ERR_HELPER_REVOKED: ${contact.name} (${contact.prismId}) is revoked and cannot be re-admitted.`,
      };
    }

    const stitchTarget = this.stitchSnap?.threads.find((t) => t.id === threadId);
    const localTarget = this.state.localThreads.find((t) => t.id === threadId);
    const targetSubthreadKind = stitchTarget?.subthreadKind ?? localTarget?.subthreadKind;
    const targetParticipants = stitchTarget?.participants ?? localTarget?.participants ?? [];

    if (targetSubthreadKind === 'helper2helper' && contact.kind === 'human') {
      return {
        ok: false,
        error: 'refused ERR_HELPER2HELPER_REQUIRES_AGENTS_ONLY: humans cannot be added to a helper2helper subthread.',
      };
    }

    // Helper-to-human contact & thread-scope isolation: refuse adding an unauthorized foreign
    // helper into a human-context thread unless covered by a valid `contact` grant OR a valid
    // `thread` grant bound to this exact `threadId` (within its `notAfterEpoch` bound).
    if (contact.kind === 'agent' && targetParticipants.some((p) => p.kind === 'human')) {
      const resolvedOwner = this.resolveHelperOwner(contact.prismId, localIds, contact.ownerPrismId);
      const needsIsolationCheck =
        Boolean(resolvedOwner && !localIds.has(resolvedOwner)) ||
        this.isKnownRemoteAgent(contact.prismId);
      if (needsIsolationCheck) {
        const decision = canHelperAccessThreadForHuman({
          helperPrismId: contact.prismId,
          helperOwnerPrismId: resolvedOwner,
          viewerHumanIds: localIds,
          threadId,
          threadEpoch: stitchTarget?.mlsEpoch ?? 1,
          helperContactGrants: this.stitchSnap?.helperContactGrants ?? [],
          revokedPrismIds: revokedIds,
        });
        if (!decision.ok) {
          return {
            ok: false,
            error: `refused ${decision.code}: ${decision.reason}`,
          };
        }
      }
    }

    // T3: a human participant without a bound key is never admitted to any thread (Stitch or local)
    if (contact.kind === 'human') {
      const stored = this.state.customContacts.find((c) => c.prismId === contact.prismId);
      const p256 = contact.p256 ?? stored?.p256;
      const hasBoundKey =
        (p256 ? await prismIdMatchesP256Key(contact.prismId, p256) : false) ||
        Boolean(this.stitchSnap?.peerProfiles?.[contact.prismId]?.hpkePublicKey);
      if (!hasBoundKey) {
        return {
          ok: false,
          error:
            'refused ERR_UNVERIFIED_CONTACT: human participant has no bound key. Ask them for a signed Contact Invite link first.',
        };
      }
    }

    // Live Stitch thread membership upgrade (1-way -> 2-way -> N-way with MLS epoch bump)
    if (stitchTarget) {
      if (stitchTarget.participants.some((p) => p.prismId === contact.prismId)) {
        return { ok: true, epoch: stitchTarget.mlsEpoch, noticeSent: false };
      }
      const nextParticipants: StitchParticipant[] = [
        ...stitchTarget.participants,
        {
          prismId: contact.prismId,
          kind: contact.kind,
          label: contact.name,
          ...(contact.handle ? { githubHandle: contact.handle } : {}),
          ...(contact.ownerPrismId ? { ownerPrismId: contact.ownerPrismId } : {}),
        },
      ];
      const nextThread: StitchThread = {
        ...stitchTarget,
        participants: nextParticipants,
        cardinality: toStitchCardinality(nextParticipants.length),
        mlsEpoch: stitchTarget.mlsEpoch + 1,
        updatedAt: now,
      };
      const client = getVerdantStitchSyncClient();
      const res = await client.updateThread(nextThread);
      const notice = joinNoticeAfterUpdate(res, client.getSnapshot().threads, threadId, contact.prismId);
      if (!notice) {
        return {
          ok: false,
          error: res.ok
            ? `${contact.name} was not admitted yet: the roster update is held (check that their key is enrolled).`
            : (res.error ?? 'Roster update failed.'),
        };
      }
      const sent = await client
        .sendEvent({
          threadId,
          kind: 'frame-update',
          body: `${contact.name} joined the thread (${deriveTopology(notice.participantCount)} · epoch ${notice.epoch}).`,
        })
        .catch(() => ({ ok: false }));
      return { ok: true, epoch: notice.epoch, noticeSent: sent.ok };
    }

    const idx = this.state.localThreads.findIndex((t) => t.id === threadId);
    if (idx === -1) return { ok: false, error: 'Thread not found.' };
    const target = this.state.localThreads[idx];
    if (target.participants.some((p) => p.prismId === contact.prismId)) {
      return { ok: true, epoch: target.mlsEpoch, noticeSent: false };
    }
    const nextParticipants: MessagingParticipant[] = [
      ...target.participants,
      {
        prismId: contact.prismId,
        name: contact.name,
        kind: contact.kind,
        ...(contact.handle ? { handle: contact.handle } : {}),
      },
    ];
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
    return { ok: true, epoch: target.mlsEpoch + 1, noticeSent: true };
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
      const client = getVerdantStitchSyncClient();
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
      const res = await getVerdantStitchSyncClient().sendEvent({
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
   * Generates a one-time signed JSContact Address Book invite URL (ZERO sync-channel leakage).
   * Accepting this invite adds the sender ONLY to the recipient's Address Book.
   */
  async createAddressBookInviteUrl(note?: string, inReplyTo?: string): Promise<string> {
    const localUser = this.resolveLocalUser();
    const client = getVerdantStitchSyncClient();
    const identity = await client.ensureIdentity(localUser.handle || localUser.name.replace(/ \(You\)$/, ''));
    const card = await createContactInviteCard(identity, {
      displayName: sanitizeRemoteName(localUser.name, localUser.handle, identity.prismId),
      kind: 'human',
      handle: localUser.handle,
      note,
      ipnsMailbox: client.getSnapshot().localIpnsName ?? undefined,
      ...(inReplyTo ? { inReplyTo } : {}),
    });
    if (!inReplyTo) {
      const nowMs = Date.now();
      const activeIssued = (this.state.issuedContactInvites ?? []).filter(
        (item) => Number.isFinite(Date.parse(item.expiresAt)) && Date.parse(item.expiresAt) > nowMs,
      );
      this.state = {
        ...this.state,
        issuedContactInvites: [...activeIssued, { inviteId: card.inviteId, expiresAt: card.expiresAt }],
      };
      this.savePersisted();
    }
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
    const revokedIds = this.getRevokedPrismIds();
    if (revokedIds.has(parsed.card.uid) || getVerdantStitchSyncClient().isHelperRevoked(parsed.card.uid)) return false;
    if (parsed.card.kind === 'agent') {
      const localIds = this.getViewerHumanIds(localUser);
      const decision = canHelperBeContactOfHuman({
        helperPrismId: parsed.card.uid,
        helperOwnerPrismId: this.resolveHelperOwner(parsed.card.uid, localIds),
        viewerHumanIds: localIds,
        helperContactGrants: this.stitchSnap?.helperContactGrants ?? [],
        revokedPrismIds: revokedIds,
      });
      if (!decision.ok) {
        this.pendingContactInvite = null;
        this.contactInviteNotice =
          'This helper cannot be added as a contact unless its owner authorizes it.';
        this.recompute();
        return false;
      }
    }

    const nowMs = Date.now();
    const replyToId = parsed.card.inReplyTo;
    const issued = this.state.issuedContactInvites ?? [];
    const matchedReturn = Boolean(
      replyToId &&
        issued.some(
          (item) =>
            item.inviteId === replyToId &&
            Number.isFinite(Date.parse(item.expiresAt)) &&
            Date.parse(item.expiresAt) >= nowMs,
        ),
    );
    // Idempotent replay: an already-connected contact with the same P-256 key is never downgraded
    const existingConnected = this.state.customContacts.find(
      (c) =>
        c.prismId === parsed.card.uid &&
        (c.mutual || c.handshake === 'connected') &&
        c.p256?.x === parsed.card.cryptoKeys.p256.x &&
        c.p256?.y === parsed.card.cryptoKeys.p256.y,
    );
    if (existingConnected && !matchedReturn) {
      void getVerdantStitchSyncClient().flushContactReturnAcks().catch(() => undefined);
      if (parsed.card.ipnsMailbox) {
        rememberMailbox(parsed.card.uid, parsed.card.ipnsMailbox);
        void getVerdantStitchSyncClient().pollIpnsMailboxesNow().catch(() => undefined);
      }
      this.pendingContactInvite = null;
      this.contactInviteNotice = `${existingConnected.name} is already connected in your Address Book.`;
      if (typeof window !== 'undefined' && window.location.hash.includes('contact-invite=')) {
        window.history.replaceState(null, '', `${window.location.pathname}${window.location.search}`);
      }
      this.recompute();
      return true;
    }

    if (matchedReturn && replyToId) {
      const client = getVerdantStitchSyncClient();
      try {
        const ack = await client.queueContactReturnAck({
          peerPrismId: parsed.card.uid, inviteId: replyToId, returnInviteId: parsed.card.inviteId,
        }, this.usePersistence, localUser.prismId);
        // Signing yielded control. Recheck the original invitation before the atomic store commit.
        if (!this.state.issuedContactInvites?.some(item => item.inviteId === replyToId
            && Date.parse(item.expiresAt) >= Date.now())) return false;
        this.addContact({
          outgoingReturnAck: ack,
          name: sanitizeRemoteName(parsed.card.name.full, parsed.card.handle, parsed.card.uid),
          kind: parsed.card.kind,
          degree: 1,
          handle: parsed.card.handle,
          prismId: parsed.card.uid,
          p256: parsed.card.cryptoKeys.p256,
          verified: true,
          mutual: true,
          handshake: 'connected',
          tagline: parsed.card.note || 'Connected mutually via signed Address Book cards.',
        });
      } catch {
        this.contactInviteNotice = 'The contact and return receipt could not be saved. Open this card again to retry.';
        this.recompute();
        return false;
      }
      if (parsed.card.ipnsMailbox) {
        rememberMailbox(parsed.card.uid, parsed.card.ipnsMailbox);
        void getVerdantStitchSyncClient().pollIpnsMailboxesNow().catch(() => undefined);
      }
      this.pendingContactInvite = null;
      this.contactInviteNotice = null;
      if (typeof window !== 'undefined' && window.location.hash.includes('contact-invite=')) {
        window.history.replaceState(null, '', `${window.location.pathname}${window.location.search}`);
      }
      this.savePersisted();
      void client.flushContactReturnAcks().catch(() => undefined);
      this.recompute();
      return true;
    }

    if (!parsed.card.inReplyTo) {
      const pending = this.state.customContacts.find(c =>
        c.prismId === parsed.card.uid && c.handshake === 'awaiting-return' &&
        c.acceptedInviteId === parsed.card.inviteId && c.p256?.x === parsed.card.cryptoKeys.p256.x &&
        c.p256?.y === parsed.card.cryptoKeys.p256.y);
      if (pending) {
        await this.prepareContactReturn(pending.prismId, parsed.card.inviteId);
        this.pendingContactInvite = null;
        this.contactInviteNotice = null;
        if (typeof window !== 'undefined' && window.location.hash.includes('contact-invite=')) {
          window.history.replaceState(null, '', window.location.pathname + window.location.search);
        }
        this.recompute();
        return true;
      }
    }
    this.contactInviteNotice = null;
    this.pendingContactInvite = parsed.card;
    this.recompute();
    return true;
  }

  dismissContactInviteNotice(): void {
    this.contactInviteNotice = null;
    this.recompute();
  }

  async createReturnInviteUrl(inReplyTo?: string): Promise<string> {
    const replyId = inReplyTo ?? this.lastAcceptedInviteId ?? undefined;
    return this.createAddressBookInviteUrl(undefined, replyId);
  }

  acceptPendingContactInvite(): MessagingContact | null {
    const card = this.pendingContactInvite;
    if (!card) return null;
    const revokedIds = this.getRevokedPrismIds();
    if (revokedIds.has(card.uid) || getVerdantStitchSyncClient().isHelperRevoked(card.uid)) {
      this.pendingContactInvite = null;
      this.recompute();
      return null;
    }
    if (card.kind === 'agent') {
      const localUser = this.resolveLocalUser();
      const localIds = this.getViewerHumanIds(localUser);
      const decision = canHelperBeContactOfHuman({
        helperPrismId: card.uid,
        helperOwnerPrismId: this.resolveHelperOwner(card.uid, localIds),
        viewerHumanIds: localIds,
        helperContactGrants: this.stitchSnap?.helperContactGrants ?? [],
        revokedPrismIds: revokedIds,
      });
      if (!decision.ok) {
        this.pendingContactInvite = null;
        this.contactInviteNotice =
          'This helper cannot be added as a contact unless its owner authorizes it.';
        this.recompute();
        return null;
      }
    }
    const existingSameKey = this.state.customContacts.find(
      (c) =>
        c.prismId === card.uid &&
        (c.mutual || c.handshake === 'connected') &&
        c.p256?.x === card.cryptoKeys.p256.x &&
        c.p256?.y === card.cryptoKeys.p256.y,
    );
    const preserveConnected = Boolean(existingSameKey);
    const contact = this.addContact({
      name: sanitizeRemoteName(card.name.full, card.handle, card.uid),
      kind: card.kind,
      degree: 1,
      handle: card.handle,
      prismId: card.uid,
      p256: card.cryptoKeys.p256,
      verified: true,
      mutual: preserveConnected,
      handshake: preserveConnected ? 'connected' : 'awaiting-return',
      acceptedInviteId: card.inviteId,
      acceptedInviteExpiresAt: card.expiresAt,
      tagline: preserveConnected
        ? existingSameKey!.tagline
        : card.note || 'Waiting to be added back — send your return card.',
    });
    this.lastAcceptedInviteId = card.inviteId;
    // Follow the signed sender's mailbox: their own signed profile there supplies their key.
    if (card.ipnsMailbox) {
      rememberMailbox(card.uid, card.ipnsMailbox);
      void getVerdantStitchSyncClient().pollIpnsMailboxesNow().catch(() => undefined);
    }
    this.pendingContactInvite = null;
    if (typeof window !== 'undefined' && window.location.hash.includes('contact-invite=')) {
      window.history.replaceState(null, '', `${window.location.pathname}${window.location.search}`);
    }
    if (!card.inReplyTo && !preserveConnected) {
      void this.prepareContactReturn(contact.prismId, card.inviteId).catch(() => undefined);
    }
    this.recompute();
    return contact;
  }

  private returnBanner(): MessagingSnapshot['pendingReturnInvite'] {
    const pending = this.state.customContacts.filter(c =>
      c.handshake === 'awaiting-return' && c.pendingContactReturn?.visible &&
      Date.parse(c.pendingContactReturn.expiresAt) > Date.now());
    const contact = pending.find(c => c.prismId === this.pendingReturnInvite?.contactPrismId) ?? pending.at(-1);
    const pair = contact?.pendingContactReturn;
    return contact && pair ? {contactName: contact.name, contactPrismId: contact.prismId, url: pair.url} : null;
  }

  private async prepareContactReturn(peer: string, originalId: string): Promise<void> {
    const key = JSON.stringify([peer, originalId]);
    const active = this.preparingContactReturns.get(key);
    if (active) return active;
    const issue = async (): Promise<void> => {
      const find = () => this.state.customContacts.find(c => c.prismId === peer &&
        c.handshake === 'awaiting-return' && c.acceptedInviteId === originalId);
      const initial = find();
      if (!initial) return;
      let pair = initial.pendingContactReturn;
      if (!pair || pair.originalInviteId !== originalId || Date.parse(pair.expiresAt) <= Date.now()) {
        const url = await this.createReturnInviteUrl(originalId);
        const parsed = await parseContactInviteFromHash(new URL(url).hash);
        if (!parsed?.ok || parsed.card.inReplyTo !== originalId || parsed.card.uid === peer) return;
        pair = {originalInviteId: originalId, returnInviteId: parsed.card.inviteId,
          localPrismId: parsed.card.uid, expiresAt: parsed.card.expiresAt, url, visible: true};
      }
      const current = find();
      // A delayed signer may finish after removal, replacement or another acceptance.
      if (current !== initial || !current.p256) return;
      const saved = {...pair, visible: true};
      this.state = {...this.state, customContacts: this.state.customContacts.map(c =>
        c === current ? {...c, pendingContactReturn: saved} : c)};
      this.savePersisted();
      this.pendingReturnInvite = {contactName: current.name, contactPrismId: peer, url: saved.url};
      this.recompute();
    };
    const work = Promise.resolve().then(issue);
    this.preparingContactReturns.set(key, work);
    try { await work; } finally { this.preparingContactReturns.delete(key); }
  }

  dismissPendingReturnInvite(): void {
    const banner = this.returnBanner();
    if (banner) {
      this.state = {...this.state, customContacts: this.state.customContacts.map(c =>
        c.prismId !== banner.contactPrismId || !c.pendingContactReturn ? c :
          {...c, pendingContactReturn: {...c.pendingContactReturn, visible: false}})};
      this.savePersisted();
    }
    this.pendingReturnInvite = null;
    this.recompute();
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
