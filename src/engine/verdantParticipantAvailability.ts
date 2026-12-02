/**
 * Pure Thread & Discussion Participant Availability Derivation
 * (`src/engine/verdantParticipantAvailability.ts`)
 *
 * Derives honest, cryptographically grounded availability for thread and Space
 * discussion participants without leaking non-members or promoting external
 * human helpers into local contacts (Spec B & Spec C).
 *
 * Precedence (deterministic, caller-injectable clock & thresholds):
 *   1. `revoked`      — revoked identity always dominates
 *   2. `isSelf`       — local device connectivity (honoring optional local manual override)
 *   3. `waiting-key`  — missing HPKE encryption key or held draft waiting for key
 *   4. `declaredStatus` — verified, sender-bound, non-expired `verdant/availability-status/1`
 *   5. Verified activity timestamp = max(peerLastSeenAt, profile.updatedAt, latestSignedThreadEventAt)
 *      - <= onlineMaxAgeMs (5m)   -> 'available' ("Online")
 *      - <= recentMaxAgeMs (30m)  -> 'recent'    ("Active recently")
 *      - <= awayMaxAgeMs (24h)    -> 'away'      ("Away")
 *      - > awayMaxAgeMs or none   -> 'offline'   ("Offline")
 *
 * A silent peer with a cached HPKE public key is ALWAYS `'offline'` (never `'available'`).
 */

import { keyOrderConflict } from '../generated/studio/history-envelope.mjs';

export const AVAILABILITY_STATUS_SCHEMA = 'verdant/availability-status/1' as const;

export type ParticipantAvailabilityStatus =
  | 'available'
  | 'recent'
  | 'busy'
  | 'away'
  | 'offline'
  | 'waiting-key'
  | 'revoked';

export type DeclaredAvailabilityValue = 'available' | 'busy' | 'away';

export interface AvailabilityThresholdsMs {
  readonly onlineMaxAgeMs: number;
  readonly recentMaxAgeMs: number;
  readonly awayMaxAgeMs: number;
}

export const DEFAULT_AVAILABILITY_THRESHOLDS_MS: AvailabilityThresholdsMs = {
  onlineMaxAgeMs: 5 * 60_000,
  recentMaxAgeMs: 30 * 60_000,
  awayMaxAgeMs: 24 * 60 * 60_000,
};

/** Small tolerance for normal peer clock skew while blocking far-future timestamp forgery. */
const MAX_FUTURE_SKEW_MS = 60_000;

const GENERIC_AGENT_LABEL = 'Verdant Agent';

/**
 * Optional additive signed wire payload (`verdant/availability-status/1`).
 * Top-level keys `{ schema, prismId, availability, updatedAt, expiresAt }` all start
 * with distinct lowercase ASCII letters, guaranteeing `keyOrderConflict === null`.
 */
export interface SignedAvailabilityStatus {
  readonly schema: typeof AVAILABILITY_STATUS_SCHEMA;
  readonly prismId: string;
  readonly availability: DeclaredAvailabilityValue;
  readonly updatedAt: string;
  readonly expiresAt: string;
}

export type VerifyAvailabilityStatusCode =
  | 'ERR_INVALID_AVAILABILITY'
  | 'ERR_KEY_ORDER'
  | 'ERR_SPOOFED_AVAILABILITY'
  | 'ERR_HELPER_REVOKED';

export type VerifyAvailabilityStatusResult =
  | { readonly ok: true; readonly status: SignedAvailabilityStatus }
  | { readonly ok: false; readonly code: VerifyAvailabilityStatusCode; readonly reason: string };

const VALID_DECLARED_VALUES = new Set<string>(['available', 'busy', 'away']);

/**
 * Validates a `verdant/availability-status/1` payload with strict outer-envelope
 * cryptographic sender binding (`envelopeSenderPrismId === status.prismId`) and
 * revocation dominance (`ERR_HELPER_REVOKED`).
 */
export function verifySignedAvailabilityStatus(params: {
  readonly status: unknown;
  readonly envelopeSenderPrismId: string;
  readonly revokedPrismIds?: ReadonlySet<string>;
}): VerifyAvailabilityStatusResult {
  const { status, envelopeSenderPrismId, revokedPrismIds } = params;
  if (!status || typeof status !== 'object' || Array.isArray(status)) {
    return {
      ok: false,
      code: 'ERR_INVALID_AVAILABILITY',
      reason: 'refused ERR_INVALID_AVAILABILITY: availability status must be an object',
    };
  }
  const conflict = keyOrderConflict(status);
  if (conflict) {
    return {
      ok: false,
      code: 'ERR_KEY_ORDER',
      reason: `refused ERR_KEY_ORDER: locale-ambiguous key pair (${conflict[0]}, ${conflict[1]})`,
    };
  }
  const rec = status as Record<string, unknown>;
  if (rec.schema !== AVAILABILITY_STATUS_SCHEMA) {
    return {
      ok: false,
      code: 'ERR_INVALID_AVAILABILITY',
      reason: 'refused ERR_INVALID_AVAILABILITY: unsupported availability status schema',
    };
  }
  if (typeof rec.prismId !== 'string' || !rec.prismId.startsWith('prism:')) {
    return {
      ok: false,
      code: 'ERR_INVALID_AVAILABILITY',
      reason: 'refused ERR_INVALID_AVAILABILITY: missing or invalid prismId',
    };
  }
  if (typeof rec.availability !== 'string' || !VALID_DECLARED_VALUES.has(rec.availability)) {
    return {
      ok: false,
      code: 'ERR_INVALID_AVAILABILITY',
      reason: 'refused ERR_INVALID_AVAILABILITY: availability must be available, busy, or away',
    };
  }
  if (typeof rec.updatedAt !== 'string' || typeof rec.expiresAt !== 'string') {
    return {
      ok: false,
      code: 'ERR_INVALID_AVAILABILITY',
      reason: 'refused ERR_INVALID_AVAILABILITY: updatedAt and expiresAt must be ISO timestamps',
    };
  }
  const updatedMs = Date.parse(rec.updatedAt);
  const expiresMs = Date.parse(rec.expiresAt);
  if (!Number.isFinite(updatedMs) || !Number.isFinite(expiresMs) || expiresMs <= updatedMs) {
    return {
      ok: false,
      code: 'ERR_INVALID_AVAILABILITY',
      reason: 'refused ERR_INVALID_AVAILABILITY: invalid or non-positive availability TTL window',
    };
  }
  if (!envelopeSenderPrismId || !envelopeSenderPrismId.startsWith('prism:')) {
    return {
      ok: false,
      code: 'ERR_SPOOFED_AVAILABILITY',
      reason: 'refused ERR_SPOOFED_AVAILABILITY: missing verified outer envelope senderPrismId',
    };
  }
  if (revokedPrismIds?.has(envelopeSenderPrismId)) {
    return {
      ok: false,
      code: 'ERR_HELPER_REVOKED',
      reason: `refused ERR_HELPER_REVOKED: revoked identity ${envelopeSenderPrismId} cannot publish availability`,
    };
  }
  if (envelopeSenderPrismId !== rec.prismId) {
    return {
      ok: false,
      code: 'ERR_SPOOFED_AVAILABILITY',
      reason: `refused ERR_SPOOFED_AVAILABILITY: envelope sender ${envelopeSenderPrismId} cannot declare availability for ${rec.prismId}`,
    };
  }
  if (revokedPrismIds?.has(rec.prismId)) {
    return {
      ok: false,
      code: 'ERR_HELPER_REVOKED',
      reason: `refused ERR_HELPER_REVOKED: availability status for revoked identity ${rec.prismId}`,
    };
  }
  return {
    ok: true,
    status: {
      schema: AVAILABILITY_STATUS_SCHEMA,
      prismId: rec.prismId,
      availability: rec.availability as DeclaredAvailabilityValue,
      updatedAt: rec.updatedAt,
      expiresAt: rec.expiresAt,
    },
  };
}

export interface DeriveParticipantAvailabilityInput {
  readonly prismId: string;
  readonly isSelf?: boolean;
  readonly selfConnected?: boolean;
  readonly localManualStatus?: DeclaredAvailabilityValue | null;
  readonly isRevoked?: boolean;
  readonly isWaitingForKey?: boolean;
  readonly hasHpkeKey?: boolean;
  readonly declaredStatus?: SignedAvailabilityStatus | null;
  readonly peerLastSeenAt?: string | null;
  readonly profileUpdatedAt?: string | null;
  readonly latestThreadEventAt?: string | null;
  readonly inboundReach?: string | null;
  readonly nowMs?: number;
  readonly thresholdsMs?: AvailabilityThresholdsMs;
}

export interface DerivedParticipantAvailability {
  readonly status: ParticipantAvailabilityStatus;
  readonly label: string;
  readonly detail: string;
  readonly lastActiveAt: string | null;
  readonly isOnline: boolean;
}

function parseTimestampWithinClockSkew(iso: string | null | undefined, nowMs: number): number | null {
  if (typeof iso !== 'string' || !iso.trim()) return null;
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return null;
  if (ms > nowMs + MAX_FUTURE_SKEW_MS) return null;
  return ms;
}

function pickLatestVerifiedTimestamp(
  candidates: readonly (string | null | undefined)[],
  nowMs: number,
): { readonly ms: number; readonly iso: string } | null {
  let bestMs = Number.NEGATIVE_INFINITY;
  let bestIso: string | null = null;
  for (const iso of candidates) {
    const ms = parseTimestampWithinClockSkew(iso, nowMs);
    if (ms !== null && ms > bestMs) {
      bestMs = ms;
      bestIso = iso!;
    }
  }
  return bestIso !== null ? { ms: bestMs, iso: bestIso } : null;
}

function formatRecentMinutesDetail(ageMs: number): string {
  if (ageMs < 60_000) return 'Active just now';
  const mins = Math.max(1, Math.floor(ageMs / 60_000));
  return `Active ${mins}m ago`;
}

function formatAwayDetail(ageMs: number): string {
  if (ageMs < 60 * 60_000) {
    const mins = Math.max(1, Math.floor(ageMs / 60_000));
    return `Last seen ${mins}m ago`;
  }
  const hours = Math.max(1, Math.floor(ageMs / (60 * 60_000)));
  return `Last seen ${hours}h ago`;
}

function isUsableDeclaredStatus(
  declared: SignedAvailabilityStatus | null | undefined,
  prismId: string,
  nowMs: number,
): declared is SignedAvailabilityStatus {
  if (!declared || declared.schema !== AVAILABILITY_STATUS_SCHEMA) return false;
  if (declared.prismId !== prismId) return false;
  if (!VALID_DECLARED_VALUES.has(declared.availability)) return false;
  const updatedMs = Date.parse(declared.updatedAt);
  const expiresMs = Date.parse(declared.expiresAt);
  if (!Number.isFinite(updatedMs) || !Number.isFinite(expiresMs) || expiresMs <= updatedMs) {
    return false;
  }
  return nowMs <= expiresMs;
}

/**
 * Pure deterministic availability derivation across all 7 states.
 */
export function deriveParticipantAvailability(
  input: DeriveParticipantAvailabilityInput,
): DerivedParticipantAvailability {
  const nowMs = input.nowMs ?? Date.now();
  const thresholds = input.thresholdsMs ?? DEFAULT_AVAILABILITY_THRESHOLDS_MS;

  // 1. Revocation always dominates every other signal.
  if (input.isRevoked) {
    return {
      status: 'revoked',
      label: 'Revoked',
      detail: 'Access revoked',
      lastActiveAt: null,
      isOnline: false,
    };
  }

  // 2. Local viewer self-state.
  if (input.isSelf) {
    if (!input.selfConnected) {
      return {
        status: 'offline',
        label: 'Offline',
        detail: 'Not connected',
        lastActiveAt: null,
        isOnline: false,
      };
    }
    if (input.localManualStatus === 'busy') {
      return {
        status: 'busy',
        label: 'Busy',
        detail: 'This device',
        lastActiveAt: new Date(nowMs).toISOString(),
        isOnline: false,
      };
    }
    if (input.localManualStatus === 'away') {
      return {
        status: 'away',
        label: 'Away',
        detail: 'This device',
        lastActiveAt: new Date(nowMs).toISOString(),
        isOnline: false,
      };
    }
    return {
      status: 'available',
      label: 'Online',
      detail: 'This device',
      lastActiveAt: new Date(nowMs).toISOString(),
      isOnline: true,
    };
  }

  // 3. Missing encryption key or held draft waiting for key dominates cached profile/status.
  if (input.isWaitingForKey || !input.hasHpkeKey) {
    return {
      status: 'waiting-key',
      label: 'Waiting for key',
      detail: 'Messages wait until their key arrives',
      lastActiveAt: null,
      isOnline: false,
    };
  }

  const latest = pickLatestVerifiedTimestamp(
    [input.peerLastSeenAt, input.profileUpdatedAt, input.latestThreadEventAt],
    nowMs,
  );
  const lastActiveAt = latest?.iso ?? null;

  // 4. Valid, sender-bound, non-expired declared status (`verdant/availability-status/1`).
  if (isUsableDeclaredStatus(input.declaredStatus, input.prismId, nowMs)) {
    const declared = input.declaredStatus;
    if (declared.availability === 'available') {
      const detail =
        latest !== null
          ? formatRecentMinutesDetail(Math.max(0, nowMs - latest.ms))
          : 'Available now';
      return {
        status: 'available',
        label: 'Online',
        detail,
        lastActiveAt,
        isOnline: true,
      };
    }
    if (declared.availability === 'busy') {
      return {
        status: 'busy',
        label: 'Busy',
        detail: 'Busy right now',
        lastActiveAt,
        isOnline: false,
      };
    }
    return {
      status: 'away',
      label: 'Away',
      detail: 'Set to away',
      lastActiveAt,
      isOnline: false,
    };
  }

  // 5. Verified activity timestamp derivation (silent peer with cached HPKE key -> offline).
  if (latest !== null) {
    const ageMs = Math.max(0, nowMs - latest.ms);
    if (ageMs <= thresholds.onlineMaxAgeMs) {
      return {
        status: 'available',
        label: 'Online',
        detail: formatRecentMinutesDetail(ageMs),
        lastActiveAt,
        isOnline: true,
      };
    }
    if (ageMs <= thresholds.recentMaxAgeMs) {
      return {
        status: 'recent',
        label: 'Active recently',
        detail: formatRecentMinutesDetail(ageMs),
        lastActiveAt,
        isOnline: false,
      };
    }
    if (ageMs <= thresholds.awayMaxAgeMs) {
      return {
        status: 'away',
        label: 'Away',
        detail: formatAwayDetail(ageMs),
        lastActiveAt,
        isOnline: false,
      };
    }
  }

  return {
    status: 'offline',
    label: 'Offline',
    detail: input.inboundReach === 'push' ? 'Reachable when back' : 'Not recently active',
    lastActiveAt,
    isOnline: false,
  };
}

export interface ThreadParticipantInput {
  readonly prismId: string;
  readonly kind: 'human' | 'agent';
  readonly label?: string;
  readonly name?: string;
  readonly handle?: string;
  readonly githubHandle?: string;
}

export interface ProjectThreadParticipantsInput {
  readonly thread: {
    readonly id: string;
    readonly participants: readonly ThreadParticipantInput[];
  };
  readonly localPrismId: string | null;
  readonly linkedPrismIds?: readonly string[];
  readonly selfConnected: boolean;
  readonly localManualStatus?: DeclaredAvailabilityValue | null;
  readonly contacts?: readonly {
    readonly id?: string;
    readonly prismId: string;
    readonly name?: string;
    readonly kind?: 'human' | 'agent';
  }[];
  readonly peers?: readonly {
    readonly prismId: string;
    readonly label?: string;
    readonly hpkePublicKey?: string;
  }[];
  readonly peerProfiles?: Readonly<
    Record<
      string,
      {
        readonly prismId?: string;
        readonly label?: string;
        readonly hpkePublicKey?: string;
        readonly updatedAt?: string;
        readonly inboundReach?: string;
      }
    >
  >;
  readonly peerLastSeenAt?: Readonly<Record<string, string>>;
  readonly peerAvailability?: Readonly<Record<string, SignedAvailabilityStatus>>;
  readonly eventsByThread?: Readonly<
    Record<string, readonly { readonly senderPrismId: string; readonly at: string }[]>
  >;
  readonly viewerThreads?: readonly {
    readonly id: string;
    readonly participants: readonly { readonly prismId: string }[];
  }[];
  readonly heldDrafts?: readonly {
    readonly threadId: string;
    readonly waitingFor: readonly string[];
  }[];
  readonly revokedPrismIds?: ReadonlySet<string>;
  readonly revokedHelpers?: readonly { readonly targetPrismId: string }[];
  readonly helperAuthorizations?: readonly {
    readonly ownerPrismId: string;
    readonly helperPrismId: string;
    readonly label?: string;
  }[];
  readonly ownHelperPrismIds?: ReadonlySet<string>;
  readonly nowMs?: number;
  readonly thresholdsMs?: AvailabilityThresholdsMs;
}

export interface ProjectedThreadParticipant {
  readonly prismId: string;
  readonly displayName: string;
  readonly kind: 'human' | 'agent';
  readonly handle?: string;
  readonly isSelf: boolean;
  readonly isOwnHelper: boolean;
  readonly ownerPrismId?: string;
  readonly ownerLabel?: string;
  readonly canDirectMessage: boolean;
  readonly availability: DerivedParticipantAvailability;
}

export interface ThreadParticipantsProjection {
  readonly threadId: string;
  readonly people: readonly ProjectedThreadParticipant[];
  readonly helpers: readonly ProjectedThreadParticipant[];
  readonly all: readonly ProjectedThreadParticipant[];
  readonly totalCount: number;
  readonly onlineCount: number;
  readonly waitingKeyCount: number;
  readonly displayNameByPrismId: Readonly<Record<string, string>>;
}

const STATUS_SORT_RANK: Readonly<Record<ParticipantAvailabilityStatus, number>> = {
  available: 0,
  recent: 1,
  busy: 2,
  away: 3,
  offline: 4,
  'waiting-key': 5,
  revoked: 6,
};

function isSelfPlaceholderLabel(label: unknown): boolean {
  return typeof label === 'string' && /^you(\s*\(you\))?$/i.test(label.trim());
}

function specificName(candidate: unknown): string | null {
  if (typeof candidate !== 'string') return null;
  const trimmed = candidate.replace(/\s*\(You\)$/i, '').trim();
  if (!trimmed || trimmed === GENERIC_AGENT_LABEL || isSelfPlaceholderLabel(trimmed)) {
    return null;
  }
  return trimmed;
}

function compareTextStable(a: string, b: string): number {
  const al = a.toLowerCase();
  const bl = b.toLowerCase();
  if (al < bl) return -1;
  if (al > bl) return 1;
  return a < b ? -1 : a > b ? 1 : 0;
}

function compareProjectedParticipants(
  a: ProjectedThreadParticipant,
  b: ProjectedThreadParticipant,
): number {
  if (a.isSelf !== b.isSelf) return a.isSelf ? -1 : 1;
  const rankDiff =
    STATUS_SORT_RANK[a.availability.status] - STATUS_SORT_RANK[b.availability.status];
  if (rankDiff !== 0) return rankDiff;
  const nameDiff = compareTextStable(a.displayName, b.displayName);
  if (nameDiff !== 0) return nameDiff;
  return a.prismId < b.prismId ? -1 : a.prismId > b.prismId ? 1 : 0;
}

/**
 * Pure, read-only projection of a thread's participants with verified availability,
 * display-name resolution, Spec B helper ownership annotations, and stable sorting.
 *
 * Strictly scoped to `thread.participants` — never includes non-members and never
 * mutates `contacts` or any caller-owned object.
 */
export function projectThreadParticipantsWithAvailability(
  input: ProjectThreadParticipantsInput,
): ThreadParticipantsProjection {
  const nowMs = input.nowMs ?? Date.now();
  const localIdSet = new Set<string>(
    [input.localPrismId, ...(input.linkedPrismIds ?? [])].filter((x): x is string => Boolean(x)),
  );

  const revokedSet = new Set<string>(input.revokedPrismIds ?? []);
  for (const r of input.revokedHelpers ?? []) {
    if (r.targetPrismId) revokedSet.add(r.targetPrismId);
  }

  const contactByPrism = new Map<
    string,
    { readonly id?: string; readonly prismId: string; readonly name?: string; readonly kind?: 'human' | 'agent' }
  >();
  for (const c of input.contacts ?? []) {
    contactByPrism.set(c.prismId, c);
  }

  const peerByPrism = new Map<
    string,
    { readonly prismId: string; readonly label?: string; readonly hpkePublicKey?: string }
  >();
  for (const peer of input.peers ?? []) {
    peerByPrism.set(peer.prismId, peer);
  }

  const authzByHelper = new Map<
    string,
    { readonly ownerPrismId: string; readonly helperPrismId: string; readonly label?: string }
  >();
  for (const authz of input.helperAuthorizations ?? []) {
    authzByHelper.set(authz.helperPrismId, authz);
  }

  const waitingForSet = new Set<string>();
  for (const draft of input.heldDrafts ?? []) {
    if (draft.threadId !== input.thread.id) continue;
    for (const pid of draft.waitingFor) waitingForSet.add(pid);
  }

  // Deduplicate strictly within thread.participants (zero leakage of non-members).
  const memberParticipants: ThreadParticipantInput[] = [];
  const memberIdSet = new Set<string>();
  for (const p of input.thread.participants) {
    if (!p.prismId || memberIdSet.has(p.prismId)) continue;
    memberIdSet.add(p.prismId);
    memberParticipants.push(p);
  }

  // Collect latest signed thread event timestamp per member across viewer-visible threads.
  const latestEventAtByPrism = new Map<string, { readonly ms: number; readonly iso: string }>();
  const allowedThreadIds = new Set<string>([input.thread.id]);
  if (input.viewerThreads) {
    for (const vt of input.viewerThreads) {
      if (vt.participants.some((m) => localIdSet.has(m.prismId))) {
        allowedThreadIds.add(vt.id);
      }
    }
  } else if (input.eventsByThread) {
    for (const tid of Object.keys(input.eventsByThread)) {
      allowedThreadIds.add(tid);
    }
  }
  if (input.eventsByThread) {
    for (const tid of allowedThreadIds) {
      for (const ev of input.eventsByThread[tid] ?? []) {
        if (!memberIdSet.has(ev.senderPrismId)) continue;
        const ms = parseTimestampWithinClockSkew(ev.at, nowMs);
        if (ms === null) continue;
        const prev = latestEventAtByPrism.get(ev.senderPrismId);
        if (!prev || ms > prev.ms) {
          latestEventAtByPrism.set(ev.senderPrismId, { ms, iso: ev.at });
        }
      }
    }
  }

  const participantByPrism = new Map<string, ThreadParticipantInput>(
    memberParticipants.map((p) => [p.prismId, p]),
  );

  const resolveDisplayName = (prismId: string): string => {
    if (localIdSet.has(prismId)) return 'You';
    const contact = contactByPrism.get(prismId);
    const profile = input.peerProfiles?.[prismId];
    const participant = participantByPrism.get(prismId);
    const peer = peerByPrism.get(prismId);
    const authz = authzByHelper.get(prismId);
    return (
      specificName(contact?.name) ??
      specificName(profile?.label) ??
      specificName(participant?.name) ??
      specificName(participant?.label) ??
      specificName(authz?.label) ??
      specificName(peer?.label) ??
      participant?.handle?.trim() ??
      participant?.githubHandle?.trim() ??
      prismId
    );
  };

  const people: ProjectedThreadParticipant[] = [];
  const helpers: ProjectedThreadParticipant[] = [];
  const displayNameByPrismId: Record<string, string> = {};

  for (const p of memberParticipants) {
    const isSelf = localIdSet.has(p.prismId);
    const isRevoked = !isSelf && revokedSet.has(p.prismId);
    const profile = input.peerProfiles?.[p.prismId];
    const peer = peerByPrism.get(p.prismId);
    const hasHpkeKey = Boolean(profile?.hpkePublicKey || peer?.hpkePublicKey);
    const availability = deriveParticipantAvailability({
      prismId: p.prismId,
      isSelf,
      selfConnected: input.selfConnected,
      localManualStatus: input.localManualStatus,
      isRevoked,
      isWaitingForKey: !isSelf && waitingForSet.has(p.prismId),
      hasHpkeKey,
      declaredStatus: input.peerAvailability?.[p.prismId] ?? null,
      peerLastSeenAt: input.peerLastSeenAt?.[p.prismId] ?? null,
      profileUpdatedAt: profile?.updatedAt ?? null,
      latestThreadEventAt: latestEventAtByPrism.get(p.prismId)?.iso ?? null,
      inboundReach: profile?.inboundReach ?? null,
      nowMs,
      thresholdsMs: input.thresholdsMs,
    });

    const displayName = resolveDisplayName(p.prismId);
    displayNameByPrismId[p.prismId] = displayName;

    let isOwnHelper = false;
    let ownerPrismId: string | undefined;
    let ownerLabel: string | undefined;
    if (p.kind === 'agent') {
      const authz = authzByHelper.get(p.prismId);
      if (authz) {
        if (localIdSet.has(authz.ownerPrismId)) {
          isOwnHelper = true;
        } else {
          isOwnHelper = false;
          ownerPrismId = authz.ownerPrismId;
          ownerLabel = resolveDisplayName(authz.ownerPrismId);
        }
      } else if (input.ownHelperPrismIds?.has(p.prismId)) {
        isOwnHelper = true;
      }
    }

    const canDirectMessage = !isSelf && !isRevoked && (p.kind === 'human' || isOwnHelper);
    const handle = p.handle ?? p.githubHandle;

    const projected: ProjectedThreadParticipant = {
      prismId: p.prismId,
      displayName,
      kind: p.kind,
      ...(handle ? { handle } : {}),
      isSelf,
      isOwnHelper,
      ...(ownerPrismId ? { ownerPrismId } : {}),
      ...(ownerLabel ? { ownerLabel } : {}),
      canDirectMessage,
      availability,
    };

    if (p.kind === 'agent') {
      helpers.push(projected);
    } else {
      people.push(projected);
    }
  }

  people.sort(compareProjectedParticipants);
  helpers.sort(compareProjectedParticipants);
  const all = [...people, ...helpers];
  const onlineCount = all.filter((p) => p.availability.status === 'available').length;
  const waitingKeyCount = all.filter((p) => p.availability.status === 'waiting-key').length;

  return {
    threadId: input.thread.id,
    people,
    helpers,
    all,
    totalCount: all.length,
    onlineCount,
    waitingKeyCount,
    displayNameByPrismId,
  };
}
