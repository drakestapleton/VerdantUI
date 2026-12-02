/**
 * Helper-to-Human Contact Isolation, Scoped Grants & `helper2helper` Subthread Policy
 * (`src/engine/verdantHelperIsolation.ts`)
 *
 * Single pure deterministic policy module shared identically across:
 *   - Browser Address Book & messaging store (`src/engine/verdantMessagingStore.ts`)
 *   - Live sync layer (`src/engine/verdantStitchSync.ts`)
 *   - MCP helper runtime (`scripts/verdant-mcp-server.ts`)
 *
 * Mirrors the Lean-kernel-proved invariants in `app/src/VerdantUI/Grants.lex.tex`:
 *   - `foreign_helper_denied_without_owner_auth`
 *   - `revocation_dominates_helper_contact`
 *   - `owner_authorized_helper_contact_admitted`
 *   - `own_helper_contact_admitted`
 *   - `helper_denied_foreign_human_context`
 *   - `helper2helper_subthread_admitted`
 *   - `own_human_context_admitted`
 *   - `revocation_dominates_helper_channel`
 *   - `thread_only_grant_never_admits_contact`
 *   - `revoking_thread_grant_preserves_contact_grant`
 *   - `contact_grant_never_admits_human_only_channel`
 *   - `unparented_helper2helper_sidecar_refused`
 *   - `parented_helper2helper_sidecar_admitted`
 *   - `matching_thread_grant_admits_covered_thread`
 *   - `thread_grant_refuses_second_thread`
 *   - `expired_thread_grant_epoch_refused`
 *   - `expired_or_revoked_thread_grant_preserves_contact_channel`
 */

import { blake3Digest, canonicalJson } from './studioGeneratorCatalog';
import { prismIdMatchesP256KeySync } from './verdantAccessControl';
import {
  HELPER_CONTACT_GRANT_SCHEMA,
  type HelperContactGrantScope,
  type SignedHelperContactGrant,
} from './verdantHelperOnboarding';

export type HelperSubthreadKind = 'helper2helper';

export interface HelperPolicyParticipant {
  readonly prismId: string;
  readonly kind: 'human' | 'agent';
  readonly ownerPrismId?: string;
}

export type HelperContactDecision =
  | { readonly ok: true; readonly basis: 'owner' }
  | {
      readonly ok: true;
      readonly basis: 'owner-contact-grant';
      readonly grantId: string;
      readonly ownerPrismId: string;
    }
  | {
      readonly ok: false;
      readonly code: 'ERR_HELPER_REVOKED' | 'ERR_HELPER_CONTACT_UNAUTHORIZED';
      readonly reason: string;
    };

export type HelperThreadAccessDecision =
  | { readonly ok: true; readonly basis: 'owner' }
  | {
      readonly ok: true;
      readonly basis: 'owner-contact-grant';
      readonly grantId: string;
      readonly ownerPrismId: string;
    }
  | {
      readonly ok: true;
      readonly basis: 'owner-thread-grant';
      readonly grantId: string;
      readonly ownerPrismId: string;
      readonly threadId: string;
    }
  | {
      readonly ok: false;
      readonly code:
        | 'ERR_HELPER_REVOKED'
        | 'ERR_HELPER_CONTACT_UNAUTHORIZED'
        | 'ERR_HELPER_GRANT_EPOCH_EXPIRED';
      readonly reason: string;
    };

export type HelperSubthreadValidationResult =
  | { readonly ok: true }
  | {
      readonly ok: false;
      readonly code:
        | 'ERR_HELPER_REVOKED'
        | 'ERR_HELPER2HELPER_REQUIRES_AGENTS_ONLY'
        | 'ERR_HELPER2HELPER_REQUIRES_TWO_HELPERS'
        | 'ERR_HELPER2HELPER_REQUIRES_PARENT_THREAD';
      readonly reason: string;
    };

export type HelperChannelDecision =
  | {
      readonly ok: true;
      readonly basis:
        | 'self'
        | 'helper2helper'
        | 'own-human'
        | 'owner-contact-grant'
        | 'owner-thread-grant';
    }
  | {
      readonly ok: false;
      readonly code:
        | 'ERR_HELPER_REVOKED'
        | 'ERR_HELPER_HUMAN_ONLY_CHANNEL'
        | 'ERR_HELPER_NOT_THREAD_PARTICIPANT'
        | 'ERR_HELPER2HELPER_REQUIRES_AGENTS_ONLY'
        | 'ERR_HELPER2HELPER_REQUIRES_TWO_HELPERS'
        | 'ERR_HELPER2HELPER_REQUIRES_PARENT_THREAD'
        | 'ERR_HELPER_GRANT_EPOCH_EXPIRED'
        | 'ERR_HELPER_FOREIGN_HUMAN_CONTEXT';
      readonly reason: string;
    };

export function effectiveHelperGrantScope(
  grant: Pick<SignedHelperContactGrant, 'scope'>,
): HelperContactGrantScope {
  return grant.scope ?? 'contact';
}

export function helperContactGrantScopeKey(
  grant: Pick<
    SignedHelperContactGrant,
    'ownerPrismId' | 'helperPrismId' | 'recipientPrismId' | 'scope' | 'threadId'
  >,
): string {
  const scope = effectiveHelperGrantScope(grant);
  const threadPart = scope === 'thread' ? (grant.threadId ?? '') : '';
  return `${grant.ownerPrismId}::${grant.helperPrismId}::${grant.recipientPrismId}::${scope}::${threadPart}`;
}

export function helperContactGrantKey(
  grant: Pick<
    SignedHelperContactGrant,
    'grantId' | 'ownerPrismId' | 'helperPrismId' | 'recipientPrismId' | 'scope' | 'threadId'
  >,
): string {
  return `${helperContactGrantScopeKey(grant)}::${grant.grantId}`;
}

function grantTimestampMs(grant: SignedHelperContactGrant): number {
  const rev = grant.revokedAt ? Date.parse(grant.revokedAt) : NaN;
  if (Number.isFinite(rev)) return rev;
  const iss = Date.parse(grant.issuedAt);
  return Number.isFinite(iss) ? iss : 0;
}

/**
 * Synchronous structural, scope, key-binding, and BLAKE3 digest integrity check for a
 * `SignedHelperContactGrant` (full ECDSA P-256 verification occurs on async ingest).
 */
export function isHelperContactGrantStructurallyValid(grant: SignedHelperContactGrant): boolean {
  if (
    !grant ||
    grant.schema !== HELPER_CONTACT_GRANT_SCHEMA ||
    typeof grant.grantId !== 'string' ||
    !/^hcg-[0-9a-f]{8,32}$/i.test(grant.grantId) ||
    !grant.ownerPrismId?.startsWith('prism:') ||
    !grant.helperPrismId?.startsWith('prism:') ||
    !grant.recipientPrismId?.startsWith('prism:') ||
    typeof grant.signatureHex !== 'string' ||
    grant.signatureHex.length < 128 ||
    !grant.ownerPublicKeyJwk
  ) {
    return false;
  }
  if (grant.scope !== undefined && grant.scope !== 'contact' && grant.scope !== 'thread') {
    return false;
  }
  const effScope = effectiveHelperGrantScope(grant);
  if (effScope === 'thread' && (typeof grant.threadId !== 'string' || grant.threadId.trim().length === 0)) {
    return false;
  }
  if (effScope === 'contact' && grant.threadId !== undefined) {
    return false;
  }
  if (
    grant.notAfterEpoch !== undefined &&
    (typeof grant.notAfterEpoch !== 'number' || !Number.isInteger(grant.notAfterEpoch) || grant.notAfterEpoch < 1)
  ) {
    return false;
  }
  if (grant.targetGrantId !== undefined) {
    if (!grant.revokedAt) return false;
    if (typeof grant.targetGrantId !== 'string' || !/^hcg-[0-9a-f]{8,32}$/i.test(grant.targetGrantId)) {
      return false;
    }
  }
  if (!prismIdMatchesP256KeySync(grant.ownerPrismId, grant.ownerPublicKeyJwk)) {
    return false;
  }
  const unsigned = {
    schema: grant.schema,
    grantId: grant.grantId,
    ...(grant.scope !== undefined ? { scope: grant.scope } : {}),
    ...(grant.threadId ? { threadId: grant.threadId } : {}),
    ...(grant.notAfterEpoch !== undefined ? { notAfterEpoch: grant.notAfterEpoch } : {}),
    ...(grant.targetGrantId ? { targetGrantId: grant.targetGrantId } : {}),
    ownerPrismId: grant.ownerPrismId,
    ownerPublicKeyJwk: grant.ownerPublicKeyJwk,
    helperPrismId: grant.helperPrismId,
    recipientPrismId: grant.recipientPrismId,
    issuedAt: grant.issuedAt,
    ...(grant.expiresAt ? { expiresAt: grant.expiresAt } : {}),
    ...(grant.revokedAt ? { revokedAt: grant.revokedAt } : {}),
  };
  return blake3Digest(canonicalJson(unsigned)) === grant.digest;
}

/**
 * Resolves independent signed helper grants without cross-grant interference:
 *   - Grants are keyed independently by `(owner, helper, recipient, scope, threadId, grantId)`.
 *   - A targeted revocation (`revokedAt` + `targetGrantId`) revokes ONLY the matching `grantId`
 *     in the exact same scope and leaves every other valid grant untouched.
 *   - A scope-level revocation (`revokedAt` without `targetGrantId`) supersedes earlier grants
 *     ONLY within the exact same `(owner, helper, recipient, scope, threadId)` tuple — revoking a
 *     `thread` grant NEVER revokes a separate valid `contact` grant (and vice versa), and revoking
 *     a grant for thread `T` NEVER revokes a separate valid grant for thread `U`.
 *   - Idempotent across repeated merges/replays.
 */
export function selectLatestHelperContactGrants(
  grants: readonly SignedHelperContactGrant[],
): SignedHelperContactGrant[] {
  const byRecordKey = new Map<string, SignedHelperContactGrant>();
  for (const g of grants) {
    if (!isHelperContactGrantStructurallyValid(g)) continue;
    const key = helperContactGrantKey(g);
    const prev = byRecordKey.get(key);
    if (!prev) {
      byRecordKey.set(key, g);
      continue;
    }
    const prevTs = grantTimestampMs(prev);
    const nextTs = grantTimestampMs(g);
    // Revocation wins ties on identical timestamps (revocation dominance).
    if (nextTs > prevTs || (nextTs === prevTs && Boolean(g.revokedAt) && !prev.revokedAt)) {
      byRecordKey.set(key, g);
    }
  }

  const deduped = Array.from(byRecordKey.values());
  const targetedRevocations = new Map<string, number>();
  const scopeRevocations = new Map<string, number>();

  for (const g of deduped) {
    if (!g.revokedAt) continue;
    const ts = grantTimestampMs(g);
    const scopeKey = helperContactGrantScopeKey(g);
    if (g.targetGrantId) {
      const targetKey = `${scopeKey}::${g.targetGrantId}`;
      const existing = targetedRevocations.get(targetKey);
      if (existing === undefined || ts > existing) {
        targetedRevocations.set(targetKey, ts);
      }
    } else {
      const existing = scopeRevocations.get(scopeKey);
      if (existing === undefined || ts > existing) {
        scopeRevocations.set(scopeKey, ts);
      }
    }
  }

  const out: SignedHelperContactGrant[] = [];
  for (const g of deduped) {
    if (g.revokedAt) {
      out.push(g);
      continue;
    }
    const scopeKey = helperContactGrantScopeKey(g);
    const gTs = grantTimestampMs(g);
    const targetedTs = targetedRevocations.get(`${scopeKey}::${g.grantId}`);
    if (targetedTs !== undefined && targetedTs >= gTs) {
      continue;
    }
    const scopeRevTs = scopeRevocations.get(scopeKey);
    if (scopeRevTs !== undefined && scopeRevTs >= gTs) {
      continue;
    }
    out.push(g);
  }
  return out;
}

/**
 * Decides whether `helperPrismId` may appear as a Contact in a human's Address Book or be
 * admitted to direct-message creation.
 *
 * Fail-closed & strictly scope-separated:
 *   - Revoked helpers are always refused (`revocation_dominates_helper_contact`).
 *   - Unknown/unowned remote agents are refused unless owned by `viewerHumanIds` or explicitly
 *     authorized by their verified owner via an active `scope: 'contact'` grant.
 *   - A `scope: 'thread'` grant NEVER passes this check (`thread_only_grant_never_admits_contact`).
 */
export function canHelperBeContactOfHuman(params: {
  readonly helperPrismId: string;
  readonly helperOwnerPrismId?: string | null;
  readonly viewerHumanIds: ReadonlySet<string>;
  readonly helperContactGrants: readonly SignedHelperContactGrant[];
  readonly revokedPrismIds: ReadonlySet<string>;
  readonly nowMs?: number;
  readonly currentEpoch?: number;
}): HelperContactDecision {
  const { helperPrismId, helperOwnerPrismId, viewerHumanIds, helperContactGrants, revokedPrismIds, currentEpoch } = params;
  const nowMs = params.nowMs ?? Date.now();

  // LexLean theorem: revocation_dominates_helper_contact
  if (revokedPrismIds.has(helperPrismId)) {
    return {
      ok: false,
      code: 'ERR_HELPER_REVOKED',
      reason: `helper ${helperPrismId} is revoked and cannot be a contact`,
    };
  }

  // LexLean theorem: own_helper_contact_admitted
  if (helperOwnerPrismId && viewerHumanIds.has(helperOwnerPrismId)) {
    return { ok: true, basis: 'owner' };
  }

  // LexLean theorems: owner_authorized_helper_contact_admitted, thread_only_grant_never_admits_contact,
  // revoking_thread_grant_preserves_contact_grant
  // Fail-closed: ONLY active `scope: 'contact'` grants from the helper's verified owner admit contact.
  const latestGrants = selectLatestHelperContactGrants(helperContactGrants);
  for (const grant of latestGrants) {
    if (effectiveHelperGrantScope(grant) !== 'contact') continue;
    if (grant.threadId) continue;
    if (grant.helperPrismId !== helperPrismId) continue;
    if (!viewerHumanIds.has(grant.recipientPrismId)) continue;
    if (!helperOwnerPrismId || grant.ownerPrismId !== helperOwnerPrismId) continue;
    if (grant.revokedAt) continue;
    if (grant.expiresAt) {
      const expMs = Date.parse(grant.expiresAt);
      if (!Number.isFinite(expMs) || expMs <= nowMs) continue;
    }
    if (grant.notAfterEpoch !== undefined && currentEpoch !== undefined && currentEpoch > grant.notAfterEpoch) {
      continue;
    }
    return {
      ok: true,
      basis: 'owner-contact-grant',
      grantId: grant.grantId,
      ownerPrismId: grant.ownerPrismId,
    };
  }

  // LexLean theorem: foreign_helper_denied_without_owner_auth (fail-closed)
  return {
    ok: false,
    code: 'ERR_HELPER_CONTACT_UNAUTHORIZED',
    reason: `helper ${helperPrismId} requires explicit contact authorization from its owner to be a contact`,
  };
}

/**
 * Decides whether `helperPrismId` has an active owner-signed grant (either `scope: 'contact'` or a
 * matching `scope: 'thread'` bound to `threadId`) authorizing interaction with `viewerHumanIds`
 * inside `threadId` at signed roster epoch `threadEpoch`.
 *
 * Independent-grant preservation: if one grant is expired (`expiresAt` or `notAfterEpoch`) or
 * revoked, any separate still-valid grant covering `(owner, helper, recipient)` in this thread
 * still authorizes the action.
 */
export function canHelperAccessThreadForHuman(params: {
  readonly helperPrismId: string;
  readonly helperOwnerPrismId?: string | null;
  readonly viewerHumanIds: ReadonlySet<string>;
  readonly threadId?: string;
  readonly threadEpoch?: number;
  readonly helperContactGrants: readonly SignedHelperContactGrant[];
  readonly revokedPrismIds: ReadonlySet<string>;
  readonly nowMs?: number;
}): HelperThreadAccessDecision {
  const {
    helperPrismId,
    helperOwnerPrismId,
    viewerHumanIds,
    threadId,
    threadEpoch,
    helperContactGrants,
    revokedPrismIds,
  } = params;
  const nowMs = params.nowMs ?? Date.now();

  if (revokedPrismIds.has(helperPrismId)) {
    return {
      ok: false,
      code: 'ERR_HELPER_REVOKED',
      reason: `helper ${helperPrismId} is revoked and cannot access thread`,
    };
  }

  if (helperOwnerPrismId && viewerHumanIds.has(helperOwnerPrismId)) {
    return { ok: true, basis: 'owner' };
  }

  if (!helperOwnerPrismId) {
    return {
      ok: false,
      code: 'ERR_HELPER_CONTACT_UNAUTHORIZED',
      reason: `helper ${helperPrismId} has no verified owner and cannot access foreign human thread`,
    };
  }

  const latestGrants = selectLatestHelperContactGrants(helperContactGrants);
  let sawEpochExpired = false;
  let expiredGrantId: string | undefined;
  let expiredNotAfter: number | undefined;

  const isEpochValid = (grant: SignedHelperContactGrant): boolean => {
    if (grant.notAfterEpoch === undefined) return true;
    if (typeof threadEpoch !== 'number' || !Number.isInteger(threadEpoch) || threadEpoch < 1) {
      return false;
    }
    return threadEpoch <= grant.notAfterEpoch;
  };

  // Pass 1: active `scope: 'contact'` grants (always preserve valid contact grant even if a thread grant expired)
  for (const grant of latestGrants) {
    if (effectiveHelperGrantScope(grant) !== 'contact') continue;
    if (grant.threadId) continue;
    if (grant.helperPrismId !== helperPrismId) continue;
    if (!viewerHumanIds.has(grant.recipientPrismId)) continue;
    if (grant.ownerPrismId !== helperOwnerPrismId) continue;
    if (grant.revokedAt) continue;
    if (grant.expiresAt) {
      const expMs = Date.parse(grant.expiresAt);
      if (!Number.isFinite(expMs) || expMs <= nowMs) continue;
    }
    if (!isEpochValid(grant)) {
      sawEpochExpired = true;
      expiredGrantId = grant.grantId;
      expiredNotAfter = grant.notAfterEpoch;
      continue;
    }
    return {
      ok: true,
      basis: 'owner-contact-grant',
      grantId: grant.grantId,
      ownerPrismId: grant.ownerPrismId,
    };
  }

  // Pass 2: active `scope: 'thread'` grants bound to this exact `threadId`
  if (threadId && threadId.trim().length > 0) {
    for (const grant of latestGrants) {
      if (effectiveHelperGrantScope(grant) !== 'thread') continue;
      if (grant.threadId !== threadId) continue;
      if (grant.helperPrismId !== helperPrismId) continue;
      if (!viewerHumanIds.has(grant.recipientPrismId)) continue;
      if (grant.ownerPrismId !== helperOwnerPrismId) continue;
      if (grant.revokedAt) continue;
      if (grant.expiresAt) {
        const expMs = Date.parse(grant.expiresAt);
        if (!Number.isFinite(expMs) || expMs <= nowMs) continue;
      }
      if (!isEpochValid(grant)) {
        sawEpochExpired = true;
        expiredGrantId = grant.grantId;
        expiredNotAfter = grant.notAfterEpoch;
        continue;
      }
      return {
        ok: true,
        basis: 'owner-thread-grant',
        grantId: grant.grantId,
        ownerPrismId: grant.ownerPrismId,
        threadId: grant.threadId,
      };
    }
  }

  if (sawEpochExpired) {
    return {
      ok: false,
      code: 'ERR_HELPER_GRANT_EPOCH_EXPIRED',
      reason: `helper grant ${expiredGrantId ?? ''} expired at signed roster epoch ${threadEpoch ?? 'unknown'} (notAfterEpoch=${expiredNotAfter})`,
    };
  }

  return {
    ok: false,
    code: 'ERR_HELPER_CONTACT_UNAUTHORIZED',
    reason: `helper ${helperPrismId} requires explicit owner authorization for this human or thread`,
  };
}

/**
 * Validates thread membership & sidecar topology for a C3 `helper2helper` M2M subthread.
 * Requires:
 *   - Non-empty `parentThreadId` (`unparented_helper2helper_sidecar_refused`)
 *   - Zero human participants (`ERR_HELPER2HELPER_REQUIRES_AGENTS_ONLY`)
 *   - At least 2 distinct non-revoked helpers (`ERR_HELPER2HELPER_REQUIRES_TWO_HELPERS`)
 * Explicitly allows agents owned by DIFFERENT humans so pipelines complete cleanly while creating
 * zero human contacts.
 */
export function validateHelperSubthread(params: {
  readonly participants: readonly HelperPolicyParticipant[];
  readonly subthreadKind?: HelperSubthreadKind;
  readonly parentThreadId?: string;
  readonly revokedPrismIds: ReadonlySet<string>;
}): HelperSubthreadValidationResult {
  const { participants, subthreadKind, parentThreadId, revokedPrismIds } = params;

  for (const p of participants) {
    if (revokedPrismIds.has(p.prismId)) {
      return {
        ok: false,
        code: 'ERR_HELPER_REVOKED',
        reason: `participant ${p.prismId} is revoked and cannot join thread`,
      };
    }
  }

  if (subthreadKind !== 'helper2helper') {
    return { ok: true };
  }

  const humanParticipant = participants.find((p) => p.kind !== 'agent');
  if (humanParticipant) {
    return {
      ok: false,
      code: 'ERR_HELPER2HELPER_REQUIRES_AGENTS_ONLY',
      reason: `helper2helper subthread admits agents only (refused human ${humanParticipant.prismId})`,
    };
  }

  // LexLean theorem: unparented_helper2helper_sidecar_refused
  if (typeof parentThreadId !== 'string' || parentThreadId.trim().length === 0) {
    return {
      ok: false,
      code: 'ERR_HELPER2HELPER_REQUIRES_PARENT_THREAD',
      reason: 'helper2helper sidecar subthread requires a non-empty parentThreadId',
    };
  }

  const distinctAgents = new Set(participants.map((p) => p.prismId));
  if (distinctAgents.size < 2) {
    return {
      ok: false,
      code: 'ERR_HELPER2HELPER_REQUIRES_TWO_HELPERS',
      reason: 'helper2helper subthread requires at least 2 distinct helpers',
    };
  }

  return { ok: true };
}

/**
 * Decides whether `helperPrismId` may communicate inside `thread`:
 *   1. Revocation dominates everything (`ERR_HELPER_REVOKED`).
 *   2. Sidecar / channel topology gate FIRST (before any contact or thread grant):
 *      - Human-only channels refuse helper posts EVEN when the helper holds a contact grant
 *        (`ERR_HELPER_HUMAN_ONLY_CHANNEL` — `contact_grant_never_admits_human_only_channel`).
 *      - Helper must be an admitted agent participant in `thread.participants`
 *        (`ERR_HELPER_NOT_THREAD_PARTICIPANT`).
 *      - Explicit `subthreadKind === 'helper2helper'` requires a non-empty `parentThreadId`,
 *        agents only, and >= 2 distinct helpers (`parented_helper2helper_sidecar_admitted`,
 *        `unparented_helper2helper_sidecar_refused`).
 *      - An unparented cross-owner helpers-only thread (missing `subthreadKind: 'helper2helper'`
 *        and `parentThreadId`) CANNOT qualify as a C3 `helper2helper` subthread just because it has
 *        zero human members (`ERR_HELPER2HELPER_REQUIRES_PARENT_THREAD`).
 *   3. Human-context threads: when `helperOwnerPrismId` is known, EVERY foreign human participant
 *      must be covered by either a valid `scope: 'contact'` grant OR a valid `scope: 'thread'`
 *      grant bound to `thread.id` whose `notAfterEpoch` (if set) is `>= thread.mlsEpoch`.
 */
export function canHelperCommunicateInThread(params: {
  readonly helperPrismId: string;
  readonly helperOwnerPrismId?: string | null;
  readonly thread: {
    readonly id?: string;
    readonly mlsEpoch?: number;
    readonly parentThreadId?: string;
    readonly subthreadKind?: HelperSubthreadKind;
    readonly participants: readonly HelperPolicyParticipant[];
  };
  readonly helperContactGrants: readonly SignedHelperContactGrant[];
  readonly revokedPrismIds: ReadonlySet<string>;
  readonly nowMs?: number;
}): HelperChannelDecision {
  const { helperPrismId, helperOwnerPrismId, thread, helperContactGrants, revokedPrismIds, nowMs } = params;

  // 1. LexLean theorem: revocation_dominates_helper_channel
  if (revokedPrismIds.has(helperPrismId)) {
    return {
      ok: false,
      code: 'ERR_HELPER_REVOKED',
      reason: `helper ${helperPrismId} is revoked and cannot communicate`,
    };
  }

  const humans = thread.participants.filter((p) => p.kind === 'human');
  const agents = thread.participants.filter((p) => p.kind === 'agent');
  const helperIsMember = agents.some((p) => p.prismId === helperPrismId);

  // 2a. Sidecar / channel topology gate FIRST: contact permission alone NEVER authorizes a helper
  //     post in a human-only channel (`contact_grant_never_admits_human_only_channel`).
  if (humans.length > 0 && agents.length === 0) {
    return {
      ok: false,
      code: 'ERR_HELPER_HUMAN_ONLY_CHANNEL',
      reason: `helper ${helperPrismId} cannot post in human-only channel ${thread.id ?? '(unnamed)'}; contact permission does not admit a helper to a human-only thread`,
    };
  }
  if (!helperIsMember) {
    return {
      ok: false,
      code: 'ERR_HELPER_NOT_THREAD_PARTICIPANT',
      reason: `helper ${helperPrismId} is not an admitted agent participant in thread ${thread.id ?? '(unnamed)'}`,
    };
  }

  // 2b. Explicit C3 `helper2helper` sidecar subthread validation (parentThreadId + agents only + >=2 helpers).
  if (thread.subthreadKind === 'helper2helper') {
    const subCheck = validateHelperSubthread({
      participants: thread.participants,
      subthreadKind: 'helper2helper',
      parentThreadId: thread.parentThreadId,
      revokedPrismIds,
    });
    if (!subCheck.ok) {
      return subCheck;
    }
    return { ok: true, basis: 'helper2helper' };
  }

  // 2c. Helpers-only thread WITHOUT `subthreadKind === 'helper2helper'`:
  //     - Self-agent scratchpad (single agent) is admitted as `self`.
  //     - Unparented multi-helper conversations across different/unknown owners CANNOT qualify as
  //       C3 `helper2helper` merely because they have zero human members!
  if (humans.length === 0) {
    const distinctAgents = new Set(agents.map((p) => p.prismId));
    if (distinctAgents.size <= 1) {
      return { ok: true, basis: 'self' };
    }
    if (helperOwnerPrismId) {
      const allSameOwner = agents.every(
        (p) => p.prismId === helperPrismId || p.ownerPrismId === helperOwnerPrismId,
      );
      if (allSameOwner) {
        return { ok: true, basis: 'own-human' };
      }
      return {
        ok: false,
        code: 'ERR_HELPER2HELPER_REQUIRES_PARENT_THREAD',
        reason:
          'unparented helpers-only thread cannot qualify as a helper2helper sidecar subthread without subthreadKind="helper2helper" and a non-empty parentThreadId',
      };
    }
    const anyOwnedAgent = agents.some((p) => Boolean(p.ownerPrismId));
    if (anyOwnedAgent) {
      return {
        ok: false,
        code: 'ERR_HELPER2HELPER_REQUIRES_PARENT_THREAD',
        reason:
          'unparented helpers-only thread cannot qualify as a helper2helper sidecar subthread without subthreadKind="helper2helper" and a non-empty parentThreadId',
      };
    }
    return { ok: true, basis: 'self' };
  }

  // 3. Human-context channel (`humans.length > 0` and `helperIsMember === true`):
  //    Enforce own-human context, valid `contact` grant, or matching valid `thread` grant + epoch bound.
  if (helperOwnerPrismId) {
    let usedContactGrant = false;
    let usedThreadGrant = false;
    for (const human of humans) {
      if (human.prismId === helperOwnerPrismId) continue;
      const accessCheck = canHelperAccessThreadForHuman({
        helperPrismId,
        helperOwnerPrismId,
        viewerHumanIds: new Set([human.prismId]),
        threadId: thread.id,
        threadEpoch: thread.mlsEpoch,
        helperContactGrants,
        revokedPrismIds,
        nowMs,
      });
      if (!accessCheck.ok) {
        if (accessCheck.code === 'ERR_HELPER_GRANT_EPOCH_EXPIRED') {
          return {
            ok: false,
            code: 'ERR_HELPER_GRANT_EPOCH_EXPIRED',
            reason: accessCheck.reason,
          };
        }
        // LexLean theorems: helper_denied_foreign_human_context, thread_grant_refuses_second_thread
        return {
          ok: false,
          code: 'ERR_HELPER_FOREIGN_HUMAN_CONTEXT',
          reason: `helper ${helperPrismId} (owned by ${helperOwnerPrismId}) cannot communicate in foreign human ${human.prismId}'s context without owner authorization`,
        };
      }
      if (accessCheck.basis === 'owner-contact-grant') {
        usedContactGrant = true;
      } else if (accessCheck.basis === 'owner-thread-grant') {
        usedThreadGrant = true;
      }
    }
    if (usedThreadGrant && !usedContactGrant) {
      return { ok: true, basis: 'owner-thread-grant' };
    }
    return { ok: true, basis: usedContactGrant ? 'owner-contact-grant' : 'own-human' };
  }

  return { ok: true, basis: 'own-human' };
}
