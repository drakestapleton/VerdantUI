/**
 * Helper-to-Human Contact Isolation & `helper2helper` Subthread Policy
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
 */

import { blake3Digest, canonicalJson } from './studioGeneratorCatalog';
import { prismIdMatchesP256KeySync } from './verdantAccessControl';
import {
  HELPER_CONTACT_GRANT_SCHEMA,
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

export type HelperSubthreadValidationResult =
  | { readonly ok: true }
  | {
      readonly ok: false;
      readonly code:
        | 'ERR_HELPER_REVOKED'
        | 'ERR_HELPER2HELPER_REQUIRES_AGENTS_ONLY'
        | 'ERR_HELPER2HELPER_REQUIRES_TWO_HELPERS'
        | 'ERR_INVALID_PARENT_THREAD';
      readonly reason: string;
    };

export type HelperChannelDecision =
  | {
      readonly ok: true;
      readonly basis: 'helper2helper' | 'own-human' | 'owner-contact-grant';
    }
  | {
      readonly ok: false;
      readonly code:
        | 'ERR_HELPER_REVOKED'
        | 'ERR_HELPER2HELPER_REQUIRES_AGENTS_ONLY'
        | 'ERR_HELPER_FOREIGN_HUMAN_CONTEXT';
      readonly reason: string;
    };

export function helperContactGrantKey(grant: Pick<SignedHelperContactGrant, 'ownerPrismId' | 'helperPrismId' | 'recipientPrismId'>): string {
  return `${grant.ownerPrismId}::${grant.helperPrismId}::${grant.recipientPrismId}`;
}

function grantTimestampMs(grant: SignedHelperContactGrant): number {
  const rev = grant.revokedAt ? Date.parse(grant.revokedAt) : NaN;
  if (Number.isFinite(rev)) return rev;
  const iss = Date.parse(grant.issuedAt);
  return Number.isFinite(iss) ? iss : 0;
}

/**
 * Synchronous structural, key-binding, and BLAKE3 digest integrity check for a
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
  if (!prismIdMatchesP256KeySync(grant.ownerPrismId, grant.ownerPublicKeyJwk)) {
    return false;
  }
  const unsigned = {
    schema: grant.schema,
    grantId: grant.grantId,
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
 * Keeps the latest signed grant record per `(ownerPrismId, helperPrismId, recipientPrismId)` so an
 * owner-signed revocation cleanly supersedes an earlier active grant.
 */
export function selectLatestHelperContactGrants(
  grants: readonly SignedHelperContactGrant[],
): SignedHelperContactGrant[] {
  const latestByKey = new Map<string, SignedHelperContactGrant>();
  for (const g of grants) {
    if (!isHelperContactGrantStructurallyValid(g)) continue;
    const key = helperContactGrantKey(g);
    const prev = latestByKey.get(key);
    if (!prev) {
      latestByKey.set(key, g);
      continue;
    }
    const prevTs = grantTimestampMs(prev);
    const nextTs = grantTimestampMs(g);
    // Revocation wins ties on identical timestamps (revocation dominance).
    if (nextTs > prevTs || (nextTs === prevTs && Boolean(g.revokedAt) && !prev.revokedAt)) {
      latestByKey.set(key, g);
    }
  }
  return Array.from(latestByKey.values());
}

/**
 * Decides whether `helperPrismId` may appear as a Contact in a human's Address Book or be
 * admitted directly into that human's context. Fail-closed: unknown/unowned remote agents are
 * refused unless owned by `viewerHumanIds` or explicitly granted by their owner.
 */
export function canHelperBeContactOfHuman(params: {
  readonly helperPrismId: string;
  readonly helperOwnerPrismId?: string | null;
  readonly viewerHumanIds: ReadonlySet<string>;
  readonly helperContactGrants: readonly SignedHelperContactGrant[];
  readonly revokedPrismIds: ReadonlySet<string>;
  readonly nowMs?: number;
}): HelperContactDecision {
  const { helperPrismId, helperOwnerPrismId, viewerHumanIds, helperContactGrants, revokedPrismIds } = params;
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

  // LexLean theorem: owner_authorized_helper_contact_admitted
  // Fail-closed: a contact grant is honored ONLY when the helper's verified owner is known
  // and matches `grant.ownerPrismId` (prevents third-party hijacking of unknown-owner helpers).
  const latestGrants = selectLatestHelperContactGrants(helperContactGrants);
  for (const grant of latestGrants) {
    if (grant.helperPrismId !== helperPrismId) continue;
    if (!viewerHumanIds.has(grant.recipientPrismId)) continue;
    if (!helperOwnerPrismId || grant.ownerPrismId !== helperOwnerPrismId) continue;
    if (grant.revokedAt) continue;
    if (grant.expiresAt) {
      const expMs = Date.parse(grant.expiresAt);
      if (!Number.isFinite(expMs) || expMs <= nowMs) continue;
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
    reason: `helper ${helperPrismId} requires explicit authorization from its owner to be a contact`,
  };
}

/**
 * Validates thread membership for a `helper2helper` M2M subthread.
 * Explicitly allows agents owned by DIFFERENT humans so pipelines complete cleanly,
 * while strictly rejecting any human participant or revoked helper.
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

  if (parentThreadId !== undefined && parentThreadId.trim().length === 0) {
    return {
      ok: false,
      code: 'ERR_INVALID_PARENT_THREAD',
      reason: 'helper2helper parentThreadId must be non-empty when specified',
    };
  }

  const humanParticipant = participants.find((p) => p.kind !== 'agent');
  if (humanParticipant) {
    return {
      ok: false,
      code: 'ERR_HELPER2HELPER_REQUIRES_AGENTS_ONLY',
      reason: `helper2helper subthread admits agents only (refused human ${humanParticipant.prismId})`,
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
 *   - Revoked helpers are always refused (`ERR_HELPER_REVOKED`).
 *   - Pure M2M / `helper2helper` subthreads (zero human participants) are admitted across different owners.
 *   - Human-context threads: when `helperOwnerPrismId` is known, EVERY human participant in the thread
 *     must either be `helperOwnerPrismId` (own human) or hold an active owner-signed `SignedHelperContactGrant`
 *     from `helperOwnerPrismId` for `helperPrismId`; otherwise refused with `ERR_HELPER_FOREIGN_HUMAN_CONTEXT`.
 */
export function canHelperCommunicateInThread(params: {
  readonly helperPrismId: string;
  readonly helperOwnerPrismId?: string | null;
  readonly thread: {
    readonly id?: string;
    readonly subthreadKind?: HelperSubthreadKind;
    readonly participants: readonly HelperPolicyParticipant[];
  };
  readonly helperContactGrants: readonly SignedHelperContactGrant[];
  readonly revokedPrismIds: ReadonlySet<string>;
  readonly nowMs?: number;
}): HelperChannelDecision {
  const { helperPrismId, helperOwnerPrismId, thread, helperContactGrants, revokedPrismIds, nowMs } = params;

  // LexLean theorem: revocation_dominates_helper_channel
  if (revokedPrismIds.has(helperPrismId)) {
    return {
      ok: false,
      code: 'ERR_HELPER_REVOKED',
      reason: `helper ${helperPrismId} is revoked and cannot communicate`,
    };
  }

  const humans = thread.participants.filter((p) => p.kind === 'human');

  // Defense-in-depth: a helper2helper subthread must never contain humans.
  if (thread.subthreadKind === 'helper2helper') {
    if (humans.length > 0) {
      return {
        ok: false,
        code: 'ERR_HELPER2HELPER_REQUIRES_AGENTS_ONLY',
        reason: `helper2helper subthread cannot contain human participant ${humans[0].prismId}`,
      };
    }
    return { ok: true, basis: 'helper2helper' };
  }

  // Pure M2M / self-agent thread (zero human participants)
  if (humans.length === 0) {
    return { ok: true, basis: 'helper2helper' };
  }

  // Thread includes human participant(s): enforce own-human context when helper ownership is known.
  if (helperOwnerPrismId) {
    let usedCrossHumanGrant = false;
    for (const human of humans) {
      if (human.prismId === helperOwnerPrismId) continue;
      const contactCheck = canHelperBeContactOfHuman({
        helperPrismId,
        helperOwnerPrismId,
        viewerHumanIds: new Set([human.prismId]),
        helperContactGrants,
        revokedPrismIds,
        nowMs,
      });
      if (!contactCheck.ok) {
        // LexLean theorem: helper_denied_foreign_human_context
        return {
          ok: false,
          code: 'ERR_HELPER_FOREIGN_HUMAN_CONTEXT',
          reason: `helper ${helperPrismId} (owned by ${helperOwnerPrismId}) cannot communicate in foreign human ${human.prismId}'s context without owner authorization`,
        };
      }
      usedCrossHumanGrant = true;
    }
    return { ok: true, basis: usedCrossHumanGrant ? 'owner-contact-grant' : 'own-human' };
  }

  return { ok: true, basis: 'own-human' };
}
