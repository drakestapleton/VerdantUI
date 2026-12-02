/**
 * VerdantUI Stewards: contextual maintainers of the VerdantUI Space.
 *
 * Grounding (Studio source at 439baf2168d7, as traced in Verdant evt-57b5ba91dc03):
 * - Studio.Delegation.grantKey binds subject, resource and action; its cases cover action scope and
 *   revocation. Here the resource is a stewardship context (one part or facet of VerdantUI).
 * - Studio.Agent.Interface.Transport.judge checks audience, replay, freshness and tool scope before
 *   an action counts.
 * - VERDANT-ENGINE-OBSERVER-2.22.4 autonomousRatchetLiftValid decides when the Observer may seal a
 *   part; a sealed part keeps permanent ceilings that no signature can loosen (as VerdantUI's
 *   scripts/ratchet-gate.ts zero ceilings).
 * - STITCH-PRISMID-68A9222 thresholdMet: 1 <= threshold <= collected.
 *
 * Nothing here names a person. Bootstrap signers come from the Space's own signed declaration and
 * are recorded per context; a bootstrap grant is never a wildcard. How many stewards must sign is a
 * caller input taken from a cited Studio declaration, never a constant in this module.
 */

import {
  SPACE_STEWARD_SIGNATURE_SCHEMA,
  VERDANT_UI_SPACE,
  spaceOfThreadEvents,
  type SpaceProposal,
} from './verdantSpaceProposals';

export const STEWARD_ENROLLMENT_SCHEMA = 'verdant-ui/steward-enrollment/1' as const;
export const STEWARD_GRANT_SCHEMA = 'verdant-ui/steward-grant/1' as const;
export const PART_SEAL_SCHEMA = 'verdant-ui/part-seal/1' as const;

/** Studio.SharedCatalog scopes (VS-53/VS-54): a request names explicit actions; wildcards are refused. */
export type StewardAction = 'maintain' | 'publish' | 'curate' | 'moderate';
export const STEWARD_ACTIONS: readonly StewardAction[] = ['maintain', 'publish', 'curate', 'moderate'] as const;

/** Normalize action lists into deduplicated, sorted valid StewardActions (strings only). */
export function normalizeStewardActions(actions: readonly unknown[]): StewardAction[] {
  return [...new Set(actions.filter((a): a is StewardAction => typeof a === 'string' && STEWARD_ACTIONS.includes(a as StewardAction)))].sort();
}

/** Validate and normalize action lists; refuses non-string, wildcard, or unsupported entries. */
export function parseStewardActions(
  actions: readonly unknown[],
): { readonly ok: true; readonly actions: StewardAction[] } | { readonly ok: false; readonly reason: string } {
  const unsupported: string[] = [];
  const valid: StewardAction[] = [];
  for (const a of actions) {
    if (typeof a === 'string' && STEWARD_ACTIONS.includes(a as StewardAction)) {
      valid.push(a as StewardAction);
    } else {
      unsupported.push(typeof a === 'string' ? a : String(a));
    }
  }
  if (unsupported.length > 0) {
    return { ok: false, reason: `ERR_UNSUPPORTED_ACTION: unsupported action(s) ${unsupported.join(', ')}` };
  }
  const normalized = [...new Set(valid)].sort();
  if (normalized.length === 0) {
    return { ok: false, reason: 'ERR_NO_ACTIONS: an admission must grant at least one action' };
  }
  return { ok: true, actions: normalized };
}

/** Asking to serve in a context. It confers no authority. */
export interface EnrollmentRequest {
  readonly schema: typeof STEWARD_ENROLLMENT_SCHEMA;
  readonly id: string;
  readonly applicant: string;
  readonly context: string;
  /** The work the applicant can undertake there. */
  readonly work: string;
  readonly evidence: readonly string[];
  readonly at: string;
}

/** Authority to act in one context: subject x resource x actions (Studio.Delegation.grantKey). */
export interface StewardGrant {
  readonly schema: typeof STEWARD_GRANT_SCHEMA;
  readonly id: string;
  readonly subject: string;
  readonly context: string;
  readonly actions: readonly StewardAction[];
  readonly grantedBy: readonly string[];
  readonly enrollment: string | null;
  readonly at: string;
  readonly revokedAt?: string;
  /** Signed approval event IDs counted toward this grant (one per distinct granting steward). */
  readonly approvalEventIds?: readonly string[];
}

/** A sealed part's permanent ceilings: each measured count may never rise above its ceiling. */
export interface PartSeal {
  readonly schema: typeof PART_SEAL_SCHEMA;
  readonly part: string;
  readonly ceilings: Readonly<Record<string, number>>;
  readonly sealedAt: string;
}

export interface StewardshipPolicy {
  /** Per context, the signers recorded by the Space's signed bootstrap declaration. */
  readonly bootstrapSigners: Readonly<Record<string, readonly string[]>>;
  /** Per context, how many current stewards must sign an admission (from a cited declaration). */
  readonly admissionQuorum: Readonly<Record<string, number>>;
}

const live = (g: StewardGrant, at: number) => !g.revokedAt || Date.parse(g.revokedAt) > at;

/** The current stewards of a context: live grants whose effective time has begun. */
export function stewardsOf(grants: readonly StewardGrant[], context: string, at: number): string[] {
  return [...new Set(grants.filter((g) => g.context === context && Date.parse(g.at) <= at && live(g, at)).map((g) => g.subject))];
}

export type Decision = { readonly ok: true } | { readonly ok: false; readonly reason: string };

/** Whether `subject` may perform `action` in `context` at time `at`. */
export function mayAct(grants: readonly StewardGrant[], subject: string, context: string, action: StewardAction, at: number): Decision {
  const held = grants.filter((g) => g.subject === subject && g.context === context && live(g, at) && Date.parse(g.at) <= at);
  if (held.length === 0) return { ok: false, reason: `ERR_NOT_STEWARD: ${subject} holds no grant for context ${context}` };
  if (!held.some((g) => g.actions.includes(action))) return { ok: false, reason: `ERR_ACTION_SCOPE: ${action} is outside ${subject}'s grant for ${context}` };
  return { ok: true };
}

/**
 * Admit an enrollment request as a grant. Signers must be current stewards of that same context
 * holding `maintain` (or, while the context has no steward, its recorded bootstrap signers),
 * and there must be at least the context's threshold of distinct signers (PrismId thresholdMet:
 * 1 <= threshold <= collected).
 */
export function admitEnrollment(params: {
  readonly request: EnrollmentRequest;
  readonly signers: readonly string[];
  readonly actions: readonly StewardAction[];
  readonly grants: readonly StewardGrant[];
  readonly policy: StewardshipPolicy;
  readonly at: string;
  readonly id: string;
}): { readonly ok: true; readonly grant: StewardGrant } | { readonly ok: false; readonly reason: string } {
  const { request, policy } = params;
  const now = Date.parse(params.at);
  const ctx = request.context;
  const quorum = policy.admissionQuorum[ctx];
  if (!Number.isInteger(quorum) || quorum! < 1) return { ok: false, reason: `ERR_NO_DECLARED_QUORUM: context ${ctx} has no declared admission quorum` };
  const signers = [...new Set(params.signers)];
  if (signers.includes(request.applicant)) return { ok: false, reason: 'ERR_SELF_ADMISSION: an applicant cannot sign their own admission' };
  const current = stewardsOf(params.grants, ctx, now);
  const authorized =
    current.length > 0
      ? signers.filter((s) => mayAct(params.grants, s, ctx, 'maintain', now).ok)
      : signers.filter((s) => (policy.bootstrapSigners[ctx] ?? []).includes(s));
  if (authorized.length < signers.length) {
    return { ok: false, reason: `ERR_SIGNER_SCOPE: a signer is not authorized to admit stewards for ${ctx}` };
  }
  const parsedActions = parseStewardActions(params.actions);
  if (!parsedActions.ok) return parsedActions;
  const actions = parsedActions.actions;
  if (authorized.length < quorum!) return { ok: false, reason: `ERR_QUORUM: ${authorized.length} of ${quorum} required signers for ${ctx}` };
  return {
    ok: true,
    grant: {
      schema: STEWARD_GRANT_SCHEMA,
      id: params.id,
      subject: request.applicant,
      context: ctx,
      actions,
      grantedBy: authorized,
      enrollment: request.id,
      at: params.at,
    },
  };
}

/** Record a bootstrap signer as a steward of exactly one context (never a wildcard). */
export function bootstrapGrant(policy: StewardshipPolicy, context: string, subject: string, actions: readonly StewardAction[], at: string, id: string): StewardGrant {
  if (!(policy.bootstrapSigners[context] ?? []).includes(subject)) {
    throw new Error(`ERR_NOT_BOOTSTRAP_SIGNER: ${subject} is not a recorded bootstrap signer for ${context}`);
  }
  if (context === '*' || context.includes('*')) throw new Error('ERR_WILDCARD_CONTEXT');
  return { schema: STEWARD_GRANT_SCHEMA, id, subject, context, actions: [...new Set(actions)], grantedBy: [subject], enrollment: null, at };
}

export function revokeGrant(grant: StewardGrant, at: string): StewardGrant {
  return { ...grant, revokedAt: at };
}

/**
 * The ratchet check for a change to a part: once sealed, every measured count must stay at or
 * below its ceiling, whoever signs. Unsealed parts only need a steward of their context.
 */
export function checkPartChange(params: {
  readonly part: string;
  readonly measured: Readonly<Record<string, number>>;
  readonly seals: readonly PartSeal[];
  readonly grants: readonly StewardGrant[];
  readonly signer: string;
  readonly at: number;
}): Decision {
  const scope = mayAct(params.grants, params.signer, params.part, 'maintain', params.at);
  if (!scope.ok) return scope;
  for (const seal of params.seals.filter((s) => s.part === params.part)) {
    for (const [metric, ceiling] of Object.entries(seal.ceilings)) {
      const got = params.measured[metric];
      if (got === undefined) return { ok: false, reason: `ERR_SEAL_UNMEASURED: ${metric} on sealed part ${params.part} was not measured` };
      if (got > ceiling) return { ok: false, reason: `ERR_SEALED_CEILING: ${metric} ${got} exceeds sealed ceiling ${ceiling} on ${params.part}` };
    }
  }
  return { ok: true };
}

/** VERDANT-ENGINE-OBSERVER-2.22.4 Observer.autonomousRatchetLiftValid, verbatim. */
export interface RatchetLiftEvidence {
  readonly unliftedUi: number;
  readonly unverifiedFrame: number;
  readonly externalAccounts: number;
  readonly unliftedWorkspace: number;
  readonly generatedByVerdant: boolean;
  readonly sealBound: boolean;
  readonly erasureVerified: boolean;
}

export function autonomousRatchetLiftValid(e: RatchetLiftEvidence): boolean {
  return (
    e.unliftedUi === 0 &&
    e.unverifiedFrame === 0 &&
    e.externalAccounts === 0 &&
    e.unliftedWorkspace === 0 &&
    e.generatedByVerdant &&
    e.sealBound &&
    e.erasureVerified
  );
}

/**
 * The Observer seals a part only when its ratchet lift is valid; a later seal may only tighten.
 */
export function sealPart(params: {
  readonly part: string;
  readonly measured: Readonly<Record<string, number>>;
  readonly seals: readonly PartSeal[];
  readonly lift: RatchetLiftEvidence;
  readonly at: string;
}): PartSeal {
  if (!autonomousRatchetLiftValid(params.lift)) throw new Error(`ERR_RATCHET_LIFT: ${params.part} does not meet autonomousRatchetLiftValid`);
  const prior = params.seals.filter((s) => s.part === params.part);
  const ceilings: Record<string, number> = { ...params.measured };
  for (const s of prior) {
    for (const [m, c] of Object.entries(s.ceilings)) {
      ceilings[m] = Math.min(c, ceilings[m] ?? c);
    }
  }
  return { schema: PART_SEAL_SCHEMA, part: params.part, ceilings, sealedAt: params.at };
}

export const STEWARD_THRESHOLD_SCHEMA = 'verdant-ui/steward-threshold/1' as const;
export const STEWARD_BOOTSTRAP_SCHEMA = 'verdant-ui/steward-bootstrap/1' as const;

export interface StewardshipEvent {
  readonly id: string;
  readonly senderPrismId: string;
  readonly at: string;
  readonly data?: unknown;
  readonly publicKeyJwk?: { readonly x?: string; readonly y?: string };
}

/** A trusted root is recognised by the key that signed the event, never by a Prism ID. */
export function signedByKeys(keys: ReadonlyArray<{ readonly publicKeyXY: readonly [string, string] }>): (e: StewardshipEvent) => boolean {
  return (e) => keys.some((k) => k.publicKeyXY[0] === e.publicKeyJwk?.x && k.publicKeyXY[1] === e.publicKeyJwk?.y);
}

/** One verified, eligible steward approval event counted toward an enrollment. */
export interface StewardApproval {
  readonly eventId: string;
  readonly signer: string;
  readonly at: string;
}

/** In-progress admission signatures for an enrollment that has not yet reached its context threshold. */
export interface PendingAdmission {
  readonly enrollmentId: string;
  readonly signers: readonly string[];
  readonly approvals: readonly StewardApproval[];
  readonly actions: readonly StewardAction[];
}

/** Surfaces an enrollment where a refused pre-threshold vote was excluded from a later quorum tally. */
export interface HistoricalQuorumReviewAlert {
  readonly enrollmentId: string;
  readonly context: string;
  readonly refusedEventIds: readonly string[];
  readonly detail: string;
}

export interface StewardshipState {
  readonly grants: readonly StewardGrant[];
  readonly thresholds: Readonly<Record<string, number>>;
  readonly enrollments: readonly EnrollmentRequest[];
  /** Partial grant progress keyed by enrollment event ID for enrollments not yet admitted. */
  readonly pendingAdmissions: Readonly<Record<string, PendingAdmission>>;
  /** Review notices for enrollments where an earlier refused pre-threshold vote was excluded. */
  readonly reviewAlerts: readonly HistoricalQuorumReviewAlert[];
  readonly refusals: readonly string[];
}

export interface PendingEnrollmentView {
  readonly request: EnrollmentRequest;
  readonly signedBy: readonly string[];
  readonly approvals: readonly StewardApproval[];
  readonly lockedActions: readonly StewardAction[] | null;
  readonly threshold: number | undefined;
  /** Current maintainers of `request.context` other than the applicant at evaluation time. */
  readonly eligibleMaintainers: readonly string[];
}

export type StewardGrantPayload = {
  readonly schema: typeof STEWARD_GRANT_SCHEMA;
  readonly enrollment: string;
  readonly actions: readonly StewardAction[];
};

export interface GovernanceThreadParticipant {
  readonly prismId: string;
  readonly kind?: 'human' | 'agent';
  readonly label?: string;
}

export interface GovernanceThreadSummary {
  readonly id: string;
  readonly title: string;
  readonly participants: readonly GovernanceThreadParticipant[];
}

export type GovernanceBindingKind = 'configured' | 'bootstrap' | 'threshold' | 'grant';

export interface GovernanceDestination {
  readonly spaceId: typeof VERDANT_UI_SPACE;
  readonly context: string;
  readonly threadId: string;
  readonly threadTitle: string;
  readonly audience: readonly GovernanceThreadParticipant[];
  readonly bindings: readonly GovernanceBindingKind[];
}

export interface IneligibleDestination {
  readonly threadId: string;
  readonly threadTitle: string;
  readonly bindings: readonly GovernanceBindingKind[];
  readonly reason: string;
}

export type EnrollmentDestinationResolution =
  | {
      readonly status: 'resolved';
      readonly destination: GovernanceDestination;
      readonly eligible: readonly GovernanceDestination[];
      readonly ineligible: readonly IneligibleDestination[];
    }
  | {
      readonly status: 'choose';
      readonly eligible: readonly GovernanceDestination[];
      readonly ineligible: readonly IneligibleDestination[];
      readonly reason: string;
    }
  | {
      readonly status: 'unavailable';
      readonly eligible: readonly GovernanceDestination[];
      readonly ineligible: readonly IneligibleDestination[];
      readonly reason: string;
    };

export interface ProposalGovernanceGap {
  readonly context: string;
  readonly receivedSignatures: readonly StewardApproval[];
  readonly missingGrant: boolean;
  readonly missingThreshold: boolean;
  readonly summary: string;
}

/**
 * Fold signed Space events into stewardship. A bootstrap declaration counts only from a signer
 * the build already trusts as a release root (by signing key: `isTrustedRoot`); it names
 * explicit contexts, never a wildcard. Thresholds are declared per context by its stewards.
 * Admissions validate actor, context, declared threshold, and actions AT APPROVAL TIME before
 * recording any pending signer: a refused vote has zero approval effect and never satisfies a
 * later threshold.
 */
export function foldStewardship(events: readonly StewardshipEvent[], isTrustedRoot: (e: StewardshipEvent) => boolean): StewardshipState {
  const ordered = [...events].sort((a, b) => (a.at === b.at ? (a.id < b.id ? -1 : 1) : a.at < b.at ? -1 : 1));
  const seenEventIds = new Set<string>();
  const grants: StewardGrant[] = [];
  const thresholds: Record<string, number> = {};
  const bootstrapSigners: Record<string, string[]> = {};
  const enrollments = new Map<string, EnrollmentRequest>();
  const pending = new Map<string, { approvals: StewardApproval[]; actions: StewardAction[] }>();
  const refusedPreThreshold = new Map<string, { eventId: string; signer: string; actions: StewardAction[] }[]>();
  const reviewAlertsByEnrollment = new Map<string, HistoricalQuorumReviewAlert>();
  const refusals: string[] = [];
  for (const e of ordered) {
    if (seenEventIds.has(e.id)) continue;
    seenEventIds.add(e.id);
    const d = (e.data && typeof e.data === 'object' ? e.data : {}) as Record<string, unknown>;
    const at = Date.parse(e.at);
    if (d.schema === STEWARD_BOOTSTRAP_SCHEMA) {
      const contexts = Array.isArray(d.contexts) ? d.contexts.filter((c): c is string => typeof c === 'string' && !!c && !c.includes('*')) : [];
      if (!isTrustedRoot(e)) { refusals.push(`${e.id}: bootstrap by an untrusted signer`); continue; }
      for (const ctx of contexts) {
        if (stewardsOf(grants, ctx, at).length > 0) { refusals.push(`${e.id}: ${ctx} already has stewards`); continue; }
        (bootstrapSigners[ctx] ??= []).push(e.senderPrismId);
        grants.push(bootstrapGrant({ bootstrapSigners, admissionQuorum: {} }, ctx, e.senderPrismId, STEWARD_ACTIONS, e.at, `${e.id}:${ctx}`));
      }
    } else if (d.schema === STEWARD_THRESHOLD_SCHEMA) {
      const ctx = typeof d.context === 'string' ? d.context : '';
      const t = Number(d.threshold);
      if (!mayAct(grants, e.senderPrismId, ctx, 'maintain', at).ok) { refusals.push(`${e.id}: threshold by a non-steward of ${ctx}`); continue; }
      if (!Number.isInteger(t) || t < 1) { refusals.push(`${e.id}: threshold must be a whole number of at least 1`); continue; }
      thresholds[ctx] = t;
    } else if (d.schema === STEWARD_ENROLLMENT_SCHEMA) {
      if (d.applicant !== e.senderPrismId) { refusals.push(`${e.id}: enrollment for someone else`); continue; }
      enrollments.set(e.id, { schema: STEWARD_ENROLLMENT_SCHEMA, id: e.id, applicant: e.senderPrismId, context: String(d.context ?? ''), work: String(d.work ?? ''), evidence: Array.isArray(d.evidence) ? d.evidence.map(String) : [], at: e.at });
    } else if (d.schema === STEWARD_GRANT_SCHEMA) {
      // Each admission event carries exactly one signature: its sender. Validate actor, effective
      // context, declared threshold, and actions at approval time before mutating pending state.
      const req = enrollments.get(String(d.enrollment ?? ''));
      if (!req) { refusals.push(`${e.id}: admission names no enrollment`); continue; }
      if (grants.some((g) => g.enrollment === req.id)) continue;
      const parsedActions = parseStewardActions(Array.isArray(d.actions) ? d.actions : []);
      if (!parsedActions.ok) { refusals.push(`${e.id}: ${parsedActions.reason}`); continue; }
      const actions = parsedActions.actions;
      if (e.senderPrismId === req.applicant) {
        refusals.push(`${e.id}: ERR_SELF_ADMISSION: an applicant cannot sign their own admission`);
        continue;
      }
      const scope = mayAct(grants, e.senderPrismId, req.context, 'maintain', at);
      if (!scope.ok) {
        refusals.push(`${e.id}: admission by a non-steward of ${req.context} (${scope.reason})`);
        continue;
      }
      const quorum = thresholds[req.context];
      if (!Number.isInteger(quorum) || quorum < 1) {
        refusals.push(`${e.id}: ERR_NO_DECLARED_QUORUM: context ${req.context} has no declared admission quorum`);
        const prior = refusedPreThreshold.get(req.id) ?? [];
        if (!prior.some((r) => r.signer === e.senderPrismId)) {
          prior.push({ eventId: e.id, signer: e.senderPrismId, actions });
          refusedPreThreshold.set(req.id, prior);
        }
        continue;
      }
      const existing = pending.get(req.id);
      if (existing && existing.actions.join(',') !== actions.join(',')) {
        refusals.push(`${e.id}: admission names different actions`);
        continue;
      }
      if (existing && existing.approvals.some((a) => a.signer === e.senderPrismId)) continue;
      const nextApprovals: StewardApproval[] = existing
        ? [...existing.approvals, { eventId: e.id, signer: e.senderPrismId, at: e.at }]
        : [{ eventId: e.id, signer: e.senderPrismId, at: e.at }];
      const signers = nextApprovals.map((a) => a.signer);
      const res = admitEnrollment({ request: req, signers, actions, grants, policy: { bootstrapSigners, admissionQuorum: thresholds }, at: e.at, id: e.id });
      if (res.ok) {
        grants.push({ ...res.grant, approvalEventIds: nextApprovals.map((a) => a.eventId) });
        pending.delete(req.id);
        reviewAlertsByEnrollment.delete(req.id);
      } else if (/ERR_QUORUM/.test(res.reason)) {
        pending.set(req.id, { approvals: nextApprovals, actions });
        const refusedPrior = (refusedPreThreshold.get(req.id) ?? []).filter(
          (r) => r.actions.join(',') === actions.join(',') && !signers.includes(r.signer),
        );
        if (refusedPrior.length > 0 && signers.length + refusedPrior.length >= quorum) {
          reviewAlertsByEnrollment.set(req.id, {
            enrollmentId: req.id,
            context: req.context,
            refusedEventIds: refusedPrior.map((r) => r.eventId),
            detail: `Excluded earlier approval(s) signed before a threshold was recorded for ${req.context}; valid approvals stand at ${signers.length} of ${quorum}.`,
          });
        } else {
          reviewAlertsByEnrollment.delete(req.id);
        }
      } else {
        refusals.push(`${e.id}: ${res.reason}`);
      }
    }
  }
  const pendingAdmissions: Record<string, PendingAdmission> = {};
  for (const [enrollmentId, entry] of pending.entries()) {
    pendingAdmissions[enrollmentId] = {
      enrollmentId,
      signers: entry.approvals.map((a) => a.signer),
      approvals: [...entry.approvals],
      actions: [...entry.actions],
    };
  }
  return {
    grants,
    thresholds,
    enrollments: [...enrollments.values()],
    pendingAdmissions,
    reviewAlerts: [...reviewAlertsByEnrollment.values()],
    refusals,
  };
}

/** Pending enrollment requests that have not yet been admitted as a StewardGrant. */
export function pendingEnrollments(state: StewardshipState, at: number = Date.now()): PendingEnrollmentView[] {
  const granted = new Set(state.grants.map((g) => g.enrollment).filter((id): id is string => typeof id === 'string'));
  return state.enrollments
    .filter((req) => !granted.has(req.id))
    .map((request) => {
      const pend = state.pendingAdmissions[request.id];
      const eligibleMaintainers = stewardsOf(state.grants, request.context, at).filter(
        (s) => s !== request.applicant && mayAct(state.grants, s, request.context, 'maintain', at).ok,
      );
      return {
        request,
        signedBy: pend ? pend.signers : [],
        approvals: pend ? pend.approvals : [],
        lockedActions: pend ? pend.actions : null,
        threshold: state.thresholds[request.context],
        eligibleMaintainers,
      };
    });
}

/** Whether `viewer` may sign an admission grant for `pending` at time `at`. */
export function canAdmitEnrollment(
  state: StewardshipState,
  pending: PendingEnrollmentView,
  viewer: string | null | undefined,
  at: number,
): Decision {
  if (!viewer) return { ok: false, reason: 'ERR_NOT_STEWARD: no active viewer identity' };
  if (viewer === pending.request.applicant) {
    return { ok: false, reason: 'ERR_SELF_ADMISSION: an applicant cannot sign their own admission' };
  }
  const scope = mayAct(state.grants, viewer, pending.request.context, 'maintain', at);
  if (!scope.ok) return scope;
  if (pending.signedBy.includes(viewer)) {
    return { ok: false, reason: `ERR_ALREADY_SIGNED: ${viewer} has already signed admission for ${pending.request.id}` };
  }
  if (!Number.isInteger(pending.threshold) || pending.threshold! < 1) {
    return { ok: false, reason: `ERR_NO_DECLARED_QUORUM: context ${pending.request.context} has no declared admission quorum` };
  }
  return { ok: true };
}

/** Validate and build the signed `verdant-ui/steward-grant/1` payload for an enrollment admission. */
export function buildStewardGrantData(params: {
  readonly state: StewardshipState;
  readonly pending: PendingEnrollmentView;
  readonly viewer: string | null | undefined;
  readonly actions: readonly StewardAction[];
  readonly at: number;
}): { readonly ok: true; readonly data: StewardGrantPayload } | { readonly ok: false; readonly reason: string } {
  const eligibility = canAdmitEnrollment(params.state, params.pending, params.viewer, params.at);
  if (!eligibility.ok) return eligibility;
  const parsedActions = parseStewardActions(params.actions);
  if (!parsedActions.ok) return parsedActions;
  const actions = parsedActions.actions;
  if (params.pending.lockedActions && params.pending.lockedActions.join(',') !== actions.join(',')) {
    return {
      ok: false,
      reason: `ERR_ACTION_MISMATCH: admission must match prior signed actions (${params.pending.lockedActions.join(', ')})`,
    };
  }
  return {
    ok: true,
    data: {
      schema: STEWARD_GRANT_SCHEMA,
      enrollment: params.pending.request.id,
      actions,
    },
  };
}

/**
 * Resolve verified governance destinations for an enrollment targeting `targetContext`.
 * A thread qualifies only if it belongs to `VERDANT_UI_SPACE`, carries verified governance records
 * (or verified Space config) binding the exact target context, and lists `applicantPrismId` in its
 * current signed roster. Display titles, unrelated bootstraps, and proposals alone never qualify.
 * If `selectedThreadId` is given and no longer eligible, refuses without silently switching threads.
 */
export function resolveEnrollmentDestinations(params: {
  readonly targetContext: string;
  readonly applicantPrismId: string | null | undefined;
  readonly threads: readonly GovernanceThreadSummary[];
  readonly eventsByThread: Readonly<Record<string, readonly (StewardshipEvent & { readonly kind?: string })[]>>;
  readonly threadSpaceMap?: Readonly<Record<string, string>>;
  readonly configuredContextThreads?: Readonly<Record<string, readonly string[]>>;
  readonly stewardship: StewardshipState;
  readonly isTrustedRoot: (e: StewardshipEvent) => boolean;
  readonly selectedThreadId?: string | null;
}): EnrollmentDestinationResolution {
  const context = params.targetContext.trim();
  if (!context) {
    return { status: 'unavailable', eligible: [], ineligible: [], reason: 'ERR_EMPTY_CONTEXT: enter an exact stewardship context first' };
  }
  if (context.includes('*')) {
    return { status: 'unavailable', eligible: [], ineligible: [], reason: 'ERR_WILDCARD_CONTEXT: wildcard contexts are refused' };
  }
  if (!params.applicantPrismId) {
    return { status: 'unavailable', eligible: [], ineligible: [], reason: 'ERR_NO_APPLICANT: no active human profile is loaded' };
  }

  const contextGrantEventIds = new Set<string>();
  for (const g of params.stewardship.grants) {
    if (g.context !== context || g.revokedAt) continue;
    contextGrantEventIds.add(g.id);
    const sep = g.id.indexOf(':');
    if (sep > 0) contextGrantEventIds.add(g.id.slice(0, sep));
  }

  const eligible: GovernanceDestination[] = [];
  const ineligible: IneligibleDestination[] = [];

  for (const thread of params.threads) {
    const threadEvents = params.eventsByThread[thread.id] ?? [];
    const inSpace =
      spaceOfThreadEvents(threadEvents) === VERDANT_UI_SPACE ||
      params.threadSpaceMap?.[thread.id] === VERDANT_UI_SPACE;
    if (!inSpace) continue;

    const bindings = new Set<GovernanceBindingKind>();
    if ((params.configuredContextThreads?.[context] ?? []).includes(thread.id)) {
      bindings.add('configured');
    }
    for (const ev of threadEvents) {
      const d = (ev.data && typeof ev.data === 'object' ? ev.data : {}) as Record<string, unknown>;
      if (
        d.schema === STEWARD_BOOTSTRAP_SCHEMA &&
        params.isTrustedRoot(ev) &&
        Array.isArray(d.contexts) &&
        d.contexts.includes(context)
      ) {
        bindings.add('bootstrap');
      } else if (
        d.schema === STEWARD_THRESHOLD_SCHEMA &&
        d.context === context &&
        Number.isInteger(Number(d.threshold)) &&
        Number(d.threshold) >= 1 &&
        mayAct(params.stewardship.grants, ev.senderPrismId, context, 'maintain', Date.parse(ev.at)).ok
      ) {
        bindings.add('threshold');
      }
      if (contextGrantEventIds.has(ev.id)) {
        bindings.add('grant');
      }
    }
    if (bindings.size === 0) continue;

    const bindingList = [...bindings];
    const inRoster = thread.participants.some((p) => p.prismId === params.applicantPrismId);
    if (!inRoster) {
      ineligible.push({
        threadId: thread.id,
        threadTitle: thread.title,
        bindings: bindingList,
        reason: `ERR_NOT_IN_ROSTER: ${params.applicantPrismId} is not in the current signed roster for ${thread.title || thread.id}`,
      });
    } else {
      eligible.push({
        spaceId: VERDANT_UI_SPACE,
        context,
        threadId: thread.id,
        threadTitle: thread.title,
        audience: [...thread.participants],
        bindings: bindingList,
      });
    }
  }

  if (params.selectedThreadId) {
    const chosen = eligible.find((d) => d.threadId === params.selectedThreadId);
    if (chosen) return { status: 'resolved', destination: chosen, eligible, ineligible };
    const lost = ineligible.find((d) => d.threadId === params.selectedThreadId);
    return {
      status: 'unavailable',
      eligible,
      ineligible,
      reason: lost
        ? lost.reason
        : `ERR_SELECTED_DESTINATION_UNAVAILABLE: selected thread ${params.selectedThreadId} no longer governs ${context} in this Space`,
    };
  }

  if (eligible.length === 1) {
    return { status: 'resolved', destination: eligible[0]!, eligible, ineligible };
  }
  if (eligible.length > 1) {
    return {
      status: 'choose',
      eligible,
      ineligible,
      reason: `ERR_MULTIPLE_DESTINATIONS: ${eligible.length} eligible threads govern ${context}; select one before signing`,
    };
  }
  if (ineligible.length > 0) {
    return { status: 'unavailable', eligible, ineligible, reason: ineligible[0]!.reason };
  }
  return {
    status: 'unavailable',
    eligible,
    ineligible,
    reason: `ERR_NO_GOVERNANCE_DESTINATION: no verified governance thread for ${context} is visible in this Space`,
  };
}

/** Receiver-side recheck verifying an enrollment's Space, exact context binding, and current applicant roster membership. */
export function verifyEnrollmentReceipt(params: {
  readonly enrollment: EnrollmentRequest;
  readonly threadId: string | undefined;
  readonly threads: readonly GovernanceThreadSummary[];
  readonly eventsByThread: Readonly<Record<string, readonly (StewardshipEvent & { readonly kind?: string })[]>>;
  readonly threadSpaceMap?: Readonly<Record<string, string>>;
  readonly configuredContextThreads?: Readonly<Record<string, readonly string[]>>;
  readonly stewardship: StewardshipState;
  readonly isTrustedRoot: (e: StewardshipEvent) => boolean;
}): { readonly ok: true; readonly destination: GovernanceDestination } | { readonly ok: false; readonly reason: string } {
  if (!params.threadId) {
    return { ok: false, reason: `ERR_NO_GOVERNANCE_DESTINATION: enrollment ${params.enrollment.id} has no receiving thread` };
  }
  const res = resolveEnrollmentDestinations({
    targetContext: params.enrollment.context,
    applicantPrismId: params.enrollment.applicant,
    threads: params.threads,
    eventsByThread: params.eventsByThread,
    threadSpaceMap: params.threadSpaceMap,
    configuredContextThreads: params.configuredContextThreads,
    stewardship: params.stewardship,
    isTrustedRoot: params.isTrustedRoot,
    selectedThreadId: params.threadId,
  });
  return res.status === 'resolved' ? { ok: true, destination: res.destination } : { ok: false, reason: res.reason };
}

/**
 * Diagnose missing governance evidence for a promoted proposal whose received steward signatures
 * could not yet produce an effective decision on this node.
 */
export function proposalGovernanceGap(
  proposal: SpaceProposal,
  events: readonly StewardshipEvent[],
  stewardship: StewardshipState,
): ProposalGovernanceGap | null {
  if (proposal.status !== 'promoted') return null;
  const latest = proposal.revisions[proposal.revisions.length - 1];
  if (!latest) return null;

  const receivedBySigner = new Map<string, StewardApproval>();
  for (const ev of events) {
    const d = (ev.data && typeof ev.data === 'object' ? ev.data : {}) as Record<string, unknown>;
    if (
      d.schema === SPACE_STEWARD_SIGNATURE_SCHEMA &&
      d.proposalId === proposal.id &&
      d.revisionDigest === latest.digest &&
      !receivedBySigner.has(ev.senderPrismId)
    ) {
      receivedBySigner.set(ev.senderPrismId, { eventId: ev.id, signer: ev.senderPrismId, at: ev.at });
    }
  }
  const receivedSignatures = [...receivedBySigner.values()];
  const effectiveSigners = new Set(proposal.signedBy ?? []);
  const ineffectiveSignatures = receivedSignatures.filter((s) => !effectiveSigners.has(s.signer));
  const missingGrant = !stewardship.grants.some((g) => g.context === proposal.context && !g.revokedAt);
  const missingThreshold = stewardship.thresholds[proposal.context] === undefined;

  if (receivedSignatures.length > 0 && (missingGrant || missingThreshold || ineffectiveSignatures.length > 0)) {
    const surfaced = ineffectiveSignatures.length > 0 ? ineffectiveSignatures : receivedSignatures;
    const missingParts = [
      ...(missingGrant ? ['signed steward grant'] : []),
      ...(missingThreshold ? ['signing threshold'] : []),
    ];
    const missingText = missingParts.length > 0
      ? `missing ${missingParts.join(' and ')} for ${proposal.context} in local custody`
      : `signer had no effective steward grant for ${proposal.context} at signing time`;
    return {
      context: proposal.context,
      receivedSignatures: surfaced,
      missingGrant,
      missingThreshold,
      summary: `Received ${surfaced.length} signature(s) — not yet an effective decision (${missingText}). Supply existing signed governance records rather than requesting a duplicate signature.`,
    };
  }

  if (missingThreshold) {
    return {
      context: proposal.context,
      receivedSignatures: [],
      missingGrant,
      missingThreshold: true,
      summary: `No signing threshold is recorded for ${proposal.context} yet.`,
    };
  }

  return null;
}
