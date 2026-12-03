/**
 * Pure Thread-to-Observer Stage-Binding Coordinator (`src/engine/verdantThreadObserverBinding.ts`)
 *
 * Binds async observer / verified-holo operations to the exact Messaging thread selection
 * (`{ threadId, mlsEpoch, selectionToken }`) across all three lifecycle stages:
 *   1. `boot`  — rechecked immediately after host/guest boot before executing `call`.
 *   2. `call`  — rechecked immediately after dispatch before executing `onCommit`.
 *   3. `reply` — rechecked at render / API return via `projectBoundObserverReply`.
 *
 * Using a strictly monotonic `selectionToken` alongside `threadId` and `mlsEpoch` guarantees
 * that `A -> B -> A` rapid re-selection and same-thread MLS epoch rotation both withhold
 * stale responses rather than letting a late reply land on a different selection instance.
 */

export interface ThreadSelectionBinding {
  readonly threadId: string;
  readonly mlsEpoch: number;
  readonly selectionToken: number;
  readonly source?: 'local' | 'stitch';
  /** Optional evidence/promotion version bound across boot -> call -> reply (`evt-bb9a65086bcd`). */
  readonly effectiveEvidenceVersion?: string;
}

export type StaleBindingPhase = 'boot' | 'call' | 'reply';

export type StaleBindingReason =
  | 'ERR_STALE_THREAD_SELECTION'
  | 'ERR_STALE_THREAD_EPOCH'
  | 'ERR_STALE_EVIDENCE_VERSION';

export type BoundObserverOutcome<T> =
  | {
      readonly status: 'committed';
      readonly binding: ThreadSelectionBinding;
      readonly value: T;
    }
  | {
      readonly status: 'stale-withheld';
      readonly phase: StaleBindingPhase;
      readonly reason: StaleBindingReason;
      readonly expected: ThreadSelectionBinding;
      readonly current: ThreadSelectionBinding | null;
    };

export interface BoundObserverQueryParams<B, T> {
  readonly binding: ThreadSelectionBinding;
  readonly getCurrentBinding: () => ThreadSelectionBinding | null;
  readonly boot: () => Promise<B>;
  readonly call: (booted: B) => Promise<T>;
  readonly onCommit?: (value: T, binding: ThreadSelectionBinding) => void | Promise<void>;
}

/**
 * Returns true strictly when `cur` matches `req` on thread identity, monotonic selection
 * instance (`selectionToken`), MLS group epoch (`mlsEpoch`), and (when bound)
 * `effectiveEvidenceVersion`.
 */
export function isSelectionStillCurrent(
  req: ThreadSelectionBinding,
  cur: ThreadSelectionBinding | null,
): boolean {
  return (
    cur !== null &&
    cur.threadId === req.threadId &&
    cur.selectionToken === req.selectionToken &&
    cur.mlsEpoch === req.mlsEpoch &&
    (req.effectiveEvidenceVersion === undefined ||
      cur.effectiveEvidenceVersion === req.effectiveEvidenceVersion)
  );
}

/**
 * Classifies why a binding became stale:
 * - An MLS epoch bump on the exact same selection yields `ERR_STALE_THREAD_EPOCH`.
 * - A changed `effectiveEvidenceVersion` (e.g. a signed promotion landing during the last
 *   host read) on the same thread/selection/epoch yields `ERR_STALE_EVIDENCE_VERSION`.
 * - Any thread switch or `A -> B -> A` re-selection yields `ERR_STALE_THREAD_SELECTION`.
 */
export function classifyStaleBindingReason(
  expected: ThreadSelectionBinding,
  current: ThreadSelectionBinding | null,
): StaleBindingReason {
  if (
    current !== null &&
    current.threadId === expected.threadId &&
    current.selectionToken === expected.selectionToken
  ) {
    if (current.mlsEpoch !== expected.mlsEpoch) {
      return 'ERR_STALE_THREAD_EPOCH';
    }
    if (
      expected.effectiveEvidenceVersion !== undefined &&
      current.effectiveEvidenceVersion !== expected.effectiveEvidenceVersion
    ) {
      return 'ERR_STALE_EVIDENCE_VERSION';
    }
  }
  return 'ERR_STALE_THREAD_SELECTION';
}

/**
 * Executes a `boot -> call -> onCommit` observer query bound to `binding`, rechecking
 * selection currency at every async boundary so stale work is withheld immediately.
 */
export async function runBoundObserverQuery<B, T>(
  params: BoundObserverQueryParams<B, T>,
): Promise<BoundObserverOutcome<T>> {
  const { binding, getCurrentBinding, boot, call, onCommit } = params;

  const beforeBoot = getCurrentBinding();
  if (!isSelectionStillCurrent(binding, beforeBoot)) {
    return {
      status: 'stale-withheld',
      phase: 'boot',
      reason: classifyStaleBindingReason(binding, beforeBoot),
      expected: binding,
      current: beforeBoot,
    };
  }

  const booted = await boot();
  const afterBoot = getCurrentBinding();
  if (!isSelectionStillCurrent(binding, afterBoot)) {
    return {
      status: 'stale-withheld',
      phase: 'boot',
      reason: classifyStaleBindingReason(binding, afterBoot),
      expected: binding,
      current: afterBoot,
    };
  }

  const value = await call(booted);
  const afterCall = getCurrentBinding();
  if (!isSelectionStillCurrent(binding, afterCall)) {
    return {
      status: 'stale-withheld',
      phase: 'call',
      reason: classifyStaleBindingReason(binding, afterCall),
      expected: binding,
      current: afterCall,
    };
  }

  if (onCommit) {
    await onCommit(value, binding);
  }

  return {
    status: 'committed',
    binding,
    value,
  };
}

/**
 * Final render / API reply boundary check (`phase: 'reply'`): withholds any committed
 * outcome if the live selection drifted between `call` completion and reply presentation.
 */
export function projectBoundObserverReply<T>(
  outcome: BoundObserverOutcome<T>,
  currentBinding: ThreadSelectionBinding | null,
): BoundObserverOutcome<T> {
  if (outcome.status !== 'committed') {
    return outcome;
  }
  if (!isSelectionStillCurrent(outcome.binding, currentBinding)) {
    return {
      status: 'stale-withheld',
      phase: 'reply',
      reason: classifyStaleBindingReason(outcome.binding, currentBinding),
      expected: outcome.binding,
      current: currentBinding,
    };
  }
  return outcome;
}
