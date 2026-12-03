import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { describe, it } from 'node:test';
import { VerdantCognitiveObserver } from './cognitiveObserver';
import { VerdantMessagingStore } from './verdantMessagingStore';
import { VerdantRootPrismRuntime } from './verdantRootPrism';
import {
  isSelectionStillCurrent,
  projectBoundObserverReply,
  runBoundObserverQuery,
  type ThreadSelectionBinding,
} from './verdantThreadObserverBinding';
import type { LlamaVTensorWorkerClient } from './workerClient';

function createStubWorkerClient(): {
  client: LlamaVTensorWorkerClient;
  activeThreadHistory: string[];
  getActiveThreadId: () => string;
} {
  let activeThreadId = 'default';
  const activeThreadHistory: string[] = [];
  const observer = new VerdantCognitiveObserver();
  const stub = {
    cognitiveObserver: observer,
    setFocusedPart() {},
    setActiveThreadId(threadId: string) {
      activeThreadId = threadId;
      activeThreadHistory.push(threadId);
    },
    getActiveThreadId() {
      return activeThreadId;
    },
    getState() {
      return {
        status: 'ready',
        model: null,
        modelStreamEnabled: false,
        sampling: {
          temperature: 0.7,
          topP: 0.9,
          topK: 40,
          repeatPenalty: 1.1,
          maxTokens: 256,
          fullContextOutput: false,
        },
        promptMode: 'auto',
        precisionMode: 'q8-vnni',
        activePartTaskIds: [],
      };
    },
    async synthesizeImageLayer() {
      return { neuralAvailable: false, width: 0, height: 0, rgba: null };
    },
    async runWithDeterministicPrecision<T>(fn: () => Promise<T>): Promise<T> {
      return fn();
    },
    dispose() {},
  } as unknown as LlamaVTensorWorkerClient;
  return { client: stub, activeThreadHistory, getActiveThreadId: () => activeThreadId };
}

describe('Thread-to-Observer Stage-Binding Coordinator (boot -> call -> reply)', () => {
  it('commits when binding stays current across boot -> call -> reply', async () => {
    const binding: ThreadSelectionBinding = {
      threadId: 'thread-a',
      mlsEpoch: 2,
      selectionToken: 1,
      source: 'local',
    };
    let committedValue: string | null = null;
    const outcome = await runBoundObserverQuery({
      binding,
      getCurrentBinding: () => binding,
      boot: async () => ({ guest: 'verified' }),
      call: async (booted) => `${booted.guest}:ok`,
      onCommit: (value) => {
        committedValue = value;
      },
    });

    assert.equal(outcome.status, 'committed');
    assert.equal(outcome.value, 'verified:ok');
    assert.equal(committedValue, 'verified:ok');

    const projected = projectBoundObserverReply(outcome, binding);
    assert.equal(projected.status, 'committed');
    assert.equal(projected.value, 'verified:ok');
  });

  it('withholds A -> B switch during boot and NEVER executes call or onCommit', async () => {
    let current: ThreadSelectionBinding = { threadId: 'thread-a', mlsEpoch: 1, selectionToken: 1 };
    const captured = current;
    let callExecuted = false;
    let commitExecuted = false;

    const outcome = await runBoundObserverQuery({
      binding: captured,
      getCurrentBinding: () => current,
      boot: async () => {
        // User switches from A to B while boot is awaiting
        current = { threadId: 'thread-b', mlsEpoch: 1, selectionToken: 2 };
        return { guest: 'verified' };
      },
      call: async () => {
        callExecuted = true;
        return 'late-answer';
      },
      onCommit: () => {
        commitExecuted = true;
      },
    });

    assert.equal(callExecuted, false, 'call must NOT execute when selection drifted during boot');
    assert.equal(commitExecuted, false, 'onCommit must NOT execute when withheld at boot');
    assert.equal(outcome.status, 'stale-withheld');
    assert.equal(outcome.phase, 'boot');
    assert.equal(outcome.reason, 'ERR_STALE_THREAD_SELECTION');
    assert.deepEqual(outcome.expected, captured);
    assert.deepEqual(outcome.current, current);
  });

  it('withholds A -> B switch during call and NEVER executes onCommit', async () => {
    let current: ThreadSelectionBinding = { threadId: 'thread-a', mlsEpoch: 1, selectionToken: 1 };
    const captured = current;
    let commitExecuted = false;

    const outcome = await runBoundObserverQuery({
      binding: captured,
      getCurrentBinding: () => current,
      boot: async () => ({ guest: 'verified' }),
      call: async () => {
        // User switches from A to B while call is in flight
        current = { threadId: 'thread-b', mlsEpoch: 1, selectionToken: 2 };
        return 'stale-answer-for-a';
      },
      onCommit: () => {
        commitExecuted = true;
      },
    });

    assert.equal(commitExecuted, false, 'onCommit must NOT execute when selection drifted during call');
    assert.equal(outcome.status, 'stale-withheld');
    assert.equal(outcome.phase, 'call');
    assert.equal(outcome.reason, 'ERR_STALE_THREAD_SELECTION');
  });

  it('withholds A -> B -> A rapid re-selection via monotonic selectionToken (1 !== 3)', async () => {
    let current: ThreadSelectionBinding = { threadId: 'thread-a', mlsEpoch: 1, selectionToken: 1 };
    const captured = current;
    let commitExecuted = false;

    const outcome = await runBoundObserverQuery({
      binding: captured,
      getCurrentBinding: () => current,
      boot: async () => ({ guest: 'verified' }),
      call: async () => {
        // Rapid A -> B -> A re-selection before call finishes
        current = { threadId: 'thread-b', mlsEpoch: 1, selectionToken: 2 };
        current = { threadId: 'thread-a', mlsEpoch: 1, selectionToken: 3 };
        return 'stale-first-selection-reply';
      },
      onCommit: () => {
        commitExecuted = true;
      },
    });

    assert.equal(commitExecuted, false);
    assert.equal(outcome.status, 'stale-withheld');
    assert.equal(outcome.phase, 'call');
    assert.equal(outcome.reason, 'ERR_STALE_THREAD_SELECTION');
    assert.equal(outcome.expected.threadId, 'thread-a');
    assert.equal(outcome.current?.threadId, 'thread-a');
    assert.equal(outcome.expected.selectionToken, 1);
    assert.equal(outcome.current?.selectionToken, 3);
  });

  it('withholds same-thread MLS epoch bump with ERR_STALE_THREAD_EPOCH', async () => {
    let current: ThreadSelectionBinding = { threadId: 'thread-a', mlsEpoch: 2, selectionToken: 1 };
    const captured = current;
    let commitExecuted = false;

    const outcome = await runBoundObserverQuery({
      binding: captured,
      getCurrentBinding: () => current,
      boot: async () => ({ guest: 'verified' }),
      call: async () => {
        // Membership change bumps MLS epoch on the same thread & selectionToken
        current = { threadId: 'thread-a', mlsEpoch: 3, selectionToken: 1 };
        return 'pre-epoch-answer';
      },
      onCommit: () => {
        commitExecuted = true;
      },
    });

    assert.equal(commitExecuted, false);
    assert.equal(outcome.status, 'stale-withheld');
    assert.equal(outcome.phase, 'call');
    assert.equal(outcome.reason, 'ERR_STALE_THREAD_EPOCH');
  });

  it('withholds reply at render/API boundary via projectBoundObserverReply (phase: reply)', async () => {
    const captured: ThreadSelectionBinding = { threadId: 'thread-a', mlsEpoch: 1, selectionToken: 1 };
    const outcome = await runBoundObserverQuery({
      binding: captured,
      getCurrentBinding: () => captured,
      boot: async () => ({ guest: 'verified' }),
      call: async () => 'reply-payload',
    });
    assert.equal(outcome.status, 'committed');

    // Selection changes right before render / API reply projection
    const drifted: ThreadSelectionBinding = { threadId: 'thread-a', mlsEpoch: 1, selectionToken: 3 };
    const projectedSelectionDrift = projectBoundObserverReply(outcome, drifted);
    assert.equal(projectedSelectionDrift.status, 'stale-withheld');
    assert.equal(projectedSelectionDrift.phase, 'reply');
    assert.equal(projectedSelectionDrift.reason, 'ERR_STALE_THREAD_SELECTION');

    // Same-selection MLS epoch drift at reply projection
    const epochDrifted: ThreadSelectionBinding = { threadId: 'thread-a', mlsEpoch: 2, selectionToken: 1 };
    const projectedEpochDrift = projectBoundObserverReply(outcome, epochDrifted);
    assert.equal(projectedEpochDrift.status, 'stale-withheld');
    assert.equal(projectedEpochDrift.phase, 'reply');
    assert.equal(projectedEpochDrift.reason, 'ERR_STALE_THREAD_EPOCH');
  });

  it('planted negative control: threadId-only matching fails the A -> B -> A re-selection gate', () => {
    const requested: ThreadSelectionBinding = { threadId: 'thread-a', mlsEpoch: 1, selectionToken: 1 };
    const reselected: ThreadSelectionBinding = { threadId: 'thread-a', mlsEpoch: 1, selectionToken: 3 };

    // Planted broken matcher that ignores monotonic selectionToken
    const brokenThreadIdOnlyMatch = (
      req: ThreadSelectionBinding,
      cur: ThreadSelectionBinding | null,
    ) => cur !== null && cur.threadId === req.threadId;

    assert.equal(
      brokenThreadIdOnlyMatch(requested, reselected),
      true,
      'negative control: naive threadId-only check falsely accepts stale A -> B -> A reply',
    );
    assert.equal(
      isSelectionStillCurrent(requested, reselected),
      false,
      'real stage-binding check MUST reject stale A -> B -> A reply (selectionToken 1 !== 3)',
    );
  });

  it('withholds unchanged thread/selection/epoch when effectiveEvidenceVersion bumps mid-read or at reply (ERR_STALE_EVIDENCE_VERSION)', async () => {
    // Same threadId, selectionToken, and mlsEpoch, but a signed promotion lands during the last host read
    // changing guidance from review-space-revision -> check-steward-review (evt-bb9a65086bcd).
    const beforePromotion: ThreadSelectionBinding = {
      threadId: 'thread-a',
      mlsEpoch: 4,
      selectionToken: 7,
      effectiveEvidenceVersion: 'ev-r4-pre-promotion',
    };
    const afterPromotion: ThreadSelectionBinding = {
      threadId: 'thread-a',
      mlsEpoch: 4,
      selectionToken: 7,
      effectiveEvidenceVersion: 'ev-r4-signed-promotion',
    };

    // 1. Withheld at `call` when signed promotion lands mid-read
    let current = beforePromotion;
    let committed = false;
    const callOutcome = await runBoundObserverQuery({
      binding: beforePromotion,
      getCurrentBinding: () => current,
      boot: async () => ({ guest: 'verified' }),
      call: async () => {
        current = afterPromotion;
        return { guidance: 'review-space-revision', citations: ['ev-r4-pre-promotion'] };
      },
      onCommit: () => {
        committed = true;
      },
    });
    assert.equal(committed, false, 'onCommit must NOT run after effectiveEvidenceVersion drift');
    assert.equal(callOutcome.status, 'stale-withheld');
    assert.equal(callOutcome.phase, 'call');
    assert.equal(callOutcome.reason, 'ERR_STALE_EVIDENCE_VERSION');

    // 2. Withheld at `reply` render/API projection when promotion lands after call completion
    const okOutcome = await runBoundObserverQuery({
      binding: beforePromotion,
      getCurrentBinding: () => beforePromotion,
      boot: async () => ({ guest: 'verified' }),
      call: async () => ({ guidance: 'review-space-revision', citations: ['ev-r4-pre-promotion'] }),
    });
    assert.equal(okOutcome.status, 'committed');

    const replyOutcome = projectBoundObserverReply(okOutcome, afterPromotion);
    assert.equal(replyOutcome.status, 'stale-withheld');
    assert.equal(replyOutcome.phase, 'reply');
    assert.equal(replyOutcome.reason, 'ERR_STALE_EVIDENCE_VERSION');

    // 3. Planted negative control: matcher ignoring effectiveEvidenceVersion falsely accepts stale guidance
    const brokenNoEvidenceCheck = (
      req: ThreadSelectionBinding,
      cur: ThreadSelectionBinding | null,
    ) =>
      cur !== null &&
      cur.threadId === req.threadId &&
      cur.selectionToken === req.selectionToken &&
      cur.mlsEpoch === req.mlsEpoch;

    assert.equal(
      brokenNoEvidenceCheck(beforePromotion, afterPromotion),
      true,
      'negative control: matcher ignoring effectiveEvidenceVersion falsely accepts pre-promotion guidance',
    );
    assert.equal(
      isSelectionStillCurrent(beforePromotion, afterPromotion),
      false,
      'real stage-binding check MUST reject stale effectiveEvidenceVersion',
    );
  });

  it('VerdantMessagingStore.selectThread emits monotonic selectionToken, getSelectionBinding(), and syncs worker activeThreadId', () => {
    const store = new VerdantMessagingStore({ persist: false, attachStitch: false });
    const { client, activeThreadHistory, getActiveThreadId } = createStubWorkerClient();
    const root = new VerdantRootPrismRuntime({ workerClient: client });
    const unbind = root.bindThreadSelectionSource(store);

    const threadA = store.getSnapshot().activeThreadId;
    assert.equal(getActiveThreadId(), threadA, 'binding must immediately sync initial activeThreadId');

    const threadB = store.createThread({ title: 'Thread B', participants: [] }).id;
    assert.equal(getActiveThreadId(), threadB);

    // Explicit A -> B -> A selection produces strictly increasing monotonic tokens
    const observed: Array<ThreadSelectionBinding | null> = [];
    const unsub = store.onSelectionChange((b) => observed.push(b));

    store.selectThread(threadA);
    const bindA1 = store.getSelectionBinding();
    store.selectThread(threadB);
    const bindB = store.getSelectionBinding();
    store.selectThread(threadA);
    const bindA2 = store.getSelectionBinding();

    assert.ok(bindA1 && bindB && bindA2);
    assert.equal(bindA1.threadId, threadA);
    assert.equal(bindB.threadId, threadB);
    assert.equal(bindA2.threadId, threadA);
    assert.equal(bindA1.source, 'local');
    assert.ok(
      bindA1.selectionToken < bindB.selectionToken && bindB.selectionToken < bindA2.selectionToken,
      `expected strictly increasing tokens, got ${bindA1.selectionToken} -> ${bindB.selectionToken} -> ${bindA2.selectionToken}`,
    );
    assert.equal(
      bindB.selectionToken - bindA1.selectionToken,
      1,
      'selectThread must increment selectionToken by 1',
    );
    assert.equal(
      bindA2.selectionToken - bindB.selectionToken,
      1,
      're-selecting A must increment selectionToken by 1',
    );
    assert.equal(store.getSnapshot().selectionToken, bindA2.selectionToken);
    assert.deepEqual(
      observed.map((b) => b?.threadId),
      [threadA, threadB, threadA],
    );
    assert.deepEqual(activeThreadHistory.slice(-3), [threadA, threadB, threadA]);
    assert.deepEqual(root.getSelectedThreadBinding(), bindA2);

    unsub();
    unbind();
    root.dispose();
  });

  it('ensureHoloHostVerified clears poisoned boot promise on transient failure and recovers on retry', async () => {
    const buildHoloPath = resolve(process.cwd(), 'app/.prism/build/verdant-ui.holo');
    const committedHoloPath = resolve(process.cwd(), 'docs/holos/verdant-ui.holo');
    const holoBytes = await readFile(buildHoloPath).catch(() => readFile(committedHoloPath));
    const { client } = createStubWorkerClient();
    const root = new VerdantRootPrismRuntime({ workerClient: client });

    const originalFetch = globalThis.fetch;
    let attempts = 0;
    globalThis.fetch = (async () => {
      attempts += 1;
      if (attempts === 1) {
        return new Response('transient error', { status: 503 });
      }
      return new Response(holoBytes, {
        status: 200,
        headers: { 'content-type': 'application/octet-stream' },
      });
    }) as typeof fetch;

    try {
      await assert.rejects(
        () => root.ensureHoloHostVerified('./holos/verdant-ui.holo'),
        /HTTP 503/,
        'first transient boot failure must reject',
      );
      assert.equal(attempts, 1);

      const host = await root.ensureHoloHostVerified('./holos/verdant-ui.holo');
      assert.equal(attempts, 2, 'retry must perform a fresh boot instead of returning poisoned promise');
      assert.equal(host.isVerified(), true);

      // End-to-end dispatchForSelectedThread with live store binding
      const store = new VerdantMessagingStore({ persist: false, attachStitch: false });
      const unbind = root.bindThreadSelectionSource(store);
      const binding1 = store.getSelectionBinding()!;
      const okOutcome = await root.dispatchForSelectedThread('verdant\tgui\ttree', binding1);
      assert.equal(okOutcome.status, 'committed');
      assert.equal(okOutcome.value.refused, false);

      // Advance selection (A -> B -> A) and verify stale binding1 is withheld
      const threadA = binding1.threadId;
      const threadB = store.createThread({ title: 'Other Thread', participants: [] }).id;
      store.selectThread(threadB);
      store.selectThread(threadA);
      const staleOutcome = await root.dispatchForSelectedThread('verdant\tgui\ttree', binding1);
      assert.equal(staleOutcome.status, 'stale-withheld');
      assert.equal(staleOutcome.phase, 'boot');
      assert.equal(staleOutcome.reason, 'ERR_STALE_THREAD_SELECTION');

      unbind();
    } finally {
      globalThis.fetch = originalFetch;
      root.dispose();
    }
  });
});
