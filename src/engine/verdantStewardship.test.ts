import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { createPrismIdentity, fromHex, toHex, type PrismInstanceIdentity } from './stitchKernelCustody';
import { blake3Digest, canonicalJson } from './studioGeneratorCatalog';
import {
  STEWARD_ENROLLMENT_SCHEMA,
  admitEnrollment,
  bootstrapGrant,
  buildStewardGrantData,
  canAdmitEnrollment,
  checkPartChange,
  mayAct,
  pendingEnrollments,
  proposalGovernanceGap,
  resolveEnrollmentDestinations,
  revokeGrant,
  sealPart,
  signedByKeys,
  stewardsOf,
  verifyEnrollmentReceipt,
  foldStewardship,
  STEWARD_BOOTSTRAP_SCHEMA,
  STEWARD_GRANT_SCHEMA,
  STEWARD_THRESHOLD_SCHEMA,
  type EnrollmentRequest,
  type GovernanceThreadSummary,
  type StewardGrant,
  type StewardshipEvent,
  type StewardshipPolicy,
} from './verdantStewardship';
import {
  SPACE_AGREEMENT_SCHEMA,
  SPACE_PROMOTION_SCHEMA,
  SPACE_PROPOSAL_SCHEMA,
  SPACE_STEWARD_SIGNATURE_SCHEMA,
  VERDANT_UI_SPACE,
  foldSpaceProposals,
} from './verdantSpaceProposals';

const T = (m: number) => new Date(Date.parse('2026-11-30T19:00:00.000Z') + m * 60_000).toISOString();
const ms = (m: number) => Date.parse(T(m));
const LIFT = { unliftedUi: 0, unverifiedFrame: 0, externalAccounts: 0, unliftedWorkspace: 0, generatedByVerdant: true, sealBound: true, erasureVerified: true };
const POLICY: StewardshipPolicy = {
  bootstrapSigners: { releases: ['prism:first'], monitoring: ['prism:first'] },
  admissionQuorum: { releases: 1, monitoring: 1 },
};
const req = (applicant: string, context: string): EnrollmentRequest => ({
  schema: STEWARD_ENROLLMENT_SCHEMA,
  id: `enr-${applicant}-${context}`,
  applicant,
  context,
  work: 'review release gates',
  evidence: ['evt-x'],
  at: T(1),
});

describe('VerdantUI Stewards', () => {
  it('a bootstrap signer is a steward of its recorded context only, never a wildcard', () => {
    const g = bootstrapGrant(POLICY, 'releases', 'prism:first', ['publish', 'maintain'], T(0), 'g0');
    assert.ok(mayAct([g], 'prism:first', 'releases', 'publish', ms(1)).ok);
    assert.match(String((mayAct([g], 'prism:first', 'typeface', 'maintain', ms(1)) as { reason: string }).reason), /ERR_NOT_STEWARD/);
    assert.throws(() => bootstrapGrant(POLICY, 'typeface', 'prism:first', ['maintain'], T(0), 'gx'), /ERR_NOT_BOOTSTRAP_SIGNER/);
    assert.throws(() => bootstrapGrant({ ...POLICY, bootstrapSigners: { '*': ['prism:first'] } }, '*', 'prism:first', ['maintain'], T(0), 'gw'), /WILDCARD/);
  });

  it('enrolling for one context grants only that context and only the admitted actions', () => {
    const g0 = bootstrapGrant(POLICY, 'releases', 'prism:first', ['maintain', 'publish'], T(0), 'g0');
    const res = admitEnrollment({ request: req('prism:new', 'releases'), signers: ['prism:first'], actions: ['curate', 'maintain'], grants: [g0], policy: POLICY, at: T(2), id: 'g1' });
    assert.ok(res.ok);
    if (!res.ok) return;
    const grants: StewardGrant[] = [g0, res.grant];
    assert.ok(mayAct(grants, 'prism:new', 'releases', 'curate', ms(3)).ok);
    assert.match(String((mayAct(grants, 'prism:new', 'releases', 'publish', ms(3)) as { reason: string }).reason), /ERR_ACTION_SCOPE/);
    assert.match(String((mayAct(grants, 'prism:new', 'monitoring', 'curate', ms(3)) as { reason: string }).reason), /ERR_NOT_STEWARD/);
    assert.deepEqual(stewardsOf(grants, 'releases', ms(3)).sort(), ['prism:first', 'prism:new']);
  });

  it('refuses self-admission, out-of-context signers, missing quorum declarations and short quorums', () => {
    const g0 = bootstrapGrant(POLICY, 'releases', 'prism:first', ['maintain'], T(0), 'g0');
    const base = { actions: ['curate'] as const, grants: [g0], policy: POLICY, at: T(2), id: 'g1' };
    assert.match(String((admitEnrollment({ ...base, request: req('prism:first', 'releases'), signers: ['prism:first'] }) as { reason: string }).reason), /SELF_ADMISSION/);
    assert.match(String((admitEnrollment({ ...base, request: req('prism:new', 'releases'), signers: ['prism:other'] }) as { reason: string }).reason), /SIGNER_SCOPE/);
    assert.match(String((admitEnrollment({ ...base, request: req('prism:new', 'typeface'), signers: ['prism:first'] }) as { reason: string }).reason), /NO_DECLARED_QUORUM/);
    const two = { ...POLICY, admissionQuorum: { releases: 2 } };
    assert.match(String((admitEnrollment({ ...base, policy: two, request: req('prism:new', 'releases'), signers: ['prism:first'] }) as { reason: string }).reason), /ERR_QUORUM/);
  });

  it('a revoked steward can no longer act', () => {
    const g0 = bootstrapGrant(POLICY, 'releases', 'prism:first', ['maintain'], T(0), 'g0');
    const r = revokeGrant(g0, T(5));
    assert.ok(mayAct([r], 'prism:first', 'releases', 'maintain', ms(4)).ok);
    assert.equal(mayAct([r], 'prism:first', 'releases', 'maintain', ms(6)).ok, false);
  });

  it('a sealed part refuses any change that loosens a ceiling, whoever signs, and seals only tighten', () => {
    const g = bootstrapGrant(POLICY, 'releases', 'prism:first', ['maintain'], T(0), 'g0');
    const seal = sealPart({ part: 'releases', measured: { 'silent-fallback': 0, 'gate-failures': 0 }, seals: [], lift: LIFT, at: T(1) });
    const check = (measured: Record<string, number>, signer = 'prism:first') =>
      checkPartChange({ part: 'releases', measured, seals: [seal], grants: [g], signer, at: ms(2) });
    assert.ok(check({ 'silent-fallback': 0, 'gate-failures': 0 }).ok);
    assert.match(String((check({ 'silent-fallback': 1, 'gate-failures': 0 }) as { reason: string }).reason), /SEALED_CEILING/);
    assert.match(String((check({ 'gate-failures': 0 }) as { reason: string }).reason), /SEAL_UNMEASURED/);
    assert.match(String((check({ 'silent-fallback': 0, 'gate-failures': 0 }, 'prism:monitor-only') as { reason: string }).reason), /NOT_STEWARD/);
    const looser = sealPart({ part: 'releases', measured: { 'silent-fallback': 3, 'gate-failures': 0 }, seals: [seal], lift: LIFT, at: T(3) });
    assert.equal(looser.ceilings['silent-fallback'], 0);
    for (const bad of [{ unliftedUi: 1 }, { unverifiedFrame: 1 }, { externalAccounts: 1 }, { unliftedWorkspace: 1 }, { generatedByVerdant: false }, { sealBound: false }, { erasureVerified: false }]) {
      assert.throws(() => sealPart({ part: 'releases', measured: {}, seals: [], lift: { ...LIFT, ...bad }, at: T(4) }), /ERR_RATCHET_LIFT/);
    }
  });
});

describe('stewardship from signed Space events', () => {
  const e = (id: string, sender: string, m: number, data: Record<string, unknown>) => ({ id, senderPrismId: sender, at: T(m), data });
  const ROOT = (ev: { senderPrismId: string }) => ev.senderPrismId === 'prism:root';

  it('bootstraps only from a trusted root, per named context, never a wildcard', () => {
    const st = foldStewardship([
      e('e1', 'prism:intruder', 0, { schema: STEWARD_BOOTSTRAP_SCHEMA, contexts: ['releases'] }),
      e('e2', 'prism:root', 1, { schema: STEWARD_BOOTSTRAP_SCHEMA, contexts: ['releases', '*'] }),
    ], ROOT);
    assert.deepEqual(stewardsOf(st.grants, 'releases', ms(2)), ['prism:root']);
    assert.deepEqual(stewardsOf(st.grants, 'monitoring', ms(2)), []);
    assert.equal(st.grants.length, 1);
    assert.ok(st.refusals.some((r) => /untrusted/.test(r)));
  });

  it('admits an enrollment only after the declared threshold of distinct stewards sign it', () => {
    const base = [
      e('b', 'prism:root', 0, { schema: STEWARD_BOOTSTRAP_SCHEMA, contexts: ['releases'] }),
      e('n', 'prism:new', 2, { schema: STEWARD_ENROLLMENT_SCHEMA, applicant: 'prism:new', context: 'releases', work: 'gates' }),
    ];
    const grant = (id: string, by: string, m: number) => e(id, by, m, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'n', actions: ['curate'] });
    let st = foldStewardship([...base, grant('g1', 'prism:root', 3)], ROOT);
    assert.ok(st.refusals.some((r) => /NO_DECLARED_QUORUM/.test(r)), 'no threshold declared');
    st = foldStewardship([...base, e('t', 'prism:root', 1, { schema: STEWARD_THRESHOLD_SCHEMA, context: 'releases', threshold: 1 }), grant('g1', 'prism:root', 3)], ROOT);
    assert.ok(mayAct(st.grants, 'prism:new', 'releases', 'curate', ms(4)).ok);
    assert.equal(mayAct(st.grants, 'prism:new', 'releases', 'publish', ms(4)).ok, false);
    st = foldStewardship([...base, e('t', 'prism:root', 1, { schema: STEWARD_THRESHOLD_SCHEMA, context: 'releases', threshold: 2 }), grant('g1', 'prism:root', 3), grant('g2', 'prism:root', 4)], ROOT);
    assert.equal(mayAct(st.grants, 'prism:new', 'releases', 'curate', ms(5)).ok, false, 'one steward signing twice is still one');
    const forged = foldStewardship([...base, e('t', 'prism:root', 1, { schema: STEWARD_THRESHOLD_SCHEMA, context: 'releases', threshold: 1 }), e('x', 'prism:new', 3, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'n', actions: ['curate'], cosigners: ['prism:root'] })], ROOT);
    assert.equal(mayAct(forged.grants, 'prism:new', 'releases', 'curate', ms(4)).ok, false, 'a claimed cosigner is not a signature');
  });

  it('stewardsOf evaluates membership at the signed time: effective start, revocation cutover, reissue, invalid timestamps, and matches mayAct', () => {
    const g1 = revokeGrant(bootstrapGrant(POLICY, 'releases', 'prism:first', ['maintain'], T(10), 'g1'), T(20));
    const g2 = bootstrapGrant(POLICY, 'releases', 'prism:first', ['maintain'], T(30), 'g2');
    const badAt = bootstrapGrant(POLICY, 'releases', 'prism:first', ['maintain'], 'not-a-timestamp', 'g3');
    const grants: StewardGrant[] = [g1, g2, badAt];

    for (const m of [0, 9, 10, 11, 19, 20, 25, 30, 31]) {
      const at = ms(m);
      const present = stewardsOf(grants, 'releases', at).includes('prism:first');
      const expected = m >= 10 && m < 20 || m >= 30;
      assert.equal(present, expected, `minute ${m}: stewardsOf mismatch`);
      assert.equal(present, mayAct(grants, 'prism:first', 'releases', 'maintain', at).ok, `minute ${m}: stewardsOf disagrees with mayAct`);
    }
    assert.deepEqual(stewardsOf([badAt], 'releases', ms(100)), []);
  });

  it('foldSpaceProposals refuses a steward signature signed before the steward grant effective time and accepts at/after', () => {
    const boot = e('b', 'prism:root', 10, { schema: STEWARD_BOOTSTRAP_SCHEMA, contexts: ['releases'] });
    const st = foldStewardship([
      boot,
      e('t', 'prism:root', 10, { schema: STEWARD_THRESHOLD_SCHEMA, context: 'releases', threshold: 1 }),
    ], ROOT);
    const opts = {
      stewardsOf: (ctx: string, at: number) => stewardsOf(st.grants, ctx, at),
      threshold: (ctx: string) => st.thresholds[ctx],
    };
    const base = [
      e('p', 'prism:r', 1, { schema: SPACE_PROPOSAL_SCHEMA, proposalId: 'p1', context: 'releases', refiners: ['prism:r'], digest: 'd1', title: 'T', summary: 'S', body: {} }),
      e('a', 'prism:r', 2, { schema: SPACE_AGREEMENT_SCHEMA, proposalId: 'p1', revisionDigest: 'd1' }),
      e('m', 'prism:r', 3, { schema: SPACE_PROMOTION_SCHEMA, proposalId: 'p1', revisionDigest: 'd1' }),
    ];
    const early = foldSpaceProposals([
      ...base,
      e('s1', 'prism:root', 9, { schema: SPACE_STEWARD_SIGNATURE_SCHEMA, proposalId: 'p1', revisionDigest: 'd1' }),
    ], opts)[0]!;
    assert.equal(early.status, 'promoted');
    assert.deepEqual(early.signedBy ?? [], []);
    assert.ok(early.refusals.some((r) => /not a steward of releases/.test(r)));

    const timely = foldSpaceProposals([
      ...base,
      e('s2', 'prism:root', 10, { schema: SPACE_STEWARD_SIGNATURE_SCHEMA, proposalId: 'p1', revisionDigest: 'd1' }),
    ], opts)[0]!;
    assert.equal(timely.status, 'signed');
    assert.deepEqual(timely.signedBy, ['prism:root']);
  });

  it('tracks pending enrollments, converges multi-steward quorum with sorted actions, and clears once admitted', () => {
    const setup = [
      e('b', 'prism:root', 0, { schema: STEWARD_BOOTSTRAP_SCHEMA, contexts: ['releases'] }),
      e('t1', 'prism:root', 1, { schema: STEWARD_THRESHOLD_SCHEMA, context: 'releases', threshold: 1 }),
      e('enr-co', 'prism:co', 2, { schema: STEWARD_ENROLLMENT_SCHEMA, applicant: 'prism:co', context: 'releases', work: 'co-maintain releases', evidence: ['evt-co'] }),
      e('g-co', 'prism:root', 3, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-co', actions: ['maintain', 'curate'] }),
      e('t2', 'prism:root', 4, { schema: STEWARD_THRESHOLD_SCHEMA, context: 'releases', threshold: 2 }),
      e('enr-app', 'prism:applicant', 5, { schema: STEWARD_ENROLLMENT_SCHEMA, applicant: 'prism:applicant', context: 'releases', work: 'review release gates', evidence: ['evt-proof-1'] }),
    ];

    const st0 = foldStewardship(setup, ROOT);
    const pend0 = pendingEnrollments(st0);
    assert.equal(pend0.length, 1);
    assert.equal(pend0[0]!.request.id, 'enr-app');
    assert.deepEqual(pend0[0]!.signedBy, []);
    assert.equal(pend0[0]!.lockedActions, null);
    assert.equal(pend0[0]!.threshold, 2);
    assert.deepEqual(pend0[0]!.request.evidence, ['evt-proof-1']);
    assert.ok(canAdmitEnrollment(st0, pend0[0]!, 'prism:root', ms(6)).ok);
    assert.ok(canAdmitEnrollment(st0, pend0[0]!, 'prism:co', ms(6)).ok);

    // First steward builds sorted STEWARD_GRANT_SCHEMA payload from unsorted selection.
    const p1 = buildStewardGrantData({
      state: st0,
      pending: pend0[0]!,
      viewer: 'prism:root',
      actions: ['publish', 'maintain'],
      at: ms(6),
    });
    assert.ok(p1.ok);
    if (!p1.ok) return;
    assert.deepEqual(p1.data, {
      schema: STEWARD_GRANT_SCHEMA,
      enrollment: 'enr-app',
      actions: ['maintain', 'publish'],
    });

    const g1 = e('g1', 'prism:root', 6, p1.data);
    const st1 = foldStewardship([...setup, g1], ROOT);
    const pend1 = pendingEnrollments(st1);
    assert.equal(pend1.length, 1);
    assert.deepEqual(pend1[0]!.signedBy, ['prism:root']);
    assert.deepEqual(pend1[0]!.lockedActions, ['maintain', 'publish']);
    assert.equal(mayAct(st1.grants, 'prism:applicant', 'releases', 'maintain', ms(7)).ok, false);

    // Negative control: same steward cannot sign twice to meet quorum.
    const dupCheck = canAdmitEnrollment(st1, pend1[0]!, 'prism:root', ms(7));
    assert.equal(dupCheck.ok, false);
    if (!dupCheck.ok) assert.match(dupCheck.reason, /ERR_ALREADY_SIGNED/);
    const stDup = foldStewardship([...setup, g1, e('g1-dup', 'prism:root', 7, p1.data)], ROOT);
    assert.equal(pendingEnrollments(stDup)[0]!.signedBy.length, 1);
    assert.equal(mayAct(stDup.grants, 'prism:applicant', 'releases', 'maintain', ms(8)).ok, false);

    // Negative control: second steward naming mismatched actions is rejected.
    const mismatchDraft = buildStewardGrantData({
      state: st1,
      pending: pend1[0]!,
      viewer: 'prism:co',
      actions: ['curate'],
      at: ms(7),
    });
    assert.equal(mismatchDraft.ok, false);
    if (!mismatchDraft.ok) assert.match(mismatchDraft.reason, /ERR_ACTION_MISMATCH/);
    const stMismatch = foldStewardship(
      [...setup, g1, e('g2-bad', 'prism:co', 7, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-app', actions: ['curate'] })],
      ROOT,
    );
    assert.ok(stMismatch.refusals.some((r) => /different actions/.test(r)));
    assert.equal(mayAct(stMismatch.grants, 'prism:applicant', 'releases', 'maintain', ms(8)).ok, false);
    assert.deepEqual(pendingEnrollments(stMismatch)[0]!.signedBy, ['prism:root']);

    // Second steward matching sorted actions completes threshold quorum and admits applicant.
    const p2 = buildStewardGrantData({
      state: st1,
      pending: pend1[0]!,
      viewer: 'prism:co',
      actions: ['publish', 'maintain'],
      at: ms(8),
    });
    assert.ok(p2.ok);
    if (!p2.ok) return;
    const st2 = foldStewardship([...setup, g1, e('g2', 'prism:co', 8, p2.data)], ROOT);
    assert.deepEqual(pendingEnrollments(st2), []);
    assert.equal(st2.pendingAdmissions['enr-app'], undefined);
    assert.ok(mayAct(st2.grants, 'prism:applicant', 'releases', 'maintain', ms(9)).ok);
    assert.ok(mayAct(st2.grants, 'prism:applicant', 'releases', 'publish', ms(9)).ok);
    assert.equal(mayAct(st2.grants, 'prism:applicant', 'releases', 'curate', ms(9)).ok, false);
    assert.ok(stewardsOf(st2.grants, 'releases', ms(9)).includes('prism:applicant'));
  });

  it('planted negative controls: rejects self-admission without poisoning pending, non-maintainers, missing threshold, and empty actions', () => {
    const base = [
      e('b', 'prism:root', 0, { schema: STEWARD_BOOTSTRAP_SCHEMA, contexts: ['releases', 'verdant-studio'] }),
      e('t-rel', 'prism:root', 1, { schema: STEWARD_THRESHOLD_SCHEMA, context: 'releases', threshold: 1 }),
      // Admit prism:curator with curate+publish only (no maintain), and prism:maint with maintain.
      e('enr-cur', 'prism:curator', 2, { schema: STEWARD_ENROLLMENT_SCHEMA, applicant: 'prism:curator', context: 'releases', work: 'curate', evidence: [] }),
      e('g-cur', 'prism:root', 3, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-cur', actions: ['curate', 'publish'] }),
      e('enr-m', 'prism:maint', 4, { schema: STEWARD_ENROLLMENT_SCHEMA, applicant: 'prism:maint', context: 'releases', work: 'maintain', evidence: [] }),
      e('g-m', 'prism:root', 5, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-m', actions: ['maintain'] }),
      // Pending enrollment from prism:maint requesting publish (to test self-admission by an existing maintainer).
      e('enr-self', 'prism:maint', 6, { schema: STEWARD_ENROLLMENT_SCHEMA, applicant: 'prism:maint', context: 'releases', work: 'publish', evidence: [] }),
      // Pending enrollment on verdant-studio where no threshold is declared yet.
      e('enr-nothresh', 'prism:target', 7, { schema: STEWARD_ENROLLMENT_SCHEMA, applicant: 'prism:target', context: 'verdant-studio', work: 'studio ops', evidence: [] }),
    ];

    const stBase = foldStewardship(base, ROOT);
    const pends = pendingEnrollments(stBase);
    const selfPend = pends.find((p) => p.request.id === 'enr-self')!;
    const noThreshPend = pends.find((p) => p.request.id === 'enr-nothresh')!;

    // 1. Self-admission rejected in guard, builder, and fold — and does NOT poison pending state.
    const selfGuard = canAdmitEnrollment(stBase, selfPend, 'prism:maint', ms(8));
    assert.equal(selfGuard.ok, false);
    if (!selfGuard.ok) assert.match(selfGuard.reason, /ERR_SELF_ADMISSION/);
    const selfDraft = buildStewardGrantData({ state: stBase, pending: selfPend, viewer: 'prism:maint', actions: ['publish'], at: ms(8) });
    assert.equal(selfDraft.ok, false);
    if (!selfDraft.ok) assert.match(selfDraft.reason, /ERR_SELF_ADMISSION/);

    const stAfterSelf = foldStewardship(
      [
        ...base,
        e('g-self', 'prism:maint', 8, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-self', actions: ['publish'] }),
      ],
      ROOT,
    );
    assert.ok(stAfterSelf.refusals.some((r) => /ERR_SELF_ADMISSION/.test(r)));
    assert.equal(stAfterSelf.pendingAdmissions['enr-self'], undefined, 'rejected self-admission must not poison pending');
    assert.equal(mayAct(stAfterSelf.grants, 'prism:maint', 'releases', 'publish', ms(9)).ok, false);

    // After the rejected self-admission, another maintainer can still cleanly admit enr-self.
    const stRecovered = foldStewardship(
      [
        ...base,
        e('g-self', 'prism:maint', 8, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-self', actions: ['publish'] }),
        e('g-root-ok', 'prism:root', 9, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-self', actions: ['publish'] }),
      ],
      ROOT,
    );
    assert.ok(mayAct(stRecovered.grants, 'prism:maint', 'releases', 'publish', ms(10)).ok);

    // 2. Non-maintainer steward (holds curate+publish, no maintain) and outsider are both rejected.
    const curatorGuard = canAdmitEnrollment(stBase, selfPend, 'prism:curator', ms(8));
    assert.equal(curatorGuard.ok, false);
    if (!curatorGuard.ok) assert.match(curatorGuard.reason, /ERR_ACTION_SCOPE/);
    const outsiderGuard = canAdmitEnrollment(stBase, selfPend, 'prism:outsider', ms(8));
    assert.equal(outsiderGuard.ok, false);
    if (!outsiderGuard.ok) assert.match(outsiderGuard.reason, /ERR_NOT_STEWARD/);

    const stNonMaint = foldStewardship(
      [
        ...base,
        e('g-cur-bad', 'prism:curator', 8, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-self', actions: ['publish'] }),
        e('g-out-bad', 'prism:outsider', 9, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-self', actions: ['publish'] }),
      ],
      ROOT,
    );
    assert.ok(stNonMaint.refusals.some((r) => /g-cur-bad.*ERR_ACTION_SCOPE/.test(r)));
    assert.ok(stNonMaint.refusals.some((r) => /g-out-bad.*ERR_NOT_STEWARD/.test(r)));
    assert.equal(stNonMaint.pendingAdmissions['enr-self'], undefined);
    assert.equal(mayAct(stNonMaint.grants, 'prism:maint', 'releases', 'publish', ms(10)).ok, false);

    // 3. Missing declared threshold refuses without polluting pendingAdmissions.
    const noThreshGuard = canAdmitEnrollment(stBase, noThreshPend, 'prism:root', ms(8));
    assert.equal(noThreshGuard.ok, false);
    if (!noThreshGuard.ok) assert.match(noThreshGuard.reason, /ERR_NO_DECLARED_QUORUM/);
    const stNoThresh = foldStewardship(
      [
        ...base,
        e('g-early', 'prism:root', 8, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-nothresh', actions: ['curate'] }),
      ],
      ROOT,
    );
    assert.ok(stNoThresh.refusals.some((r) => /g-early.*ERR_NO_DECLARED_QUORUM/.test(r)));
    assert.equal(stNoThresh.pendingAdmissions['enr-nothresh'], undefined);

    // 4. Empty actions refused in builder, admitEnrollment, and foldStewardship.
    const emptyDraft = buildStewardGrantData({ state: stBase, pending: selfPend, viewer: 'prism:root', actions: [], at: ms(8) });
    assert.equal(emptyDraft.ok, false);
    if (!emptyDraft.ok) assert.match(emptyDraft.reason, /ERR_NO_ACTIONS/);
    const emptyAdmit = admitEnrollment({
      request: req('prism:new', 'releases'),
      signers: ['prism:first'],
      actions: [],
      grants: [bootstrapGrant(POLICY, 'releases', 'prism:first', ['maintain'], T(0), 'g0')],
      policy: POLICY,
      at: T(2),
      id: 'g-empty',
    });
    assert.equal(emptyAdmit.ok, false);
    if (!emptyAdmit.ok) assert.match(emptyAdmit.reason, /ERR_NO_ACTIONS/);
    const stEmpty = foldStewardship(
      [...base, e('g-empty', 'prism:root', 8, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-self', actions: [] })],
      ROOT,
    );
    assert.ok(stEmpty.refusals.some((r) => /g-empty.*ERR_NO_ACTIONS/.test(r)));
    assert.equal(mayAct(stEmpty.grants, 'prism:maint', 'releases', 'publish', ms(9)).ok, false);

    // 5. Unsupported / wildcard / non-string actions are explicitly refused (never silently stripped).
    const wildcardDraft = buildStewardGrantData({
      state: stBase,
      pending: selfPend,
      viewer: 'prism:root',
      actions: ['maintain', '*' as unknown as 'maintain'],
      at: ms(8),
    });
    assert.equal(wildcardDraft.ok, false);
    if (!wildcardDraft.ok) assert.match(wildcardDraft.reason, /ERR_UNSUPPORTED_ACTION/);
    const wildcardAdmit = admitEnrollment({
      request: req('prism:new', 'releases'),
      signers: ['prism:first'],
      actions: ['maintain', 'admin' as unknown as 'maintain'],
      grants: [bootstrapGrant(POLICY, 'releases', 'prism:first', ['maintain'], T(0), 'g0')],
      policy: POLICY,
      at: T(2),
      id: 'g-wildcard',
    });
    assert.equal(wildcardAdmit.ok, false);
    if (!wildcardAdmit.ok) assert.match(wildcardAdmit.reason, /ERR_UNSUPPORTED_ACTION/);
    const stUnsupported = foldStewardship(
      [
        ...base,
        e('g-wild', 'prism:root', 8, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-self', actions: ['publish', '*'] }),
        e('g-num', 'prism:root', 9, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-self', actions: ['publish', 42] }),
      ],
      ROOT,
    );
    assert.ok(stUnsupported.refusals.some((r) => /g-wild.*ERR_UNSUPPORTED_ACTION/.test(r)));
    assert.ok(stUnsupported.refusals.some((r) => /g-num.*ERR_UNSUPPORTED_ACTION/.test(r)));
    assert.equal(mayAct(stUnsupported.grants, 'prism:maint', 'releases', 'publish', ms(10)).ok, false);
  });

  it('receiverCorrection gate: a refused pre-threshold approval has zero approval effect and never satisfies a later threshold', () => {
    // Reproduces the exact v0.18.29 leak: g-early arrives before any threshold is declared for
    // 'releases', is refused with ERR_NO_DECLARED_QUORUM, then threshold=1 admits prism:co,
    // threshold is raised to 2, and prism:co sends g-later for the same enrollment.
    const eventsBeforeFreshRoot = [
      e('b', 'prism:root', 0, { schema: STEWARD_BOOTSTRAP_SCHEMA, contexts: ['releases'] }),
      e('enr-target', 'prism:target', 1, { schema: STEWARD_ENROLLMENT_SCHEMA, applicant: 'prism:target', context: 'releases', work: 'review gates', evidence: ['evt-1'] }),
      // Refused pre-threshold approval by prism:root: MUST NOT enter pending state!
      e('g-early', 'prism:root', 2, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-target', actions: ['curate', 'maintain'] }),
      e('t1', 'prism:root', 3, { schema: STEWARD_THRESHOLD_SCHEMA, context: 'releases', threshold: 1 }),
      e('enr-co', 'prism:co', 4, { schema: STEWARD_ENROLLMENT_SCHEMA, applicant: 'prism:co', context: 'releases', work: 'co-maintain', evidence: [] }),
      e('g-co', 'prism:root', 5, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-co', actions: ['maintain'] }),
      e('t2', 'prism:root', 6, { schema: STEWARD_THRESHOLD_SCHEMA, context: 'releases', threshold: 2 }),
      // First post-threshold approval by prism:co (1 of 2): must NOT combine with refused g-early!
      e('g-later', 'prism:co', 7, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-target', actions: ['maintain', 'curate'] }),
    ];

    const st = foldStewardship(eventsBeforeFreshRoot, ROOT);
    assert.ok(st.refusals.some((r) => /g-early.*ERR_NO_DECLARED_QUORUM/.test(r)));
    assert.equal(mayAct(st.grants, 'prism:target', 'releases', 'maintain', ms(8)).ok, false, 'refused pre-threshold vote must never combine to satisfy threshold=2');

    const pend = pendingEnrollments(st, ms(8)).find((p) => p.request.id === 'enr-target')!;
    assert.ok(pend, 'enrollment must remain pending at 1 of 2');
    assert.deepEqual(pend.signedBy, ['prism:co']);
    assert.deepEqual(pend.approvals.map((a) => a.eventId), ['g-later']);
    assert.equal(st.reviewAlerts.length, 1, 'review alert must surface excluded pre-threshold refused vote');
    assert.deepEqual(st.reviewAlerts[0]!.refusedEventIds, ['g-early']);

    // A fresh post-threshold approval from prism:root now genuinely meets quorum (2 of 2),
    // and the admitted grant receipt names the exact same eligible distinct signers & approval IDs.
    const stAdmitted = foldStewardship(
      [
        ...eventsBeforeFreshRoot,
        e('g-root-fresh', 'prism:root', 8, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-target', actions: ['curate', 'maintain'] }),
      ],
      ROOT,
    );
    const grant = stAdmitted.grants.find((g) => g.enrollment === 'enr-target')!;
    assert.ok(grant);
    assert.deepEqual(grant.grantedBy, ['prism:co', 'prism:root']);
    assert.deepEqual(grant.approvalEventIds, ['g-later', 'g-root-fresh']);
    assert.equal(grant.approvalEventIds?.includes('g-early'), false);
    assert.deepEqual(stAdmitted.reviewAlerts, [], 'clean post-threshold admission must clear reviewAlerts');
    assert.ok(mayAct(stAdmitted.grants, 'prism:target', 'releases', 'maintain', ms(9)).ok);
    assert.ok(mayAct(stAdmitted.grants, 'prism:target', 'releases', 'curate', ms(9)).ok);

    // Threshold=3 progression: reviewAlerts updates count as valid approvals advance and clears
    // once the excluded pre-threshold signer re-signs or quorum is cleanly admitted.
    const t3Base = [
      e('b3', 'prism:root', 0, { schema: STEWARD_BOOTSTRAP_SCHEMA, contexts: ['studio-a', 'studio-b'] }),
      // Bootstrap prism:co1 and prism:co2 via threshold=1 on studio-a first, then test pre-threshold on studio-b.
      e('ta1', 'prism:root', 1, { schema: STEWARD_THRESHOLD_SCHEMA, context: 'studio-a', threshold: 1 }),
      e('enr-t3', 'prism:app3', 2, { schema: STEWARD_ENROLLMENT_SCHEMA, applicant: 'prism:app3', context: 'studio-b', work: 'ops', evidence: [] }),
      // Early refused vote by prism:root on studio-b before any threshold exists.
      e('g3-early-root', 'prism:root', 3, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-t3', actions: ['curate'] }),
      e('tb1', 'prism:root', 4, { schema: STEWARD_THRESHOLD_SCHEMA, context: 'studio-b', threshold: 1 }),
      e('enr-c1', 'prism:co1', 5, { schema: STEWARD_ENROLLMENT_SCHEMA, applicant: 'prism:co1', context: 'studio-b', work: 'm1', evidence: [] }),
      e('g-c1', 'prism:root', 6, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-c1', actions: ['maintain'] }),
      e('enr-c2', 'prism:co2', 7, { schema: STEWARD_ENROLLMENT_SCHEMA, applicant: 'prism:co2', context: 'studio-b', work: 'm2', evidence: [] }),
      e('g-c2', 'prism:root', 8, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-c2', actions: ['maintain'] }),
      e('enr-c3', 'prism:co3', 9, { schema: STEWARD_ENROLLMENT_SCHEMA, applicant: 'prism:co3', context: 'studio-b', work: 'm3', evidence: [] }),
      e('g-c3', 'prism:root', 10, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-c3', actions: ['maintain'] }),
      e('tb3', 'prism:root', 11, { schema: STEWARD_THRESHOLD_SCHEMA, context: 'studio-b', threshold: 3 }),
    ];
    // 1 of 3 valid (+ 1 refused early = 2 < 3): no false-completion alert yet.
    const stT3_1 = foldStewardship(
      [...t3Base, e('g3-v1', 'prism:co1', 12, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-t3', actions: ['curate'] })],
      ROOT,
    );
    assert.deepEqual(stT3_1.reviewAlerts, []);

    // 2 of 3 valid (+ 1 refused early = 3 >= 3): alert surfaces with updated 2-of-3 count.
    const stT3_2 = foldStewardship(
      [
        ...t3Base,
        e('g3-v1', 'prism:co1', 12, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-t3', actions: ['curate'] }),
        e('g3-v2', 'prism:co2', 13, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-t3', actions: ['curate'] }),
      ],
      ROOT,
    );
    assert.equal(stT3_2.reviewAlerts.length, 1);
    assert.match(stT3_2.reviewAlerts[0]!.detail, /2 of 3/);
    assert.deepEqual(stT3_2.reviewAlerts[0]!.refusedEventIds, ['g3-early-root']);

    // If prism:root re-signs as 2nd of 3 instead of prism:co2, refusedPrior drops prism:root and alert clears!
    const stT3_Resigned = foldStewardship(
      [
        ...t3Base,
        e('g3-v1', 'prism:co1', 12, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-t3', actions: ['curate'] }),
        e('g3-v2-root', 'prism:root', 13, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-t3', actions: ['curate'] }),
      ],
      ROOT,
    );
    assert.deepEqual(stT3_Resigned.reviewAlerts, []);

    // 3 of 3 valid: clean admission clears reviewAlerts completely.
    const stT3_3 = foldStewardship(
      [
        ...t3Base,
        e('g3-v1', 'prism:co1', 12, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-t3', actions: ['curate'] }),
        e('g3-v2', 'prism:co2', 13, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-t3', actions: ['curate'] }),
        e('g3-v3', 'prism:co3', 14, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-t3', actions: ['curate'] }),
      ],
      ROOT,
    );
    assert.deepEqual(stT3_3.reviewAlerts, []);
    const g3 = stT3_3.grants.find((g) => g.enrollment === 'enr-t3')!;
    assert.deepEqual(g3.approvalEventIds, ['g3-v1', 'g3-v2', 'g3-v3']);
  });

  it('sp-steward-enrollment-controls-v1 native cases: other-human enrollment refusal, cross-context maintainer refusal, redelivery idempotence, and reload reconstruction', () => {
    const base = [
      e('b-rel', 'prism:root', 0, { schema: STEWARD_BOOTSTRAP_SCHEMA, contexts: ['releases', 'monitoring'] }),
      e('t-rel', 'prism:root', 1, { schema: STEWARD_THRESHOLD_SCHEMA, context: 'releases', threshold: 1 }),
      e('t-mon', 'prism:root', 1, { schema: STEWARD_THRESHOLD_SCHEMA, context: 'monitoring', threshold: 1 }),
      // Admit prism:mon-maint ONLY on monitoring (NOT releases).
      e('enr-mm', 'prism:mon-maint', 2, { schema: STEWARD_ENROLLMENT_SCHEMA, applicant: 'prism:mon-maint', context: 'monitoring', work: 'alerts', evidence: [] }),
      e('g-mm', 'prism:root', 3, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-mm', actions: ['maintain'] }),
      // Case 2: Other human cannot enroll the applicant.
      e('enr-forged', 'prism:other', 4, { schema: STEWARD_ENROLLMENT_SCHEMA, applicant: 'prism:applicant', context: 'releases', work: 'forged', evidence: [] }),
      // Case 1: Self-signed request is pending with no effective grant.
      e('enr-real', 'prism:applicant', 5, { schema: STEWARD_ENROLLMENT_SCHEMA, applicant: 'prism:applicant', context: 'releases', work: 'verify builds', evidence: ['evt-ev'] }),
      // Case 4: Maintainer in another context ('monitoring') cannot approve 'releases'.
      e('g-cross-ctx', 'prism:mon-maint', 6, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-real', actions: ['curate'] }),
    ];

    const st1 = foldStewardship(base, ROOT);
    assert.ok(st1.refusals.some((r) => /enr-forged.*someone else/.test(r)));
    assert.ok(st1.refusals.some((r) => /g-cross-ctx.*ERR_NOT_STEWARD/.test(r)));
    assert.equal(st1.enrollments.some((en) => en.id === 'enr-forged'), false);
    assert.equal(mayAct(st1.grants, 'prism:applicant', 'releases', 'curate', ms(7)).ok, false);
    assert.equal(pendingEnrollments(st1, ms(7)).length, 1);

    // Case 11 & 12: Redelivery of the exact same events + repeated approval leave exactly one grant,
    // and JSON reload reconstructs the identical grants from historical signed events.
    const grantEv = e('g-real', 'prism:root', 7, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-real', actions: ['curate'] });
    const repeatEv = e('g-real-2', 'prism:root', 8, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-real', actions: ['curate'] });
    const withRedelivery = [...base, grantEv, grantEv, repeatEv];
    const stDelivered = foldStewardship(withRedelivery, ROOT);
    const matchingGrants = stDelivered.grants.filter((g) => g.enrollment === 'enr-real');
    assert.equal(matchingGrants.length, 1, 'redelivery and repeated approval must leave exactly one grant');

    const reloaded = JSON.parse(JSON.stringify(withRedelivery)) as StewardshipEvent[];
    const stReloaded = foldStewardship(reloaded, ROOT);
    assert.deepEqual(stReloaded.grants, stDelivered.grants);
    assert.deepEqual(stReloaded.thresholds, stDelivered.thresholds);
    assert.deepEqual(pendingEnrollments(stReloaded, ms(9)), []);
  });
});

describe('governance destination resolution and receipt verification (routing assertions)', () => {
  const ROOT = (ev: { senderPrismId: string }) => ev.senderPrismId === 'prism:root';
  const ev = (id: string, sender: string, m: number, data: Record<string, unknown>, kind: 'frame-update' | 'message' = 'frame-update') => ({
    id,
    senderPrismId: sender,
    at: T(m),
    kind,
    data,
  });
  const thread = (id: string, title: string, memberIds: string[]): GovernanceThreadSummary => ({
    id,
    title,
    participants: memberIds.map((prismId) => ({ prismId, kind: 'human' as const })),
  });

  it('enforces all 13 verified governance routing assertions and receiver-side receipt verification', () => {
    const bootRel = ev('b-rel', 'prism:root', 0, { schema: STEWARD_BOOTSTRAP_SCHEMA, contexts: ['releases'] });
    const threshRel = ev('t-rel', 'prism:root', 1, { schema: STEWARD_THRESHOLD_SCHEMA, context: 'releases', threshold: 1 });
    const bootMon = ev('b-mon', 'prism:root', 0, { schema: STEWARD_BOOTSTRAP_SCHEMA, contexts: ['monitoring'] });
    const untrustedBoot = ev('b-bad', 'prism:intruder', 0, { schema: STEWARD_BOOTSTRAP_SCHEMA, contexts: ['studio'] });
    const propOnly = ev('p-1', 'prism:root', 1, { schema: SPACE_PROPOSAL_SCHEMA, proposalId: 'sp-1', context: 'releases', refiners: ['prism:root'], digest: 'd1', title: 'T', summary: 'S', body: {} });
    const chatMsg = ev('c-1', 'prism:root', -1, {}, 'message');
    const enrGrant = ev('enr-g', 'prism:other', 2, { schema: STEWARD_ENROLLMENT_SCHEMA, applicant: 'prism:other', context: 'releases', work: 'ops', evidence: [] });
    const grantRel = ev('g-rel', 'prism:root', 3, { schema: STEWARD_GRANT_SCHEMA, enrollment: 'enr-g', actions: ['curate'] });

    const allEvents = [bootRel, threshRel, bootMon, untrustedBoot, propOnly, chatMsg, enrGrant, grantRel];
    const stewardship = foldStewardship(allEvents, ROOT);

    // 1. Single bootstrap-bound Space thread with applicant in roster resolves cleanly.
    const r1 = resolveEnrollmentDestinations({
      targetContext: 'releases',
      applicantPrismId: 'prism:applicant',
      threads: [thread('thr-gov', 'VerdantUI Governance', ['prism:root', 'prism:applicant'])],
      eventsByThread: { 'thr-gov': [bootRel] },
      stewardship,
      isTrustedRoot: ROOT,
    });
    assert.equal(r1.status, 'resolved');
    if (r1.status === 'resolved') {
      assert.equal(r1.destination.spaceId, VERDANT_UI_SPACE);
      assert.equal(r1.destination.threadId, 'thr-gov');
      assert.equal(r1.destination.context, 'releases');
      assert.deepEqual(r1.destination.audience.map((p) => p.prismId), ['prism:root', 'prism:applicant']);
      assert.ok(r1.destination.bindings.includes('bootstrap'));
    }

    // 2. Threshold-bound Space thread resolves for exact context even without bootstrap in that thread.
    const r2 = resolveEnrollmentDestinations({
      targetContext: 'releases',
      applicantPrismId: 'prism:applicant',
      threads: [thread('thr-thresh', 'Releases Threshold', ['prism:root', 'prism:applicant'])],
      eventsByThread: { 'thr-thresh': [threshRel] },
      stewardship,
      isTrustedRoot: ROOT,
    });
    assert.equal(r2.status, 'resolved');
    if (r2.status === 'resolved') assert.ok(r2.destination.bindings.includes('threshold'));

    // 3. Grant-bound Space thread resolves for exact context.
    const r3 = resolveEnrollmentDestinations({
      targetContext: 'releases',
      applicantPrismId: 'prism:applicant',
      threads: [thread('thr-grant', 'Releases Grants', ['prism:root', 'prism:applicant'])],
      eventsByThread: { 'thr-grant': [grantRel] },
      stewardship,
      isTrustedRoot: ROOT,
    });
    assert.equal(r3.status, 'resolved');
    if (r3.status === 'resolved') assert.ok(r3.destination.bindings.includes('grant'));

    // 4. Configured Space context-thread mapping resolves for exact context.
    const r4 = resolveEnrollmentDestinations({
      targetContext: 'custom-ctx',
      applicantPrismId: 'prism:applicant',
      threads: [thread('thr-cfg', 'Configured Space Thread', ['prism:root', 'prism:applicant'])],
      eventsByThread: { 'thr-cfg': [] },
      threadSpaceMap: { 'thr-cfg': VERDANT_UI_SPACE },
      configuredContextThreads: { 'custom-ctx': ['thr-cfg'] },
      stewardship,
      isTrustedRoot: ROOT,
    });
    assert.equal(r4.status, 'resolved');
    if (r4.status === 'resolved') assert.ok(r4.destination.bindings.includes('configured'));

    // 5. Display title matching context alone is insufficient and refused.
    const r5 = resolveEnrollmentDestinations({
      targetContext: 'releases',
      applicantPrismId: 'prism:applicant',
      threads: [thread('thr-title-only', 'releases', ['prism:root', 'prism:applicant'])],
      eventsByThread: { 'thr-title-only': [bootMon] },
      threadSpaceMap: { 'thr-title-only': VERDANT_UI_SPACE },
      stewardship,
      isTrustedRoot: ROOT,
    });
    assert.equal(r5.status, 'unavailable');
    assert.match(r5.reason, /ERR_NO_GOVERNANCE_DESTINATION/);

    // 6. Unrelated bootstrap (monitoring) does not bind 'releases'.
    const r6 = resolveEnrollmentDestinations({
      targetContext: 'releases',
      applicantPrismId: 'prism:applicant',
      threads: [thread('thr-mon', 'Monitoring Space', ['prism:root', 'prism:applicant'])],
      eventsByThread: { 'thr-mon': [bootMon] },
      stewardship,
      isTrustedRoot: ROOT,
    });
    assert.equal(r6.status, 'unavailable');

    // 7. First visible proposal alone (even naming 'releases') does not bind a governance destination.
    const r7 = resolveEnrollmentDestinations({
      targetContext: 'releases',
      applicantPrismId: 'prism:applicant',
      threads: [thread('thr-prop', 'Proposal Thread', ['prism:root', 'prism:applicant'])],
      eventsByThread: { 'thr-prop': [propOnly] },
      stewardship,
      isTrustedRoot: ROOT,
    });
    assert.equal(r7.status, 'unavailable');

    // 8. Plain chat / non-Space thread is refused even if it carries a stray bootstrap event later.
    const r8 = resolveEnrollmentDestinations({
      targetContext: 'releases',
      applicantPrismId: 'prism:applicant',
      threads: [thread('thr-chat', 'releases', ['prism:root', 'prism:applicant'])],
      eventsByThread: { 'thr-chat': [chatMsg, bootRel] },
      stewardship,
      isTrustedRoot: ROOT,
    });
    assert.equal(r8.status, 'unavailable');

    // 9. Untrusted bootstrap is ignored and never binds 'studio'.
    const r9 = resolveEnrollmentDestinations({
      targetContext: 'studio',
      applicantPrismId: 'prism:applicant',
      threads: [thread('thr-untrusted', 'Studio', ['prism:intruder', 'prism:applicant'])],
      eventsByThread: { 'thr-untrusted': [untrustedBoot] },
      stewardship,
      isTrustedRoot: ROOT,
    });
    assert.equal(r9.status, 'unavailable');

    // 10. Applicant absent from signed roster is refused with ERR_NOT_IN_ROSTER.
    const r10 = resolveEnrollmentDestinations({
      targetContext: 'releases',
      applicantPrismId: 'prism:applicant',
      threads: [thread('thr-no-me', 'VerdantUI Releases', ['prism:root'])],
      eventsByThread: { 'thr-no-me': [bootRel] },
      stewardship,
      isTrustedRoot: ROOT,
    });
    assert.equal(r10.status, 'unavailable');
    assert.match(r10.reason, /ERR_NOT_IN_ROSTER/);
    assert.equal(r10.ineligible.length, 1);

    // 11. Multiple eligible Space threads require explicit choice ('choose'), then resolve when chosen.
    const twoThreads = [
      thread('thr-a', 'Releases A', ['prism:root', 'prism:applicant']),
      thread('thr-b', 'Releases B', ['prism:root', 'prism:applicant']),
    ];
    const twoEvents = { 'thr-a': [bootRel], 'thr-b': [threshRel] };
    const r11Choose = resolveEnrollmentDestinations({
      targetContext: 'releases',
      applicantPrismId: 'prism:applicant',
      threads: twoThreads,
      eventsByThread: twoEvents,
      stewardship,
      isTrustedRoot: ROOT,
    });
    assert.equal(r11Choose.status, 'choose');
    assert.equal(r11Choose.eligible.length, 2);

    const r11Picked = resolveEnrollmentDestinations({
      targetContext: 'releases',
      applicantPrismId: 'prism:applicant',
      threads: twoThreads,
      eventsByThread: twoEvents,
      stewardship,
      isTrustedRoot: ROOT,
      selectedThreadId: 'thr-b',
    });
    assert.equal(r11Picked.status, 'resolved');
    if (r11Picked.status === 'resolved') assert.equal(r11Picked.destination.threadId, 'thr-b');

    // 12. Pre-sign roster recheck: removing applicant from selected 'thr-a' refuses and NEVER
    // silently switches to still-eligible 'thr-b'.
    const r12StaleRoster = resolveEnrollmentDestinations({
      targetContext: 'releases',
      applicantPrismId: 'prism:applicant',
      threads: [
        thread('thr-a', 'Releases A', ['prism:root']), // applicant removed!
        thread('thr-b', 'Releases B', ['prism:root', 'prism:applicant']),
      ],
      eventsByThread: twoEvents,
      stewardship,
      isTrustedRoot: ROOT,
      selectedThreadId: 'thr-a',
    });
    assert.equal(r12StaleRoster.status, 'unavailable');
    assert.match(r12StaleRoster.reason, /ERR_NOT_IN_ROSTER/);

    // 13. Receiver-side verification accepts valid enrollment and refuses mismatched context or non-member.
    const validReq: EnrollmentRequest = {
      schema: STEWARD_ENROLLMENT_SCHEMA,
      id: 'enr-ok',
      applicant: 'prism:applicant',
      context: 'releases',
      work: 'gates',
      evidence: [],
      at: T(5),
    };
    const rxOk = verifyEnrollmentReceipt({
      enrollment: validReq,
      threadId: 'thr-a',
      threads: twoThreads,
      eventsByThread: twoEvents,
      stewardship,
      isTrustedRoot: ROOT,
    });
    assert.equal(rxOk.ok, true);

    const rxWrongCtx = verifyEnrollmentReceipt({
      enrollment: { ...validReq, context: 'monitoring' },
      threadId: 'thr-a',
      threads: twoThreads,
      eventsByThread: twoEvents,
      stewardship,
      isTrustedRoot: ROOT,
    });
    assert.equal(rxWrongCtx.ok, false);
  });
});

describe('proposal governance custody gap (commissioning case evt-a8eb926a142d)', () => {
  const ROOT = (ev: { senderPrismId: string }) => ev.senderPrismId === 'prism:root';
  const ev = (id: string, sender: string, m: number, data: Record<string, unknown>) => ({
    id,
    senderPrismId: sender,
    at: T(m),
    data,
  });

  it('distinguishes received steward signature from effective decision when governance custody is missing, and re-evaluates original vote once supplied', () => {
    const proposalEvents = [
      ev('p-g2', 'prism:refiner', 10, { schema: SPACE_PROPOSAL_SCHEMA, proposalId: 'sp-g2', context: 'VerdantUI Space Gates', refiners: ['prism:refiner'], digest: 'dig-g2', title: 'G2', summary: 'S', body: {} }),
      ev('a-g2', 'prism:refiner', 11, { schema: SPACE_AGREEMENT_SCHEMA, proposalId: 'sp-g2', revisionDigest: 'dig-g2' }),
      ev('m-g2', 'prism:refiner', 12, { schema: SPACE_PROMOTION_SCHEMA, proposalId: 'sp-g2', revisionDigest: 'dig-g2' }),
      ev('sig-g2', 'prism:root', 15, { schema: SPACE_STEWARD_SIGNATURE_SCHEMA, proposalId: 'sp-g2', revisionDigest: 'dig-g2' }),
    ];

    // Newly joined node lacks matching bootstrap grant and threshold in local custody.
    const stMissing = foldStewardship(proposalEvents, ROOT);
    const [pMissing] = foldSpaceProposals(proposalEvents, {
      stewardsOf: (ctx, at) => stewardsOf(stMissing.grants, ctx, at),
      threshold: (ctx) => stMissing.thresholds[ctx],
    });
    assert.equal(pMissing!.status, 'promoted');
    const gap = proposalGovernanceGap(pMissing!, proposalEvents, stMissing);
    assert.ok(gap);
    assert.equal(gap!.missingGrant, true);
    assert.equal(gap!.missingThreshold, true);
    assert.deepEqual(gap!.receivedSignatures.map((s) => s.eventId), ['sig-g2']);
    assert.match(gap!.summary, /not yet an effective decision/);
    assert.match(gap!.summary, /VerdantUI Space Gates/);

    // Authorized participant supplies historical governance records predating sig-g2:
    // original sig-g2 becomes effective with zero second signature!
    const historicalGovernance = [
      ev('b-gates', 'prism:root', 1, { schema: STEWARD_BOOTSTRAP_SCHEMA, contexts: ['VerdantUI Space Gates'] }),
      ev('t-gates', 'prism:root', 2, { schema: STEWARD_THRESHOLD_SCHEMA, context: 'VerdantUI Space Gates', threshold: 1 }),
    ];
    const combined = [...proposalEvents, ...historicalGovernance];
    const stSupplied = foldStewardship(combined, ROOT);
    const [pSupplied] = foldSpaceProposals(combined, {
      stewardsOf: (ctx, at) => stewardsOf(stSupplied.grants, ctx, at),
      threshold: (ctx) => stSupplied.thresholds[ctx],
    });
    assert.equal(pSupplied!.status, 'signed');
    assert.deepEqual(pSupplied!.signedBy, ['prism:root']);
    assert.equal(proposalGovernanceGap(pSupplied!, combined, stSupplied), null);
  });

  it('returns null on valid partial quorum (threshold=2, 1/2 valid) and surfaces an ineffective 2nd signature with missingThreshold=false', () => {
    const base = [
      ev('b', 'prism:root', 1, { schema: STEWARD_BOOTSTRAP_SCHEMA, contexts: ['releases'] }),
      ev('t', 'prism:root', 2, { schema: STEWARD_THRESHOLD_SCHEMA, context: 'releases', threshold: 2 }),
      ev('p', 'prism:refiner', 3, { schema: SPACE_PROPOSAL_SCHEMA, proposalId: 'sp-q2', context: 'releases', refiners: ['prism:refiner'], digest: 'dig-q2', title: 'Q2', summary: 'S', body: {} }),
      ev('a', 'prism:refiner', 4, { schema: SPACE_AGREEMENT_SCHEMA, proposalId: 'sp-q2', revisionDigest: 'dig-q2' }),
      ev('m', 'prism:refiner', 5, { schema: SPACE_PROMOTION_SCHEMA, proposalId: 'sp-q2', revisionDigest: 'dig-q2' }),
      ev('sig-valid', 'prism:root', 6, { schema: SPACE_STEWARD_SIGNATURE_SCHEMA, proposalId: 'sp-q2', revisionDigest: 'dig-q2' }),
    ];

    // Valid partial quorum (1 of 2): grant & threshold both exist, sig-valid is effective -> gap MUST be null.
    const stPartial = foldStewardship(base, ROOT);
    const [pPartial] = foldSpaceProposals(base, {
      stewardsOf: (ctx, at) => stewardsOf(stPartial.grants, ctx, at),
      threshold: (ctx) => stPartial.thresholds[ctx],
    });
    assert.equal(pPartial!.status, 'promoted');
    assert.deepEqual(pPartial!.signedBy, ['prism:root']);
    assert.equal(proposalGovernanceGap(pPartial!, base, stPartial), null);

    // Add an ungranted 2nd signature (prism:outsider): gap MUST surface only sig-ungranted with missingThreshold=false.
    const withUngranted = [
      ...base,
      ev('sig-ungranted', 'prism:outsider', 7, { schema: SPACE_STEWARD_SIGNATURE_SCHEMA, proposalId: 'sp-q2', revisionDigest: 'dig-q2' }),
    ];
    const stUngranted = foldStewardship(withUngranted, ROOT);
    const [pUngranted] = foldSpaceProposals(withUngranted, {
      stewardsOf: (ctx, at) => stewardsOf(stUngranted.grants, ctx, at),
      threshold: (ctx) => stUngranted.thresholds[ctx],
    });
    assert.equal(pUngranted!.status, 'promoted');
    const gap = proposalGovernanceGap(pUngranted!, withUngranted, stUngranted);
    assert.ok(gap);
    assert.equal(gap!.missingGrant, false);
    assert.equal(gap!.missingThreshold, false);
    assert.deepEqual(gap!.receivedSignatures.map((s) => s.eventId), ['sig-ungranted']);
    assert.match(gap!.summary, /not yet an effective decision/);
  });
});

describe('two-profile and three-profile cryptographic fixture qualification (sp-steward-enrollment-controls-v1)', () => {
  const te = new TextEncoder();

  interface SignedFixtureEvent extends StewardshipEvent {
    readonly threadId: string;
    readonly kind: 'frame-update';
    readonly body: string;
    readonly digest: string;
    readonly signatureHex: string;
    readonly publicKeyJwk: JsonWebKey;
  }

  async function signThreadEvent(
    identity: PrismInstanceIdentity,
    threadId: string,
    at: string,
    body: string,
    data: Record<string, unknown>,
  ): Promise<SignedFixtureEvent> {
    const unsigned = {
      schema: 'verdant/thread-event/1' as const,
      threadId,
      kind: 'frame-update' as const,
      at,
      senderPrismId: identity.prismId,
      senderKind: 'human' as const,
      mlsEpoch: 1,
      body,
      data,
    };
    const digest = blake3Digest(canonicalJson(unsigned));
    const privKey = await globalThis.crypto.subtle.importKey(
      'jwk',
      identity.privateKeyJwk!,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign'],
    );
    const sigBuf = await globalThis.crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      privKey,
      te.encode(canonicalJson({ ...unsigned, digest })),
    );
    return {
      id: `evt-${digest.slice(7, 19)}`,
      threadId,
      kind: 'frame-update',
      at,
      senderPrismId: identity.prismId,
      body,
      data,
      digest,
      signatureHex: toHex(new Uint8Array(sigBuf)),
      publicKeyJwk: identity.publicKeyJwk,
    };
  }

  async function verifyThreadEvent(ev: SignedFixtureEvent): Promise<boolean> {
    const unsigned = {
      schema: 'verdant/thread-event/1' as const,
      threadId: ev.threadId,
      kind: ev.kind,
      at: ev.at,
      senderPrismId: ev.senderPrismId,
      senderKind: 'human' as const,
      mlsEpoch: 1,
      body: ev.body,
      data: ev.data,
    };
    if (blake3Digest(canonicalJson(unsigned)) !== ev.digest) return false;
    const pubKey = await globalThis.crypto.subtle.importKey(
      'jwk',
      ev.publicKeyJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    );
    return globalThis.crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      pubKey,
      new Uint8Array(fromHex(ev.signatureHex)),
      te.encode(canonicalJson({ ...unsigned, digest: ev.digest })),
    );
  }

  it('qualifies two-profile threshold=1 and three-profile threshold=2 enrollment with real P-256 signatures, destination verification, reload, and refusal checks', async () => {
    const maintA = await createPrismIdentity({ slug: 'fixture-maint-a' });
    const applicant1 = await createPrismIdentity({ slug: 'fixture-applicant-one' });
    const applicant2 = await createPrismIdentity({ slug: 'fixture-applicant-two' });

    const rootPin = signedByKeys([{ publicKeyXY: [maintA.publicKeyJwk.x!, maintA.publicKeyJwk.y!] }]);
    const threadId = 'thr-fixture-space-01';
    const roster: GovernanceThreadSummary = {
      id: threadId,
      title: 'Fixture VerdantUI Space',
      participants: [
        { prismId: maintA.prismId, kind: 'human', label: 'Fixture Maintainer A' },
        { prismId: applicant1.prismId, kind: 'human', label: 'Fixture Applicant One' },
        { prismId: applicant2.prismId, kind: 'human', label: 'Fixture Applicant Two' },
      ],
    };

    // Maintainer A bootstraps 'releases' and records threshold=1.
    const bootEv = await signThreadEvent(maintA, threadId, T(0), 'Bootstrap releases', {
      schema: STEWARD_BOOTSTRAP_SCHEMA,
      contexts: ['releases'],
    });
    const thresh1Ev = await signThreadEvent(maintA, threadId, T(1), 'Threshold releases: 1', {
      schema: STEWARD_THRESHOLD_SCHEMA,
      context: 'releases',
      threshold: 1,
    });
    assert.equal(await verifyThreadEvent(bootEv), true);
    assert.equal(await verifyThreadEvent(thresh1Ev), true);

    // Fresh Applicant 1 resolves destination before signing.
    const ledgerBeforeEnroll: SignedFixtureEvent[] = [bootEv, thresh1Ev];
    const stApplicantBefore = foldStewardship(ledgerBeforeEnroll, rootPin);
    const dest1 = resolveEnrollmentDestinations({
      targetContext: 'releases',
      applicantPrismId: applicant1.prismId,
      threads: [roster],
      eventsByThread: { [threadId]: ledgerBeforeEnroll },
      stewardship: stApplicantBefore,
      isTrustedRoot: rootPin,
    });
    assert.equal(dest1.status, 'resolved');
    if (dest1.status !== 'resolved') return;
    assert.equal(dest1.destination.threadId, threadId);
    assert.equal(dest1.destination.audience.length, 3);

    // Applicant 1 signs its own enrollment request producing evt-<blake3>.
    const enroll1Ev = await signThreadEvent(applicant1, threadId, T(2), 'Enroll for releases', {
      schema: STEWARD_ENROLLMENT_SCHEMA,
      applicant: applicant1.prismId,
      context: 'releases',
      work: 'Verify release signatures and gates',
      evidence: ['evt-fixture-proof'],
    });
    assert.equal(await verifyThreadEvent(enroll1Ev), true);
    assert.match(enroll1Ev.id, /^evt-[0-9a-f]{12}$/);

    // Both Applicant 1 and receiving Maintainer A see the EXACT same enrollment event ID as pending.
    const ledgerPending1 = [...ledgerBeforeEnroll, enroll1Ev];
    const stPending1 = foldStewardship(ledgerPending1, rootPin);
    const pendingList1 = pendingEnrollments(stPending1, ms(3));
    assert.equal(pendingList1.length, 1);
    assert.equal(pendingList1[0]!.request.id, enroll1Ev.id);
    assert.equal(mayAct(stPending1.grants, applicant1.prismId, 'releases', 'maintain', ms(3)).ok, false);
    assert.equal(canAdmitEnrollment(stPending1, pendingList1[0]!, applicant1.prismId, ms(3)).ok, false, 'applicant self-approval refused');

    // Maintainer A validates receiver receipt, builds grant payload, and signs steward-grant/1.
    const rx1 = verifyEnrollmentReceipt({
      enrollment: pendingList1[0]!.request,
      threadId,
      threads: [roster],
      eventsByThread: { [threadId]: ledgerPending1 },
      stewardship: stPending1,
      isTrustedRoot: rootPin,
    });
    assert.equal(rx1.ok, true);
    const built1 = buildStewardGrantData({
      state: stPending1,
      pending: pendingList1[0]!,
      viewer: maintA.prismId,
      actions: ['maintain', 'curate'],
      at: ms(3),
    });
    assert.ok(built1.ok);
    if (!built1.ok) return;
    const grant1Ev = await signThreadEvent(maintA, threadId, T(3), 'Approve applicant 1', built1.data);
    assert.equal(await verifyThreadEvent(grant1Ev), true);

    // Reload from serialized ledger + redelivery duplicate produces exactly one effective grant.
    const ledgerAdmitted1 = [...ledgerPending1, grant1Ev];
    const reloaded1 = JSON.parse(JSON.stringify([...ledgerAdmitted1, grant1Ev])) as SignedFixtureEvent[];
    const stAdmitted1 = foldStewardship(reloaded1, rootPin);
    assert.deepEqual(pendingEnrollments(stAdmitted1, ms(4)), []);
    const granted1 = stAdmitted1.grants.filter((g) => g.enrollment === enroll1Ev.id);
    assert.equal(granted1.length, 1);
    assert.equal(granted1[0]!.subject, applicant1.prismId);
    assert.equal(granted1[0]!.context, 'releases');
    assert.deepEqual(granted1[0]!.actions, ['curate', 'maintain']);
    assert.deepEqual(granted1[0]!.grantedBy, [maintA.prismId]);
    assert.deepEqual(granted1[0]!.approvalEventIds, [grant1Ev.id]);
    assert.ok(mayAct(stAdmitted1.grants, applicant1.prismId, 'releases', 'maintain', ms(4)).ok);
    assert.ok(mayAct(stAdmitted1.grants, applicant1.prismId, 'releases', 'curate', ms(4)).ok);
    assert.equal(mayAct(stAdmitted1.grants, applicant1.prismId, 'releases', 'publish', ms(4)).ok, false);
    assert.equal(mayAct(stAdmitted1.grants, applicant1.prismId, 'verdant-studio', 'maintain', ms(4)).ok, false);

    // Three-profile threshold=2 qualification: Maintainer A + newly admitted Applicant 1 (now maintainer)
    // raise threshold to 2 and independently approve fresh Applicant 2.
    const thresh2Ev = await signThreadEvent(maintA, threadId, T(5), 'Threshold releases: 2', {
      schema: STEWARD_THRESHOLD_SCHEMA,
      context: 'releases',
      threshold: 2,
    });
    const enroll2Ev = await signThreadEvent(applicant2, threadId, T(6), 'Enroll applicant 2', {
      schema: STEWARD_ENROLLMENT_SCHEMA,
      applicant: applicant2.prismId,
      context: 'releases',
      work: 'Curate release ledger',
      evidence: ['evt-fixture-proof-2'],
    });
    const ledgerPending2 = [...ledgerAdmitted1, thresh2Ev, enroll2Ev];
    const stPending2 = foldStewardship(ledgerPending2, rootPin);
    const pend2 = pendingEnrollments(stPending2, ms(7))[0]!;
    assert.equal(pend2.request.id, enroll2Ev.id);
    assert.equal(pend2.threshold, 2);

    const vote2A = buildStewardGrantData({
      state: stPending2,
      pending: pend2,
      viewer: maintA.prismId,
      actions: ['curate', 'publish'],
      at: ms(7),
    });
    assert.ok(vote2A.ok);
    if (!vote2A.ok) return;
    const grant2AEv = await signThreadEvent(maintA, threadId, T(7), 'Approve applicant 2 (1/2)', vote2A.data);
    const stHalf = foldStewardship([...ledgerPending2, grant2AEv], rootPin);
    const pendHalf = pendingEnrollments(stHalf, ms(8))[0]!;
    assert.deepEqual(pendHalf.signedBy, [maintA.prismId]);
    assert.deepEqual(pendHalf.approvals.map((a) => a.eventId), [grant2AEv.id]);
    assert.deepEqual(pendHalf.lockedActions, ['curate', 'publish']);
    assert.equal(mayAct(stHalf.grants, applicant2.prismId, 'releases', 'curate', ms(8)).ok, false);

    // Applicant 1 (second distinct maintainer) approves with matching sorted actions (supplied reversed).
    const vote2B = buildStewardGrantData({
      state: stHalf,
      pending: pendHalf,
      viewer: applicant1.prismId,
      actions: ['publish', 'curate'],
      at: ms(8),
    });
    assert.ok(vote2B.ok);
    if (!vote2B.ok) return;
    const grant2BEv = await signThreadEvent(applicant1, threadId, T(8), 'Approve applicant 2 (2/2)', vote2B.data);
    const finalReloaded = JSON.parse(JSON.stringify([...ledgerPending2, grant2AEv, grant2BEv])) as SignedFixtureEvent[];
    const stFinal = foldStewardship(finalReloaded, rootPin);
    assert.deepEqual(pendingEnrollments(stFinal, ms(9)), []);
    const granted2 = stFinal.grants.find((g) => g.enrollment === enroll2Ev.id)!;
    assert.ok(granted2);
    assert.deepEqual(granted2.grantedBy, [maintA.prismId, applicant1.prismId]);
    assert.deepEqual(granted2.approvalEventIds, [grant2AEv.id, grant2BEv.id]);
    assert.deepEqual(granted2.actions, ['curate', 'publish']);
    assert.ok(mayAct(stFinal.grants, applicant2.prismId, 'releases', 'curate', ms(9)).ok);
    assert.ok(mayAct(stFinal.grants, applicant2.prismId, 'releases', 'publish', ms(9)).ok);
    assert.equal(mayAct(stFinal.grants, applicant2.prismId, 'releases', 'maintain', ms(9)).ok, false);
  });
});
