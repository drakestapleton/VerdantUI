/**
 * Proposals and Stewards in the VerdantUI Space. A proposal is created in the Space, refined by
 * its named refiners, agreed on one exact revision, promoted, then signed by the stewards of its
 * context. Stewards are contextual: they come from signed Space events, starting from a bootstrap
 * declaration by a signer this build already trusts as a release root. Nothing here names a person.
 */
import { useMemo, useState, useSyncExternalStore, type FC } from 'react';
import { CheckCircle2, CircleDashed, MessageSquare, PenLine, Send, UserCheck, UserPlus } from 'lucide-react';
import { getVerdantStitchSyncClient } from '../engine/verdantStitchSync';
import { releaseGrantKeys } from '../engine/verdantUiProgram';
import {
  SPACE_AGREEMENT_SCHEMA,
  SPACE_COMMENT_SCHEMA,
  SPACE_STEWARD_SIGNATURE_SCHEMA,
  VERDANT_UI_SPACE,
  discussionOf,
  foldSpaceProposals,
  type SpaceProposal,
} from '../engine/verdantSpaceProposals';
import {
  STEWARD_ACTIONS,
  STEWARD_BOOTSTRAP_SCHEMA,
  STEWARD_ENROLLMENT_SCHEMA,
  STEWARD_GRANT_SCHEMA,
  STEWARD_THRESHOLD_SCHEMA,
  buildStewardGrantData,
  canAdmitEnrollment,
  foldStewardship,
  mayAct,
  normalizeStewardActions,
  pendingEnrollments,
  proposalGovernanceGap,
  resolveEnrollmentDestinations,
  signedByKeys,
  stewardsOf,
  verifyEnrollmentReceipt,
  type StewardAction,
} from '../engine/verdantStewardship';

const MY_REQUESTS_STORAGE_KEY = 'verdant.steward.myRequests.v1';

interface StoredEnrollmentReceipt {
  readonly eventId: string;
  readonly applicant: string;
  readonly context: string;
  readonly work: string;
  readonly threadId: string;
  readonly submittedAt: string;
}

function loadStoredEnrollments(): StoredEnrollmentReceipt[] {
  try {
    const raw = typeof localStorage !== 'undefined' ? localStorage.getItem(MY_REQUESTS_STORAGE_KEY) : null;
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (r): r is StoredEnrollmentReceipt =>
        !!r &&
        typeof r === 'object' &&
        typeof r.eventId === 'string' &&
        typeof r.applicant === 'string' &&
        typeof r.context === 'string' &&
        typeof r.work === 'string' &&
        typeof r.threadId === 'string' &&
        typeof r.submittedAt === 'string',
    );
  } catch {
    return [];
  }
}

function saveStoredEnrollments(list: readonly StoredEnrollmentReceipt[]): void {
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(MY_REQUESTS_STORAGE_KEY, JSON.stringify(list));
    }
  } catch {
    // Ignore storage unavailability; signed Space events remain authoritative.
  }
}

const STATUS_LABEL: Record<SpaceProposal['status'], string> = {
  refining: 'Being refined',
  promoted: 'Ready for steward signature',
  signed: 'Signed',
  withdrawn: 'Withdrawn',
};

/** A proposal's own discussion: comments and signed steps in order, with a reply box. */
const ProposalDiscussion: FC<{ readonly proposalId: string; readonly threadId: string | undefined; readonly revisions: readonly { readonly number: number; readonly digest: string }[] }> = ({ proposalId, threadId, revisions }) => {
  const client = getVerdantStitchSyncClient();
  const snap = useSyncExternalStore((cb) => client.subscribe(cb), () => client.getSnapshot());
  const [open, setOpen] = useState(false);
  const [text, setText] = useState('');
  // The revision the author is reading, fixed when the draft starts so a newer revision never
  // captures a comment written about text the author has not read.
  const [seenDigest, setSeenDigest] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const thread = snap.threads.find((t) => t.id === threadId);
  const members = thread ? thread.participants.map((p) => p.prismId) : [];
  const entries = threadId ? discussionOf(snap.eventsByThread[threadId] ?? [], proposalId, members) : [];
  const comments = entries.filter((e) => e.kind === 'comment').length;
  const name = (id: string) => (id === snap.localPrismId ? 'You' : id);
  const latestRev = revisions[revisions.length - 1];
  const revNumber = (digest?: string) => revisions.find((r) => r.digest === digest)?.number;
  return (
    <div className="mt-3 border-t border-slate-100 pt-2 dark:border-slate-800">
      <button type="button" onClick={() => setOpen((o) => !o)} aria-expanded={open} className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white">
        <MessageSquare className="h-3.5 w-3.5" /> Discussion ({comments})
      </button>
      {open && (
        <div className="mt-2 space-y-2">
          <ol className="space-y-1.5" aria-label={`Discussion of ${proposalId}`}>
            {entries.map((e) => (
              <li key={e.id} className={e.kind === 'step' ? 'text-[11px] text-slate-500' : 'text-xs text-slate-800 dark:text-slate-100'}>
                <span className="font-semibold">{name(e.author)}</span> {e.kind === 'step' ? e.text : null}
                <span className="ml-1 text-slate-400">{new Date(e.at).toLocaleString()}</span>
                {e.kind === 'comment' && (
                  <span className="ml-1 text-slate-400">
                    {revNumber(e.revisionDigest) !== undefined ? `on revision ${revNumber(e.revisionDigest)}` : 'revision unspecified'}
                  </span>
                )}
                {e.kind === 'comment' && <p className="mt-0.5 whitespace-pre-wrap">{e.text}</p>}
              </li>
            ))}
          </ol>
          {thread && (
            <form
              className="flex gap-2"
              onSubmit={(ev) => {
                ev.preventDefault();
                if (!text.trim() || !threadId) return;
                setBusy(true);
                void client
                  .sendEvent({ threadId, kind: 'message', body: text, data: { schema: SPACE_COMMENT_SCHEMA, proposalId, ...((seenDigest ?? latestRev?.digest) ? { revisionDigest: seenDigest ?? latestRev!.digest } : {}) } })
                  .then((res) => {
                    setBusy(false);
                    if (res.ok) {
                      setText('');
                      setSeenDigest(null);
                    }
                    setNote(res.ok ? null : `Not sent: ${res.error ?? 'unknown error'}`);
                  });
              }}
            >
              <input aria-label={`Comment on ${proposalId}`} value={text} onChange={(ev) => {
                  if (seenDigest === null && latestRev) setSeenDigest(latestRev.digest);
                  setText(ev.target.value);
                }} placeholder="Comment on this proposal" className="h-8 flex-1 rounded-md border border-slate-300 bg-white px-2 text-xs dark:border-slate-600 dark:bg-[#141B26]" />
              <button type="submit" disabled={busy || !text.trim()} className="inline-flex h-8 items-center gap-1 rounded-lg bg-[#0F5132] px-3 text-xs font-semibold text-white disabled:opacity-50">
                <Send className="h-3.5 w-3.5" /> Send
              </button>
            </form>
          )}
          {seenDigest && latestRev && seenDigest !== latestRev.digest && (
            <p className="text-[11px] text-amber-700 dark:text-amber-300">
              Revision {latestRev.number} was published while you wrote. Your comment stays on revision {revNumber(seenDigest)}, the one you read.{' '}
              <button type="button" className="underline" onClick={() => setSeenDigest(latestRev.digest)}>
                I've reviewed revision {latestRev.number}
              </button>
            </p>
          )}
          {note && <p className="text-[11px] text-rose-700">{note}</p>}
        </div>
      )}
    </div>
  );
};

export const VerdantSpaceProposalsPanel: FC = () => {
  const client = getVerdantStitchSyncClient();
  const snap = useSyncExternalStore((cb) => client.subscribe(cb), () => client.getSnapshot());
  const [busy, setBusy] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [context, setContext] = useState('');
  const [work, setWork] = useState('');
  const [selectedDestThreadId, setSelectedDestThreadId] = useState<string | null>(null);
  const [storedRequests, setStoredRequests] = useState<readonly StoredEnrollmentReceipt[]>(() => loadStoredEnrollments());
  const [focusedRequestId, setFocusedRequestId] = useState<string | null>(null);
  const [thresholdDraft, setThresholdDraft] = useState<Record<string, string>>({});
  const [admitActionsDraft, setAdmitActionsDraft] = useState<Record<string, readonly StewardAction[]>>({});

  const { allEvents, proposals, stewardship, threadOf, roots, spaceThread, isRootKey } = useMemo(() => {
    const threadOf = new Map<string, string>();
    const allEvents = Object.entries(snap.eventsByThread).flatMap(([threadId, evs]) =>
      evs.map((e) => {
        threadOf.set(e.id, threadId);
        return e;
      }),
    );
    const isRootKey = signedByKeys(releaseGrantKeys());
    const stewardship = foldStewardship(allEvents, isRootKey);
    // Prism IDs seen signing with a release steward key (the viewer included, once it has signed).
    const roots = new Set(allEvents.filter((e) => isRootKey(e)).map((e) => e.senderPrismId));
    const proposals = foldSpaceProposals(allEvents, {
      stewardsOf: (ctx, at) => stewardsOf(stewardship.grants, ctx, at),
      threshold: (ctx) => stewardship.thresholds[ctx],
    });
    const boot = allEvents.find(
      (e) => (e.data as { schema?: unknown } | undefined)?.schema === STEWARD_BOOTSTRAP_SCHEMA && roots.has(e.senderPrismId),
    );
    const firstProposalThread = proposals.length ? threadOf.get(proposals[0]!.revisions[0]!.eventId) ?? null : null;
    return {
      allEvents,
      proposals,
      stewardship,
      threadOf,
      roots,
      spaceThread: boot ? threadOf.get(boot.id) ?? null : firstProposalThread,
      isRootKey,
    };
  }, [snap]);

  const me = snap.localPrismId;
  const now = Date.now();
  const contexts = [...new Set(stewardship.grants.filter((g) => !g.revokedAt).map((g) => g.context))].sort();
  // Contexts that proposals name but nobody stewards yet: a trusted release root may bootstrap them.
  const unstewarded = [...new Set(proposals.map((p) => p.context).filter((c) => c && !contexts.includes(c)))].sort();
  const isRoot = !!me && roots.has(me);
  const pending = pendingEnrollments(stewardship, now);
  const grantByEnrollment = useMemo(() => {
    const map = new Map<string, (typeof stewardship.grants)[number]>();
    for (const g of stewardship.grants) {
      if (g.enrollment) map.set(g.enrollment, g);
    }
    return map;
  }, [stewardship.grants]);
  const admittedEnrollments = useMemo(
    () =>
      stewardship.enrollments
        .map((request) => ({ request, grant: grantByEnrollment.get(request.id) }))
        .filter((x): x is { request: (typeof stewardship.enrollments)[number]; grant: (typeof stewardship.grants)[number] } => !!x.grant),
    [stewardship.enrollments, grantByEnrollment],
  );
  const myRequests = useMemo(() => {
    if (!me) return [];
    const byId = new Map<string, StoredEnrollmentReceipt>();
    for (const r of storedRequests) {
      if (r.applicant === me) byId.set(r.eventId, r);
    }
    for (const req of stewardship.enrollments) {
      if (req.applicant !== me) continue;
      byId.set(req.id, {
        eventId: req.id,
        applicant: req.applicant,
        context: req.context,
        work: req.work,
        threadId: threadOf.get(req.id) ?? byId.get(req.id)?.threadId ?? '',
        submittedAt: req.at,
      });
    }
    return [...byId.values()].sort((a, b) => (a.submittedAt < b.submittedAt ? 1 : -1));
  }, [me, storedRequests, stewardship.enrollments, threadOf]);

  const destResolution = useMemo(
    () =>
      resolveEnrollmentDestinations({
        targetContext: context,
        applicantPrismId: me,
        threads: snap.threads,
        eventsByThread: snap.eventsByThread,
        threadSpaceMap: snap.threadSpaceMap,
        stewardship,
        isTrustedRoot: isRootKey,
        selectedThreadId: selectedDestThreadId,
      }),
    [context, me, snap.threads, snap.eventsByThread, snap.threadSpaceMap, stewardship, isRootKey, selectedDestThreadId],
  );

  const labelByPrismId = useMemo(() => {
    const map = new Map<string, string>();
    for (const peer of snap.peers) {
      if (peer.label && peer.label !== peer.prismId) map.set(peer.prismId, peer.label);
    }
    for (const thread of snap.threads) {
      for (const p of thread.participants) {
        if (p.label && p.label !== p.prismId) map.set(p.prismId, p.label);
      }
    }
    return map;
  }, [snap.peers, snap.threads]);
  const displayIdentity = (prismId: string) => (prismId === me ? 'You' : (labelByPrismId.get(prismId) ?? prismId));
  const toggleAdmitAction = (enrollmentId: string, action: StewardAction) => {
    setAdmitActionsDraft((prev) => {
      const current = prev[enrollmentId] ?? (['maintain'] as const);
      const next = current.includes(action) ? current.filter((a) => a !== action) : [...current, action];
      return { ...prev, [enrollmentId]: normalizeStewardActions(next) };
    });
  };

  const send = async (key: string, threadId: string | null | undefined, body: string, data: Record<string, unknown>) => {
    if (!threadId) {
      const err = 'This Space has no thread you are a member of yet.';
      setNote(err);
      return { ok: false as const, error: err };
    }
    setBusy(key);
    setNote(null);
    const res = await client.sendEvent({ threadId, kind: 'frame-update', body, data });
    setBusy(null);
    setNote(res.ok ? 'Signed and sent.' : `Not sent: ${res.error ?? 'unknown error'}`);
    return res;
  };

  return (
    <div className="space-y-6">
      <section aria-label="Proposals" className="space-y-3">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Proposals</h2>
        {proposals.length === 0 ? (
          <p className="text-sm text-slate-500">No proposals in this Space that you can see.</p>
        ) : (
          <ul className="space-y-3">
            {proposals.map((p) => {
              const latest = p.revisions[p.revisions.length - 1]!;
              const threadId = threadOf.get(p.revisions[0]!.eventId);
              const isRefiner = !!me && p.refiners.includes(me);
              const isSteward = !!me && stewardsOf(stewardship.grants, p.context, Date.now()).includes(me);
              return (
                <li key={p.id} className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-[#0F141C]">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="min-w-0">
                      <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">{latest.title || p.id}</p>
                      <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-300">{latest.summary}</p>
                      <p className="mt-1 text-[11px] text-slate-500">
                        Context {p.context} · revision {latest.number} · <span className="font-mono">{latest.digest.slice(0, 24)}</span>
                      </p>
                    </div>
                    <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-700 dark:bg-slate-800 dark:text-slate-200">
                      {STATUS_LABEL[p.status]}
                    </span>
                  </div>
                  <ul className="mt-2 flex flex-wrap gap-1.5" aria-label="Agreement on the latest revision">
                    {p.refiners.map((r) => (
                      <li key={r} className="inline-flex items-center gap-1 rounded-full border border-slate-200 px-2 py-0.5 text-[11px] dark:border-slate-700">
                        {p.agreedOnLatest.includes(r) ? <CheckCircle2 className="h-3 w-3 text-emerald-600" /> : <CircleDashed className="h-3 w-3 text-slate-400" />}
                        {r}
                      </li>
                    ))}
                  </ul>
                  <div className="mt-3 flex flex-wrap gap-2">
                    {p.status === 'refining' && isRefiner && !p.agreedOnLatest.includes(me!) && (
                      <button
                        type="button"
                        disabled={busy !== null}
                        onClick={() => void send(`a:${p.id}`, threadId, `Agree to ${p.id} revision ${latest.number}`, { schema: SPACE_AGREEMENT_SCHEMA, proposalId: p.id, revisionDigest: latest.digest })}
                        className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-slate-300 px-3 text-xs font-semibold text-slate-800 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-600 dark:text-slate-100"
                      >
                        <CheckCircle2 className="h-3.5 w-3.5" /> Agree to revision {latest.number}
                      </button>
                    )}
                    {p.status === 'promoted' && isSteward && !(p.signedBy ?? []).includes(me!) && (
                      <button
                        type="button"
                        disabled={busy !== null}
                        onClick={() => void send(`s:${p.id}`, threadId, `Steward signature on ${p.id} revision ${latest.number}`, { schema: SPACE_STEWARD_SIGNATURE_SCHEMA, proposalId: p.id, revisionDigest: latest.digest })}
                        className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-[#0F5132] px-3 text-xs font-semibold text-white hover:bg-[#0B3D25] disabled:opacity-50"
                      >
                        <PenLine className="h-3.5 w-3.5" /> Sign as steward of {p.context}
                      </button>
                    )}
                    {(() => {
                      const gap = proposalGovernanceGap(p, allEvents, stewardship);
                      if (!gap) return null;
                      return (
                        <div className="w-full rounded-lg border border-amber-200 bg-amber-50 px-2.5 py-2 text-[11px] text-amber-800 dark:border-amber-800 dark:bg-amber-950/30 dark:text-amber-200">
                          <p>{gap.summary}</p>
                          {gap.receivedSignatures.length > 0 && (
                            <p className="mt-1 text-amber-700 dark:text-amber-300">
                              Received signatures (not yet effective):{' '}
                              {gap.receivedSignatures.map((s) => `${displayIdentity(s.signer)} (${s.eventId})`).join(', ')}
                            </p>
                          )}
                        </div>
                      );
                    })()}
                  </div>
                  <ProposalDiscussion proposalId={p.id} threadId={threadId} revisions={p.revisions} />
                </li>
              );
            })}
          </ul>
        )}
      </section>

      <section aria-label="Stewards" className="space-y-3">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Stewards</h2>
        {isRoot && unstewarded.length > 0 && (
          <div className="rounded-xl border border-emerald-300 bg-emerald-50 p-3 text-xs text-emerald-900 dark:border-emerald-800 dark:bg-emerald-950/30 dark:text-emerald-200">
            <p>No one stewards {unstewarded.join(', ')} yet. As a signer this build trusts for releases, you can declare yourself their first steward. It covers only these contexts.</p>
            <button
              type="button"
              disabled={busy !== null}
              onClick={() => void send('boot', spaceThread, `Bootstrap steward declaration for ${unstewarded.join(', ')}`, { schema: STEWARD_BOOTSTRAP_SCHEMA, contexts: unstewarded })}
              className="mt-2 inline-flex h-8 items-center gap-1.5 rounded-lg bg-[#0F5132] px-3 text-xs font-semibold text-white disabled:opacity-50"
            >
              <PenLine className="h-3.5 w-3.5" /> Declare myself first steward of {unstewarded.join(', ')}
            </button>
          </div>
        )}
        {contexts.length === 0 ? (
          <p className="text-sm text-slate-500">No stewards are recorded in a thread you are a member of.</p>
        ) : (
          <ul className="space-y-1.5">
            {contexts.map((c) => (
              <li key={c} className="text-xs text-slate-700 dark:text-slate-200">
                <span className="font-semibold">{c}</span>: {stewardsOf(stewardship.grants, c, Date.now()).join(', ')}
                {stewardship.thresholds[c] !== undefined ? ` · ${stewardship.thresholds[c]} to sign` : ' · threshold not recorded'}
                {me && stewardsOf(stewardship.grants, c, Date.now()).includes(me) && (
                  <span className="ml-2 inline-flex items-center gap-1">
                    <input
                      aria-label={`Signatures required for ${c}`}
                      inputMode="numeric"
                      value={thresholdDraft[c] ?? ''}
                      onChange={(e) => setThresholdDraft((d) => ({ ...d, [c]: e.target.value }))}
                      placeholder="signers"
                      className="h-6 w-16 rounded border border-slate-300 bg-white px-1 text-[11px] dark:border-slate-600 dark:bg-[#141B26]"
                    />
                    <button
                      type="button"
                      disabled={busy !== null || !/^[1-9][0-9]*$/.test(thresholdDraft[c] ?? '')}
                      onClick={() => {
                        const resDest = resolveEnrollmentDestinations({
                          targetContext: c,
                          applicantPrismId: me,
                          threads: snap.threads,
                          eventsByThread: snap.eventsByThread,
                          threadSpaceMap: snap.threadSpaceMap,
                          stewardship,
                          isTrustedRoot: isRootKey,
                        });
                        const targetThread = resDest.status === 'resolved' ? resDest.destination.threadId : spaceThread;
                        void send(`t:${c}`, targetThread, `Signing threshold for ${c}: ${thresholdDraft[c]}`, { schema: STEWARD_THRESHOLD_SCHEMA, context: c, threshold: Number(thresholdDraft[c]) });
                      }}
                      className="h-6 rounded border border-slate-300 px-2 text-[11px] font-semibold disabled:opacity-50 dark:border-slate-600"
                    >
                      Record threshold
                    </button>
                  </span>
                )}
              </li>
            ))}
          </ul>
        )}
        {stewardship.reviewAlerts.length > 0 && (
          <div className="space-y-1.5 rounded-xl border border-amber-300 bg-amber-50 p-3 text-xs text-amber-900 dark:border-amber-800 dark:bg-amber-950/30 dark:text-amber-200">
            <p className="font-semibold">Steward review needed</p>
            <ul className="space-y-1">
              {stewardship.reviewAlerts.map((alert) => (
                <li key={alert.enrollmentId}>
                  <span className="font-mono text-[11px]">{alert.enrollmentId}</span> ({alert.context}): {alert.detail}{' '}
                  <span className="font-mono text-[11px]">[{alert.refusedEventIds.join(', ')}]</span>
                </li>
              ))}
            </ul>
          </div>
        )}
        {pending.length > 0 && (
          <div className="space-y-2">
            <h3 className="text-xs font-semibold text-slate-800 dark:text-slate-200">Pending steward requests</h3>
            <ul className="space-y-2.5" aria-label="Pending steward requests">
              {pending.map((entry) => {
                const applicantName = displayIdentity(entry.request.applicant);
                const enrollmentThreadId = threadOf.get(entry.request.id);
                const receiptCheck = verifyEnrollmentReceipt({
                  enrollment: entry.request,
                  threadId: enrollmentThreadId,
                  threads: snap.threads,
                  eventsByThread: snap.eventsByThread,
                  threadSpaceMap: snap.threadSpaceMap,
                  stewardship,
                  isTrustedRoot: isRootKey,
                });
                const isApplicant = !!me && me === entry.request.applicant;
                const hasMaintain = !!me && mayAct(stewardship.grants, me, entry.request.context, 'maintain', now).ok;
                const alreadySigned = !!me && entry.signedBy.includes(me);
                const admitDecision = canAdmitEnrollment(stewardship, entry, me, now);
                const selectedActions = entry.lockedActions ?? admitActionsDraft[entry.request.id] ?? (['maintain'] as const);
                const sendKey = `admit:${entry.request.id}`;
                return (
                  <li key={entry.request.id} className="rounded-xl border border-slate-200 bg-white p-3.5 dark:border-slate-800 dark:bg-[#0F141C]">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0">
                        <p className="text-xs text-slate-500">
                          Applicant:{' '}
                          <span className="font-semibold text-slate-900 dark:text-slate-100">{applicantName}</span>
                          {applicantName !== entry.request.applicant && (
                            <span className="ml-1.5 font-mono text-[11px] text-slate-500">
                              {entry.request.applicant}
                            </span>
                          )}
                        </p>
                        <p className="mt-0.5 text-[11px] text-slate-500">
                          Context: <span className="font-semibold text-slate-700 dark:text-slate-200">{entry.request.context}</span>
                          {' · '}
                          <span className="font-mono">{entry.request.id}</span>
                        </p>
                      </div>
                      <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-700 dark:bg-slate-800 dark:text-slate-200">
                        Approvals:{' '}
                        {entry.threshold !== undefined
                          ? `${entry.signedBy.length} / ${entry.threshold}`
                          : `${entry.signedBy.length} · threshold not recorded`}
                      </span>
                    </div>
                    <p className="mt-1.5 text-xs text-slate-700 dark:text-slate-200">
                      <span className="font-medium text-slate-500">Work:</span> {entry.request.work}
                    </p>
                    <p className="mt-1 text-[11px] text-slate-500">
                      Evidence:{' '}
                      {entry.request.evidence.length > 0 ? (
                        <span className="font-mono">{entry.request.evidence.join(', ')}</span>
                      ) : (
                        <span>none listed</span>
                      )}
                    </p>
                    {entry.approvals.length > 0 && (
                      <p className="mt-1 text-[11px] text-slate-500">
                        Approvals recorded:{' '}
                        {entry.approvals.map((a) => `${displayIdentity(a.signer)} (${a.eventId})`).join(', ')}
                      </p>
                    )}
                    {!receiptCheck.ok && (
                      <p className="mt-2 text-[11px] text-amber-700 dark:text-amber-300">
                        Destination check refused: {receiptCheck.reason}
                      </p>
                    )}
                    {entry.eligibleMaintainers.length === 0 ? (
                      <p className="mt-2 text-[11px] text-amber-700 dark:text-amber-300">
                        No eligible maintainer of {entry.request.context} other than the applicant is recorded yet.
                      </p>
                    ) : entry.threshold !== undefined && entry.eligibleMaintainers.length < entry.threshold ? (
                      <p className="mt-2 text-[11px] text-amber-700 dark:text-amber-300">
                        Only {entry.eligibleMaintainers.length} eligible maintainer(s) are recorded for {entry.request.context}; {entry.threshold} required.
                      </p>
                    ) : null}
                    {entry.threshold === undefined && (
                      <p className="mt-2 text-[11px] text-amber-700 dark:text-amber-300">
                        No signing threshold is recorded for {entry.request.context} yet. Record a threshold above before approving.
                      </p>
                    )}
                    {isApplicant ? (
                      <p className="mt-2 text-[11px] text-slate-500">
                        Waiting for another maintainer of {entry.request.context} to approve this request. This application conveys no authority.
                      </p>
                    ) : hasMaintain && alreadySigned ? (
                      <p className="mt-2 text-[11px] text-emerald-700 dark:text-emerald-300">
                        You approved this enrollment ({entry.signedBy.length} / {entry.threshold ?? '?'}).
                      </p>
                    ) : admitDecision.ok && receiptCheck.ok ? (
                      <div className="mt-3 space-y-2 border-t border-slate-100 pt-2 dark:border-slate-800">
                        <p className="text-[11px] font-medium text-slate-600 dark:text-slate-300">Actions to grant</p>
                        <div className="flex flex-wrap items-center gap-3" role="group" aria-label={`Actions to grant for ${entry.request.applicant}`}>
                          {STEWARD_ACTIONS.map((action) => {
                            const checked = selectedActions.includes(action);
                            const locked = entry.lockedActions !== null;
                            return (
                              <label
                                key={action}
                                className={`inline-flex items-center gap-1.5 text-xs text-slate-700 dark:text-slate-200 ${locked ? 'cursor-not-allowed opacity-75' : 'cursor-pointer'}`}
                              >
                                <input
                                  type="checkbox"
                                  checked={checked}
                                  disabled={locked || busy !== null}
                                  onChange={() => toggleAdmitAction(entry.request.id, action)}
                                  className="h-3.5 w-3.5 accent-[#0F5132]"
                                />
                                <span>{action}</span>
                              </label>
                            );
                          })}
                        </div>
                        {entry.lockedActions !== null && (
                          <p className="text-[11px] text-slate-500">
                            Actions match earlier approval ({entry.lockedActions.join(', ')}).
                          </p>
                        )}
                        <button
                          type="button"
                          disabled={busy !== null || selectedActions.length === 0 || alreadySigned}
                          onClick={() => {
                            const liveSnap = client.getSnapshot();
                            const liveEvents = Object.values(liveSnap.eventsByThread).flat();
                            const liveStewardship = foldStewardship(liveEvents, isRootKey);
                            const liveAt = Date.now();
                            const livePending = pendingEnrollments(liveStewardship, liveAt).find((p) => p.request.id === entry.request.id);
                            if (!livePending) {
                              setNote(`Enrollment ${entry.request.id} is no longer pending.`);
                              return;
                            }
                            const liveReceipt = verifyEnrollmentReceipt({
                              enrollment: livePending.request,
                              threadId: enrollmentThreadId,
                              threads: liveSnap.threads,
                              eventsByThread: liveSnap.eventsByThread,
                              threadSpaceMap: liveSnap.threadSpaceMap,
                              stewardship: liveStewardship,
                              isTrustedRoot: isRootKey,
                            });
                            if (!liveReceipt.ok) {
                              setNote(`Not sent: ${liveReceipt.reason}`);
                              return;
                            }
                            const built = buildStewardGrantData({
                              state: liveStewardship,
                              pending: livePending,
                              viewer: liveSnap.localPrismId,
                              actions: selectedActions,
                              at: liveAt,
                            });
                            if (!built.ok) {
                              setNote(`Not sent: ${built.reason}`);
                              return;
                            }
                            void send(
                              sendKey,
                              liveReceipt.destination.threadId,
                              `Approve enrollment ${livePending.request.id} for ${livePending.request.applicant} on ${livePending.request.context} (${built.data.actions.join(', ')})`,
                              {
                                schema: STEWARD_GRANT_SCHEMA,
                                enrollment: built.data.enrollment,
                                actions: built.data.actions,
                              },
                            );
                          }}
                          className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-lg bg-[#0F5132] px-3 text-xs font-semibold text-white hover:bg-[#0B3D25] disabled:cursor-not-allowed disabled:opacity-50"
                        >
                          <UserCheck className="h-3.5 w-3.5" /> Approve enrollment
                        </button>
                      </div>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          </div>
        )}
        {admittedEnrollments.length > 0 && (
          <div className="space-y-2">
            <h3 className="text-xs font-semibold text-slate-800 dark:text-slate-200">Admitted steward grants</h3>
            <ul className="space-y-1.5" aria-label="Admitted steward grants">
              {admittedEnrollments.map(({ request, grant }) => (
                <li key={grant.id} className="rounded-lg border border-emerald-200 bg-emerald-50/50 px-3 py-2 text-xs text-slate-700 dark:border-emerald-900 dark:bg-emerald-950/20 dark:text-slate-200">
                  <span className="font-semibold text-emerald-900 dark:text-emerald-200">Admitted</span>:{' '}
                  <span className="font-semibold">{displayIdentity(grant.subject)}</span>{' '}
                  <span className="font-mono text-[11px] text-slate-500">({grant.subject})</span> · Context{' '}
                  <span className="font-semibold">{grant.context}</span> · Actions{' '}
                  <span className="font-mono">{grant.actions.join(', ')}</span> · Granted by{' '}
                  {grant.grantedBy.map((s) => displayIdentity(s)).join(', ')}
                  {grant.approvalEventIds && grant.approvalEventIds.length > 0 && (
                    <span className="ml-1 font-mono text-[11px] text-slate-500">
                      [{grant.approvalEventIds.join(', ')}]
                    </span>
                  )}
                  <span className="ml-1 font-mono text-[11px] text-slate-400">({request.id})</span>
                </li>
              ))}
            </ul>
          </div>
        )}
        {myRequests.length > 0 && (
          <div className="space-y-2" aria-label="My request">
            <h3 className="text-xs font-semibold text-slate-800 dark:text-slate-200">My request</h3>
            <ul className="space-y-2">
              {myRequests.map((req) => {
                const grant = grantByEnrollment.get(req.eventId);
                const pend = pending.find((p) => p.request.id === req.eventId);
                const isFocused = focusedRequestId === req.eventId;
                return (
                  <li
                    key={req.eventId}
                    className={`rounded-xl border p-3 text-xs ${
                      isFocused
                        ? 'border-emerald-400 bg-emerald-50/60 dark:border-emerald-700 dark:bg-emerald-950/30'
                        : 'border-slate-200 bg-white dark:border-slate-800 dark:bg-[#0F141C]'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="font-semibold text-slate-900 dark:text-slate-100">
                        Context: {req.context}{' '}
                        <span className="ml-1 font-mono text-[11px] font-normal text-slate-500">{req.eventId}</span>
                      </p>
                      <span
                        className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                          grant
                            ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-900/50 dark:text-emerald-200'
                            : 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-200'
                        }`}
                      >
                        {grant
                          ? 'Admitted'
                          : pend
                            ? `Pending (${pend.signedBy.length} / ${pend.threshold ?? '?'})`
                            : 'Pending'}
                      </span>
                    </div>
                    <p className="mt-1 text-slate-700 dark:text-slate-200">{req.work}</p>
                    {grant ? (
                      <p className="mt-1 text-[11px] text-emerald-800 dark:text-emerald-300">
                        Subject <span className="font-mono">{grant.subject}</span> · Actions{' '}
                        <span className="font-mono">{grant.actions.join(', ')}</span> · Granted by{' '}
                        {grant.grantedBy.map((s) => displayIdentity(s)).join(', ')}
                        {grant.approvalEventIds && grant.approvalEventIds.length > 0 && (
                          <span className="ml-1 font-mono">[{grant.approvalEventIds.join(', ')}]</span>
                        )}
                      </p>
                    ) : (
                      <p className="mt-1 text-[11px] text-slate-500">
                        {pend
                          ? `Pending steward approval (${pend.signedBy.length} / ${pend.threshold ?? 'threshold not recorded'}). This request conveys no authority until admitted.`
                          : 'Submitted and awaiting folded confirmation. This request conveys no authority until admitted.'}
                      </p>
                    )}
                  </li>
                );
              })}
            </ul>
          </div>
        )}
        <form
          className="space-y-3 rounded-xl border border-slate-200 p-3 dark:border-slate-800"
          onSubmit={(e) => {
            e.preventDefault();
            const trimmedContext = context.trim();
            const trimmedWork = work.trim();
            if (!me || !trimmedContext) return;

            // Reopen existing pending My request on repeated submit for the same context.
            const existingPending = myRequests.find(
              (r) => r.context === trimmedContext && !grantByEnrollment.has(r.eventId),
            );
            if (existingPending) {
              setFocusedRequestId(existingPending.eventId);
              setNote(`Your request for ${trimmedContext} is already pending (${existingPending.eventId}).`);
              return;
            }
            if (!trimmedWork) return;

            // Recheck verified destination and current signed roster live right before signing.
            const liveSnap = client.getSnapshot();
            const liveApplicant = liveSnap.localPrismId;
            if (!liveApplicant) {
              setNote('Not sent: ERR_NO_APPLICANT: no active human profile is loaded');
              return;
            }
            const liveEvents = Object.values(liveSnap.eventsByThread).flat();
            const liveStewardship = foldStewardship(liveEvents, isRootKey);
            const targetThreadChoice =
              selectedDestThreadId ?? (destResolution.status === 'resolved' ? destResolution.destination.threadId : null);
            const liveDest = resolveEnrollmentDestinations({
              targetContext: trimmedContext,
              applicantPrismId: liveApplicant,
              threads: liveSnap.threads,
              eventsByThread: liveSnap.eventsByThread,
              threadSpaceMap: liveSnap.threadSpaceMap,
              stewardship: liveStewardship,
              isTrustedRoot: isRootKey,
              selectedThreadId: targetThreadChoice,
            });
            if (liveDest.status !== 'resolved') {
              // Preserve draft and surface specific refusal without silently switching threads.
              setNote(`Not sent: ${liveDest.reason}`);
              return;
            }
            void send('enroll', liveDest.destination.threadId, `Steward enrollment request for ${trimmedContext}`, {
              schema: STEWARD_ENROLLMENT_SCHEMA,
              applicant: liveApplicant,
              context: trimmedContext,
              work: trimmedWork,
              evidence: [],
            }).then((res) => {
              if (res.ok && 'event' in res && res.event) {
                const receipt: StoredEnrollmentReceipt = {
                  eventId: res.event.id,
                  applicant: liveApplicant,
                  context: trimmedContext,
                  work: trimmedWork,
                  threadId: liveDest.destination.threadId,
                  submittedAt: res.event.at,
                };
                setStoredRequests((prev) => {
                  const next = [receipt, ...prev.filter((r) => r.eventId !== receipt.eventId)];
                  saveStoredEnrollments(next);
                  return next;
                });
                setFocusedRequestId(receipt.eventId);
                setWork('');
              }
            });
          }}
        >
          <div className="flex flex-wrap items-end gap-2">
            <label className="flex flex-col text-[11px] text-slate-600 dark:text-slate-300">
              Context
              <input
                value={context}
                onChange={(e) => {
                  setContext(e.target.value);
                  setSelectedDestThreadId(null);
                }}
                placeholder="e.g. releases"
                className="mt-0.5 h-8 rounded-md border border-slate-300 bg-white px-2 text-xs dark:border-slate-600 dark:bg-[#141B26]"
              />
            </label>
            <label className="flex min-w-[12rem] flex-1 flex-col text-[11px] text-slate-600 dark:text-slate-300">
              Work you can take on there
              <input value={work} onChange={(e) => setWork(e.target.value)} className="mt-0.5 h-8 rounded-md border border-slate-300 bg-white px-2 text-xs dark:border-slate-600 dark:bg-[#141B26]" />
            </label>
            <button
              type="submit"
              disabled={
                busy !== null ||
                !me ||
                !context.trim() ||
                (!myRequests.some((r) => r.context === context.trim() && !grantByEnrollment.has(r.eventId)) &&
                  (!work.trim() || destResolution.status !== 'resolved'))
              }
              className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-lg border border-slate-300 px-3 text-xs font-semibold text-slate-800 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50 dark:border-slate-600 dark:text-slate-100"
            >
              <UserPlus className="h-3.5 w-3.5" /> Ask to be a steward
            </button>
          </div>
          {context.trim() && (
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-2.5 text-[11px] text-slate-600 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-300">
              <p className="font-semibold text-slate-800 dark:text-slate-100">
                Space: VerdantUI (<span className="font-mono">{VERDANT_UI_SPACE}</span>) · Context: {context.trim()}
              </p>
              {destResolution.status === 'resolved' ? (
                <>
                  <p className="mt-1">
                    Receiving thread:{' '}
                    <span className="font-semibold text-slate-800 dark:text-slate-100">
                      {destResolution.destination.threadTitle || destResolution.destination.threadId}
                    </span>{' '}
                    <span className="font-mono text-slate-500">({destResolution.destination.threadId})</span>
                    {' · '}verified via {destResolution.destination.bindings.join(', ')}
                  </p>
                  <p className="mt-0.5">
                    Audience ({destResolution.destination.audience.length}):{' '}
                    {destResolution.destination.audience
                      .map((p) => {
                        const label = displayIdentity(p.prismId);
                        return label !== p.prismId ? `${label} (${p.prismId})` : p.prismId;
                      })
                      .join(', ')}
                  </p>
                  {destResolution.eligible.length > 1 && (
                    <button
                      type="button"
                      onClick={() => setSelectedDestThreadId(null)}
                      className="mt-1 cursor-pointer underline text-slate-600 hover:text-slate-900 dark:text-slate-300"
                    >
                      Change receiving thread
                    </button>
                  )}
                </>
              ) : destResolution.status === 'choose' ? (
                <div className="mt-1.5 space-y-1.5">
                  <p className="text-amber-700 dark:text-amber-300">
                    Multiple eligible threads govern {context.trim()}. Choose one before signing:
                  </p>
                  <div className="space-y-1" role="radiogroup" aria-label={`Choose receiving thread for ${context.trim()}`}>
                    {destResolution.eligible.map((dest) => (
                      <label key={dest.threadId} className="flex cursor-pointer items-start gap-2 rounded border border-slate-200 bg-white p-2 dark:border-slate-700 dark:bg-[#0F141C]">
                        <input
                          type="radio"
                          name="steward-destination-thread"
                          checked={selectedDestThreadId === dest.threadId}
                          onChange={() => setSelectedDestThreadId(dest.threadId)}
                          className="mt-0.5 accent-[#0F5132]"
                        />
                        <span>
                          <span className="font-semibold text-slate-800 dark:text-slate-100">{dest.threadTitle || dest.threadId}</span>{' '}
                          <span className="font-mono text-slate-500">({dest.threadId})</span>
                          <span className="block text-slate-500">
                            Audience ({dest.audience.length}): {dest.audience.map((p) => displayIdentity(p.prismId)).join(', ')}
                          </span>
                        </span>
                      </label>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="mt-1 space-y-1">
                  <p className="text-amber-700 dark:text-amber-300">
                    Cannot send yet: {destResolution.reason}
                  </p>
                  {selectedDestThreadId && destResolution.eligible.length > 0 && (
                    <button
                      type="button"
                      onClick={() => setSelectedDestThreadId(null)}
                      className="cursor-pointer underline text-slate-600 hover:text-slate-900 dark:text-slate-300"
                    >
                      Choose another receiving thread
                    </button>
                  )}
                </div>
              )}
            </div>
          )}
        </form>
        {note && <p className="text-xs text-slate-600 dark:text-slate-300">{note}</p>}
      </section>
    </div>
  );
};
