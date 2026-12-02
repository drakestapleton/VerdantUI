/**
 * Proposals and Stewards in the VerdantUI Space. A proposal is created in the Space, refined by
 * its named refiners, agreed on one exact revision, promoted, then signed by the stewards of its
 * context. Stewards are contextual: they come from signed Space events, starting from a bootstrap
 * declaration by a signer this build already trusts as a release root. Nothing here names a person.
 */
import { useMemo, useState, useSyncExternalStore, type FC } from 'react';
import { CheckCircle2, CircleDashed, MessageSquare, PenLine, Send, UserPlus } from 'lucide-react';
import { getVerdantStitchSyncClient } from '../engine/verdantStitchSync';
import { getVerdantMessagingStore } from '../engine/verdantMessagingStore';
import { projectThreadParticipantsWithAvailability } from '../engine/verdantParticipantAvailability';
import { AVAILABILITY_DOT_CLASS } from './ThreadParticipantsSidebar';
import { releaseGrantKeys } from '../engine/verdantUiProgram';
import {
  SPACE_AGREEMENT_SCHEMA,
  SPACE_COMMENT_SCHEMA,
  SPACE_STEWARD_SIGNATURE_SCHEMA,
  discussionOf,
  foldSpaceProposals,
  type SpaceProposal,
} from '../engine/verdantSpaceProposals';
import {
  STEWARD_BOOTSTRAP_SCHEMA,
  STEWARD_ENROLLMENT_SCHEMA,
  STEWARD_THRESHOLD_SCHEMA,
  foldStewardship,
  signedByKeys,
  stewardsOf,
} from '../engine/verdantStewardship';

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
  const messagingStore = getVerdantMessagingStore();
  const messagingSnap = useSyncExternalStore(messagingStore.subscribe, messagingStore.getSnapshot);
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
  const projection = useMemo(() => {
    if (!thread) return null;
    const localIds = new Set(
      [snap.localPrismId, messagingSnap.localUser.prismId, ...(snap.linkedPrismIds ?? [])].filter(
        (x): x is string => Boolean(x),
      ),
    );
    const ownHelperPrismIds = new Set<string>();
    for (const authz of snap.helperAuthorizations) {
      if (localIds.has(authz.ownerPrismId)) ownHelperPrismIds.add(authz.helperPrismId);
    }
    for (const c of messagingSnap.contacts) {
      if (c.kind === 'agent' && c.id.startsWith('contact-')) ownHelperPrismIds.add(c.prismId);
    }
    return projectThreadParticipantsWithAvailability({
      thread,
      localPrismId: snap.localPrismId,
      linkedPrismIds: snap.linkedPrismIds,
      selfConnected: Boolean(snap.ipnsConnected || snap.connected),
      contacts: messagingSnap.contacts,
      peers: snap.peers,
      peerProfiles: snap.peerProfiles,
      peerLastSeenAt: snap.peerLastSeenAt,
      peerAvailability: snap.peerAvailability,
      eventsByThread: snap.eventsByThread,
      viewerThreads: snap.threads,
      heldDrafts: snap.heldDrafts,
      revokedHelpers: snap.revokedHelpers,
      helperAuthorizations: snap.helperAuthorizations,
      ownHelperPrismIds,
    });
  }, [thread, snap, messagingSnap.localUser.prismId, messagingSnap.contacts]);
  const name = (id: string) =>
    projection?.displayNameByPrismId[id] ?? (id === snap.localPrismId ? 'You' : id);
  const latestRev = revisions[revisions.length - 1];
  const revNumber = (digest?: string) => revisions.find((r) => r.digest === digest)?.number;
  return (
    <div className="mt-3 border-t border-slate-100 pt-2 dark:border-slate-800">
      <button type="button" onClick={() => setOpen((o) => !o)} aria-expanded={open} className="inline-flex cursor-pointer items-center gap-1 text-[11px] font-medium text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white">
        <MessageSquare className="h-3.5 w-3.5" /> Discussion ({comments})
      </button>
      {open && (
        <div className="mt-2 space-y-2">
          {projection && projection.all.length > 0 && (
            <div
              data-testid="proposal-discussion-participants"
              aria-label="Discussion participants and availability"
              className="flex flex-wrap items-center gap-1.5 rounded-lg border border-slate-200/80 bg-slate-50/70 px-2.5 py-1.5 text-[11px] dark:border-slate-800 dark:bg-[#141B26]"
            >
              <span className="font-medium text-slate-600 dark:text-slate-300">
                Participants ({projection.totalCount}):
              </span>
              {projection.all.map((p) => (
                <span
                  key={p.prismId}
                  title={`${p.availability.label} — ${p.availability.detail}`}
                  className="inline-flex items-center gap-1 rounded-full border border-slate-200 bg-white px-2 py-0.5 text-[10px] font-medium text-slate-700 dark:border-slate-700 dark:bg-[#0F141C] dark:text-slate-200"
                >
                  <span
                    aria-hidden="true"
                    className={`h-1.5 w-1.5 rounded-full ${AVAILABILITY_DOT_CLASS[p.availability.status]}`}
                  />
                  <span>{p.displayName}</span>
                  <span className="text-slate-400 dark:text-slate-500">· {p.availability.label}</span>
                </span>
              ))}
            </div>
          )}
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
  const [thresholdDraft, setThresholdDraft] = useState<Record<string, string>>({});

  const { proposals, stewardship, threadOf, roots, spaceThread } = useMemo(() => {
    const threadOf = new Map<string, string>();
    const events = Object.entries(snap.eventsByThread).flatMap(([threadId, evs]) =>
      evs.map((e) => {
        threadOf.set(e.id, threadId);
        return e;
      }),
    );
    const isRootKey = signedByKeys(releaseGrantKeys());
    const stewardship = foldStewardship(events, isRootKey);
    // Prism IDs seen signing with a release steward key (the viewer included, once it has signed).
    const roots = new Set(events.filter((e) => isRootKey(e)).map((e) => e.senderPrismId));
    const proposals = foldSpaceProposals(events, {
      stewardsOf: (ctx, at) => stewardsOf(stewardship.grants, ctx, at),
      threshold: (ctx) => stewardship.thresholds[ctx],
    });
    const boot = events.find(
      (e) => (e.data as { schema?: unknown } | undefined)?.schema === STEWARD_BOOTSTRAP_SCHEMA && roots.has(e.senderPrismId),
    );
    const firstProposalThread = proposals.length ? threadOf.get(proposals[0]!.revisions[0]!.eventId) ?? null : null;
    return { proposals, stewardship, threadOf, roots, spaceThread: boot ? threadOf.get(boot.id) ?? null : firstProposalThread };
  }, [snap]);

  const me = snap.localPrismId;
  const contexts = [...new Set(stewardship.grants.filter((g) => !g.revokedAt).map((g) => g.context))].sort();
  // Contexts that proposals name but nobody stewards yet: a trusted release root may bootstrap them.
  const unstewarded = [...new Set(proposals.map((p) => p.context).filter((c) => c && !contexts.includes(c)))].sort();
  const isRoot = !!me && roots.has(me);

  const send = async (key: string, threadId: string | null | undefined, body: string, data: Record<string, unknown>) => {
    if (!threadId) {
      setNote('This Space has no thread you are a member of yet.');
      return;
    }
    setBusy(key);
    setNote(null);
    const res = await client.sendEvent({ threadId, kind: 'frame-update', body, data });
    setBusy(null);
    setNote(res.ok ? 'Signed and sent.' : `Not sent: ${res.error ?? 'unknown error'}`);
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
                    {p.status === 'promoted' && stewardship.thresholds[p.context] === undefined && (
                      <span className="text-[11px] text-amber-700 dark:text-amber-300">No signing threshold is recorded for {p.context} yet.</span>
                    )}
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
                      onClick={() => void send(`t:${c}`, spaceThread, `Signing threshold for ${c}: ${thresholdDraft[c]}`, { schema: STEWARD_THRESHOLD_SCHEMA, context: c, threshold: Number(thresholdDraft[c]) })}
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
        <form
          className="flex flex-wrap items-end gap-2 rounded-xl border border-slate-200 p-3 dark:border-slate-800"
          onSubmit={(e) => {
            e.preventDefault();
            if (!me || !context.trim() || !work.trim()) return;
            void send('enroll', spaceThread, `Steward enrollment request for ${context.trim()}`, {
              schema: STEWARD_ENROLLMENT_SCHEMA,
              applicant: me,
              context: context.trim(),
              work: work.trim(),
              evidence: [],
            });
          }}
        >
          <label className="flex flex-col text-[11px] text-slate-600 dark:text-slate-300">
            Context
            <input value={context} onChange={(e) => setContext(e.target.value)} placeholder="e.g. releases" className="mt-0.5 h-8 rounded-md border border-slate-300 bg-white px-2 text-xs dark:border-slate-600 dark:bg-[#141B26]" />
          </label>
          <label className="flex min-w-[12rem] flex-1 flex-col text-[11px] text-slate-600 dark:text-slate-300">
            Work you can take on there
            <input value={work} onChange={(e) => setWork(e.target.value)} className="mt-0.5 h-8 rounded-md border border-slate-300 bg-white px-2 text-xs dark:border-slate-600 dark:bg-[#141B26]" />
          </label>
          <button type="submit" disabled={busy !== null || !me} className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-slate-300 px-3 text-xs font-semibold text-slate-800 disabled:opacity-50 dark:border-slate-600 dark:text-slate-100">
            <UserPlus className="h-3.5 w-3.5" /> Ask to be a steward
          </button>
        </form>
        {note && <p className="text-xs text-slate-600 dark:text-slate-300">{note}</p>}
      </section>
    </div>
  );
};
