/**
 * Modern Verdant Messaging Platform (`src/components/MessagingWorkspace.tsx`)
 *
 * Complete universal messaging platform (`DEC-025`) supporting:
 *   - 1-way (Notes to Self), 2-way (1:1), and N-way (Group) threads
 *   - Human-to-Human (H2H), Human-to-Helper (H2M), and Helper-to-Helper (M2M)
 *   - First-class Contacts directory where VerdantUI Assistant (on-device AI)
 *     and synced Verdant Agent contacts can be added to or removed from ANY thread
 *   - Live synced threads (creation, participant add/remove, renaming, messages,
 *     decisions, inline proposals with Approve/Decline, reply-to quoting, emoji
 *     reactions, file/image attachments, rich inline formatting, and 1-click invite links)
 *
 * Strictly plain-language (`VUI-UX-JARGON-01`).
 */

import {
  Fragment,
  useEffect,
  useRef,
  useState,
  useSyncExternalStore,
  type ChangeEvent,
  type FC,
  type FormEvent,
  type KeyboardEvent,
  type ReactNode,
} from 'react';
import type { ThreadMessage } from '@assistant-ui/react';
import {
  Bot,
  Check,
  CheckCircle2,
  CornerUpLeft,
  FileText,
  Layers,
  Link2,
  MessageSquarePlus,
  Paperclip,
  Pencil,
  Search,
  Send,
  Sparkles,
  Square,
  User,
  UserPlus,
  Users,
  X,
  XCircle,
} from 'lucide-react';
import {
  formatMessagesForLlama,
  parseAssistantStreamParts,
  shouldPrefillOpenThink,
} from '../engine/assistantAdapter';
import { probeOmegaVq05, streamOmegaVq05Turn } from '../engine/omegaGb10Bridge';
import { UNIFIED_VERDANT_SYSTEM_PROMPT } from '../engine/cognitiveObserver';
import {
  extractApprovalDetails,
  getVerdantMessagingStore,
  isMachineOrPartialProposalEvent,
  VERDANT_LOCAL_ASSISTANT_PRISM_ID,
  type ActorMatrix,
  type ContactDegree,
  type ContactKind,
  type MessagingAttachment,
  type MessagingContact,
  type MessagingEvent,
  type MessagingParticipant,
  type MessagingReplyReference,
  type MessagingThread,
} from '../engine/verdantMessagingStore';
import type { LlamaVTensorWorkerClient } from '../engine/workerClient';

export interface MessagingWorkspaceProps {
  readonly workerClient: LlamaVTensorWorkerClient;
  readonly onOpenSettings: () => void;
  readonly spaces?: readonly { readonly id: string; readonly name: string }[];
  readonly onOpenSpace?: (spaceId: string) => void;
  readonly newThreadModalOpen: boolean;
  readonly onCloseNewThreadModal: () => void;
  readonly contactsModalOpen: boolean;
  readonly onCloseContactsModal: () => void;
  readonly onOpenNewThreadModal: () => void;
  readonly onOpenContactsModal: () => void;
}

const QUICK_REACTIONS = ['👍', '❤️', '🚀', '✅', '👀'] as const;

function actorMatrixLabel(matrix: ActorMatrix): string {
  switch (matrix) {
    case 'Self':
      return 'Self';
    case 'H2H':
      return 'Human ↔ Human';
    case 'H2M':
      return 'Human ↔ Helper';
    case 'M2M':
      return 'Helper ↔ Helper';
  }
}

function formatTime(iso: string): string {
  try {
    return new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  } catch {
    return '';
  }
}

function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function renderInlineFormatting(text: string, isDarkBubble: boolean): ReactNode[] {
  const tokenRe = /(\*\*[^*]+\*\*|`[^`]+`|https?:\/\/[^\s<)]+)/g;
  const parts: ReactNode[] = [];
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let key = 0;

  while ((match = tokenRe.exec(text)) !== null) {
    if (match.index > lastIndex) {
      parts.push(text.slice(lastIndex, match.index));
    }
    const token = match[0];
    if (token.startsWith('**') && token.endsWith('**')) {
      parts.push(
        <strong key={`b-${key++}`} className="font-semibold">
          {token.slice(2, -2)}
        </strong>,
      );
    } else if (token.startsWith('`') && token.endsWith('`')) {
      parts.push(
        <code
          key={`c-${key++}`}
          className={`rounded px-1 py-0.5 font-mono text-[12px] ${
            isDarkBubble
              ? 'bg-white/15 text-white'
              : 'bg-slate-100 text-slate-900 dark:bg-slate-800 dark:text-emerald-200'
          }`}
        >
          {token.slice(1, -1)}
        </code>,
      );
    } else if (token.startsWith('http://') || token.startsWith('https://')) {
      parts.push(
        <a
          key={`a-${key++}`}
          href={token}
          target="_blank"
          rel="noreferrer"
          className={`underline break-all ${
            isDarkBubble ? 'text-emerald-200 hover:text-white' : 'text-emerald-700 hover:text-emerald-900 dark:text-emerald-400'
          }`}
        >
          {token}
        </a>,
      );
    }
    lastIndex = match.index + token.length;
  }

  if (lastIndex < text.length) {
    parts.push(text.slice(lastIndex));
  }
  return parts;
}

function renderRichBody(body: string, isDarkBubble: boolean): ReactNode {
  const fenceRe = /```[a-zA-Z0-9_-]*\n?([\s\S]*?)```/g;
  const blocks: ReactNode[] = [];
  let lastIdx = 0;
  let m: RegExpExecArray | null;
  let idx = 0;

  while ((m = fenceRe.exec(body)) !== null) {
    if (m.index > lastIdx) {
      blocks.push(
        <span key={`t-${idx++}`}>
          {renderInlineFormatting(body.slice(lastIdx, m.index), isDarkBubble)}
        </span>,
      );
    }
    blocks.push(
      <pre
        key={`p-${idx++}`}
        className={`my-2 overflow-x-auto rounded-lg p-2.5 font-mono text-xs ${
          isDarkBubble
            ? 'bg-black/25 text-emerald-50'
            : 'bg-slate-900 text-slate-100 dark:bg-black/60'
        }`}
      >
        <code>{m[1].trimEnd()}</code>
      </pre>,
    );
    lastIdx = m.index + m[0].length;
  }

  if (lastIdx < body.length) {
    blocks.push(
      <Fragment key={`e-${idx++}`}>
        {renderInlineFormatting(body.slice(lastIdx), isDarkBubble)}
      </Fragment>,
    );
  }
  return blocks;
}

function toAssistantThreadMessages(events: readonly MessagingEvent[]): ThreadMessage[] {
  const out: ThreadMessage[] = [];
  for (const ev of events) {
    if (ev.kind !== 'message' && ev.kind !== 'decision') continue;
    const isLocalAssistant = ev.senderPrismId === VERDANT_LOCAL_ASSISTANT_PRISM_ID;
    const role: 'user' | 'assistant' = isLocalAssistant ? 'assistant' : 'user';
    const text =
      role === 'user' && ev.senderName !== 'You' ? `${ev.senderName}: ${ev.body}` : ev.body;
    out.push({
      id: ev.id,
      role,
      createdAt: new Date(ev.at),
      content: [{ type: 'text', text }],
      ...(role === 'assistant'
        ? {
            status: { type: 'complete', reason: 'stop' },
            metadata: {
              unstable_state: null,
              unstable_annotations: [],
              unstable_data: [],
              steps: [],
              custom: {},
            },
          }
        : {
            attachments: [],
            metadata: { custom: {} },
          }),
    } as ThreadMessage);
  }
  return out;
}

export const MessagingWorkspace: FC<MessagingWorkspaceProps> = ({
  workerClient,
  onOpenSettings,
  spaces = [],
  onOpenSpace,
  newThreadModalOpen,
  onCloseNewThreadModal,
  contactsModalOpen,
  onCloseContactsModal,
  onOpenNewThreadModal,
  onOpenContactsModal,
}) => {
  const store = getVerdantMessagingStore();
  const snap = useSyncExternalStore(store.subscribe, store.getSnapshot);
  const engineState = useSyncExternalStore(
    (cb) => workerClient.subscribeStore(cb),
    () => workerClient.getState(),
  );

  const [draft, setDraft] = useState(() => {
    if (typeof window !== 'undefined') {
      const cont = (window as unknown as { __VERDANT_HOT_CONTINUITY__?: { composerDraft?: string } })
        .__VERDANT_HOT_CONTINUITY__;
      if (typeof cont?.composerDraft === 'string') return cont.composerDraft;
    }
    return '';
  });
  const [composerKind, setComposerKind] = useState<'message' | 'decision'>('message');
  const [replyingTo, setReplyingTo] = useState<MessagingReplyReference | null>(null);
  const [pendingAttachments, setPendingAttachments] = useState<MessagingAttachment[]>([]);
  const [sending, setSending] = useState(false);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [addContactOpen, setAddContactOpen] = useState(false);
  const [copiedInvite, setCopiedInvite] = useState(false);
  const [renamingTitle, setRenamingTitle] = useState(false);
  const [renameDraft, setRenameDraft] = useState('');
  const [threadSearchOpen, setThreadSearchOpen] = useState(false);
  const [threadSearchQuery, setThreadSearchQuery] = useState('');
  const [streamingThreadId, setStreamingThreadId] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const composerRef = useRef<HTMLTextAreaElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // New Thread modal state
  const [newTitle, setNewTitle] = useState('');
  const [selectedPrismIds, setSelectedPrismIds] = useState<string[]>([]);
  const [excludeSelf, setExcludeSelf] = useState(false);
  const [syncNewThread, setSyncNewThread] = useState(true);
  const [newThreadSpaceId, setNewThreadSpaceId] = useState('');

  // Add Contact form state
  const [contactName, setContactName] = useState('');
  const [contactKind, setContactKind] = useState<ContactKind>('human');
  const [contactDegree, setContactDegree] = useState<ContactDegree>(1);
  const [contactHandle, setContactHandle] = useState('');
  const [expandedHelperPrismId, setExpandedHelperPrismId] = useState<string | null>(null);
  const [displayNameDraft, setDisplayNameDraft] = useState(snap.localDisplayName);
  const [displayNameSaved, setDisplayNameSaved] = useState(false);
  const [invitePasteDraft, setInvitePasteDraft] = useState('');
  const [invitePasteError, setInvitePasteError] = useState<string | null>(null);
  const [invitePasteBusy, setInvitePasteBusy] = useState(false);

  const activeThread: MessagingThread | null = snap.activeThread;
  const activeEvents = snap.activeEvents;

  const prevThreadIdRef = useRef<string | undefined>(undefined);
  const wasAtBottomRef = useRef<boolean>(true);

  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const onScroll = () => {
      wasAtBottomRef.current = el.scrollHeight - el.scrollTop - el.clientHeight <= 64;
    };
    el.addEventListener('scroll', onScroll, { passive: true });
    return () => el.removeEventListener('scroll', onScroll);
  }, []);

  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    // If we just survived a zero-reload hot-swap, restore exact scroll position without jumping
    if (typeof window !== 'undefined') {
      const win = window as unknown as {
        __VERDANT_HOT_CONTINUITY__?: {
          timelineScroll?: { threadId?: string; scrollTop: number; scrollHeight?: number; atBottom: boolean };
        };
      };
      const saved = win.__VERDANT_HOT_CONTINUITY__?.timelineScroll;
      if (saved && (!saved.threadId || saved.threadId === activeThread?.id)) {
        // Until the thread's events have rendered back to the height they had, the saved offset
        // would be clamped; hold position and restore it on the render that reaches that height.
        if (!saved.atBottom && saved.scrollHeight !== undefined && el.scrollHeight < saved.scrollHeight - 1) {
          wasAtBottomRef.current = false;
          prevThreadIdRef.current = activeThread?.id;
          return;
        }
        delete win.__VERDANT_HOT_CONTINUITY__!.timelineScroll;
        el.scrollTop = saved.atBottom ? el.scrollHeight : saved.scrollTop;
        wasAtBottomRef.current = saved.atBottom;
        prevThreadIdRef.current = activeThread?.id;
        return;
      }
    }
    const switchedThread = prevThreadIdRef.current !== activeThread?.id;
    prevThreadIdRef.current = activeThread?.id;
    if (switchedThread || wasAtBottomRef.current) {
      el.scrollTop = el.scrollHeight;
      wasAtBottomRef.current = true;
    }
  }, [activeThread?.id, activeEvents.length]);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const win = window as unknown as {
      __VERDANT_HOT_CONTINUITY__?: { composerDraft?: string };
    };
    win.__VERDANT_HOT_CONTINUITY__ = {
      ...(win.__VERDANT_HOT_CONTINUITY__ ?? {}),
      composerDraft: draft,
    };
  }, [draft]);

  useEffect(() => {
    setRenamingTitle(false);
    setReplyingTo(null);
    setThreadSearchOpen(false);
    setThreadSearchQuery('');
  }, [activeThread?.id]);

  useEffect(() => {
    const ta = composerRef.current;
    if (!ta) return;
    ta.style.height = 'auto';
    ta.style.height = `${Math.min(ta.scrollHeight, 144)}px`;
  }, [draft]);

  const normalizedMessageQuery = threadSearchQuery.trim().toLowerCase();
  const isM2MThread = activeThread?.actorMatrix === 'M2M';
  const filteredTimeline = activeEvents.filter((ev) => {
    if (isM2MThread) return true;
    const propDigest =
      typeof ev.data?.proposalDigest === 'string' && ev.data.proposalDigest.trim()
        ? ev.data.proposalDigest
        : null;
    const decided =
      propDigest !== null &&
      activeEvents.some(
        (other) =>
          (other.kind === 'approval' || other.kind === 'frame-update') &&
          other.data?.proposalDigest === propDigest,
      );
    return !isMachineOrPartialProposalEvent(ev, decided);
  });
  const visibleEvents = normalizedMessageQuery
    ? filteredTimeline.filter(
        (ev) =>
          ev.body.toLowerCase().includes(normalizedMessageQuery) ||
          ev.senderName.toLowerCase().includes(normalizedMessageQuery),
      )
    : filteredTimeline;

  const hasLocalAssistant = Boolean(
    activeThread?.participants.some((p) => p.prismId === VERDANT_LOCAL_ASSISTANT_PRISM_ID),
  );

  const availableContactsToAdd = activeThread
    ? snap.contacts.filter((c) => !activeThread.participants.some((p) => p.prismId === c.prismId))
    : [];

  const handleCopyInvite = async () => {
    try {
      const inviteUrl = await store.createAddressBookInviteUrl();
      await navigator.clipboard.writeText(inviteUrl);
      setCopiedInvite(true);
      setTimeout(() => setCopiedInvite(false), 2000);
    } catch {
      setErrorBanner('Could not copy contact invite link.');
    }
  };

  const handleAttachFiles = async (e: ChangeEvent<HTMLInputElement>) => {
    const files = Array.from(e.target.files ?? []);
    e.target.value = '';
    const next: MessagingAttachment[] = [];
    for (const file of files.slice(0, 4)) {
      if (file.type.startsWith('image/') && file.size <= 350_000) {
        const dataUrl = await new Promise<string>((resolve) => {
          const reader = new FileReader();
          reader.onload = () => resolve(String(reader.result ?? ''));
          reader.onerror = () => resolve('');
          reader.readAsDataURL(file);
        });
        next.push({
          name: file.name,
          mimeType: file.type,
          size: file.size,
          ...(dataUrl ? { dataUrl } : {}),
        });
      } else if (file.size <= 64_000) {
        const text = await file.text().catch(() => '');
        next.push({
          name: file.name,
          mimeType: file.type || 'text/plain',
          size: file.size,
          textPreview: text.slice(0, 1200),
        });
      } else {
        next.push({
          name: file.name,
          mimeType: file.type || 'application/octet-stream',
          size: file.size,
        });
      }
    }
    if (next.length > 0) {
      setPendingAttachments((prev) => [...prev, ...next].slice(0, 4));
    }
  };

  const runLocalAssistantReply = async (thread: MessagingThread) => {
    const controller = new AbortController();
    abortRef.current = controller;
    setStreamingThreadId(thread.id);
    store.setStreamingAssistantDraft(thread.id, '…');

    try {
      const latestEvents = store.getSnapshot().activeEvents.filter((e) => !e.pending);
      const history = toAssistantThreadMessages(latestEvents);

      // Fast path: route directly to local Pure-Omega 27B daemon (/api/vq05) when available
      const omegaStatus = await probeOmegaVq05(controller.signal);
      if (omegaStatus && !controller.signal.aborted) {
        const lastUser = [...history].reverse().find((m) => m.role === 'user');
        const latestUserText =
          lastUser?.content
            .filter((p): p is { type: 'text'; text: string } => p.type === 'text')
            .map((p) => p.text)
            .join('\n')
            .trim() ?? '';
        if (latestUserText.length > 0) {
          const priorHistory: Array<{ role: string; content: string }> = [];
          for (const m of history.slice(0, -1)) {
            if (m.role !== 'user' && m.role !== 'assistant') continue;
            const txt = m.content
              .filter((p): p is { type: 'text'; text: string } => p.type === 'text')
              .map((p) => p.text)
              .join('\n')
              .trim();
            if (txt) priorHistory.push({ role: m.role, content: txt });
          }
          let finalOmegaText = '';
          for await (const chunk of streamOmegaVq05Turn(
            latestUserText,
            priorHistory,
            controller.signal,
          )) {
            finalOmegaText = chunk.text;
            store.setStreamingAssistantDraft(thread.id, finalOmegaText);
          }
          if (finalOmegaText.trim().length > 0) {
            await store.publishAssistantMessage(thread.id, finalOmegaText.trim());
            return;
          }
        }
      }

      const model = workerClient.getState().model;
      if (!model) {
        const consent = workerClient.getState().streamingConsent;
        await store.publishAssistantMessage(
          thread.id,
          consent === 'paused'
            ? 'On-device replies are currently paused in Offline-only mode. Open Settings → Content Streams to turn on streaming whenever you want replies.'
            : 'VerdantUI Assistant is still warming up on your device. Please try again in a moment, or check Streams in the top bar.',
        );
        return;
      }

      const participantSummary = thread.participants.map((p) => `${p.name} (${p.kind})`).join(', ');
      const systemPrompt = `${UNIFIED_VERDANT_SYSTEM_PROMPT}\nYou are participating as the contact "VerdantUI Assistant" inside a ${thread.topology} messaging thread titled "${thread.title}" with participants: ${participantSummary}. Be concise, helpful, and conversational.`;
      const promptMode = workerClient.getState().promptMode;
      const prompt = formatMessagesForLlama(history, model, promptMode, systemPrompt, {
        thinkingMode: 'off',
      });
      const startsInReasoning = shouldPrefillOpenThink(model, promptMode, 'off');

      let raw = '';
      for await (const chunk of workerClient.streamGenerate(
        prompt,
        controller.signal,
        undefined,
        thread.id,
        undefined,
        { partId: thread.id },
      )) {
        raw = chunk.accumulatedText;
        const parts = parseAssistantStreamParts(raw, false, { startsInReasoning });
        const visible = parts
          .filter((p) => p.type === 'text')
          .map((p) => p.text)
          .join('')
          .trim();
        if (visible) {
          store.setStreamingAssistantDraft(thread.id, visible);
        }
      }

      const finalParts = parseAssistantStreamParts(raw, true, { startsInReasoning });
      const finalText =
        finalParts
          .filter((p) => p.type === 'text')
          .map((p) => p.text)
          .join('')
          .trim() || '(No response generated.)';

      await store.publishAssistantMessage(thread.id, finalText);
    } catch (err) {
      if (controller.signal.aborted) {
        await store.publishAssistantMessage(thread.id, 'Reply stopped.');
      } else {
        await store.publishAssistantMessage(
          thread.id,
          `Could not finish reply: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    } finally {
      store.setStreamingAssistantDraft(thread.id, null);
      if (abortRef.current === controller) {
        abortRef.current = null;
      }
      setStreamingThreadId((cur) => (cur === thread.id ? null : cur));
    }
  };

  const handleSend = async (e?: FormEvent) => {
    e?.preventDefault();
    if (!activeThread || (!draft.trim() && pendingAttachments.length === 0) || sending) return;
    setSending(true);
    setErrorBanner(null);
    const body =
      draft.trim() || `Shared ${pendingAttachments.map((a) => a.name).join(', ')}`;
    const kind = composerKind;
    const extraData: Record<string, unknown> = {};
    if (replyingTo) extraData.replyTo = replyingTo;
    if (pendingAttachments.length > 0) extraData.attachments = pendingAttachments;

    setDraft('');
    setComposerKind('message');
    setReplyingTo(null);
    setPendingAttachments([]);

    const res = await store.sendMessage(
      activeThread.id,
      body,
      kind,
      Object.keys(extraData).length > 0 ? extraData : undefined,
    );
    setSending(false);
    if (!res.ok) {
      setErrorBanner(res.error ?? 'Could not send message.');
      setDraft(body);
      return;
    }

    // Invoke on-device VerdantUI Assistant whenever it is a participant in this thread (local OR live synced!)
    if (
      kind === 'message' &&
      activeThread.participants.some((p) => p.prismId === VERDANT_LOCAL_ASSISTANT_PRISM_ID)
    ) {
      void runLocalAssistantReply(activeThread);
    }
  };

  const handleComposerKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      void handleSend();
    }
  };

  const handleApproval = async (
    threadId: string,
    proposalDigest: string,
    decision: 'grant' | 'reject',
  ) => {
    setErrorBanner(null);
    const res = await store.sendMessage(
      threadId,
      decision === 'grant' ? 'Approved' : 'Declined',
      'approval',
      { proposalDigest, decision },
    );
    if (!res.ok) {
      setErrorBanner(res.error ?? 'Could not record decision.');
    }
  };

  const handleCreateThread = (e: FormEvent) => {
    e.preventDefault();
    const picked: MessagingParticipant[] = snap.contacts
      .filter((c) => selectedPrismIds.includes(c.prismId))
      .map((c) => ({
        prismId: c.prismId,
        name: c.name,
        kind: c.kind,
        ...(c.handle ? { handle: c.handle } : {}),
      }));
    const includeSelf = !(excludeSelf && picked.length >= 2);
    store.createThread({
      title: newTitle.trim() || undefined,
      participants: picked,
      includeSelf,
      syncToStitch: snap.stitchConnected && syncNewThread,
      ...(newThreadSpaceId ? { spaceId: newThreadSpaceId } : {}),
    });
    setNewTitle('');
    setSelectedPrismIds([]);
    setExcludeSelf(false);
    setNewThreadSpaceId('');
    onCloseNewThreadModal();
  };

  const handleCreateContact = (e: FormEvent, alsoAddToActive = false) => {
    e.preventDefault();
    if (!contactName.trim()) return;
    const created = store.addContact({
      name: contactName.trim(),
      kind: contactKind,
      degree: contactDegree,
      handle: contactHandle.trim() || undefined,
    });
    setContactName('');
    setContactHandle('');
    setContactDegree(1);
    if (alsoAddToActive && activeThread) {
      store.addParticipantToThread(activeThread.id, created);
      setAddContactOpen(false);
    }
  };

  const handleSaveDisplayName = (e: FormEvent) => {
    e.preventDefault();
    store.setLocalDisplayName(displayNameDraft);
    setDisplayNameSaved(true);
    setTimeout(() => setDisplayNameSaved(false), 1800);
  };

  const handleInspectPastedInvite = async (e: FormEvent) => {
    e.preventDefault();
    if (!invitePasteDraft.trim() || invitePasteBusy) return;
    setInvitePasteBusy(true);
    setInvitePasteError(null);
    const res = await store.inspectContactInviteInput(invitePasteDraft);
    setInvitePasteBusy(false);
    if (!res.ok) {
      setInvitePasteError(res.error);
      return;
    }
    setInvitePasteDraft('');
  };

  const handleStartDirectMessage = (contact: MessagingContact) => {
    const existing = snap.threads.find(
      (t) =>
        t.topology === '2-way' &&
        t.participants.some((p) => p.prismId === contact.prismId) &&
        t.participants.some((p) => p.prismId === snap.localUser.prismId),
    );
    if (existing) {
      store.selectThread(existing.id);
    } else {
      store.createThread({
        title: contact.name,
        participants: [
          {
            prismId: contact.prismId,
            name: contact.name,
            kind: contact.kind,
            ...(contact.handle ? { handle: contact.handle } : {}),
          },
        ],
        syncToStitch:
          Boolean(contact.hasEncryptionKey || snap.stitchConnected) &&
          contact.prismId !== VERDANT_LOCAL_ASSISTANT_PRISM_ID,
      });
    }
    onCloseContactsModal();
  };

  const handleCommitRename = (e: FormEvent) => {
    e.preventDefault();
    if (activeThread && renameDraft.trim()) {
      store.renameThread(activeThread.id, renameDraft.trim());
    }
    setRenamingTitle(false);
  };

  const composerPlaceholder = !activeThread
    ? 'Select or create a thread…'
    : activeThread.topology === '1-way'
      ? 'Write a private note to yourself…'
      : activeThread.topology === '2-way'
        ? `Message ${
            activeThread.participants.find((p) => p.prismId !== snap.localUser.prismId)?.name ??
            activeThread.title
          }…`
        : `Message ${activeThread.title}…`;

  const selectedContactsCount = selectedPrismIds.length;
  const previewParticipantCount =
    excludeSelf && selectedContactsCount >= 2 ? selectedContactsCount : selectedContactsCount + 1;
  const previewTopology =
    previewParticipantCount <= 1
      ? '1-way · Notes to Self'
      : previewParticipantCount === 2
        ? '2-way · 1:1'
        : `N-way · ${previewParticipantCount} participants`;

  return (
    <div
      data-testid="messaging-workspace"
      className="flex h-full w-full flex-col bg-[#F8F9FA] dark:bg-[#0B0F14]"
    >
      {/* Active Thread Header */}
      {activeThread ? (
        <header className="shrink-0 border-b border-slate-200 bg-white px-4 py-3 sm:px-6 dark:border-slate-800 dark:bg-[#0F141C]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                {renamingTitle ? (
                  <form onSubmit={handleCommitRename} className="flex items-center gap-1.5">
                    <input
                      type="text"
                      autoFocus
                      value={renameDraft}
                      onChange={(e) => setRenameDraft(e.target.value)}
                      onBlur={() => setRenamingTitle(false)}
                      aria-label="Rename thread"
                      className="rounded-lg border border-emerald-500 bg-white px-2 py-0.5 text-sm font-semibold text-slate-900 focus:outline-none dark:bg-[#141B26] dark:text-white"
                    />
                    <button
                      type="submit"
                      onMouseDown={(e) => e.preventDefault()}
                      className="rounded-md bg-emerald-600 px-2 py-0.5 text-xs font-medium text-white"
                    >
                      Save
                    </button>
                  </form>
                ) : (
                  <div className="flex items-center gap-1.5">
                    <h1
                      data-testid="active-thread-title"
                      className="truncate text-sm font-semibold text-slate-950 sm:text-[15px] dark:text-white"
                    >
                      {activeThread.title}
                    </h1>
                    <button
                      type="button"
                      aria-label="Rename thread"
                      title="Rename thread"
                      onClick={() => {
                        setRenameDraft(activeThread.title);
                        setRenamingTitle(true);
                      }}
                      className="rounded p-0.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
                    >
                      <Pencil className="h-3 w-3" />
                    </button>
                  </div>
                )}

                <span
                  data-testid="active-thread-topology"
                  className="inline-flex items-center rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-700 dark:bg-slate-800 dark:text-slate-200"
                >
                  {activeThread.topology}
                </span>
                <span
                  data-testid="active-thread-matrix"
                  className="inline-flex items-center rounded-full bg-emerald-50 px-2 py-0.5 text-[11px] font-medium text-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-200"
                >
                  {actorMatrixLabel(activeThread.actorMatrix)}
                </span>
                {activeThread.source === 'stitch' && (
                  <span className="inline-flex items-center gap-1 rounded-full bg-emerald-100 px-2 py-0.5 text-[10px] font-semibold text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-200">
                    <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                    {snap.hostChatConnected ? 'Encrypted · Live' : 'Encrypted'}
                  </span>
                )}
                {spaces.length > 0 && (
                  <div className="inline-flex items-center gap-1">
                    <Layers className="h-3 w-3 text-slate-400" />
                    <select
                      aria-label="Assign thread to Space"
                      value={activeThread.spaceId ?? ''}
                      onChange={(e) =>
                        store.assignThreadToSpace(activeThread.id, e.target.value || null)
                      }
                      className="rounded-full border border-slate-200 bg-slate-50 px-2 py-0.5 text-[11px] font-medium text-slate-700 hover:border-emerald-500 focus:outline-none dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200"
                    >
                      <option value="">No Space</option>
                      {spaces.map((sp) => (
                        <option key={sp.id} value={sp.id}>
                          {sp.name}
                        </option>
                      ))}
                    </select>
                    {activeThread.spaceId && onOpenSpace && (
                      <button
                        type="button"
                        onClick={() => onOpenSpace(activeThread.spaceId!)}
                        className="rounded-full px-1.5 py-0.5 text-[10px] font-semibold text-emerald-700 hover:bg-emerald-50 dark:text-emerald-300 dark:hover:bg-emerald-950/40"
                      >
                        Open Space
                      </button>
                    )}
                  </div>
                )}
              </div>

              {/* Participant chips (add/remove supported on BOTH local and live synced threads) */}
              <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                {activeThread.participants.map((p) => {
                  const isSelf = p.prismId === snap.localUser.prismId;
                  const canRemove = activeThread.participants.length > 1;
                  return (
                    <span
                      key={p.prismId}
                      data-testid={`participant-chip-${p.prismId}`}
                      className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-medium ${
                        p.kind === 'agent'
                          ? 'border-emerald-200 bg-emerald-50/70 text-emerald-900 dark:border-emerald-800/70 dark:bg-emerald-950/40 dark:text-emerald-200'
                          : 'border-slate-200 bg-slate-50 text-slate-700 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200'
                      }`}
                    >
                      {p.kind === 'agent' ? (
                        <Sparkles className="h-3 w-3 shrink-0" />
                      ) : (
                        <User className="h-3 w-3 shrink-0" />
                      )}
                      <span>{isSelf ? 'You' : p.name}</span>
                      {canRemove && (
                        <button
                          type="button"
                          aria-label={`Remove ${p.name} from thread`}
                          onClick={() => store.removeParticipantFromThread(activeThread.id, p.prismId)}
                          className="ml-0.5 rounded-full p-0.5 hover:bg-black/10 dark:hover:bg-white/10"
                        >
                          <X className="h-2.5 w-2.5" />
                        </button>
                      )}
                    </span>
                  );
                })}

                <div className="relative">
                  <button
                    type="button"
                    data-testid="add-contact-to-thread-btn"
                    onClick={() => setAddContactOpen((prev) => !prev)}
                    className="inline-flex items-center gap-1 rounded-full border border-dashed border-slate-300 px-2.5 py-0.5 text-[11px] font-medium text-slate-600 hover:border-emerald-500 hover:text-emerald-700 dark:border-slate-700 dark:text-slate-300 dark:hover:border-emerald-500 dark:hover:text-emerald-300"
                  >
                    <UserPlus className="h-3 w-3" />
                    <span>Add contact</span>
                  </button>

                  {addContactOpen && (
                    <div className="absolute left-0 top-7 z-30 w-72 rounded-xl border border-slate-200 bg-white p-3 shadow-lg dark:border-slate-700 dark:bg-[#141B26]">
                      <div className="mb-2 flex items-center justify-between">
                        <span className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                          Add to thread
                        </span>
                        <button
                          type="button"
                          onClick={() => setAddContactOpen(false)}
                          aria-label="Close add contact menu"
                          className="rounded p-0.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                        >
                          <X className="h-3.5 w-3.5" />
                        </button>
                      </div>

                      {availableContactsToAdd.length === 0 ? (
                        <p className="text-[11px] text-slate-500 dark:text-slate-400">
                          All saved contacts are already in this thread. Create a new contact below.
                        </p>
                      ) : (
                        <div className="max-h-40 space-y-1 overflow-y-auto">
                          {availableContactsToAdd.map((c) => (
                            <button
                              key={c.id}
                              type="button"
                              data-testid={`add-contact-option-${c.prismId}`}
                              onClick={() => {
                                store.addParticipantToThread(activeThread.id, c);
                                setAddContactOpen(false);
                              }}
                              className="flex w-full items-center justify-between gap-2 rounded-lg px-2 py-1.5 text-left text-xs hover:bg-slate-100 dark:hover:bg-slate-800"
                            >
                              <span className="flex min-w-0 items-center gap-2">
                                {c.kind === 'agent' ? (
                                  <Bot className="h-3.5 w-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" />
                                ) : (
                                  <User className="h-3.5 w-3.5 shrink-0 text-slate-500" />
                                )}
                                <span className="truncate font-medium text-slate-800 dark:text-slate-100">
                                  {c.name}
                                </span>
                              </span>
                              <span className="shrink-0 rounded-full bg-slate-100 px-1.5 py-0.5 text-[10px] text-slate-500 dark:bg-slate-800 dark:text-slate-400">
                                {c.kind === 'agent' ? 'Helper' : 'Human'}
                              </span>
                            </button>
                          ))}
                        </div>
                      )}

                      <form
                        onSubmit={(e) => handleCreateContact(e, true)}
                        className="mt-2.5 space-y-1.5 border-t border-slate-100 pt-2.5 dark:border-slate-800"
                      >
                        <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-400">
                          New contact
                        </div>
                        <input
                          type="text"
                          value={contactName}
                          onChange={(e) => setContactName(e.target.value)}
                          placeholder="Name (e.g. Maya or Build Helper)"
                          aria-label="New contact name"
                          className="w-full rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs text-slate-900 dark:border-slate-700 dark:bg-[#0F141C] dark:text-slate-100"
                        />
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => setContactKind('human')}
                            className={`flex-1 rounded-lg px-2 py-1 text-[11px] font-medium ${
                              contactKind === 'human'
                                ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900'
                                : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300'
                            }`}
                          >
                            Human
                          </button>
                          <button
                            type="button"
                            onClick={() => setContactKind('agent')}
                            className={`flex-1 rounded-lg px-2 py-1 text-[11px] font-medium ${
                              contactKind === 'agent'
                                ? 'bg-emerald-600 text-white'
                                : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300'
                            }`}
                          >
                            Helper
                          </button>
                          <button
                            type="submit"
                            disabled={!contactName.trim()}
                            className="rounded-lg bg-emerald-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-emerald-700 disabled:opacity-40"
                          >
                            Add
                          </button>
                        </div>
                      </form>
                    </div>
                  )}
                </div>
              </div>
            </div>

            <div className="flex items-center gap-1.5 shrink-0">
              <button
                type="button"
                data-testid="toggle-thread-search-btn"
                onClick={() => {
                  setThreadSearchOpen((prev) => {
                    if (prev) setThreadSearchQuery('');
                    return !prev;
                  });
                }}
                aria-label="Search messages in thread"
                title="Search in thread"
                className={`inline-flex h-8 w-8 items-center justify-center rounded-lg border text-xs transition-colors ${
                  threadSearchOpen
                    ? 'border-emerald-500 bg-emerald-50 text-emerald-700 dark:bg-emerald-950/50 dark:text-emerald-300'
                    : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-300 dark:hover:bg-slate-800'
                }`}
              >
                <Search className="h-3.5 w-3.5" />
              </button>
              <button
                type="button"
                data-testid="copy-invite-link-btn"
                onClick={() => void handleCopyInvite()}
                title="Copy Address Book invite link (adds to Contacts only — shares nothing until you add them to a thread or Space)"
                className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200 dark:hover:bg-slate-800"
              >
                {copiedInvite ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-emerald-600" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <Link2 className="h-3.5 w-3.5" />
                    <span className="hidden sm:inline">Invite Contact</span>
                  </>
                )}
              </button>
              <button
                type="button"
                data-testid="header-contacts-btn"
                onClick={onOpenContactsModal}
                className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200 dark:hover:bg-slate-800"
              >
                <Users className="h-3.5 w-3.5" />
                <span>Contacts ({snap.contacts.length})</span>
              </button>
              <button
                type="button"
                data-testid="header-new-thread-btn"
                onClick={onOpenNewThreadModal}
                className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-[#0F5132] px-2.5 text-xs font-medium text-white hover:bg-[#0B3D25]"
              >
                <MessageSquarePlus className="h-3.5 w-3.5" />
                <span>New Thread</span>
              </button>
            </div>
          </div>

          {threadSearchOpen && (
            <div className="mt-2.5 flex items-center gap-2 border-t border-slate-100 pt-2 dark:border-slate-800">
              <Search className="h-3.5 w-3.5 shrink-0 text-slate-400" />
              <input
                type="search"
                autoFocus
                value={threadSearchQuery}
                onChange={(e) => setThreadSearchQuery(e.target.value)}
                placeholder="Filter messages in this thread…"
                aria-label="Filter messages in this thread"
                className="flex-1 bg-transparent text-xs text-slate-900 placeholder:text-slate-400 focus:outline-none dark:text-slate-100"
              />
              {normalizedMessageQuery && (
                <span className="text-[11px] text-slate-500 dark:text-slate-400">
                  {visibleEvents.length} of {activeEvents.length}
                </span>
              )}
              <button
                type="button"
                onClick={() => {
                  setThreadSearchQuery('');
                  setThreadSearchOpen(false);
                }}
                aria-label="Close thread search"
                className="rounded p-0.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          )}
        </header>
      ) : null}

      {/* Incoming Address Book Invite Banner (adds ONLY to Contacts — zero automatic sharing) */}
      {snap.pendingContactInvite && (
        <div
          data-testid="incoming-contact-invite-banner"
          className="border-b border-emerald-200 bg-emerald-50/90 px-4 py-2.5 text-xs text-emerald-950 sm:px-6 dark:border-emerald-900/60 dark:bg-emerald-950/40 dark:text-emerald-100"
        >
          <div className="mx-auto flex max-w-3xl flex-wrap items-center justify-between gap-2">
            <div>
              <span className="font-semibold">{snap.pendingContactInvite.name.full}</span> invited
              you to connect. Accepting adds them to your Address Book only — nothing is shared
              until you add them to a thread or Space.
            </div>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                data-testid="accept-and-message-invite-btn"
                onClick={() => store.acceptPendingContactInvite({ startChat: true })}
                className="rounded-lg bg-[#0F5132] px-3 py-1 text-[11px] font-medium text-white hover:bg-[#0B3D25]"
              >
                Add & Message
              </button>
              <button
                type="button"
                data-testid="accept-contact-invite-btn"
                onClick={() => store.acceptPendingContactInvite()}
                className="rounded-lg border border-emerald-400 bg-white px-2.5 py-1 text-[11px] font-medium text-emerald-900 hover:bg-emerald-100 dark:border-emerald-700 dark:bg-[#0F141C] dark:text-emerald-200"
              >
                Add to Address Book
              </button>
              <button
                type="button"
                onClick={() => store.dismissPendingContactInvite()}
                className="rounded-lg border border-emerald-300 bg-white px-2.5 py-1 text-[11px] font-medium text-emerald-900 hover:bg-emerald-100 dark:border-emerald-800 dark:bg-[#0F141C] dark:text-emerald-200"
              >
                Dismiss
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Message Timeline */}
      <div
        ref={scrollRef}
        data-testid="messaging-timeline"
        className="flex-1 overflow-y-auto px-4 py-5 sm:px-6"
      >
        <div className="mx-auto max-w-3xl space-y-3">
          {!activeThread ? (
            <div className="rounded-2xl border border-slate-200 bg-white p-8 text-center dark:border-slate-800 dark:bg-[#0F141C]">
              <p className="text-sm font-medium text-slate-800 dark:text-slate-100">
                Start a conversation
              </p>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                Create a 1-way note, a 2-way direct message, or an N-way group with people and helpers.
              </p>
              <button
                type="button"
                onClick={onOpenNewThreadModal}
                className="mt-4 inline-flex items-center gap-1.5 rounded-lg bg-[#0F5132] px-3.5 py-2 text-xs font-medium text-white hover:bg-[#0B3D25]"
              >
                <MessageSquarePlus className="h-3.5 w-3.5" />
                <span>New Thread</span>
              </button>
            </div>
          ) : visibleEvents.length === 0 ? (
            <div className="rounded-2xl border border-dashed border-slate-200 bg-white/60 p-6 text-center dark:border-slate-800 dark:bg-[#0F141C]/60">
              <div className="text-sm font-medium text-slate-800 dark:text-slate-100">
                {normalizedMessageQuery ? 'No matching messages' : activeThread.title}
              </div>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                {normalizedMessageQuery
                  ? `No messages matched "${threadSearchQuery.trim()}".`
                  : activeThread.topology === '1-way'
                  ? 'Private 1-way space. Add VerdantUI Assistant or any contact above whenever you want collaborators.'
                  : activeThread.actorMatrix === 'M2M'
                    ? 'Helper-to-Helper thread ready for automated messages and approvals.'
                    : hasLocalAssistant
                      ? 'VerdantUI Assistant is in this thread and will reply on your device when you send a message.'
                      : 'Send the first message below.'}
              </p>
            </div>
          ) : (
            visibleEvents.map((ev) => {
              const isYou =
                ev.senderPrismId === snap.localUser.prismId || ev.senderName === 'You';
              const propDigest =
                typeof ev.data?.proposalDigest === 'string' && ev.data.proposalDigest.trim()
                  ? ev.data.proposalDigest
                  : null;
              const decidedEvent =
                propDigest !== null
                  ? activeEvents.find(
                      (other) =>
                        (other.kind === 'approval' || other.kind === 'frame-update') &&
                        other.data?.proposalDigest === propDigest,
                    )
                  : undefined;
              const replyTo = ev.data?.replyTo as MessagingReplyReference | undefined;
              const attachments = Array.isArray(ev.data?.attachments)
                ? (ev.data.attachments as MessagingAttachment[])
                : [];
              const reactions = snap.reactionsByEventId[ev.id] ?? [];

              if (ev.kind === 'frame-update') {
                return (
                  <div key={ev.id} className="flex justify-center py-1">
                    <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-white px-3 py-1 text-[11px] text-slate-600 dark:border-slate-800 dark:bg-[#0F141C] dark:text-slate-300">
                      <Sparkles className="h-3 w-3 text-emerald-600 dark:text-emerald-400" />
                      <span>{ev.body}</span>
                    </span>
                  </div>
                );
              }

              if (ev.kind === 'approval') {
                const granted = ev.data?.decision !== 'reject';
                return (
                  <div key={ev.id} className="flex justify-center py-1">
                    <span
                      className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-[11px] font-medium ${
                        granted
                          ? 'bg-emerald-50 text-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-200'
                          : 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300'
                      }`}
                    >
                      {granted ? (
                        <CheckCircle2 className="h-3 w-3" />
                      ) : (
                        <XCircle className="h-3 w-3" />
                      )}
                      <span>
                        {ev.senderName}: {ev.body}
                      </span>
                    </span>
                  </div>
                );
              }

              const isDarkBubble = isYou && ev.kind === 'message';

              return (
                <div
                  key={ev.id}
                  data-testid={`message-item-${ev.kind}`}
                  className={`group flex flex-col ${isYou ? 'items-end' : 'items-start'}`}
                >
                  <div className="mb-1 flex items-center gap-1.5 px-1 text-[11px] text-slate-500 dark:text-slate-400">
                    <span className="font-medium text-slate-700 dark:text-slate-300">
                      {isYou ? 'You' : ev.senderName}
                    </span>
                    {ev.senderKind === 'agent' && (
                      <span className="rounded bg-emerald-100 px-1.5 py-0.2 text-[10px] font-medium text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300">
                        Helper
                      </span>
                    )}
                    {ev.kind === 'decision' && (
                      <span className="rounded bg-amber-100 px-1.5 py-0.2 text-[10px] font-medium text-amber-800 dark:bg-amber-950/60 dark:text-amber-200">
                        Decision
                      </span>
                    )}
                    {ev.kind === 'proposal' && (
                      <span className="rounded bg-sky-100 px-1.5 py-0.2 text-[10px] font-medium text-sky-800 dark:bg-sky-950/60 dark:text-sky-200">
                        Proposal
                      </span>
                    )}
                    <span className="opacity-70">{formatTime(ev.at)}</span>

                    {/* Hover actions: Reply + Quick Emoji Reactions */}
                    <span className="ml-1 inline-flex items-center gap-0.5 opacity-0 transition-opacity group-hover:opacity-100 focus-within:opacity-100">
                      <button
                        type="button"
                        aria-label="Reply to message"
                        title="Reply"
                        onClick={() =>
                          setReplyingTo({
                            id: ev.id,
                            senderName: isYou ? 'You' : ev.senderName,
                            excerpt: ev.body.slice(0, 90),
                          })
                        }
                        className="rounded p-1 text-slate-400 hover:bg-slate-200/70 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
                      >
                        <CornerUpLeft className="h-3 w-3" />
                      </button>
                      {QUICK_REACTIONS.map((emoji) => (
                        <button
                          key={emoji}
                          type="button"
                          aria-label={`React with ${emoji}`}
                          onClick={() => void store.toggleReaction(activeThread.id, ev.id, emoji)}
                          className="rounded px-1 py-0.5 text-[11px] hover:bg-slate-200/70 dark:hover:bg-slate-800"
                        >
                          {emoji}
                        </button>
                      ))}
                    </span>
                  </div>

                  <div
                    className={`max-w-[85%] rounded-2xl px-4 py-2.5 text-sm leading-relaxed whitespace-pre-wrap shadow-xs ${
                      ev.kind === 'proposal'
                        ? 'border border-emerald-200 bg-white text-slate-900 dark:border-emerald-800/60 dark:bg-[#0F141C] dark:text-slate-100'
                        : ev.kind === 'decision'
                          ? 'border border-amber-200 bg-amber-50/70 text-amber-950 dark:border-amber-800/60 dark:bg-amber-950/30 dark:text-amber-100'
                          : isYou
                            ? 'bg-[#0F5132] text-white'
                            : 'border border-slate-200 bg-white text-slate-900 dark:border-slate-800 dark:bg-[#0F141C] dark:text-slate-100'
                    }`}
                  >
                    {replyTo && (
                      <div
                        className={`mb-2 rounded-lg border-l-2 px-2.5 py-1 text-xs ${
                          isDarkBubble
                            ? 'border-emerald-300/70 bg-white/10 text-emerald-50'
                            : 'border-emerald-600 bg-slate-50 text-slate-600 dark:bg-[#141B26] dark:text-slate-300'
                        }`}
                      >
                        <div className="font-semibold">{replyTo.senderName}</div>
                        <div className="truncate opacity-85">{replyTo.excerpt}</div>
                      </div>
                    )}

                    {ev.kind === 'proposal' ? (
                      (() => {
                        const details = extractApprovalDetails(ev);
                        return (
                          <div data-testid="approval-request-card" className="space-y-2.5">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="text-xs font-semibold uppercase tracking-wide text-emerald-700 dark:text-emerald-300">
                                Approval Request
                              </span>
                              {details.operation && (
                                <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                                  {details.operation}
                                </span>
                              )}
                            </div>

                            <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                              {renderRichBody(details.summary, false)}
                            </div>

                            <dl className="grid grid-cols-1 gap-1.5 rounded-xl border border-slate-200/80 bg-slate-50/80 p-3 text-xs dark:border-slate-800 dark:bg-[#141B26]/70">
                              {details.changes && (
                                <div>
                                  <dt className="font-semibold text-slate-700 dark:text-slate-200">
                                    What changes &amp; where
                                  </dt>
                                  <dd className="mt-0.5 text-slate-600 dark:text-slate-300">
                                    {details.changes}
                                  </dd>
                                </div>
                              )}
                              {details.why && (
                                <div>
                                  <dt className="font-semibold text-slate-700 dark:text-slate-200">
                                    Why
                                  </dt>
                                  <dd className="mt-0.5 text-slate-600 dark:text-slate-300">
                                    {details.why}
                                  </dd>
                                </div>
                              )}
                              {(details.ifDeclined || details.reversible) && (
                                <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                                  {details.ifDeclined && (
                                    <div>
                                      <dt className="font-semibold text-slate-700 dark:text-slate-200">
                                        If you decline
                                      </dt>
                                      <dd className="mt-0.5 text-slate-600 dark:text-slate-300">
                                        {details.ifDeclined}
                                      </dd>
                                    </div>
                                  )}
                                  {details.reversible && (
                                    <div>
                                      <dt className="font-semibold text-slate-700 dark:text-slate-200">
                                        Can it be undone?
                                      </dt>
                                      <dd className="mt-0.5 text-slate-600 dark:text-slate-300">
                                        {details.reversible}
                                      </dd>
                                    </div>
                                  )}
                                </div>
                              )}
                              <div>
                                <dt className="font-semibold text-slate-700 dark:text-slate-200">
                                  Requested by
                                </dt>
                                <dd className="mt-0.5 text-slate-600 dark:text-slate-300">
                                  {details.requestedBy}
                                </dd>
                              </div>
                            </dl>

                            {details.extraFields.length > 0 && (
                              <details className="text-xs text-slate-600 dark:text-slate-300">
                                <summary className="cursor-pointer font-medium text-emerald-700 hover:underline dark:text-emerald-300">
                                  More details ({details.extraFields.length})
                                </summary>
                                <div className="mt-1.5 space-y-1 rounded-lg border border-slate-200/70 bg-white/70 p-2 font-mono text-[11px] dark:border-slate-800 dark:bg-[#0B0F14]/70">
                                  {details.extraFields.map((f) => (
                                    <div key={f.key} className="break-words">
                                      <span className="font-semibold text-slate-700 dark:text-slate-200">
                                        {f.key}:
                                      </span>{' '}
                                      <span>{f.value}</span>
                                    </div>
                                  ))}
                                </div>
                              </details>
                            )}
                          </div>
                        );
                      })()
                    ) : (
                      <div>{renderRichBody(ev.body, isDarkBubble)}</div>
                    )}

                    {attachments.length > 0 && (
                      <div className="mt-2 space-y-1.5">
                        {attachments.map((att, aIdx) => (
                          <div
                            key={`${att.name}-${aIdx}`}
                            className={`rounded-xl border p-2 text-xs ${
                              isDarkBubble
                                ? 'border-white/20 bg-white/10 text-white'
                                : 'border-slate-200 bg-slate-50 text-slate-700 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200'
                            }`}
                          >
                            {att.dataUrl ? (
                              <img
                                src={att.dataUrl}
                                alt={att.name}
                                className="mb-1.5 max-h-48 rounded-lg object-contain"
                              />
                            ) : null}
                            <div className="flex items-center gap-1.5 font-medium">
                              <FileText className="h-3.5 w-3.5 shrink-0" />
                              <span className="truncate">{att.name}</span>
                              <span className="opacity-70">({formatFileSize(att.size)})</span>
                            </div>
                            {att.textPreview && (
                              <pre className="mt-1.5 max-h-32 overflow-auto rounded bg-black/10 p-1.5 font-mono text-[11px]">
                                {att.textPreview}
                              </pre>
                            )}
                          </div>
                        ))}
                      </div>
                    )}

                    {ev.kind === 'proposal' && propDigest && (
                      <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-slate-100 pt-2.5 dark:border-slate-800">
                        {decidedEvent ? (
                          <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-700 dark:text-emerald-300">
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            <span>
                              {decidedEvent.data?.decision === 'reject' ? 'Declined' : 'Approved'}
                            </span>
                          </span>
                        ) : (
                          <>
                            <button
                              type="button"
                              data-testid={`approve-stitch-${propDigest.slice(0, 12)}`}
                              onClick={() =>
                                void handleApproval(activeThread.id, propDigest, 'grant')
                              }
                              className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-700"
                            >
                              <CheckCircle2 className="h-3.5 w-3.5" />
                              <span>Approve</span>
                            </button>
                            <button
                              type="button"
                              data-testid={`decline-stitch-${propDigest.slice(0, 12)}`}
                              onClick={() =>
                                void handleApproval(activeThread.id, propDigest, 'reject')
                              }
                              className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-600 dark:bg-[#141B26] dark:text-slate-200"
                            >
                              <XCircle className="h-3.5 w-3.5" />
                              <span>Decline</span>
                            </button>
                          </>
                        )}
                      </div>
                    )}
                  </div>

                  {reactions.length > 0 && (
                    <div className="mt-1 flex flex-wrap items-center gap-1 px-1">
                      {reactions.map((rx) => (
                        <button
                          key={rx.emoji}
                          type="button"
                          onClick={() => void store.toggleReaction(activeThread.id, ev.id, rx.emoji)}
                          className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] transition-colors ${
                            rx.reactedByMe
                              ? 'border-emerald-400 bg-emerald-50 text-emerald-900 dark:border-emerald-600 dark:bg-emerald-950/50 dark:text-emerald-200'
                              : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200'
                          }`}
                        >
                          <span>{rx.emoji}</span>
                          <span className="font-mono text-[10px]">{rx.count}</span>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* Bottom Composer */}
      {activeThread && (
        <div className="shrink-0 border-t border-slate-200 bg-white px-4 py-3 sm:px-6 dark:border-slate-800 dark:bg-[#0F141C]">
          <div className="mx-auto max-w-3xl">
            {(errorBanner || snap.lastSyncError) && (
              <div className="mb-2 flex items-center justify-between rounded-lg bg-red-50 px-3 py-1.5 text-xs text-red-700 dark:bg-red-950/40 dark:text-red-200">
                <span>{errorBanner ?? snap.lastSyncError}</span>
                <button
                  type="button"
                  onClick={() => {
                    setErrorBanner(null);
                    store.clearLastSyncError();
                  }}
                  className="text-red-500 hover:underline"
                >
                  Dismiss
                </button>
              </div>
            )}

            {activeThread.source === 'local' && activeThread.actorMatrix === 'H2H' && (
              <div className="mb-2 flex items-center justify-between gap-2 rounded-lg border border-amber-200 bg-amber-50/80 px-3 py-1.5 text-[11px] text-amber-900 dark:border-amber-800/60 dark:bg-amber-950/30 dark:text-amber-200">
                <span>
                  This contact hasn&apos;t connected via an invite link yet — exchange invite links in
                  Contacts to chat live across devices.
                </span>
                <button
                  type="button"
                  onClick={onOpenContactsModal}
                  className="shrink-0 font-semibold underline hover:no-underline"
                >
                  Open Contacts
                </button>
              </div>
            )}

            {hasLocalAssistant && !engineState.model && (
              <div className="mb-2 flex items-center justify-between rounded-lg bg-emerald-50/80 px-3 py-1.5 text-[11px] text-emerald-900 dark:bg-emerald-950/40 dark:text-emerald-200">
                <span>
                  VerdantUI Assistant is in this thread.{' '}
                  {engineState.streamingConsent === 'paused'
                    ? 'On-device streaming is paused.'
                    : 'Warming up on your device…'}
                </span>
                <button
                  type="button"
                  onClick={onOpenSettings}
                  className="font-semibold underline hover:no-underline"
                >
                  Streams Settings
                </button>
              </div>
            )}

            {replyingTo && (
              <div className="mb-2 flex items-center justify-between gap-2 rounded-xl border border-emerald-200 bg-emerald-50/60 px-3 py-1.5 text-xs text-emerald-950 dark:border-emerald-800/60 dark:bg-emerald-950/30 dark:text-emerald-100">
                <div className="min-w-0">
                  <span className="font-semibold">Replying to {replyingTo.senderName}: </span>
                  <span className="truncate opacity-80">{replyingTo.excerpt}</span>
                </div>
                <button
                  type="button"
                  onClick={() => setReplyingTo(null)}
                  aria-label="Cancel reply"
                  className="rounded p-0.5 hover:bg-black/10"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            )}

            {pendingAttachments.length > 0 && (
              <div className="mb-2 flex flex-wrap gap-1.5">
                {pendingAttachments.map((att, idx) => (
                  <span
                    key={`${att.name}-${idx}`}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs text-slate-700 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200"
                  >
                    <FileText className="h-3 w-3" />
                    <span className="max-w-36 truncate">{att.name}</span>
                    <button
                      type="button"
                      aria-label={`Remove ${att.name}`}
                      onClick={() =>
                        setPendingAttachments((prev) => prev.filter((_, i) => i !== idx))
                      }
                      className="rounded p-0.5 hover:bg-black/10"
                    >
                      <X className="h-3 w-3" />
                    </button>
                  </span>
                ))}
              </div>
            )}

            <form onSubmit={(e) => void handleSend(e)} className="flex items-end gap-2">
              <input
                ref={fileInputRef}
                type="file"
                multiple
                className="hidden"
                onChange={(e) => void handleAttachFiles(e)}
              />
              <div className="flex flex-1 flex-col rounded-2xl border border-slate-200 bg-[#F8F9FA] px-3 py-2 focus-within:border-emerald-600 focus-within:bg-white dark:border-slate-700 dark:bg-[#141B26] dark:focus-within:bg-[#0F141C]">
                <textarea
                  ref={composerRef}
                  id="verdant-messaging-composer"
                  name="message"
                  rows={1}
                  value={draft}
                  onChange={(e) => setDraft(e.target.value)}
                  onKeyDown={handleComposerKeyDown}
                  placeholder={composerPlaceholder}
                  aria-label="Message composer"
                  className="max-h-36 w-full resize-none bg-transparent text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none dark:text-slate-100"
                />
                <div className="mt-1.5 flex items-center justify-between text-[11px] text-slate-400">
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => fileInputRef.current?.click()}
                      title="Attach file or image"
                      aria-label="Attach file or image"
                      className="inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 font-medium hover:bg-slate-200/70 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
                    >
                      <Paperclip className="h-3 w-3" />
                      <span>Attach</span>
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        setComposerKind((k) => (k === 'message' ? 'decision' : 'message'))
                      }
                      className={`rounded-md px-2 py-0.5 font-medium transition-colors ${
                        composerKind === 'decision'
                          ? 'bg-amber-100 text-amber-800 dark:bg-amber-950/60 dark:text-amber-200'
                          : 'hover:bg-slate-200/70 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200'
                      }`}
                    >
                      {composerKind === 'decision' ? 'Decision note' : 'Message'}
                    </button>
                  </div>
                  <span>
                    {activeThread.topology} · {actorMatrixLabel(activeThread.actorMatrix)}
                  </span>
                </div>
              </div>

              {streamingThreadId === activeThread.id ? (
                <button
                  type="button"
                  onClick={() => abortRef.current?.abort()}
                  aria-label="Stop reply"
                  className="inline-flex h-11 items-center gap-1.5 rounded-xl bg-slate-900 px-3.5 text-xs font-medium text-white hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-900"
                >
                  <Square className="h-3.5 w-3.5" />
                  <span>Stop</span>
                </button>
              ) : (
                <button
                  type="submit"
                  disabled={(!draft.trim() && pendingAttachments.length === 0) || sending}
                  data-testid="messaging-send-btn"
                  className="inline-flex h-11 items-center gap-1.5 rounded-xl bg-[#0F5132] px-4 text-xs font-medium text-white hover:bg-[#0B3D25] disabled:opacity-40"
                >
                  <Send className="h-3.5 w-3.5" />
                  <span>Send</span>
                </button>
              )}
            </form>
          </div>
        </div>
      )}

      {/* New Thread Modal (1-way, 2-way, N-way across H2H, H2M, M2M) */}
      {newThreadModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="New thread"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4"
        >
          <div className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-5 shadow-xl dark:border-slate-800 dark:bg-[#0F141C]">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-950 dark:text-white">New Thread</h2>
              <button
                type="button"
                onClick={onCloseNewThreadModal}
                aria-label="Close new thread dialog"
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleCreateThread} className="mt-4 space-y-4">
              <div>
                <label
                  htmlFor="new-thread-title"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  Thread name (optional)
                </label>
                <input
                  id="new-thread-title"
                  type="text"
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                  placeholder="Leave blank for automatic name"
                  className="mt-1 w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-900 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-100"
                />
              </div>

              <div>
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    Choose contacts (0 for 1-way, 1 for 2-way, 2+ for N-way)
                  </span>
                  <span className="rounded-full bg-emerald-50 px-2 py-0.5 text-[10px] font-semibold text-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-200">
                    {previewTopology}
                  </span>
                </div>

                <div className="mt-2 max-h-48 space-y-1.5 overflow-y-auto">
                  {snap.contacts.map((c) => {
                    const checked = selectedPrismIds.includes(c.prismId);
                    return (
                      <label
                        key={c.id}
                        className={`flex cursor-pointer items-center justify-between gap-2 rounded-xl border px-3 py-2 text-xs transition-colors ${
                          checked
                            ? 'border-emerald-500 bg-emerald-50/60 dark:border-emerald-600 dark:bg-emerald-950/30'
                            : 'border-slate-200 bg-white hover:bg-slate-50 dark:border-slate-800 dark:bg-[#141B26]'
                        }`}
                      >
                        <span className="flex min-w-0 items-center gap-2">
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() =>
                              setSelectedPrismIds((prev) =>
                                prev.includes(c.prismId)
                                  ? prev.filter((id) => id !== c.prismId)
                                  : [...prev, c.prismId],
                              )
                            }
                            className="rounded border-slate-300 text-emerald-600"
                          />
                          <span className="min-w-0">
                            <span className="block truncate font-medium text-slate-900 dark:text-slate-100">
                              {c.name}
                            </span>
                            <span className="block truncate text-[11px] text-slate-500 dark:text-slate-400">
                              {c.tagline}
                            </span>
                          </span>
                        </span>
                        <span className="shrink-0 rounded-full bg-slate-100 px-2 py-0.5 text-[10px] font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                          {c.kind === 'agent' ? 'Helper' : 'Human'}
                        </span>
                      </label>
                    );
                  })}
                </div>
              </div>

              {selectedContactsCount >= 2 && (
                <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
                  <input
                    type="checkbox"
                    checked={excludeSelf}
                    onChange={(e) => setExcludeSelf(e.target.checked)}
                    className="rounded border-slate-300 text-emerald-600"
                  />
                  <span>Exclude myself (connect only the selected contacts)</span>
                </label>
              )}

              {spaces.length > 0 && (
                <div>
                  <label
                    htmlFor="new-thread-space"
                    className="block text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    Space context (optional)
                  </label>
                  <select
                    id="new-thread-space"
                    value={newThreadSpaceId}
                    onChange={(e) => setNewThreadSpaceId(e.target.value)}
                    className="mt-1 w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-900 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-100"
                  >
                    <option value="">Standalone thread (no Space)</option>
                    {spaces.map((sp) => (
                      <option key={sp.id} value={sp.id}>
                        {sp.name}
                      </option>
                    ))}
                  </select>
                </div>
              )}

              {(snap.stitchConnected ||
                snap.contacts.some(
                  (c) => selectedPrismIds.includes(c.prismId) && c.hasEncryptionKey,
                )) && (
                <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
                  <input
                    type="checkbox"
                    checked={syncNewThread}
                    onChange={(e) => setSyncNewThread(e.target.checked)}
                    className="rounded border-slate-300 text-emerald-600"
                  />
                  <span>
                    {snap.stitchHandle
                      ? `Encrypt and sync live (${snap.stitchHandle})`
                      : 'Encrypt and sync live with participants'}
                  </span>
                </label>
              )}

              <div className="flex justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={onCloseNewThreadModal}
                  className="rounded-xl border border-slate-200 px-3.5 py-2 text-xs font-medium text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  data-testid="confirm-create-thread-btn"
                  className="rounded-xl bg-[#0F5132] px-4 py-2 text-xs font-medium text-white hover:bg-[#0B3D25]"
                >
                  Create Thread
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Contacts Directory Modal */}
      {contactsModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Contacts"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4"
        >
          <div className="w-full max-w-lg rounded-2xl border border-slate-200 bg-white p-5 shadow-xl dark:border-slate-800 dark:bg-[#0F141C]">
            <div className="flex items-center justify-between">
              <div>
                <h2 className="text-sm font-semibold text-slate-950 dark:text-white">Contacts</h2>
                <p className="text-[11px] text-slate-500 dark:text-slate-400">
                  People and helpers you can message directly or invite into any thread.
                </p>
              </div>
              <button
                type="button"
                onClick={onCloseContactsModal}
                aria-label="Close contacts dialog"
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-3 space-y-2.5">
              {/* Your Display Name & Live Status */}
              <form
                onSubmit={handleSaveDisplayName}
                className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200 bg-slate-50/70 px-3 py-2 text-xs dark:border-slate-800 dark:bg-[#141B26]"
              >
                <div className="flex min-w-0 flex-1 items-center gap-2">
                  <label
                    htmlFor="local-display-name-input"
                    className="shrink-0 text-[11px] font-medium text-slate-600 dark:text-slate-300"
                  >
                    Your name
                  </label>
                  <input
                    id="local-display-name-input"
                    type="text"
                    value={displayNameDraft}
                    onChange={(e) => setDisplayNameDraft(e.target.value)}
                    placeholder="Enter your display name…"
                    className="min-w-28 flex-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs text-slate-900 dark:border-slate-700 dark:bg-[#0F141C] dark:text-slate-100"
                  />
                </div>
                <div className="flex items-center gap-2">
                  {(snap.hostChatConnected || snap.stitchConnected) && (
                    <span className="inline-flex items-center gap-1 rounded-full bg-emerald-100 px-2 py-0.5 text-[10px] font-semibold text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-200">
                      <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                      Live encrypted chat ready
                    </span>
                  )}
                  <button
                    type="submit"
                    className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#0F141C] dark:text-slate-200"
                  >
                    {displayNameSaved ? 'Saved' : 'Save'}
                  </button>
                </div>
              </form>

              {/* Share & Paste Contact Invite Links */}
              <div className="space-y-2 rounded-xl border border-emerald-200 bg-emerald-50/70 px-3 py-2.5 text-xs text-emerald-950 dark:border-emerald-800/60 dark:bg-emerald-950/30 dark:text-emerald-100">
                <div className="flex items-center justify-between gap-2">
                  <span>
                    Share your invite link so someone can chat with you privately — nothing is
                    shared until you start a thread together.
                  </span>
                  <button
                    type="button"
                    onClick={() => void handleCopyInvite()}
                    className="shrink-0 rounded-lg bg-[#0F5132] px-2.5 py-1 text-[11px] font-medium text-white hover:bg-[#0B3D25]"
                  >
                    {copiedInvite ? 'Copied!' : 'Copy Contact Invite'}
                  </button>
                </div>

                <form onSubmit={(e) => void handleInspectPastedInvite(e)} className="flex items-center gap-1.5">
                  <input
                    type="text"
                    data-testid="paste-contact-invite-input"
                    value={invitePasteDraft}
                    onChange={(e) => {
                      setInvitePasteDraft(e.target.value);
                      if (invitePasteError) setInvitePasteError(null);
                    }}
                    placeholder="Paste someone's invite link…"
                    aria-label="Paste a contact invite link"
                    className="min-w-0 flex-1 rounded-lg border border-emerald-300/80 bg-white px-2.5 py-1 text-xs text-slate-900 placeholder:text-slate-400 dark:border-emerald-800 dark:bg-[#0F141C] dark:text-slate-100"
                  />
                  <button
                    type="submit"
                    disabled={!invitePasteDraft.trim() || invitePasteBusy}
                    data-testid="connect-pasted-invite-btn"
                    className="shrink-0 rounded-lg bg-[#0F5132] px-2.5 py-1 text-[11px] font-medium text-white hover:bg-[#0B3D25] disabled:opacity-40"
                  >
                    {invitePasteBusy ? 'Checking…' : 'Connect'}
                  </button>
                </form>

                {invitePasteError && (
                  <p className="text-[11px] text-red-700 dark:text-red-300">{invitePasteError}</p>
                )}

                {snap.pendingContactInvite && (
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-emerald-300 bg-white/90 px-2.5 py-2 dark:border-emerald-700 dark:bg-[#0F141C]">
                    <span className="text-[11px] text-slate-800 dark:text-slate-100">
                      Ready to connect with{' '}
                      <strong className="font-semibold">{snap.pendingContactInvite.name.full}</strong>
                    </span>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => {
                          store.acceptPendingContactInvite({ startChat: true });
                          onCloseContactsModal();
                        }}
                        className="rounded-lg bg-[#0F5132] px-2.5 py-1 text-[11px] font-medium text-white hover:bg-[#0B3D25]"
                      >
                        Add & Message
                      </button>
                      <button
                        type="button"
                        onClick={() => store.acceptPendingContactInvite()}
                        className="rounded-lg border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200"
                      >
                        Add Only
                      </button>
                      <button
                        type="button"
                        onClick={() => store.dismissPendingContactInvite()}
                        className="rounded-lg px-2 py-1 text-[11px] text-slate-500 hover:text-slate-800 dark:text-slate-400"
                      >
                        Dismiss
                      </button>
                    </div>
                  </div>
                )}

                {snap.lastAcceptedContact && !snap.pendingContactInvite && (
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-emerald-300/80 bg-white/80 px-2.5 py-1.5 text-[11px] text-emerald-950 dark:border-emerald-800 dark:bg-[#0F141C] dark:text-emerald-100">
                    <span>
                      {snap.lastAcceptedContact.mutualAutoSent
                        ? `Connected with ${snap.lastAcceptedContact.name} — your encrypted handshake was sent automatically.`
                        : `Added ${snap.lastAcceptedContact.name}. Send your invite link back so they can reply from any network.`}
                    </span>
                    <div className="flex items-center gap-1.5">
                      {!snap.lastAcceptedContact.mutualAutoSent && (
                        <button
                          type="button"
                          onClick={() => void handleCopyInvite()}
                          className="rounded-md bg-[#0F5132] px-2 py-0.5 text-[10px] font-medium text-white hover:bg-[#0B3D25]"
                        >
                          {copiedInvite ? 'Copied!' : 'Copy My Invite Link'}
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => store.clearLastAcceptedContact()}
                        className="text-[10px] text-slate-500 hover:underline dark:text-slate-400"
                      >
                        Dismiss
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </div>

            <div className="mt-3 max-h-72 space-y-2 overflow-y-auto">
              {snap.contacts.map((c) => {
                const isHelper = c.kind === 'agent';
                const permsOpen = expandedHelperPrismId === c.prismId;
                const activeGrantCount = snap.helperGrants.filter(
                  (g) => !g.revokedAt && g.delegatePrismId === c.prismId && g.capabilities.length > 0,
                ).length;
                const toggleCap = (
                  resourceKind: 'thread' | 'space',
                  resourceId: string,
                  cap: 'read' | 'write' | 'share' | 'approve',
                ) => {
                  const cur = store.getHelperCapabilities(c.prismId, resourceKind, resourceId);
                  const next = cur.includes(cap) ? cur.filter((x) => x !== cap) : [...cur, cap];
                  void store.setHelperResourceCapabilities(c.prismId, resourceKind, resourceId, next);
                };
                return (
                <div
                  key={c.id}
                  data-testid={`contact-row-${c.prismId}`}
                  className="rounded-xl border border-slate-200 bg-slate-50/70 px-3 py-2.5 dark:border-slate-800 dark:bg-[#141B26]"
                >
                  <div className="flex items-center justify-between gap-3">
                    <div className="flex min-w-0 items-center gap-2.5">
                      <div
                        className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-full ${
                          isHelper
                            ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-300'
                            : 'bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-200'
                        }`}
                      >
                        {isHelper ? (
                          <Sparkles className="h-4 w-4" />
                        ) : (
                          <User className="h-4 w-4" />
                        )}
                      </div>
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5">
                          <span className="truncate text-xs font-semibold text-slate-900 dark:text-slate-100">
                            {c.name}
                          </span>
                          <span className="rounded-full bg-white px-1.5 py-0.2 text-[10px] font-medium text-slate-500 dark:bg-slate-800 dark:text-slate-300">
                            {isHelper ? 'Helper' : 'Human'}
                          </span>
                          {!isHelper && (
                            <span
                              className={`rounded-full px-1.5 py-0.2 text-[10px] font-semibold ${
                                c.hasEncryptionKey
                                  ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-200'
                                  : 'bg-slate-200/80 text-slate-600 dark:bg-slate-800 dark:text-slate-400'
                              }`}
                            >
                              {c.hasEncryptionKey ? 'Encrypted' : 'Local only'}
                            </span>
                          )}
                          <span className="rounded-full bg-emerald-50 px-1.5 py-0.2 text-[10px] font-semibold text-emerald-700 dark:bg-emerald-950/50 dark:text-emerald-300">
                            {c.degree === 2 ? '2nd-degree' : '1st-degree'}
                          </span>
                        </div>
                        <p className="truncate text-[11px] text-slate-500 dark:text-slate-400">
                          {c.tagline}
                        </p>
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-1.5">
                      {isHelper && (
                        <button
                          type="button"
                          onClick={() =>
                            setExpandedHelperPrismId((prev) => (prev === c.prismId ? null : c.prismId))
                          }
                          className={`rounded-lg border px-2 py-1 text-[11px] font-medium ${
                            permsOpen
                              ? 'border-emerald-500 bg-emerald-50 text-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-200'
                              : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#0F141C] dark:text-slate-200'
                          }`}
                        >
                          Access{activeGrantCount > 0 ? ` (${activeGrantCount})` : ''}
                        </button>
                      )}
                      {activeThread &&
                        !activeThread.participants.some((p) => p.prismId === c.prismId) && (
                          <button
                            type="button"
                            onClick={() => {
                              store.addParticipantToThread(activeThread.id, c);
                              onCloseContactsModal();
                            }}
                            className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#0F141C] dark:text-slate-200"
                          >
                            Add to thread
                          </button>
                        )}
                      <button
                        type="button"
                        onClick={() => handleStartDirectMessage(c)}
                        className="rounded-lg bg-[#0F5132] px-2.5 py-1 text-[11px] font-medium text-white hover:bg-[#0B3D25]"
                      >
                        Message
                      </button>
                    </div>
                  </div>

                  {isHelper && permsOpen && (
                    <div className="mt-2.5 space-y-2 border-t border-slate-200 pt-2.5 text-[11px] dark:border-slate-700/80">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-slate-600 dark:text-slate-300">
                          {activeGrantCount === 0
                            ? 'No access granted (helpers start with zero access by default).'
                            : `${activeGrantCount} active resource permission(s) granted.`}
                        </span>
                        {activeGrantCount > 0 && (
                          <button
                            type="button"
                            onClick={() => store.revokeAllHelperGrants(c.prismId)}
                            className="font-medium text-rose-600 hover:underline dark:text-rose-400"
                          >
                            Revoke all
                          </button>
                        )}
                      </div>
                      <div className="space-y-1.5">
                        {snap.threads.slice(0, 6).map((t) => {
                          const caps = store.getHelperCapabilities(c.prismId, 'thread', t.id);
                          return (
                            <div
                              key={t.id}
                              className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-white px-2.5 py-1.5 dark:bg-[#0F141C]"
                            >
                              <span className="truncate font-medium text-slate-800 dark:text-slate-200">
                                Thread: {t.title}
                              </span>
                              <div className="flex items-center gap-2">
                                {(['read', 'write', 'share', 'approve'] as const).map((cap) => (
                                  <label
                                    key={cap}
                                    className="inline-flex cursor-pointer items-center gap-1 text-[10px] text-slate-600 dark:text-slate-300"
                                  >
                                    <input
                                      type="checkbox"
                                      checked={caps.includes(cap)}
                                      onChange={() => toggleCap('thread', t.id, cap)}
                                      className="rounded border-slate-300 text-emerald-600"
                                    />
                                    <span>
                                      {cap === 'read'
                                        ? 'View'
                                        : cap === 'write'
                                          ? 'Post'
                                          : cap === 'share'
                                            ? 'Share'
                                            : 'Approve'}
                                    </span>
                                  </label>
                                ))}
                              </div>
                            </div>
                          );
                        })}
                        {spaces.map((sp) => {
                          const caps = store.getHelperCapabilities(c.prismId, 'space', sp.id);
                          return (
                            <div
                              key={sp.id}
                              className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-white px-2.5 py-1.5 dark:bg-[#0F141C]"
                            >
                              <span className="truncate font-medium text-slate-800 dark:text-slate-200">
                                Space: {sp.name}
                              </span>
                              <div className="flex items-center gap-2">
                                {(['read', 'write', 'share'] as const).map((cap) => (
                                  <label
                                    key={cap}
                                    className="inline-flex cursor-pointer items-center gap-1 text-[10px] text-slate-600 dark:text-slate-300"
                                  >
                                    <input
                                      type="checkbox"
                                      checked={caps.includes(cap)}
                                      onChange={() => toggleCap('space', sp.id, cap)}
                                      className="rounded border-slate-300 text-emerald-600"
                                    />
                                    <span>
                                      {cap === 'read'
                                        ? 'View'
                                        : cap === 'write'
                                          ? 'Post'
                                          : 'Share'}
                                    </span>
                                  </label>
                                ))}
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  )}
                </div>
                );
              })}
            </div>

            <form
              onSubmit={(e) => handleCreateContact(e, false)}
              className="mt-4 space-y-2 border-t border-slate-200 pt-3.5 dark:border-slate-800"
            >
              <div className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                Add new contact
              </div>
              <div className="flex flex-wrap gap-2">
                <input
                  type="text"
                  value={contactName}
                  onChange={(e) => setContactName(e.target.value)}
                  placeholder="Display name"
                  aria-label="Contact display name"
                  className="min-w-36 flex-1 rounded-xl border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-100"
                />
                <input
                  type="text"
                  value={contactHandle}
                  onChange={(e) => setContactHandle(e.target.value)}
                  placeholder="Handle (optional)"
                  aria-label="Contact handle"
                  className="w-32 rounded-xl border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs text-slate-900 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-100"
                />
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => setContactKind('human')}
                    className={`rounded-lg px-2.5 py-1 text-xs font-medium ${
                      contactKind === 'human'
                        ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900'
                        : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300'
                    }`}
                  >
                    Human
                  </button>
                  <button
                    type="button"
                    onClick={() => setContactKind('agent')}
                    className={`rounded-lg px-2.5 py-1 text-xs font-medium ${
                      contactKind === 'agent'
                        ? 'bg-emerald-600 text-white'
                        : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300'
                    }`}
                  >
                    Helper
                  </button>
                  <button
                    type="button"
                    onClick={() => setContactDegree((d) => (d === 1 ? 2 : 1))}
                    title="Toggle 1st-degree (direct) or 2nd-degree (contact of a contact)"
                    className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200"
                  >
                    {contactDegree === 1 ? '1st-degree' : '2nd-degree'}
                  </button>
                </div>
                <button
                  type="submit"
                  disabled={!contactName.trim()}
                  data-testid="save-new-contact-btn"
                  className="rounded-xl bg-[#0F5132] px-3.5 py-1.5 text-xs font-medium text-white hover:bg-[#0B3D25] disabled:opacity-40"
                >
                  Save Contact
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
