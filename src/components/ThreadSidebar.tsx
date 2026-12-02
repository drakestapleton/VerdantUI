import { useRef, useState, useSyncExternalStore, type ChangeEvent, type FC } from 'react';
import {
  ChevronDown,
  ChevronRight,
  FileText,
  FlaskConical,
  Gamepad2,
  Image as ImageIcon,
  Layers,
  Music,
  Pin,
  Plus,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
  Upload,
  Users,
  Video,
  Wrench,
  X,
} from 'lucide-react';
import {
  MEDIA_GALLERIES,
  type GalleryMediaType,
} from '../engine/contentGalleryStore';
import type { VerdantPrismProject } from '../engine/prismStudio';
import {
  getVerdantMessagingStore,
  type MessagingTopology,
} from '../engine/verdantMessagingStore';
import type { EngineState, HeaderEngineSummary } from '../engine/workerClient';
import { showsVerdantUiSpace } from '../engine/verdantSpaceProposals';

import {
  VERDANT_UI_SPACE_ID,
  VERDANT_UI_SPACE_NAME,
  getPinnedSpaces,
  subscribePinnedSpaces,
} from '../engine/verdantUiProgram';

declare const __VERDANTUI_VERSION__: string | undefined;
/** Release SemVer injected at build time from package.json (empty outside a Vite build). */
const VERDANTUI_VERSION: string =
  typeof __VERDANTUI_VERSION__ === 'string' ? __VERDANTUI_VERSION__ : '';

interface ThreadSidebarProps {
  engineState?: EngineState;
  headerSummary?: HeaderEngineSummary;
  busyPartIds?: readonly string[];
  busyMediaTypes?: ReadonlySet<GalleryMediaType>;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  onOpenInspector: () => void;
  activeView:
    | { readonly kind: 'thread' }
    | { readonly kind: 'prism'; readonly prismId: string; readonly mode: 'studio' | 'app' }
    | { readonly kind: 'gallery'; readonly mediaType: GalleryMediaType }
    | { readonly kind: 'settings' }
    | { readonly kind: 'verdantui-space' };
  onSelectThreadView: () => void;
  /** Opens the built-in VerdantUI Space; listed here only once the viewer has pinned it. */
  onOpenVerdantUISpace: () => void;
  onOpenNewThread: () => void;
  onOpenContacts: () => void;
  spaces: readonly VerdantPrismProject[];
  galleryCounts: Readonly<Record<GalleryMediaType, number>>;
  onCreateSpace: () => void;
  onSelectGallery: (mediaType: GalleryMediaType) => void;
  onImportHoloFile?: (file: File) => void;
  onSelectPrism: (prismId: string, mode: 'studio' | 'app') => void;
  onDeletePrism: (prismId: string) => void;
}

export const ThreadSidebar: FC<ThreadSidebarProps> = ({
  engineState,
  headerSummary,
  busyPartIds,
  busyMediaTypes,
  mobileOpen,
  onCloseMobile,
  onOpenInspector,
  activeView,
  onSelectThreadView,
  onOpenVerdantUISpace,
  onOpenNewThread,
  onOpenContacts,
  spaces,
  galleryCounts,
  onCreateSpace,
  onSelectGallery,
  onImportHoloFile,
  onSelectPrism,
  onDeletePrism,
}) => {
  const messagingStore = getVerdantMessagingStore();
  const messagingSnap = useSyncExternalStore(
    messagingStore.subscribe,
    messagingStore.getSnapshot,
  );

  const [threadsExpanded, setThreadsExpanded] = useState(true);
  const [threadQuery, setThreadQuery] = useState('');
  const [topologyFilter, setTopologyFilter] = useState<'all' | MessagingTopology>('all');
  const [spacesExpanded, setSpacesExpanded] = useState(true);
  const verdantUiPinned = showsVerdantUiSpace(
    useSyncExternalStore(subscribePinnedSpaces, getPinnedSpaces).has(VERDANT_UI_SPACE_ID),
    messagingSnap.threads,
  );
  const [galleriesExpanded, setGalleriesExpanded] = useState(true);

  const normalizedQuery = threadQuery.trim().toLowerCase();
  const visibleThreads = messagingSnap.threads.filter((t) => {
    // VerdantUI Space threads live in the Space, not in the thread list.
    if (t.spaceId === VERDANT_UI_SPACE_ID) return false;
    if (topologyFilter !== 'all' && t.topology !== topologyFilter) return false;
    if (!normalizedQuery) return true;
    return (
      t.title.toLowerCase().includes(normalizedQuery) ||
      t.lastPreview.toLowerCase().includes(normalizedQuery) ||
      t.participants.some((p) => p.name.toLowerCase().includes(normalizedQuery))
    );
  });
  const holoFileRef = useRef<HTMLInputElement | null>(null);
  const handleHoloPick = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (file && onImportHoloFile) {
      onImportHoloFile(file);
      onCloseMobile();
    }
  };

  const streamingConsent = headerSummary
    ? headerSummary.streamingConsent
    : (engineState?.streamingConsent ?? 'pending');
  const engineStatus = headerSummary ? headerSummary.status : (engineState?.status ?? 'idle');
  const isActivelyStreaming = engineStatus === 'downloading' || engineStatus === 'loading';
  const progressPercent = headerSummary
    ? headerSummary.progressPercent
    : (engineState?.progressPercent ?? 0);
  const busyPartSet = busyPartIds && busyPartIds.length > 0 ? new Set(busyPartIds) : null;

  const sidebarContent = (
    <div className="flex h-full w-full flex-col bg-white dark:bg-[#0F141C]">
      <div className="flex items-center justify-between border-b border-slate-200 px-4 py-3 lg:hidden dark:border-slate-800">
        <span className="font-display text-sm font-semibold tracking-tight text-slate-900 dark:text-slate-100">
          Workspace
        </span>
        <button
          type="button"
          onClick={onCloseMobile}
          aria-label="Close sidebar"
          className="inline-flex h-8 w-8 items-center justify-center rounded-md text-slate-500 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="flex min-h-0 flex-1 flex-col divide-y divide-slate-200 overflow-y-auto dark:divide-slate-800">
        {/* Section 1: Universal Messaging Threads (1-way, 2-way, N-way across H2H/H2M/M2M) */}
        <section
          aria-label="Messages"
          className={`flex flex-col overflow-hidden p-3 ${threadsExpanded ? 'min-h-[280px] flex-1' : 'shrink-0'}`}
        >
          <div className="mb-2 flex items-center justify-between">
            <button
              type="button"
              aria-expanded={threadsExpanded}
              onClick={() => setThreadsExpanded((prev) => !prev)}
              className="inline-flex items-center gap-1 text-xs font-semibold tracking-tight text-slate-700 hover:text-slate-950 dark:text-slate-300 dark:hover:text-white"
            >
              {threadsExpanded ? (
                <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
              ) : (
                <ChevronRight className="h-3.5 w-3.5 text-slate-400" />
              )}
              <span>Messages</span>
              {messagingSnap.totalUnread + messagingSnap.totalPendingApprovals > 0 && (
                <span className="ml-1 inline-flex h-4 min-w-4 items-center justify-center rounded-full bg-emerald-600 px-1 text-[10px] font-bold text-white">
                  {messagingSnap.totalUnread + messagingSnap.totalPendingApprovals}
                </span>
              )}
            </button>
            <button
              type="button"
              data-testid="sidebar-contacts-btn"
              onClick={() => {
                onSelectThreadView();
                onOpenContacts();
                onCloseMobile();
              }}
              title="Open Contacts"
              className="inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[11px] font-medium text-slate-500 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100"
            >
              <Users className="h-3 w-3" />
              <span>{messagingSnap.contacts.length}</span>
            </button>
          </div>

          <button
            type="button"
            data-testid="sidebar-new-thread-btn"
            onClick={() => {
              onSelectThreadView();
              onOpenNewThread();
              onCloseMobile();
            }}
            className="flex h-9 w-full items-center justify-center gap-2 rounded-lg border border-slate-200 bg-[#F8F9FA] px-3 text-xs font-semibold text-slate-900 hover:border-slate-300 hover:bg-slate-100 dark:border-slate-800 dark:bg-[#141B26] dark:text-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>New Thread</span>
          </button>

          {threadsExpanded && (
            <>
              <div className="mt-2 space-y-1.5">
                <div className="relative">
                  <Search className="pointer-events-none absolute left-2.5 top-2 h-3 w-3 text-slate-400" />
                  <input
                    id="sidebar-thread-search"
                    type="search"
                    value={threadQuery}
                    onChange={(e) => setThreadQuery(e.target.value)}
                    placeholder="Search threads…"
                    aria-label="Search threads"
                    className="h-7 w-full rounded-lg border border-slate-200 bg-slate-50 pl-7 pr-2 text-[11px] text-slate-900 placeholder:text-slate-400 focus:border-emerald-600 focus:bg-white focus:outline-none dark:border-slate-800 dark:bg-[#141B26] dark:text-slate-100"
                  />
                </div>
                <div className="flex items-center gap-1">
                  {(['all', '1-way', '2-way', 'n-way'] as const).map((filter) => (
                    <button
                      key={filter}
                      type="button"
                      onClick={() => setTopologyFilter(filter)}
                      className={`flex-1 rounded-md py-0.5 text-[10px] font-medium transition-colors ${
                        topologyFilter === filter
                          ? 'bg-emerald-600 text-white'
                          : 'bg-slate-100 text-slate-600 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700'
                      }`}
                    >
                      {filter === 'all' ? 'All' : filter}
                    </button>
                  ))}
                </div>
              </div>

              <nav
                aria-label="Conversation threads"
                className="mt-2 min-h-[120px] flex-1 space-y-1 overflow-y-auto"
              >
                {visibleThreads.length === 0 ? (
                  <p className="px-2 py-2 text-[11px] text-slate-400 dark:text-slate-500">
                    No matching threads.
                  </p>
                ) : (
                  visibleThreads.map((thread) => {
                    const isActive =
                      activeView.kind === 'thread' && messagingSnap.activeThreadId === thread.id;
                    const badgeCount = thread.unreadCount + thread.unreadPendingApprovals;
                    return (
                      <div
                        key={thread.id}
                        data-testid={`sidebar-thread-${thread.id}`}
                        className={`group flex items-center gap-1 rounded-lg px-2 py-1.5 transition-colors ${
                          isActive
                            ? 'bg-emerald-50/90 text-emerald-950 dark:bg-emerald-950/50 dark:text-white'
                            : 'text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800/70'
                        }`}
                      >
                        <button
                          type="button"
                          onClick={() => {
                            messagingStore.selectThread(thread.id);
                            onSelectThreadView();
                            onCloseMobile();
                          }}
                          className="min-w-0 flex-1 text-left"
                        >
                          <div className="flex items-center justify-between gap-1.5">
                            <span className="flex min-w-0 items-center gap-1.5 truncate text-[13px] font-medium">
                              {thread.source === 'stitch' && (
                                <span
                                  className="h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-500"
                                  aria-label="Live synced thread"
                                />
                              )}
                              <span className="truncate">{thread.title}</span>
                            </span>
                            <div className="flex shrink-0 items-center gap-1">
                              {thread.subthreadKind === 'helper2helper' && (
                                <span className="rounded bg-amber-100 px-1 py-0.2 text-[9px] font-semibold text-amber-900 dark:bg-amber-950/60 dark:text-amber-200">
                                  Helper coordination
                                </span>
                              )}
                              <span className="rounded bg-slate-200/70 px-1 py-0.2 text-[9px] font-semibold text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                                {thread.topology}
                              </span>
                            </div>
                          </div>
                          <div className="mt-0.5 flex items-center justify-between gap-1">
                            <span className="truncate text-[11px] text-slate-500 dark:text-slate-400">
                              {thread.spaceId
                                ? `${spaces.find((s) => s.id === thread.spaceId)?.draft.name ?? 'Space'} · ${thread.lastPreview}`
                                : thread.lastPreview}
                            </span>
                            {badgeCount > 0 && (
                              <span className="inline-flex h-4 min-w-4 shrink-0 items-center justify-center rounded-full bg-emerald-600 px-1 text-[9px] font-bold text-white">
                                {badgeCount}
                              </span>
                            )}
                          </div>
                        </button>

                        {thread.source === 'local' && messagingSnap.threads.length > 1 && (
                          <button
                            type="button"
                            aria-label={`Delete thread ${thread.title}`}
                            onClick={(e) => {
                              e.stopPropagation();
                              messagingStore.deleteThread(thread.id);
                            }}
                            className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md text-slate-400 opacity-0 hover:bg-red-100 hover:text-red-700 group-hover:opacity-100 focus-visible:opacity-100 dark:hover:bg-red-950/60 dark:hover:text-red-300 transition-opacity"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </div>
                    );
                  })
                )}
              </nav>
            </>
          )}
        </section>

        {/* Section 2: Spaces (each Space is a Verdant Prism) */}
        <section
          aria-label="Spaces"
          className={`flex shrink-0 flex-col overflow-hidden p-3 ${spacesExpanded ? 'max-h-[240px]' : ''}`}
        >
          <div className="mb-2 flex items-center justify-between">
            <button
              type="button"
              aria-expanded={spacesExpanded}
              onClick={() => setSpacesExpanded((prev) => !prev)}
              className="inline-flex items-center gap-1 text-xs font-semibold tracking-tight text-slate-700 hover:text-slate-950 dark:text-slate-300 dark:hover:text-white"
            >
              {spacesExpanded ? (
                <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
              ) : (
                <ChevronRight className="h-3.5 w-3.5 text-slate-400" />
              )}
              <span>Spaces</span>
            </button>
            {spaces.length > 0 && (
              <span className="font-mono text-[10px] text-slate-400 tabular-nums">
                {spaces.length}
              </span>
            )}
          </div>

          <div className="flex items-center gap-1.5">
            <button
              type="button"
              data-testid="new-prism-btn"
              onClick={() => {
                onCreateSpace();
                onCloseMobile();
              }}
              className="flex h-8 min-w-0 flex-1 items-center justify-center gap-1.5 rounded-lg border border-emerald-700/30 bg-emerald-50/70 px-3 text-xs font-semibold text-emerald-950 hover:border-emerald-700/50 hover:bg-emerald-100/70 dark:border-emerald-500/30 dark:bg-emerald-950/40 dark:text-emerald-200 dark:hover:bg-emerald-950/70 transition-colors whitespace-nowrap"
            >
              <Layers className="h-3.5 w-3.5" />
              <span>New Space</span>
            </button>
            {onImportHoloFile && (
              <>
                <input
                  id="verdant-import-creation-file"
                  name="importCreationFile"
                  ref={holoFileRef}
                  type="file"
                  accept=".holo,.json,application/octet-stream,application/json"
                  className="hidden"
                  onChange={handleHoloPick}
                />
                <button
                  type="button"
                  onClick={() => holoFileRef.current?.click()}
                  title="Import a saved creation"
                  aria-label="Import creation"
                  className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-slate-200 bg-[#F8F9FA] text-slate-700 hover:border-slate-300 hover:bg-slate-100 dark:border-slate-800 dark:bg-[#141B26] dark:text-slate-300 dark:hover:bg-slate-800 transition-colors"
                >
                  <Upload className="h-3.5 w-3.5" />
                </button>
              </>
            )}
          </div>

          {spacesExpanded && (
            <div className="mt-2 space-y-1 overflow-y-auto">
              {verdantUiPinned && (
                <button
                  type="button"
                  onClick={() => {
                    onOpenVerdantUISpace();
                    onCloseMobile();
                  }}
                  className={`flex w-full items-center gap-1.5 rounded-lg px-2 py-1.5 text-left text-[13px] transition-colors ${
                    activeView.kind === 'verdantui-space'
                      ? 'bg-slate-200/75 font-medium text-slate-950 dark:bg-slate-800 dark:text-white'
                      : 'text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800/70'
                  }`}
                  title="VerdantUI: the Verdant Studio Space that manages and publishes VerdantUI"
                  data-testid="sidebar-verdantui-space"
                >
                  <Pin className="h-3.5 w-3.5 shrink-0 text-emerald-700 dark:text-emerald-400" />
                  <span className="min-w-0 flex-1 truncate">{VERDANT_UI_SPACE_NAME}</span>
                  {(messagingSnap.spaceUnreadBySpaceId[VERDANT_UI_SPACE_ID] ?? 0) > 0 && (
                    <span
                      data-testid="sidebar-verdantui-space-unread"
                      className="inline-flex h-4 min-w-4 shrink-0 items-center justify-center rounded-full bg-emerald-600 px-1 text-[10px] font-bold text-white"
                    >
                      {messagingSnap.spaceUnreadBySpaceId[VERDANT_UI_SPACE_ID]}
                    </span>
                  )}
                </button>
              )}
              {spaces.length === 0 && !verdantUiPinned ? (
                <p className="px-2 py-1.5 text-[11px] leading-relaxed text-slate-400 dark:text-slate-500">
                  Group pictures, audio, documents, games, and utilities into custom Spaces.
                </p>
              ) : (
                spaces.map((p) => {
                  const isActive = activeView.kind === 'prism' && activeView.prismId === p.id;
                  const isPub = p.published !== null;
                  const spPolicy = messagingSnap.spacePolicies[p.id];
                  const spScopeBadge =
                    spPolicy?.scope === 'first-degree'
                      ? '1°'
                      : spPolicy?.scope === 'second-degree'
                        ? '2°'
                        : null;
                  const spThreadCount = messagingSnap.threads.filter((t) => t.spaceId === p.id).length;
                  return (
                    <div
                      key={p.id}
                      className={`group flex items-center gap-1 rounded-lg px-2 py-1 text-sm transition-colors ${
                        isActive
                          ? 'bg-slate-200/75 font-medium text-slate-950 dark:bg-slate-800 dark:text-white'
                          : 'text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800/70'
                      }`}
                    >
                      <button
                        type="button"
                        onClick={() => {
                          onSelectPrism(p.id, isPub ? 'app' : 'studio');
                          onCloseMobile();
                        }}
                        className="flex min-w-0 flex-1 items-center gap-1.5 py-0.5 text-left text-[13px]"
                        title={p.draft.name}
                      >
                        <Layers className="h-3.5 w-3.5 shrink-0 text-emerald-700 dark:text-emerald-400" />
                        <span className="truncate">{p.draft.name}</span>
                        {spScopeBadge && (
                          <span className="shrink-0 rounded bg-emerald-100 px-1 py-0.2 text-[9px] font-semibold text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300">
                            {spScopeBadge}
                          </span>
                        )}
                        {spThreadCount > 0 && (
                          <span className="shrink-0 font-mono text-[10px] text-slate-400 tabular-nums">
                            {spThreadCount}
                          </span>
                        )}
                        {busyPartSet?.has(p.id) && (
                          <span
                            className="inline-block h-1.5 w-1.5 shrink-0 animate-pulse rounded-full bg-emerald-500"
                            aria-label="Updating in background"
                            title="Updating in background"
                          />
                        )}
                        {(p.publishedHolo?.proved || p.sealedDraft?.proved) && (
                          <ShieldCheck
                            className="h-3.5 w-3.5 shrink-0 text-emerald-600 dark:text-emerald-400"
                            aria-label="Verified"
                          />
                        )}
                      </button>
                      <button
                        type="button"
                        aria-label={`Delete Space ${p.draft.name}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          onDeletePrism(p.id);
                        }}
                        className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md text-slate-400 opacity-0 hover:bg-red-100 hover:text-red-700 group-hover:opacity-100 focus-visible:opacity-100 dark:hover:bg-red-950/60 dark:hover:text-red-300 transition-opacity"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  );
                })
              )}
            </div>
          )}
        </section>

        {/* Section 3: Global MediaType Galleries */}
        <section
          aria-label="Galleries"
          className="flex shrink-0 flex-col overflow-hidden p-3"
        >
          <div className="mb-1.5 flex items-center justify-between">
            <button
              type="button"
              aria-expanded={galleriesExpanded}
              onClick={() => setGalleriesExpanded((prev) => !prev)}
              className="inline-flex items-center gap-1 text-xs font-semibold tracking-tight text-slate-700 hover:text-slate-950 dark:text-slate-300 dark:hover:text-white"
            >
              {galleriesExpanded ? (
                <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
              ) : (
                <ChevronRight className="h-3.5 w-3.5 text-slate-400" />
              )}
              <span>Galleries</span>
            </button>
          </div>

          {galleriesExpanded && (
            <nav aria-label="Media Galleries" className="space-y-0.5">
              {MEDIA_GALLERIES.map((g) => {
                const isActive = activeView.kind === 'gallery' && activeView.mediaType === g.mediaType;
                const count = galleryCounts[g.mediaType] ?? 0;
                const Icon =
                  g.mediaType === 'picture'
                    ? ImageIcon
                    : g.mediaType === 'video'
                      ? Video
                      : g.mediaType === 'audio'
                        ? Music
                        : g.mediaType === 'written-work'
                          ? FileText
                          : g.mediaType === 'interactive-game'
                            ? Gamepad2
                            : g.mediaType === 'research-program'
                              ? FlaskConical
                              : Wrench;
                return (
                  <button
                    key={g.mediaType}
                    type="button"
                    onClick={() => {
                      onSelectGallery(g.mediaType);
                      onCloseMobile();
                    }}
                    className={`flex w-full items-center justify-between rounded-lg px-2 py-1.5 text-left text-[13px] transition-colors ${
                      isActive
                        ? 'bg-emerald-50 font-medium text-emerald-950 dark:bg-emerald-950/50 dark:text-emerald-200'
                        : 'text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800/70'
                    }`}
                  >
                    <span className="inline-flex items-center gap-2 truncate">
                      <Icon className="h-3.5 w-3.5 shrink-0 text-slate-500 dark:text-slate-400" />
                      <span className="truncate">{g.label}</span>
                      {busyMediaTypes?.has(g.mediaType) && (
                        <span
                          className="inline-block h-1.5 w-1.5 shrink-0 animate-pulse rounded-full bg-emerald-500"
                          aria-label="Refining in background"
                          title="Refining in background"
                        />
                      )}
                    </span>
                    {count > 0 && (
                      <span className="font-mono text-[10px] text-slate-400 tabular-nums">
                        {count}
                      </span>
                    )}
                  </button>
                );
              })}
            </nav>
          )}
        </section>
      </div>

      <div className="border-t border-slate-200 p-3.5 dark:border-slate-800">
        <div className="flex items-baseline gap-1.5 truncate text-xs font-semibold text-slate-900 dark:text-slate-100">
          <span>VerdantUI</span>
          {VERDANTUI_VERSION && (
            <span
              data-testid="verdantui-version"
              className="font-mono text-[10px] font-normal text-slate-500 tabular-nums dark:text-slate-400"
            >
              v{VERDANTUI_VERSION}
            </span>
          )}
        </div>
        <div className="mt-0.5 truncate text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
          {isActivelyStreaming
            ? `Streaming · ${progressPercent}%`
            : streamingConsent === 'paused'
              ? 'Offline only · Private'
              : 'Private · On-device'}
        </div>

        <div className="mt-3">
          <button
            type="button"
            onClick={() => {
              onCloseMobile();
              onOpenInspector();
            }}
            className="inline-flex h-8 w-full items-center justify-center gap-1.5 rounded-md border border-slate-200 bg-white px-2.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
          >
            <SlidersHorizontal className="h-3.5 w-3.5" />
            <span>Settings</span>
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden w-[264px] shrink-0 border-r border-slate-200 lg:block dark:border-slate-800">
        {sidebarContent}
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div
            className="fixed inset-0 bg-slate-950/40"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative z-10 flex h-full w-72 max-w-[82vw] border-r border-slate-200 shadow-xl dark:border-slate-800">
            {sidebarContent}
          </aside>
        </div>
      )}
    </>
  );
};
