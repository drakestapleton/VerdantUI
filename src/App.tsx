/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import {
  Suspense,
  lazy,
  memo,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
  type ComponentProps,
  type FC,
} from 'react';
import { Menu, MessageSquare, Moon, SlidersHorizontal, Sun } from 'lucide-react';
import { AppInitializingScreen } from './components/AppInitializingScreen';
import { MessagingWorkspace } from './components/MessagingWorkspace';
import { PrismSurfaceShell } from './components/PrismSurfaceShell';
import { SettingsDrawer } from './components/SettingsDrawer';
import { ThreadSidebar } from './components/ThreadSidebar';
import {
  deriveAppInitializationState,
  isVerdantUsableForConsent,
} from './engine/appInitialization';

const VTensorInspector = lazy(() =>
  import('./components/VTensorInspector').then((m) => ({ default: m.VTensorInspector })),
);
const VerdantUISpaceView = lazy(() =>
  import('./components/VerdantUISpaceView').then((m) => ({ default: m.VerdantUISpaceView })),
);
declare const __VERDANTUI_VERSION__: string | undefined;
const VERDANT_UI_VERSION: string = typeof __VERDANTUI_VERSION__ === 'string' ? __VERDANTUI_VERSION__ : '';
const VerdantStudioView = lazy(() =>
  import('./components/VerdantStudioView').then((m) => ({ default: m.VerdantStudioView })),
);
const GalleryView = lazy(() =>
  import('./components/GalleryView').then((m) => ({ default: m.GalleryView })),
);
import { createVerdantClientTools } from './engine/cognitiveObserver';
import {
  GALLERY_LABEL_BY_TYPE,
  type ContentArtifactRecord,
  type GalleryMediaType,
} from './engine/contentGalleryStore';
import type { ContentStreamCatalogStore } from './engine/contentStreamCatalog';
import { isInternalBootstrapModel } from './engine/modelCatalog';
import {
  galleryPrismId,
  VERDANT_HOME_PRISM_ID,
  VERDANT_SETTINGS_PRISM_ID,
  type PrismSurfaceMode,
} from './engine/observerUiSynthesizer';
import type { VerdantPrismProject } from './engine/prismStudio';
import { getVerdantHostingPeer } from './engine/verdantHostingPeer';
import { getVerdantMessagingStore } from './engine/verdantMessagingStore';
import { VERDANT_UI_SPACE_ID } from './engine/verdantUiProgram';
import { getVerdantRootPrismRuntime } from './engine/verdantRootPrism';
import { getVerdantLiveChannel } from './engine/verdantLiveChannel';
import type { LlamaVTensorWorkerClient } from './engine/workerClient';

const StreamsStatusPill: FC<{
  readonly workerClient: LlamaVTensorWorkerClient;
  readonly contentStreams: ContentStreamCatalogStore;
  readonly onOpenStreams: () => void;
}> = memo(({ workerClient, contentStreams, onOpenStreams }) => {
  const summary = useSyncExternalStore(
    useCallback((cb) => workerClient.subscribeHeaderSummary(cb), [workerClient]),
    useCallback(() => workerClient.getHeaderSummary(), [workerClient]),
  );
  const streamsSnap = useSyncExternalStore(
    useCallback((cb) => contentStreams.subscribe(cb), [contentStreams]),
    useCallback(() => contentStreams.getSnapshot(), [contentStreams]),
  );
  const consent = summary.streamingConsent;
  const streamActive = consent === 'accepted';
  const isStreaming = summary.status === 'downloading' || summary.status === 'loading';
  const hasError = streamActive && summary.errorMessage !== null;
  const isWarming =
    streamActive &&
    !isStreaming &&
    !hasError &&
    summary.backgroundPrewarmActive &&
    summary.backgroundPrewarmPercent < 100;
  const statusLabel = isStreaming
    ? `${summary.progressPercent}%`
    : consent === 'paused'
      ? 'Offline'
      : consent === 'pending'
        ? 'Setup'
        : hasError
          ? 'Retry'
          : isWarming
            ? `Warming ${summary.backgroundPrewarmPercent}%`
            : streamsSnap.enabledCount > 0
              ? `${streamsSnap.enabledCount} on`
              : 'Active';

  return (
    <button
      type="button"
      data-testid="streams-status-pill"
      title={
        consent === 'paused'
          ? 'Offline-only mode is active. Open Settings to manage content streams.'
          : consent === 'pending'
            ? 'Confirm browser streaming or open Settings to manage content streams.'
            : isWarming
              ? `Ready to chat while warming in the background (${summary.backgroundPrewarmPercent}%). Open Settings to manage.`
              : `Browser streaming active (${streamsSnap.enabledCount} content streams enabled). Open Settings to manage.`
      }
      onClick={onOpenStreams}
      className={`inline-flex h-9 items-center gap-2 rounded-lg border px-2.5 sm:px-3 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
        streamActive
          ? 'border-emerald-700/40 bg-emerald-50 text-emerald-950 hover:bg-emerald-100/80 dark:border-emerald-500/40 dark:bg-emerald-950/50 dark:text-emerald-200 dark:hover:bg-emerald-950/80'
          : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-300 dark:hover:bg-slate-800'
      }`}
    >
      <span
        className={`inline-block h-2 w-2 rounded-full ${
          !streamActive
            ? 'bg-slate-400 dark:bg-slate-500'
            : hasError
              ? 'bg-red-500'
              : isStreaming
                ? 'animate-pulse bg-emerald-500'
                : 'bg-emerald-600 dark:bg-emerald-400'
        }`}
      />
      <span>Streams</span>
      <span className="font-mono text-[11px] tabular-nums opacity-80">{statusLabel}</span>
    </button>
  );
});

const SubscribedAppInitializingOverlay: FC<{
  readonly workerClient: LlamaVTensorWorkerClient;
  readonly storesHydrated: boolean;
  readonly onAcceptConsent: () => void;
  readonly onRetry: () => void;
  readonly onUseOfflineOnly: () => void;
}> = memo(({ workerClient, storesHydrated, onAcceptConsent, onRetry, onUseOfflineOnly }) => {
  const summary = useSyncExternalStore(
    useCallback((cb) => workerClient.subscribeHeaderSummary(cb), [workerClient]),
    useCallback(() => workerClient.getHeaderSummary(), [workerClient]),
  );
  const [unlockedForConsent, setUnlockedForConsent] = useState<'accepted' | 'paused' | null>(null);

  const usable = isVerdantUsableForConsent({
    streamingConsent: summary.streamingConsent,
    engineStatus: summary.status,
    modelId: summary.modelId,
    storesHydrated,
    contextWarmed: summary.contextWarmed,
    prewarmPhase: summary.backgroundPrewarmPhase,
  });

  useEffect(() => {
    if (summary.streamingConsent === 'pending') {
      if (unlockedForConsent !== null) setUnlockedForConsent(null);
      return;
    }
    if (usable && unlockedForConsent !== summary.streamingConsent) {
      setUnlockedForConsent(summary.streamingConsent);
    }
  }, [summary.streamingConsent, usable, unlockedForConsent]);

  const sessionUnlocked =
    summary.streamingConsent !== 'pending' &&
    (unlockedForConsent === summary.streamingConsent || (unlockedForConsent !== null && usable));

  const view = useMemo(
    () =>
      deriveAppInitializationState({
        streamingConsent: summary.streamingConsent,
        engineStatus: summary.status,
        progressPercent: summary.progressPercent,
        initStatusDetail: summary.initStatusDetail,
        modelId: summary.modelId,
        errorMessage: summary.errorMessage,
        storesHydrated,
        prewarmActive: summary.backgroundPrewarmActive,
        prewarmPercent: summary.backgroundPrewarmPercent,
        prewarmPhase: summary.backgroundPrewarmPhase,
        prewarmBytesPerSec: summary.backgroundPrewarmBps,
        prewarmEtaSeconds: summary.backgroundPrewarmEtaSec,
        prewarmError: summary.backgroundPrewarmError,
        contextWarmed: summary.contextWarmed,
        sessionUnlocked,
      }),
    [
      summary.streamingConsent,
      summary.status,
      summary.progressPercent,
      summary.initStatusDetail,
      summary.modelId,
      summary.errorMessage,
      summary.backgroundPrewarmActive,
      summary.backgroundPrewarmPercent,
      summary.backgroundPrewarmPhase,
      summary.backgroundPrewarmBps,
      summary.backgroundPrewarmEtaSec,
      summary.backgroundPrewarmError,
      summary.contextWarmed,
      storesHydrated,
      sessionUnlocked,
    ],
  );

  return (
    <AppInitializingScreen
      view={view}
      onAcceptConsent={onAcceptConsent}
      onRetry={onRetry}
      onUseOfflineOnly={onUseOfflineOnly}
    />
  );
});

const SubscribedThreadSidebar: FC<
  Omit<ComponentProps<typeof ThreadSidebar>, 'engineState' | 'headerSummary'> & {
    readonly workerClient: LlamaVTensorWorkerClient;
  }
> = memo(({ workerClient, ...rest }) => {
  const headerSummary = useSyncExternalStore(
    useCallback((cb) => workerClient.subscribeHeaderSummary(cb), [workerClient]),
    useCallback(() => workerClient.getHeaderSummary(), [workerClient]),
  );
  return <ThreadSidebar {...rest} headerSummary={headerSummary} />;
});

const SubscribedStudioView: FC<
  Omit<ComponentProps<typeof VerdantStudioView>, 'engineState'> & {
    readonly workerClient: LlamaVTensorWorkerClient;
  }
> = ({ workerClient, ...rest }) => {
  const engineState = useSyncExternalStore(
    useCallback((cb) => workerClient.subscribeStore(cb), [workerClient]),
    useCallback(() => workerClient.getState(), [workerClient]),
  );
  return <VerdantStudioView {...rest} workerClient={workerClient} engineState={engineState} />;
};

const SubscribedVTensorInspector: FC<
  Omit<ComponentProps<typeof VTensorInspector>, 'engineState'> & {
    readonly workerClient: LlamaVTensorWorkerClient;
  }
> = ({ workerClient, ...rest }) => {
  const engineState = useSyncExternalStore(
    useCallback((cb) => workerClient.subscribeStore(cb), [workerClient]),
    useCallback(() => workerClient.getState(), [workerClient]),
  );
  return <VTensorInspector {...rest} engineState={engineState} />;
};

const THEME_STORAGE_KEY = 'vtensor-assistant:theme:v1';

function readInitialDarkMode(): boolean {
  if (typeof window === 'undefined' || typeof window.localStorage === 'undefined') {
    return false;
  }
  try {
    return window.localStorage.getItem(THEME_STORAGE_KEY) === 'dark';
  } catch {
    return false;
  }
}

type ActiveWorkspaceView =
  | { readonly kind: 'thread' }
  | { readonly kind: 'prism'; readonly prismId: string; readonly mode: 'studio' | 'app' }
  | { readonly kind: 'gallery'; readonly mediaType: GalleryMediaType }
  | { readonly kind: 'settings' }
  | { readonly kind: 'verdantui-space' };

export default function App() {
  // Single live Root Verdant Prism Runtime (`verdant-ui-root`) rendered by the Observer
  // and maintained by Verdant Studio — decouples ALL inference & synthesis from view mounting.
  const rootPrism = useMemo(() => getVerdantRootPrismRuntime(), []);
  const {
    workerClient,
    observerBus,
    prismStore,
    galleryStore,
    contentStreams,
    expertRegistry,
    prismPool,
  } = rootPrism;
  const getPrismBuildClient = useCallback(
    () => rootPrism.getPrismBuildClient(),
    [rootPrism],
  );
  const getStudioChatBridge = useCallback(
    () => rootPrism.getStudioChatBridge(),
    [rootPrism],
  );

  const appShellSummary = useSyncExternalStore(
    useCallback((cb) => workerClient.subscribeAppShellSummary(cb), [workerClient]),
    useCallback(() => workerClient.getAppShellSummary(), [workerClient]),
  );
  const [prisms, setPrisms] = useState<readonly VerdantPrismProject[]>(() => prismStore.list());
  const [galleryArtifacts, setGalleryArtifacts] = useState<readonly ContentArtifactRecord[]>(() =>
    galleryStore.listAll(),
  );
  const [activeView, setActiveView] = useState<ActiveWorkspaceView>(() => {
    if (typeof window !== 'undefined') {
      const cont = (window as unknown as { __VERDANT_HOT_CONTINUITY__?: { activeView?: ActiveWorkspaceView } })
        .__VERDANT_HOT_CONTINUITY__;
      if (cont?.activeView) return cont.activeView;
    }
    return { kind: 'thread' };
  });
  const [surfaceMode, setSurfaceMode] = useState<PrismSurfaceMode>('preview');
  const [userTypingInSurface, setUserTypingInSurface] = useState(false);
  const [viewportSize, setViewportSize] = useState<{ width: number; height: number }>(() => ({
    width: typeof window !== 'undefined' ? window.innerWidth : 1280,
    height: typeof window !== 'undefined' ? window.innerHeight : 800,
  }));
  const [prismToast, setPrismToast] = useState<{ title: string; body: string } | null>(null);
  const [debugPanelOpen, setDebugPanelOpen] = useState(false);
  const debugMode = useMemo(() => {
    if (typeof window === 'undefined') return false;
    return new URLSearchParams(window.location.search).get('debug') === '1';
  }, []);
  const [mobileSidebarOpen, setMobileSidebarOpen] = useState(false);
  const [newThreadModalOpen, setNewThreadModalOpen] = useState(false);
  const [contactsModalOpen, setContactsModalOpen] = useState(false);
  const [darkMode, setDarkMode] = useState<boolean>(readInitialDarkMode);
  const [storesHydrated, setStoresHydrated] = useState<boolean>(() => {
    if (typeof window !== 'undefined') {
      const cont = (window as unknown as { __VERDANT_HOT_CONTINUITY__?: { hydrated?: boolean } })
        .__VERDANT_HOT_CONTINUITY__;
      if (cont?.hydrated) return true;
    }
    return false;
  });

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const win = window as unknown as {
      __VERDANT_HOT_CONTINUITY__?: { hydrated?: boolean; activeView?: ActiveWorkspaceView };
    };
    win.__VERDANT_HOT_CONTINUITY__ = {
      ...(win.__VERDANT_HOT_CONTINUITY__ ?? {}),
      hydrated: storesHydrated || Boolean(win.__VERDANT_HOT_CONTINUITY__?.hydrated),
      activeView,
    };
  }, [activeView, storesHydrated]);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const onResize = () =>
      setViewportSize({ width: window.innerWidth, height: window.innerHeight });
    window.addEventListener('resize', onResize);
    return () => window.removeEventListener('resize', onResize);
  }, []);

  // Reset surface mode back to Preview when switching between Prisms
  useEffect(() => {
    setSurfaceMode('preview');
    setUserTypingInSurface(false);
  }, [activeView.kind, activeView.kind === 'prism' ? activeView.prismId : activeView.kind === 'gallery' ? activeView.mediaType : '']);

  const publishedPrisms = useMemo(
    () => prismStore.listPublishedSummaries(),
    // Recompute whenever `prisms` state updates
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [prismStore, prisms],
  );

  // Sync owned Prisms into the unified possession model, expert registry, and global gallery index
  // cleanly in an effect (NEVER mutate/emit stores synchronously during render!).
  useEffect(() => {
    workerClient.cognitiveObserver.syncPublishedPrisms(prisms);
    expertRegistry.syncPrismsAsExperts(prisms);
    galleryStore.syncFromPrisms(prisms);
  }, [workerClient, expertRegistry, galleryStore, prisms]);

  // Pure derived workspace views (zero store mutations during render)
  const { visiblePublishedPrisms, spacePrisms, galleryCounts } = useMemo(() => {
    const activeSpace = workerClient.cognitiveObserver.possession.getActiveCompartmentId();
    const spacesOnly = prisms.filter(
      (p) => (p.declaration?.view?.proceduralOrgan?.mediaType ?? p.declaration?.concept.mediaType) === 'space',
    );
    const counts: Record<GalleryMediaType, number> = {
      picture: 0,
      video: 0,
      audio: 0,
      'written-work': 0,
      'interactive-game': 0,
      'research-program': 0,
      'tool-organ': 0,
    };
    for (const rec of galleryArtifacts) {
      counts[rec.mediaType] += 1;
    }
    return {
      visiblePublishedPrisms: workerClient.cognitiveObserver.getVisiblePublishedPrismsForSpace(
        publishedPrisms,
        activeSpace,
      ),
      spacePrisms: spacesOnly,
      galleryCounts: counts,
    };
  }, [workerClient, prisms, publishedPrisms, galleryArtifacts]);

  // Couple Living Training Basis user facets into VerdantCognitiveObserver active inference
  useEffect(() => {
    workerClient.cognitiveObserver.setUserBasisFacetsProvider(() =>
      expertRegistry.basis.getUserFacetsQ10(),
    );
    return () => {
      workerClient.cognitiveObserver.setUserBasisFacetsProvider(null);
    };
  }, [workerClient, expertRegistry]);

  // Register downloaded/resident neural weight experts into the unified VerdantUI model
  useEffect(() => {
    if (appShellSummary.model && !isInternalBootstrapModel(appShellSummary.model.id)) {
      const storedEntry = appShellSummary.opfsStorage?.storedModels.find(
        (m) => m.modelId === appShellSummary.model!.id,
      );
      expertRegistry.registerNeuralWeightExpert({
        modality: 'language',
        modelId: appShellSummary.model.id,
        label: appShellSummary.model.displayName,
        residency: 'hot-vtensor',
        residentBytes: storedEntry?.byteLength ?? 0,
      });
    }
    for (const stored of appShellSummary.opfsStorage?.storedModels ?? []) {
      const mod = /whisper/i.test(stored.modelId)
        ? 'speech'
        : /vision|mmproj|siglip|vlm/i.test(stored.modelId)
          ? 'vision'
          : /sdxs|taesd/i.test(stored.modelId)
            ? 'image-neural'
            : 'language';
      expertRegistry.registerNeuralWeightExpert({
        modality: mod,
        modelId: stored.modelId,
        label: stored.modelId,
        residency: appShellSummary.model?.id === stored.modelId ? 'hot-vtensor' : 'warm-opfs',
        residentBytes: stored.byteLength,
      });
    }
  }, [appShellSummary.model, appShellSummary.opfsStorage, expertRegistry]);

  const uiStateRef = useRef({
    activeView: 'thread',
    surfaceMode: 'preview' as PrismSurfaceMode,
    darkMode: false,
    storesHydrated: false,
  });
  uiStateRef.current = {
    activeView:
      activeView.kind === 'prism'
        ? `prism:${activeView.prismId}`
        : activeView.kind === 'gallery'
          ? `gallery:${activeView.mediaType}`
          : activeView.kind,
    surfaceMode,
    darkMode,
    storesHydrated,
  };

  useEffect(() => {
    let toastTimer: ReturnType<typeof setTimeout> | null = null;
    rootPrism.setNavigationCallbacks({
      onOpenHome: () => setActiveView({ kind: 'thread' }),
      onOpenSettings: () => setActiveView({ kind: 'settings' }),
      onOpenPrism: (prismId, mode) => setActiveView({ kind: 'prism', prismId, mode: mode ?? 'app' }),
      onOpenGallery: (mediaType) => setActiveView({ kind: 'gallery', mediaType }),
      onSetSurfaceMode: (mode) => setSurfaceMode(mode),
      onSetDarkMode: (dark) => setDarkMode(dark),
      onSetStreamingConsent: (next) => workerClient.setStreamingConsent(next),
      onGetUiState: () => uiStateRef.current,
    });
    prismPool.setCallbacks({
      onNotify: ({ title, body }) => {
        setPrismToast({ title, body });
        if (toastTimer) clearTimeout(toastTimer);
        toastTimer = setTimeout(() => setPrismToast(null), 3500);
      },
      onOpenPrism: (prismId) => {
        setActiveView({ kind: 'prism', prismId, mode: 'app' });
      },
    });
    const unsubStore = prismStore.subscribe(setPrisms);
    const unsubGallery = galleryStore.subscribe(setGalleryArtifacts);
    void Promise.all([
      prismStore.hydrate(),
      galleryStore.hydrate(),
      contentStreams.hydrate(),
      expertRegistry.basis.hydrate(),
    ])
      .then(() => {
        galleryStore.syncFromPrisms(prismStore.list());
        expertRegistry.syncPrismsAsExperts(prismStore.list());
      })
      .finally(() => {
        setStoresHydrated(true);
      });
    const unsubBus = observerBus.subscribe((ev) => {
      if (ev.endpointKind === 'prism') {
        workerClient.cognitiveObserver.recordSensoryEvent(ev);
      }
    });
    // Start real-time Verdant live channel (SSE + BroadcastChannel + Blank Frame bridge, zero reloads)
    getVerdantLiveChannel().start();
    return () => {
      if (toastTimer) clearTimeout(toastTimer);
      unsubStore();
      unsubGallery();
      unsubBus();
    };
  }, [rootPrism, prismStore, galleryStore, contentStreams, expertRegistry, observerBus, workerClient, prismPool]);

  useEffect(() => {
    workerClient.cognitiveObserver.setModalityResidencyProvider(() => {
      const st = workerClient.getState();
      const loadedModel = st.model !== null && !isInternalBootstrapModel(st.model.id);
      const mm = st.multimodalTelemetry;
      const activeMods = mm?.activeModalities ?? [];
      return {
        language: loadedModel,
        image: activeMods.includes('image-synthesis') || st.cachedModelIds.includes('sdxs-512-q8-taesd'),
        vision: activeMods.includes('vision') || st.cachedModelIds.includes('smolvlm2-256m-mmproj'),
        audio: activeMods.includes('audio') || st.cachedModelIds.includes('whisper-tiny-en-q8'),
        basis: expertRegistry.basis.snapshot().adaptationSteps > 0,
      };
    });
    return () => {
      workerClient.cognitiveObserver.setModalityResidencyProvider(null);
    };
  }, [workerClient, expertRegistry]);

  useEffect(() => {
    if (!workerClient.getState().model) {
      void workerClient.bootInitialModel().catch(() => {
        // Error state is surfaced via scoped header/thread subscriptions
      });
    }
  }, [workerClient]);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const mq = window.matchMedia('(max-width: 1279px)');
    const sync = (matches: boolean) => {
      if (matches) {
        setDebugPanelOpen(false);
      }
    };
    sync(mq.matches);
    const handler = (e: MediaQueryListEvent) => sync(e.matches);
    mq.addEventListener('change', handler);
    return () => mq.removeEventListener('change', handler);
  }, []);

  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, darkMode ? 'dark' : 'light');
    } catch {
      // Ignore storage error
    }
  }, [darkMode]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (mobileSidebarOpen) {
        setMobileSidebarOpen(false);
        return;
      }
      if (debugPanelOpen && typeof window !== 'undefined' && window.innerWidth < 1280) {
        setDebugPanelOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [mobileSidebarOpen, debugPanelOpen]);

  const handleClearHarness = useCallback(() => {
    workerClient.setImportedHarness(null);
  }, [workerClient]);

  const handleSetStreamingConsent = useCallback(
    (next: 'accepted' | 'paused') => {
      void workerClient.setStreamingConsent(next).catch(() => {});
    },
    [workerClient],
  );

  const handleOpenStreamsSettings = useCallback(() => {
    setActiveView({ kind: 'settings' });
  }, []);

  const handleCancelDownload = useCallback(() => {
    void workerClient.setStreamingConsent('paused').catch(() => {});
  }, [workerClient]);

  const handleRetryLoad = useCallback(() => {
    void workerClient.retryLastLoad().catch(() => {});
  }, [workerClient]);

  const handleToggleInspector = useCallback(() => {
    setActiveView((prev) => (prev.kind === 'settings' ? { kind: 'thread' } : { kind: 'settings' }));
  }, []);

  const handleClearCache = useCallback(async () => {
    await workerClient.clearModelCache();
  }, [workerClient]);

  const handleRunConformance = useCallback(async () => {
    await workerClient.runConformanceCheck();
  }, [workerClient]);

  const handleCreateSpace = useCallback(() => {
    void getStudioChatBridge()
      .then((bridge) =>
        bridge.manageSpacesAndPrisms({
          action: 'create',
          name: `Space ${spacePrisms.length + 1}`,
        }),
      )
      .then((res) => {
        setActiveView({ kind: 'prism', prismId: res.prismId, mode: 'studio' });
      });
  }, [getStudioChatBridge, spacePrisms.length]);

  // The Verdant Studio utility: anyone starts their own Verdant Prism from a blank Studio draft.
  const handleOpenVerdantStudio = useCallback(() => {
    void getStudioChatBridge()
      .then((bridge) => bridge.createArtifactFromPrompt({ prompt: 'Create a new Verdant Prism' }))
      .then((res) => {
        setActiveView({ kind: 'prism', prismId: res.prismId, mode: 'studio' });
      });
  }, [getStudioChatBridge]);

  const handleCreateInGallery = useCallback(
    (mediaType: GalleryMediaType) => {
      void getStudioChatBridge()
        .then((bridge) =>
          bridge.createArtifactFromPrompt({
            prompt: `Create a new ${GALLERY_LABEL_BY_TYPE[mediaType].toLowerCase()}`,
            forcedMediaType: mediaType,
          }),
        )
        .then((res) => {
          setActiveView({ kind: 'prism', prismId: res.prismId, mode: 'studio' });
        });
    },
    [getStudioChatBridge],
  );

  const handleCreateFromGalleryPrompt = useCallback(
    async (mediaType: GalleryMediaType, prompt: string): Promise<string> => {
      const bridge = await getStudioChatBridge();
      const res = await bridge.createArtifactFromPrompt({
        prompt,
        forcedMediaType: mediaType,
      });
      setActiveView({ kind: 'prism', prismId: res.prismId, mode: 'studio' });
      return `Created "${res.prismName}" in ${GALLERY_LABEL_BY_TYPE[mediaType]}.`;
    },
    [getStudioChatBridge],
  );

  const activePartId =
    activeView.kind === 'prism'
      ? activeView.prismId
      : activeView.kind === 'gallery'
        ? galleryPrismId(activeView.mediaType)
        : activeView.kind === 'settings'
          ? VERDANT_SETTINGS_PRISM_ID
          : activeView.kind === 'verdantui-space'
            ? VERDANT_UI_SPACE_ID
            : VERDANT_HOME_PRISM_ID;

  // Shift focus pointer and salience priority inside the unified root runtime without aborting sibling parts
  useEffect(() => {
    rootPrism.setFocusPart(activePartId, userTypingInSurface);
  }, [rootPrism, activePartId, userTypingInSurface]);

  const busyBackgroundParts = useSyncExternalStore(
    useCallback((cb) => rootPrism.subscribeActiveTaskIds(cb), [rootPrism]),
    useCallback(() => rootPrism.getActiveBusyPartIds(), [rootPrism]),
  );

  const busyMediaTypes = useMemo(() => {
    const set = new Set<GalleryMediaType>();
    for (const partId of busyBackgroundParts) {
      const rec = galleryStore.get(partId);
      if (rec) {
        set.add(rec.mediaType);
        continue;
      }
      const p = prisms.find((item) => item.id === partId);
      const mt = p?.declaration?.view?.proceduralOrgan?.mediaType ?? p?.declaration?.concept.mediaType;
      if (mt && mt !== 'space') {
        set.add(mt);
      }
    }
    return set;
  }, [busyBackgroundParts, galleryStore, prisms]);

  const handleSelectSystemPrism = useCallback(
    (prismId: string) => {
      if (prismId === VERDANT_HOME_PRISM_ID) {
        setActiveView({ kind: 'thread' });
        return;
      }
      if (prismId === VERDANT_SETTINGS_PRISM_ID) {
        setActiveView({ kind: 'settings' });
        return;
      }
      if (prismId.startsWith('verdant-part-gallery-')) {
        const mt = prismId.slice('verdant-part-gallery-'.length) as GalleryMediaType;
        setActiveView({ kind: 'gallery', mediaType: mt });
        return;
      }
      const existing = prismStore.get(prismId);
      if (existing) {
        setActiveView({
          kind: 'prism',
          prismId: existing.id,
          mode: existing.published ? 'app' : 'studio',
        });
      }
    },
    [prismStore],
  );

  const handleAssignToSpace = useCallback(
    (artifactId: string, spaceId: string) => {
      galleryStore.assignToSpace(artifactId, spaceId);
      void import('./engine/studioChatBridge').then(({ syncSpacePrismView }) =>
        syncSpacePrismView(spaceId, {
          store: prismStore,
          galleries: galleryStore,
          observer: workerClient.cognitiveObserver,
          registry: expertRegistry,
        }),
      );
    },
    [galleryStore, prismStore, workerClient, expertRegistry],
  );

  const handleImportHoloFile = useCallback(
    async (file: File) => {
      try {
        const bytes = new Uint8Array(await file.arrayBuffer());
        if (bytes[0] === 0x7b) {
          const imported = await prismStore.importHolo(new TextDecoder().decode(bytes), false);
          setActiveView({ kind: 'prism', prismId: imported.id, mode: 'studio' });
          return;
        }
        const buildClient = await getPrismBuildClient();
        const verified = await buildClient.verifyArchive({ holoBytes: bytes });
        if (!verified.identitiesVerified) {
          setPrismToast({ title: 'Import refused', body: `${file.name} failed integrity verification.` });
          return;
        }
        const imported = await prismStore.importBinaryHolo(bytes, verified, true);
        setActiveView({ kind: 'prism', prismId: imported.id, mode: 'app' });
        setPrismToast({
          title: `Verified ${verified.name}`,
          body: `${verified.vectorsPassed}/${verified.vectorsTotal} verification checks passed.`,
        });
      } catch (err) {
        setPrismToast({
          title: 'Import failed',
          body: err instanceof Error ? err.message : String(err),
        });
      }
    },
    [getPrismBuildClient, prismStore],
  );

  const handleSelectPrism = useCallback((prismId: string, mode: 'studio' | 'app') => {
    setActiveView({ kind: 'prism', prismId, mode });
  }, []);

  const handleDeletePrism = useCallback(
    (prismId: string) => {
      prismPool.evictPrism(prismId);
      void prismStore.delete(prismId).then(() => {
        setActiveView((prev) =>
          prev.kind === 'prism' && prev.prismId === prismId ? { kind: 'thread' } : prev,
        );
      });
    },
    [prismStore, prismPool],
  );

  const focusedPrism =
    activeView.kind === 'prism'
      ? prisms.find((p) => p.id === activeView.prismId) ?? null
      : null;

  // Procedurally synthesize the Root Prism & active part via 2-tier cached layout projection
  const observerFrame = useMemo(
    () =>
      rootPrism.getObserverFrame({
        activeView,
        focusedPrism,
        prisms,
        surfaceMode,
        viewportWidthPx: viewportSize.width,
        viewportHeightPx: viewportSize.height,
        darkMode,
        userTyping: userTypingInSurface,
      }),
    [
      rootPrism,
      activeView,
      focusedPrism,
      prisms,
      surfaceMode,
      viewportSize.width,
      viewportSize.height,
      darkMode,
      userTypingInSurface,
    ],
  );

  const settingsActive = activeView.kind === 'settings';
  const liveChannel = getVerdantLiveChannel();
  const liveSnap = useSyncExternalStore(liveChannel.subscribe, liveChannel.getSnapshot);
  const messagingStore = getVerdantMessagingStore();
  const messagingSnap = useSyncExternalStore(
    messagingStore.subscribe,
    messagingStore.getSnapshot,
  );
  const messagingAttentionCount =
    messagingSnap.totalUnread + messagingSnap.totalPendingApprovals;
  const liveSurfaceTitle = liveSnap.state?.composition?.surface?.title || 'VerdantUI';

  // Keep worker activeThreadId and Observer stage-binding synced with selected Messaging thread
  useEffect(() => rootPrism.bindThreadSelectionSource(messagingStore), [rootPrism, messagingStore]);

  // Boot the always-on VE-82..86 browser hosting peer (`window.verdantKernel` + OPFS custody)
  useEffect(() => {
    getVerdantHostingPeer();
  }, []);

  // Keep verified client tools registered directly on workerClient without legacy chat runtime wrapper
  useEffect(() => {
    const clientTools = createVerdantClientTools(
      () => {
        const s = workerClient.getState();
        return {
          model: s.model,
          telemetry: s.telemetry,
          opfsStorage: s.opfsStorage,
          lastTokensPerSec: s.lastTokensPerSec,
        };
      },
      {
        prisms: visiblePublishedPrisms,
        dispatchPrism: (prismId, payload, signal) =>
          prismPool.dispatchPublishedPrism(prismId, payload, { signal }),
      },
      {
        recallTurns: (q) =>
          workerClient.cognitiveContext.recallTurns(workerClient.getActiveThreadId(), q),
      },
      () => workerClient.cognitiveObserver.possession.getActiveCompartmentId(),
      getStudioChatBridge,
      expertRegistry,
    );
    workerClient.setActiveToolRegistry(clientTools);
  }, [workerClient, visiblePublishedPrisms, prismPool, getStudioChatBridge, expertRegistry]);

  return (
    <div
      data-root-prism-id={observerFrame.rootPrism.id}
      data-synthesis-digest={observerFrame.synthesisDigest.slice(0, 12)}
      style={observerFrame.directive.tokens as React.CSSProperties}
      className="flex h-screen w-screen flex-col overflow-hidden bg-[#F8F9FA] text-slate-900 dark:bg-[#0B0F14] dark:text-slate-100"
    >
      {/* Top Bar Contract: Single-line brand wordmark on left, concise workspace actions on right */}
      <header className="flex h-14 shrink-0 items-center justify-between gap-3 border-b border-slate-200 bg-white px-3.5 sm:px-5 dark:border-slate-800 dark:bg-[#0F141C]">
        <div className="flex min-w-0 items-center gap-2.5">
          <button
            type="button"
            onClick={() => setMobileSidebarOpen(true)}
            aria-label="Open conversation threads"
            className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50 lg:hidden dark:border-slate-800 dark:text-slate-300 dark:hover:bg-slate-800"
          >
            <Menu className="h-4 w-4" />
          </button>
          <button
            type="button"
            onClick={() => setActiveView({ kind: 'thread' })}
            data-testid="verdant-brand-title"
            className="font-display text-[15px] font-bold tracking-tight text-slate-950 whitespace-nowrap truncate hover:opacity-80 dark:text-white"
          >
            {liveSurfaceTitle}
          </button>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {activeView.kind !== 'thread' && (
            <button
              type="button"
              data-testid="header-messages-pill"
              onClick={() => setActiveView({ kind: 'thread' })}
              className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-emerald-700/30 bg-emerald-50 px-2.5 sm:px-3 text-xs font-medium text-emerald-950 hover:bg-emerald-100/80 dark:border-emerald-500/30 dark:bg-emerald-950/40 dark:text-emerald-200 dark:hover:bg-emerald-950/70 transition-colors whitespace-nowrap shrink-0"
            >
              <MessageSquare className="h-3.5 w-3.5" />
              <span>Messages</span>
              {messagingAttentionCount > 0 && (
                <span className="inline-flex h-4 min-w-4 items-center justify-center rounded-full bg-emerald-600 px-1 text-[10px] font-bold text-white">
                  {messagingAttentionCount}
                </span>
              )}
            </button>
          )}

          <StreamsStatusPill
            workerClient={workerClient}
            contentStreams={contentStreams}
            onOpenStreams={handleOpenStreamsSettings}
          />

            <button
              type="button"
              onClick={handleToggleInspector}
              aria-pressed={settingsActive}
              className={`inline-flex h-9 items-center gap-1.5 rounded-lg px-2.5 sm:px-3 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                settingsActive
                  ? 'bg-[#0F5132] text-white hover:bg-[#0B3D25]'
                  : 'border border-slate-200 bg-white text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200 dark:hover:bg-slate-800'
              }`}
            >
              <SlidersHorizontal className="h-3.5 w-3.5" />
              <span>Settings</span>
              {liveSnap.pendingCount > 0 && (
                <span
                  data-testid="live-pending-badge"
                  className="inline-flex h-4 min-w-4 items-center justify-center rounded-full bg-emerald-600 px-1 text-[10px] font-bold text-white"
                >
                  {liveSnap.pendingCount}
                </span>
              )}
            </button>

            <button
              type="button"
              onClick={() => setDarkMode((d) => !d)}
              aria-label={darkMode ? 'Switch to light theme' : 'Switch to dark theme'}
              className="inline-flex h-9 w-9 items-center justify-center rounded-lg border border-slate-200 bg-white text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-300 dark:hover:bg-slate-800 transition-colors shrink-0"
            >
              {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
          </div>
        </header>

        {/* Main 3-zone workbench: every zone is a procedurally synthesized Verdant Prism */}
        <div className="flex min-h-0 flex-1 overflow-hidden">
          <SubscribedThreadSidebar
            workerClient={workerClient}
            busyPartIds={busyBackgroundParts}
            busyMediaTypes={busyMediaTypes}
            mobileOpen={mobileSidebarOpen}
            onCloseMobile={() => setMobileSidebarOpen(false)}
            onOpenInspector={() => setActiveView({ kind: 'settings' })}
            activeView={activeView}
            onSelectThreadView={() => setActiveView({ kind: 'thread' })}
            onOpenVerdantUISpace={() => setActiveView({ kind: 'verdantui-space' })}
            onOpenNewThread={() => setNewThreadModalOpen(true)}
            onOpenContacts={() => setContactsModalOpen(true)}
            spaces={spacePrisms}
            galleryCounts={galleryCounts}
            onCreateSpace={handleCreateSpace}
            onSelectGallery={(mediaType) => setActiveView({ kind: 'gallery', mediaType })}
            onImportHoloFile={(file) => void handleImportHoloFile(file)}
            onSelectPrism={handleSelectPrism}
            onDeletePrism={handleDeletePrism}
          />

          <main
            className="flex min-w-0 flex-1 flex-col overflow-hidden"
            data-active-part-id={activePartId}
            data-busy-parts={busyBackgroundParts.length}
          >
            <div className="min-h-0 flex-1 overflow-hidden">
            {/* Keep Messaging Platform mounted persistently so navigating to Galleries, Settings, or Prisms NEVER interrupts active threads */}
            <div
              className={activeView.kind === 'thread' ? 'h-full w-full' : 'hidden'}
              inert={activeView.kind !== 'thread'}
            >
              <PrismSurfaceShell
                frame={observerFrame}
                mode={activeView.kind === 'thread' ? surfaceMode : 'preview'}
                onChangeMode={setSurfaceMode}
                onSelectChildPrism={handleSelectSystemPrism}
                previewContent={
                  <MessagingWorkspace
                    workerClient={workerClient}
                    onOpenSettings={handleOpenStreamsSettings}
                    spaces={spacePrisms.map((sp) => ({ id: sp.id, name: sp.draft.name }))}
                    onOpenSpace={(spaceId) =>
                      setActiveView({ kind: 'prism', prismId: spaceId, mode: 'app' })
                    }
                    newThreadModalOpen={newThreadModalOpen}
                    onCloseNewThreadModal={() => setNewThreadModalOpen(false)}
                    contactsModalOpen={contactsModalOpen}
                    onCloseContactsModal={() => setContactsModalOpen(false)}
                    onOpenNewThreadModal={() => setNewThreadModalOpen(true)}
                    onOpenContactsModal={() => setContactsModalOpen(true)}
                  />
                }
              />
            </div>

            {activeView.kind === 'settings' && (
              <SettingsDrawer
                frame={observerFrame}
                surfaceMode={surfaceMode}
                onChangeSurfaceMode={setSurfaceMode}
                onSelectSystemPrism={handleSelectSystemPrism}
                onTypingChange={setUserTypingInSurface}
                darkMode={darkMode}
                onToggleDarkMode={() => setDarkMode((d) => !d)}
                onSetDarkMode={setDarkMode}
                contentStreams={contentStreams}
                streamingConsent={appShellSummary.streamingConsent}
                onSetStreamingConsent={handleSetStreamingConsent}
                cachedBytes={appShellSummary.opfsStorage?.usageBytes ?? 0}
                onClearCache={handleClearCache}
                debugMode={debugMode}
                onOpenDebugPanel={() => setDebugPanelOpen(true)}
              />
            )}

            {activeView.kind === 'verdantui-space' && (
              <Suspense fallback={null}>
                <VerdantUISpaceView
                  currentVersion={VERDANT_UI_VERSION}
                  onOpenThread={(threadId) => {
                    getVerdantMessagingStore().selectThread(threadId);
                    setActiveView({ kind: 'thread' });
                  }}
                />
              </Suspense>
            )}

            {activeView.kind === 'gallery' && (
              <Suspense fallback={null}>
                <GalleryView
                  mediaType={activeView.mediaType}
                  frame={observerFrame}
                  surfaceMode={surfaceMode}
                  onChangeSurfaceMode={setSurfaceMode}
                  onSelectSystemPrism={handleSelectSystemPrism}
                  onTypingChange={setUserTypingInSurface}
                  items={galleryStore.listByGallery(activeView.mediaType)}
                  categories={galleryStore.listCategoriesForGallery(activeView.mediaType)}
                  spaces={spacePrisms}
                  onCreateInGallery={handleCreateInGallery}
                  onCreateFromPrompt={handleCreateFromGalleryPrompt}
                  onOpenArtifact={(id, mode) => setActiveView({ kind: 'prism', prismId: id, mode })}
                  onDeleteArtifact={handleDeletePrism}
                  onAssignToSpace={handleAssignToSpace}
                  onOpenSpace={(spaceId) => setActiveView({ kind: 'prism', prismId: spaceId, mode: 'app' })}
                  onOpenVerdantUISpace={() => setActiveView({ kind: 'verdantui-space' })}
                  onOpenVerdantStudio={handleOpenVerdantStudio}
                  getPrismById={(id) => prismStore.get(id)}
                />
              </Suspense>
            )}

            {activeView.kind === 'prism' && focusedPrism && (
              <Suspense fallback={null}>
                <SubscribedStudioView
                  project={focusedPrism}
                  mode={activeView.mode}
                  frame={observerFrame}
                  surfaceMode={surfaceMode}
                  onChangeSurfaceMode={setSurfaceMode}
                  onChangeMode={(nextMode) =>
                    setActiveView({ kind: 'prism', prismId: focusedPrism.id, mode: nextMode })
                  }
                  onSelectSystemPrism={handleSelectSystemPrism}
                  onTypingChange={setUserTypingInSurface}
                  store={prismStore}
                  bus={observerBus}
                  bridgeRuntime={prismPool}
                  getBuildClient={getPrismBuildClient}
                  workerClient={workerClient}
                  darkMode={darkMode}
                  getStudioChatBridge={getStudioChatBridge}
                  rootPrism={rootPrism}
                  onSelectProject={handleSelectPrism}
                  onOpenThread={() => setActiveView({ kind: 'thread' })}
                />
              </Suspense>
            )}
            </div>
          </main>

          {debugMode && debugPanelOpen && (
            <Suspense fallback={null}>
              <SubscribedVTensorInspector
                open={debugPanelOpen}
                onClose={() => setDebugPanelOpen(false)}
                workerClient={workerClient}
                publishedPrisms={publishedPrisms}
                unifiedModelTelemetry={expertRegistry.telemetry()}
                observerBus={observerBus}
                onClearHarness={handleClearHarness}
                onClearCache={handleClearCache}
                onUpdateSampling={(patch) => workerClient.updateSampling(patch)}
                onUpdatePromptMode={(mode) => workerClient.updatePromptMode(mode)}
                onUpdatePrecisionMode={(mode) => void workerClient.updatePrecisionMode(mode)}
                onUpdateWeightResidencyPolicy={(policy) =>
                  void workerClient.updateWeightResidencyPolicy(policy)
                }
                onResetSampling={() => workerClient.resetSampling()}
                onRunConformance={handleRunConformance}
              />
            </Suspense>
          )}
        </div>

        <SubscribedAppInitializingOverlay
          workerClient={workerClient}
          storesHydrated={storesHydrated}
          onAcceptConsent={() => handleSetStreamingConsent('accepted')}
          onRetry={handleRetryLoad}
          onUseOfflineOnly={handleCancelDownload}
        />

        {prismToast && (
          <div
            role="status"
            aria-live="polite"
            className="fixed right-4 bottom-4 z-50 max-w-xs rounded-xl border border-slate-200 bg-white px-3.5 py-2.5 text-xs shadow-lg dark:border-slate-700 dark:bg-[#141B26]"
          >
            <div className="font-semibold text-slate-900 dark:text-white">{prismToast.title}</div>
            {prismToast.body && (
              <div className="mt-0.5 text-slate-500 dark:text-slate-400">{prismToast.body}</div>
            )}
          </div>
        )}
      </div>
  );
}
