/**
 * Device, Offline & Sync Settings Section (`src/components/DeviceSyncSection.tsx`)
 *
 * Plain-language Settings card (strictly compliant with `VUI-UX-JARGON-01`) enabling:
 *   1. Sovereign device identity (`prism:<slug>-<fp8>`) persisted locally on-device.
 *   2. Offline readiness indicator backed by the precaching service worker.
 *   3. Opt-in network resilience: import verified pin + shard files (for VerdantUI or
 *      Verdant peers) into browser private storage and export/import signed sync bundles.
 */

import React, { useEffect, useRef, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  ExternalLink,
  Globe,
  Link2,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
  Upload,
  WifiOff,
} from 'lucide-react';
import {
  signJournalBatch,
  verifyJournalBatch,
  type KernelCustody,
  type KernelInventoryEntry,
  type PrismInstanceIdentity,
  type SignedJournalBatch,
} from '../engine/stitchKernelCustody';
import { bootBrowserRootIdentity } from '../engine/verdantRootIdentity';
import {
  loadMintedAgentRecords,
  mintDelegatedAgentIdentity,
  saveMintedAgentRecords,
  type AgentGrantScope,
  type MintedAgentBundle,
  type MintedAgentPublicRecord,
} from '../engine/verdantAgentIdentity';
import {
  loadActiveGatewayUrl,
  loadGatewayEntries,
  normalizeGatewayUrl,
  probeGatewayHealth,
  saveActiveGatewayUrl,
  saveCustomGatewayEntries,
  type GatewayKind,
  type GatewayProbeResult,
  type VerdantGatewayEntry,
} from '../engine/verdantGatewayRegistry';
import { getVerdantHostingPeer } from '../engine/verdantHostingPeer';
import { getVerdantMessagingStore, type MessagingContact } from '../engine/verdantMessagingStore';
import { getVerdantStitchSyncClient } from '../engine/verdantStitchSync';
import type {
  PendingHelperInviteRecord,
  SignedHelperAuthorization,
  SignedHelperContactGrant,
  SignedHelperJoinRequest,
} from '../engine/verdantHelperOnboarding';
import {
  approveGatewayLink,
  completeGatewayLink,
  createGatewayLinkOffer,
  createSovereignPrismIdentity,
  requestGatewayLink,
  type GatewayLinkJoinBundle,
  type GatewayLinkOfferBundle,
  type PrismLinkRequest,
  type PrismLinkResponse,
  type PrismSession,
} from '../engine/verdantIdentityV4';

async function loadOrBootRootIdentity(): Promise<PrismInstanceIdentity> {
  const booted = await bootBrowserRootIdentity();
  return booted.instanceIdentity;
}

export const DeviceSyncSection: React.FC = () => {
  const [identity, setIdentity] = useState<PrismInstanceIdentity | null>(null);
  const [copied, setCopied] = useState(false);
  const [mailboxAddress, setMailboxAddress] = useState<string | null>(null);
  const [mailboxCopied, setMailboxCopied] = useState(false);
  const [publicAnchorsConnected, setPublicAnchorsConnected] = useState(false);
  const [publicAnchorCount, setPublicAnchorCount] = useState(3);
  const [offlineReady, setOfflineReady] = useState(false);
  const [inventory, setInventory] = useState<readonly KernelInventoryEntry[]>([]);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [hostingBusy, setHostingBusy] = useState(false);
  const [peerPanelOpen, setPeerPanelOpen] = useState(false);
  const [linkPanelOpen, setLinkPanelOpen] = useState(false);
  const [linkSession, setLinkSession] = useState<PrismSession | null>(null);
  const [linkOffer, setLinkOffer] = useState<GatewayLinkOfferBundle | null>(null);
  const [linkJoin, setLinkJoin] = useState<GatewayLinkJoinBundle | null>(null);
  const [incomingOfferUri, setIncomingOfferUri] = useState('');
  const [incomingJoinRequest, setIncomingJoinRequest] = useState('');
  const [confirmDigits, setConfirmDigits] = useState('');
  const [linkReplyText, setLinkReplyText] = useState('');
  const [incomingLinkReply, setIncomingLinkReply] = useState('');
  const [localInvite, setLocalInvite] = useState('');
  const [remoteInvite, setRemoteInvite] = useState('');
  const [gateways, setGateways] = useState<readonly VerdantGatewayEntry[]>(() => loadGatewayEntries());
  const [activeGatewayUrl, setActiveGatewayUrl] = useState<string>(() => loadActiveGatewayUrl());
  const [gatewayProbes, setGatewayProbes] = useState<Record<string, GatewayProbeResult>>({});
  const [probingGateways, setProbingGateways] = useState(false);
  const [customGatewayUrl, setCustomGatewayUrl] = useState('');
  const [customGatewayKind, setCustomGatewayKind] = useState<GatewayKind>('trustless-gateway');
  const [agentLabel, setAgentLabel] = useState('');
  const [agentScopes, setAgentScopes] = useState<readonly AgentGrantScope[]>(['chat', 'propose-branch']);
  const [mintedAgents, setMintedAgents] = useState<readonly MintedAgentPublicRecord[]>(() =>
    loadMintedAgentRecords(),
  );
  const [freshAgentBundle, setFreshAgentBundle] = useState<MintedAgentBundle | null>(null);
  const [freshInviteLink, setFreshInviteLink] = useState<{
    readonly url: string;
    readonly record: PendingHelperInviteRecord;
  } | null>(null);
  const [pendingJoins, setPendingJoins] = useState<readonly SignedHelperJoinRequest[]>(() =>
    getVerdantStitchSyncClient().getSnapshot().pendingJoinRequests,
  );
  const [authorizedHelpers, setAuthorizedHelpers] = useState<readonly SignedHelperAuthorization[]>(() =>
    getVerdantStitchSyncClient().getSnapshot().helperAuthorizations,
  );
  const [helperContactGrants, setHelperContactGrants] = useState<readonly SignedHelperContactGrant[]>(() =>
    getVerdantStitchSyncClient().getSnapshot().helperContactGrants,
  );
  const [humanContacts, setHumanContacts] = useState<readonly MessagingContact[]>(() =>
    getVerdantMessagingStore()
      .getSnapshot()
      .contacts.filter((c) => c.kind === 'human' && c.verified !== false),
  );
  const [grantRecipientByHelper, setGrantRecipientByHelper] = useState<Record<string, string>>({});
  const [creatingInviteLink, setCreatingInviteLink] = useState(false);
  const [copiedSecret, setCopiedSecret] = useState<'identity' | 'mailbox' | 'invite-url' | 'invite-cmd' | null>(null);
  const [mintingAgent, setMintingAgent] = useState(false);
  const custodyRef = useRef<KernelCustody | null>(null);
  const shardInputRef = useRef<HTMLInputElement | null>(null);
  const syncInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    let active = true;
    void loadOrBootRootIdentity()
      .then((id) => {
        if (active) setIdentity(id);
      })
      .catch(() => {
        if (active) {
          setStatusMessage(
            'Your saved identity could not be loaded from browser storage. Recover it from your backup file or a linked device rather than creating a replacement.',
          );
        }
      });

    const stitch = getVerdantStitchSyncClient();
    void stitch
      .ensureLocalIpnsName()
      .then((addr) => {
        if (active) setMailboxAddress(addr);
      })
      .catch(() => {});
    const syncSnap = stitch.getSnapshot();
    setPublicAnchorsConnected(syncSnap.ipnsConnected);
    setPublicAnchorCount(syncSnap.ipnsPeerMailboxes.length);
    const unsubStitch = stitch.subscribe(() => {
      if (!active) return;
      const s = stitch.getSnapshot();
      if (s.localIpnsName) setMailboxAddress(s.localIpnsName);
      setPublicAnchorsConnected(s.ipnsConnected);
      setPublicAnchorCount(s.ipnsPeerMailboxes.length);
      setPendingJoins(s.pendingJoinRequests);
      setAuthorizedHelpers(s.helperAuthorizations);
      setHelperContactGrants(s.helperContactGrants);
    });
    const messaging = getVerdantMessagingStore();
    const unsubMessaging = messaging.subscribe(() => {
      if (!active) return;
      setHumanContacts(
        messaging
          .getSnapshot()
          .contacts.filter((c) => c.kind === 'human' && c.verified !== false),
      );
    });

    const checkOffline = async () => {
      try {
        const controlled = Boolean(navigator.serviceWorker?.controller);
        const cacheKeys = typeof caches !== 'undefined' ? await caches.keys() : [];
        const hasShell = cacheKeys.some((k) => k.startsWith('verdant-ui-shell-'));
        if (active) setOfflineReady(controlled || hasShell);
      } catch {
        if (active) setOfflineReady(false);
      }
    };
    void checkOffline();

    const hostingPeer = getVerdantHostingPeer();
    custodyRef.current = hostingPeer.custody;
    setInventory(hostingPeer.getSnapshot().inventory);
    const unsub = hostingPeer.subscribeListener(() => {
      if (!active) return;
      const snap = hostingPeer.getSnapshot();
      setInventory(snap.inventory);
      if (snap.lastEvent) setStatusMessage(snap.lastEvent);
    });

    return () => {
      active = false;
      unsub();
      unsubStitch();
      unsubMessaging();
    };
  }, []);

  const handleCreatePeerInvite = async () => {
    if (typeof RTCPeerConnection === 'undefined') {
      setStatusMessage('Direct device pairing is unavailable in this browser.');
      return;
    }
    try {
      const desc = await getVerdantHostingPeer().invite();
      setLocalInvite(JSON.stringify(desc));
      setStatusMessage('Invite ready. Paste it on your other device, then paste its reply below.');
    } catch {
      setStatusMessage('Could not create a direct device invite.');
    }
  };

  const handleConnectPeer = async () => {
    if (typeof RTCPeerConnection === 'undefined' || !remoteInvite.trim()) return;
    try {
      const desc = JSON.parse(remoteInvite.trim()) as RTCSessionDescriptionInit;
      const answer = await getVerdantHostingPeer().accept(desc);
      if (answer) {
        setLocalInvite(JSON.stringify(answer));
        setStatusMessage('Reply ready. Paste this reply back into the first device to connect.');
      } else {
        setStatusMessage('Direct device connection established.');
      }
    } catch {
      setStatusMessage('Invalid invite or reply code.');
    }
  };

  const handleCopyPersonalDeviceLink = async () => {
    const url = getVerdantStitchSyncClient().getInviteUrl();
    if (!url) {
      setStatusMessage('Connect your sync channel above before linking another personal device.');
      return;
    }
    try {
      await navigator.clipboard.writeText(url);
      setStatusMessage(
        'Personal device sync link copied. Use this ONLY on your own devices — use Contacts → Copy Contact Invite for other people.',
      );
    } catch {
      setStatusMessage('Could not copy automatically.');
    }
  };

  const handleRotateSyncChannel = async () => {
    const nextTopic = await getVerdantMessagingStore().rotatePersonalSyncChannel();
    if (!nextTopic) {
      setStatusMessage('Connect your sync channel first before rotating.');
      return;
    }
    setStatusMessage('Personal sync code rotated. Any older shared sync link no longer works.');
  };

  const handleStartLinkOffer = async () => {
    try {
      const session = linkSession ?? (await createSovereignPrismIdentity({ deviceClass: 'browser' }));
      setLinkSession(session);
      const bundle = await createGatewayLinkOffer(session, { role: 'member' });
      setLinkOffer(bundle);
      setLinkReplyText('');
      setStatusMessage(
        'One-time link ready. Paste it on the new site — never type a recovery file into an untrusted site.',
      );
    } catch {
      setStatusMessage('Could not create a device link offer right now.');
    }
  };

  const handleJoinFromOffer = async () => {
    if (!incomingOfferUri.trim()) return;
    try {
      const join = await requestGatewayLink(incomingOfferUri.trim(), { deviceClass: 'browser' });
      setLinkJoin(join);
      setStatusMessage(
        `Match this 6-digit code (${join.confirmCode}) on your trusted device and paste its approval reply below.`,
      );
    } catch {
      setStatusMessage('That link code is invalid or expired.');
    }
  };

  const handleApproveJoin = async () => {
    if (!linkSession || !linkOffer || !incomingJoinRequest.trim() || !confirmDigits.trim()) return;
    try {
      const req = JSON.parse(incomingJoinRequest.trim()) as PrismLinkRequest;
      const { session, response } = await approveGatewayLink(
        linkSession,
        linkOffer.pending,
        req,
        confirmDigits.trim(),
      );
      setLinkSession(session);
      setLinkReplyText(JSON.stringify(response));
      setStatusMessage('New site approved. Paste the approval reply onto the new site to finish linking.');
    } catch {
      setStatusMessage('Approval refused — verify the 6-digit code matches the new site.');
    }
  };

  const handleFinishLink = async () => {
    if (!linkJoin || !incomingLinkReply.trim()) return;
    try {
      const reply = JSON.parse(incomingLinkReply.trim()) as PrismLinkResponse;
      const linked = await completeGatewayLink(linkJoin.device, linkJoin.offer, reply);
      setLinkSession(linked);
      setStatusMessage('This site is now linked to your portable identity with its own local device key.');
    } catch {
      setStatusMessage('Could not complete linking — check the approval reply.');
    }
  };

  const handleCheckAllGateways = async (list: readonly VerdantGatewayEntry[] = gateways) => {
    if (probingGateways) return;
    setProbingGateways(true);
    try {
      const results = await Promise.all(list.map((gw) => probeGatewayHealth(gw)));
      const next: Record<string, GatewayProbeResult> = {};
      for (const r of results) {
        next[r.gatewayId] = r;
      }
      setGatewayProbes(next);
      const reachable = results.filter((r) => r.ok).length;
      setStatusMessage(`Checked ${results.length} gateways concurrently (${reachable} reachable).`);
      getVerdantStitchSyncClient().refreshGatewayDiscovery();
    } finally {
      setProbingGateways(false);
    }
  };

  const handleSelectGateway = (entry: VerdantGatewayEntry) => {
    setActiveGatewayUrl(entry.url);
    saveActiveGatewayUrl(entry.url);
    getVerdantStitchSyncClient().refreshGatewayDiscovery();
    setStatusMessage(`Active gateway set to ${entry.label}. Updates are checked concurrently across all listed gateways.`);
  };

  const handleAddCustomGateway = () => {
    try {
      const normalized = normalizeGatewayUrl(customGatewayUrl);
      if (gateways.some((g) => g.url.replace(/\/+$/, '') === normalized.replace(/\/+$/, ''))) {
        setStatusMessage('That gateway is already in your list.');
        return;
      }
      const host = new URL(normalized).host;
      const added: VerdantGatewayEntry = {
        id: `custom-${Date.now()}`,
        label: `Custom (${host})`,
        url: normalized,
        kind: customGatewayKind,
        builtIn: false,
      };
      const updated = [...gateways, added];
      setGateways(updated);
      saveCustomGatewayEntries(updated);
      setCustomGatewayUrl('');
      getVerdantStitchSyncClient().refreshGatewayDiscovery();
      setStatusMessage(`Added ${host} to available gateways.`);
      void handleCheckAllGateways(updated);
    } catch (err) {
      setStatusMessage(err instanceof Error ? err.message : 'Enter a valid https:// gateway address.');
    }
  };

  const handleRemoveGateway = (entry: VerdantGatewayEntry) => {
    if (entry.builtIn) return;
    const updated = gateways.filter((g) => g.id !== entry.id);
    setGateways(updated);
    saveCustomGatewayEntries(updated);
    if (activeGatewayUrl.replace(/\/+$/, '') === entry.url.replace(/\/+$/, '') && updated[0]) {
      setActiveGatewayUrl(updated[0].url);
      saveActiveGatewayUrl(updated[0].url);
    }
    getVerdantStitchSyncClient().refreshGatewayDiscovery();
    setStatusMessage(`Removed ${entry.label}.`);
  };

  const handleToggleAgentScope = (scope: AgentGrantScope) => {
    setAgentScopes((prev) => {
      if (prev.includes(scope)) {
        const next = prev.filter((s) => s !== scope);
        return next.length > 0 ? next : prev;
      }
      return [...prev, scope];
    });
  };

  const handleCreateAgentIdentity = async () => {
    if (!identity || mintingAgent) return;
    setMintingAgent(true);
    try {
      const bundle = await mintDelegatedAgentIdentity({
        delegatorIdentity: identity,
        label: agentLabel.trim() || 'Cloud Agent',
        scopes: agentScopes,
      });
      setFreshAgentBundle(bundle);
      const updated = [bundle.publicRecord, ...mintedAgents];
      setMintedAgents(updated);
      saveMintedAgentRecords(updated);
      setAgentLabel('');
      setStatusMessage(
        `Created revocable agent identity ${bundle.publicRecord.prismId}. Copy both secrets below — private keys are not saved in browser storage.`,
      );
    } catch {
      setStatusMessage('Could not create an agent identity right now.');
    } finally {
      setMintingAgent(false);
    }
  };

  const handleCopyAgentSecret = async (
    which: 'identity' | 'mailbox' | 'invite-url' | 'invite-cmd',
    value: string,
  ) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedSecret(which);
      setTimeout(() => setCopiedSecret(null), 1800);
    } catch {
      setStatusMessage('Could not copy automatically. Select the one-line value below.');
    }
  };

  const handleCreateHelperInviteLink = async () => {
    if (!identity || creatingInviteLink) return;
    setCreatingInviteLink(true);
    try {
      const created = await getVerdantStitchSyncClient().createHelperInvite({
        label: agentLabel.trim() || 'Helper Agent',
        scopes: agentScopes,
      });
      setFreshInviteLink(created);
      setAgentLabel('');
      setStatusMessage(
        `Created one-time helper invite link (${created.record.inviteId}). Send it to your helper — you will get a join notification to approve before access is granted.`,
      );
    } catch (err) {
      setStatusMessage(
        err instanceof Error ? err.message : 'Could not create a helper invite link right now.',
      );
    } finally {
      setCreatingInviteLink(false);
    }
  };

  const handleApproveHelperJoin = async (requestId: string) => {
    const res = await getVerdantStitchSyncClient().approveHelperJoinRequest(requestId);
    if (res.ok && res.authorization) {
      setStatusMessage(
        `Approved helper ${res.authorization.label} (${res.authorization.helperPrismId}). Signed authorization published to your mailbox.`,
      );
    } else {
      setStatusMessage(res.error ?? 'Could not approve helper join request.');
    }
  };

  const handleRejectHelperJoin = (requestId: string) => {
    getVerdantStitchSyncClient().rejectHelperJoinRequest(requestId);
    setStatusMessage('Rejected helper join request and invalidated its invite link.');
  };

  const handleGrantHelperContact = async (helperPrismId: string) => {
    const recipientPrismId = grantRecipientByHelper[helperPrismId];
    if (!recipientPrismId) return;
    const res = await getVerdantStitchSyncClient().grantHelperContactToHuman({
      helperPrismId,
      recipientPrismId,
    });
    if (!res.ok) {
      setStatusMessage(res.error ?? 'Could not authorize this person to add your helper.');
      return;
    }
    const targetName =
      humanContacts.find((c) => c.prismId === recipientPrismId)?.name ?? recipientPrismId;
    setGrantRecipientByHelper((prev) => ({ ...prev, [helperPrismId]: '' }));
    setStatusMessage(`Allowed ${targetName} to add this helper as a contact.`);
  };

  const handleRevokeHelperContact = async (grant: SignedHelperContactGrant) => {
    const res = await getVerdantStitchSyncClient().revokeHelperContactGrant({
      helperPrismId: grant.helperPrismId,
      recipientPrismId: grant.recipientPrismId,
      scope: grant.scope,
      threadId: grant.threadId,
      grantId: grant.grantId,
    });
    if (!res.ok) {
      setStatusMessage(res.error ?? 'Could not revoke helper contact access.');
      return;
    }
    const targetName =
      humanContacts.find((c) => c.prismId === grant.recipientPrismId)?.name ?? grant.recipientPrismId;
    setStatusMessage(
      grant.scope === 'thread'
        ? `Revoked thread access for ${targetName}.`
        : `Revoked helper contact access for ${targetName}.`,
    );
  };

  const handleRevokeAgent = async (prismId: string, ipnsMailbox?: string) => {
    const res = await getVerdantStitchSyncClient().revokeHelper({
      targetPrismId: prismId,
      targetIpnsMailbox: ipnsMailbox,
      reason: 'Revoked by owner from Settings',
    });
    getVerdantMessagingStore().revokeAllHelperGrants(prismId);
    const now = res.revocation?.revokedAt ?? new Date().toISOString();
    const updated = mintedAgents.map((a) => (a.prismId === prismId ? { ...a, revokedAt: now } : a));
    setMintedAgents(updated);
    saveMintedAgentRecords(updated);
    if (freshAgentBundle?.publicRecord.prismId === prismId) {
      setFreshAgentBundle(null);
    }
    setStatusMessage(
      `Cryptographically revoked ${prismId} (signed revocation published; evicted from ${res.evictedThreads} thread${res.evictedThreads === 1 ? '' : 's'}).`,
    );
  };

  const handleCopyMailboxAddress = async () => {
    if (!mailboxAddress) return;
    try {
      await navigator.clipboard.writeText(mailboxAddress);
      setMailboxCopied(true);
      setTimeout(() => setMailboxCopied(false), 1800);
    } catch {
      setStatusMessage('Could not copy mailbox address automatically.');
    }
  };

  const handleCopyId = async () => {
    if (!identity) return;
    try {
      await navigator.clipboard.writeText(identity.prismId);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setStatusMessage('Could not copy automatically. Select the device code above.');
    }
  };

  const handleExportSync = async () => {
    if (!identity) return;
    try {
      const batch = await signJournalBatch(identity, [
        {
          seq: 1,
          at: new Date().toISOString(),
          kind: 'device.checkpoint',
          payload: {
            carrier: identity.carrier,
            heldPackages: inventory.length,
          },
        },
      ]);
      const blob = new Blob([`${JSON.stringify(batch, null, 2)}\n`], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `verdant-sync-${identity.serviceInstanceId}.json`;
      a.click();
      URL.revokeObjectURL(url);
      setStatusMessage('Signed sync bundle exported.');
    } catch (err) {
      setStatusMessage(err instanceof Error ? err.message : 'Unable to export sync bundle.');
    }
  };

  const handleImportSync = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file || !identity) return;
    try {
      const parsed = JSON.parse(await file.text()) as SignedJournalBatch;
      const check = await verifyJournalBatch(parsed, identity.prismId);
      if (!check.ok) {
        setStatusMessage('Sync bundle declined: it belongs to a different device identity or failed verification.');
      } else {
        setStatusMessage(`Verified sync bundle (${parsed.entries.length} update(s)) for your identity.`);
      }
    } catch {
      setStatusMessage('Sync bundle declined: invalid file format.');
    }
  };

  const handleImportPackage = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const fileList = e.target.files;
    e.target.value = '';
    if (!fileList || fileList.length === 0 || !custodyRef.current) return;
    const custody = custodyRef.current;
    const picked = Array.from(fileList);
    const pinFile = picked.find((f) => f.name.endsWith('.json'));
    if (!pinFile) {
      setStatusMessage('Select a valid package manifest and its verified piece files together.');
      return;
    }
    setHostingBusy(true);
    try {
      const pin = await custody.addPin(await pinFile.text());
      const pieceFiles = picked.filter((f) => f !== pinFile);
      let skipped = 0;
      let done = 0;
      for (const file of pieceFiles) {
        done++;
        if (!file.name.endsWith('.stch')) {
          skipped++;
          continue;
        }
        setStatusMessage(`Verifying and saving piece ${done} of ${pieceFiles.length}…`);
        try {
          const bytes = new Uint8Array(await file.arrayBuffer());
          await custody.addShard(bytes);
        } catch {
          skipped++;
        }
      }
      const nextInventory = custody.inventory();
      setInventory(nextInventory);
      const heldCount = nextInventory.find((i) => i.capsuleKappa === pin.capsuleKappa)?.held.length ?? 0;
      const refusedNote = skipped > 0 ? ` (${skipped} skipped)` : '';
      setStatusMessage(`Saved ${heldCount} verified piece(s) locally${refusedNote}.`);
    } catch {
      setStatusMessage('Select a valid package manifest and its verified piece files together.');
    } finally {
      setHostingBusy(false);
    }
  };

  const handleJoinVerdantBootstrap = async () => {
    if (!custodyRef.current || hostingBusy) return;
    setHostingBusy(true);
    setStatusMessage('Fetching and verifying Verdant packages…');
    const custody = custodyRef.current;
    let packagesAdded = 0;
    let shardsAdded = 0;
    try {
      const manifestRes = await fetch('./bootstrap-manifest.json', { cache: 'no-store' });
      if (!manifestRes.ok) throw new Error('Bootstrap manifest unavailable');
      const manifest = (await manifestRes.json()) as {
        packages?: Array<{
          name: string;
          pinUrl?: string;
          shardBaseUrl?: string;
          shardFiles?: string[];
          pinRelays?: string[];
          shardRelays?: string[];
          capsuleKappa?: string;
          capsuleByteLen?: number;
          dataShardsK?: number;
          totalShardsN?: number;
          mirrors?: string[];
        }>;
      };

      for (const pkg of manifest.packages ?? []) {
        if (pkg.pinUrl && pkg.shardBaseUrl) {
          const pinRes = await fetch(pkg.pinUrl);
          if (!pinRes.ok) continue;
          const pin = await custody.addPin(await pinRes.text());
          packagesAdded++;
          for (const rel of pin.shardFiles ?? []) {
            const sRes = await fetch(`${pkg.shardBaseUrl.replace(/\/+$/, '')}/${rel}`);
            if (!sRes.ok) continue;
            await custody.addShard(new Uint8Array(await sRes.arrayBuffer()));
            shardsAdded++;
          }
        } else if (pkg.shardRelays?.length && pkg.capsuleKappa && pkg.capsuleByteLen && pkg.dataShardsK && pkg.totalShardsN) {
          const pin = await custody.addPin({
            spec: 'verdant/git-history-pin/2',
            name: pkg.name,
            capsuleKappa: pkg.capsuleKappa,
            capsuleByteLen: pkg.capsuleByteLen,
            dataShardsK: pkg.dataShardsK,
            totalShardsN: pkg.totalShardsN,
            mirrors: pkg.mirrors,
          });
          packagesAdded++;
          for (let idx = 0; idx < pin.totalShardsN; idx++) {
            for (const relay of pkg.shardRelays) {
              try {
                const sRes = await fetch(`${relay.replace(/\/+$/, '')}/shard-${idx}.stch`);
                if (!sRes.ok) continue;
                await custody.addShard(new Uint8Array(await sRes.arrayBuffer()));
                shardsAdded++;
                break;
              } catch {
                // Try next mirror relay
              }
            }
          }
        }
      }
      setInventory(custody.inventory());
      setStatusMessage(
        `Verified and saved ${shardsAdded} piece(s) across ${packagesAdded} Verdant package(s) on this device.`,
      );
    } catch {
      setStatusMessage('Could not fetch Verdant packages right now. You can also import files directly.');
    } finally {
      setHostingBusy(false);
    }
  };

  return (
    <section className="space-y-2.5">
      <h3 className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
        Device, Offline &amp; Sync
      </h3>
      <div className="space-y-3 rounded-2xl border border-slate-200 bg-white p-4 shadow-xs dark:border-slate-800 dark:bg-[#0F141C]">
        <div className="flex items-center justify-between gap-2">
          <div className="min-w-0">
            <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
              Your Device Identity
            </div>
            <div className="truncate font-mono text-xs text-slate-500 dark:text-slate-400">
              {identity ? identity.prismId : 'Preparing…'}
            </div>
          </div>
          <button
            type="button"
            disabled={!identity}
            onClick={() => void handleCopyId()}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200 dark:hover:bg-slate-800"
          >
            {copied ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
            <span>{copied ? 'Copied' : 'Copy'}</span>
          </button>
        </div>

        <div className="flex items-center justify-between gap-2 border-t border-slate-100 pt-3 dark:border-slate-800/80">
          <div className="min-w-0">
            <div className="flex items-center gap-2 text-sm font-medium text-slate-900 dark:text-slate-100">
              <span>Your Public Mailbox Address</span>
              <span
                className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                  publicAnchorsConnected
                    ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300'
                    : 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300'
                }`}
              >
                {publicAnchorsConnected
                  ? `Connected (${publicAnchorCount} peers)`
                  : `Checking ${publicAnchorCount} peers…`}
              </span>
            </div>
            <div className="truncate font-mono text-xs text-slate-500 dark:text-slate-400">
              {mailboxAddress ?? 'Preparing…'}
            </div>
          </div>
          <button
            type="button"
            disabled={!mailboxAddress}
            onClick={() => void handleCopyMailboxAddress()}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200 dark:hover:bg-slate-800"
          >
            {mailboxCopied ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
            <span>{mailboxCopied ? 'Copied' : 'Copy'}</span>
          </button>
        </div>

        <div className="space-y-2.5 border-t border-slate-100 pt-3 dark:border-slate-800/80">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 text-sm font-medium text-slate-900 dark:text-slate-100">
              <Globe className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
              <span>Available Gateways</span>
            </div>
            <button
              type="button"
              disabled={probingGateways}
              onClick={() => void handleCheckAllGateways()}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200 dark:hover:bg-slate-800"
            >
              <RefreshCw className={`h-3 w-3 ${probingGateways ? 'animate-spin' : ''}`} />
              <span>{probingGateways ? 'Checking…' : 'Check all'}</span>
            </button>
          </div>
          <p className="text-[11px] leading-relaxed text-slate-500 dark:text-slate-400">
            Select your active gateway below. Verdant polls all listed gateways concurrently and verifies every signed update locally.
          </p>
          <ul className="space-y-1.5">
            {gateways.map((gw) => {
              const isSelected =
                activeGatewayUrl.replace(/\/+$/, '') === gw.url.replace(/\/+$/, '');
              const probe = gatewayProbes[gw.id];
              const isCurrentOrigin =
                typeof window !== 'undefined' &&
                window.location?.href?.startsWith('http') &&
                new URL('./', window.location.href).href.replace(/\/+$/, '') ===
                  gw.url.replace(/\/+$/, '');
              return (
                <li
                  key={gw.id}
                  className={`flex items-center justify-between gap-2 rounded-xl border px-3 py-2 text-xs ${
                    isSelected
                      ? 'border-emerald-300 bg-emerald-50/50 dark:border-emerald-800/80 dark:bg-emerald-950/25'
                      : 'border-slate-200/80 bg-slate-50/60 dark:border-slate-800 dark:bg-[#141B26]/70'
                  }`}
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span
                        className={`inline-block h-2 w-2 shrink-0 rounded-full ${
                          probe
                            ? probe.ok
                              ? 'bg-emerald-500'
                              : 'bg-rose-400'
                            : 'bg-slate-300 dark:bg-slate-600'
                        }`}
                      />
                      <span className="truncate font-medium text-slate-900 dark:text-slate-100">
                        {gw.label}
                      </span>
                      {isSelected && (
                        <span className="rounded-full bg-emerald-100 px-2 py-0.5 text-[10px] font-medium text-emerald-800 dark:bg-emerald-950/70 dark:text-emerald-300">
                          Active
                        </span>
                      )}
                      {probe?.ok && (
                        <span className="text-[10px] text-slate-500 dark:text-slate-400">
                          {probe.latencyMs} ms{probe.version ? ` · v${probe.version}` : ''}
                        </span>
                      )}
                      {probe && !probe.ok && (
                        <span className="text-[10px] text-rose-600 dark:text-rose-400">
                          {probe.error ?? 'Unavailable'}
                        </span>
                      )}
                    </div>
                    <div className="truncate font-mono text-[10px] text-slate-500 dark:text-slate-400">
                      {gw.url}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-1.5">
                    {!isSelected && (
                      <button
                        type="button"
                        onClick={() => handleSelectGateway(gw)}
                        className="rounded-md border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#0F141C] dark:text-slate-200 dark:hover:bg-slate-800"
                      >
                        Select
                      </button>
                    )}
                    {gw.kind === 'app-site' && !isCurrentOrigin && (
                      <a
                        href={gw.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#0F141C] dark:text-slate-200 dark:hover:bg-slate-800"
                      >
                        <span>Open</span>
                        <ExternalLink className="h-3 w-3" />
                      </a>
                    )}
                    {!gw.builtIn && (
                      <button
                        type="button"
                        aria-label={`Remove ${gw.label}`}
                        onClick={() => handleRemoveGateway(gw)}
                        className="rounded-md p-1 text-slate-400 hover:bg-slate-200/70 hover:text-rose-600 dark:hover:bg-slate-800 dark:hover:text-rose-400"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                </li>
              );
            })}
          </ul>
          <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
            <input
              type="url"
              value={customGatewayUrl}
              onChange={(e) => setCustomGatewayUrl(e.target.value)}
              placeholder="Add gateway URL (https://…)"
              aria-label="Custom gateway URL"
              className="min-w-0 flex-1 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 font-mono text-[11px] text-slate-700 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200"
            />
            <select
              value={customGatewayKind}
              onChange={(e) => setCustomGatewayKind(e.target.value as GatewayKind)}
              aria-label="Gateway type"
              className="rounded-lg border border-slate-200 bg-slate-50 px-2 py-1.5 text-[11px] text-slate-700 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200"
            >
              <option value="trustless-gateway">Public gateway</option>
              <option value="app-site">App site</option>
              <option value="delegated-routing">Public directory</option>
            </select>
            <button
              type="button"
              onClick={handleAddCustomGateway}
              className="inline-flex shrink-0 items-center gap-1 rounded-lg bg-emerald-700 px-2.5 py-1.5 text-[11px] font-medium text-white hover:bg-emerald-600"
            >
              <Plus className="h-3 w-3" />
              <span>Add</span>
            </button>
          </div>
        </div>

        <div className="space-y-2.5 border-t border-slate-100 pt-3 dark:border-slate-800/80">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 text-sm font-medium text-slate-900 dark:text-slate-100">
              <ShieldCheck className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
              <span>Agents</span>
            </div>
          </div>
          <p className="text-[11px] leading-relaxed text-slate-500 dark:text-slate-400">
            Create a revocable delegated identity and public mailbox for an assistant or cloud session.
            Secrets are exported once as one-line environment values and are never stored in your browser.
          </p>
          <div className="flex flex-wrap items-center gap-1.5">
            <input
              type="text"
              value={agentLabel}
              onChange={(e) => setAgentLabel(e.target.value)}
              placeholder="Agent name (e.g. Claude, Codex)"
              aria-label="Agent name"
              className="min-w-0 flex-1 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs text-slate-700 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200"
            />
            <button
              type="button"
              data-testid="create-helper-invite-link-btn"
              disabled={!identity || creatingInviteLink || !mailboxAddress}
              onClick={() => void handleCreateHelperInviteLink()}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-600 disabled:opacity-50"
            >
              <Link2 className="h-3.5 w-3.5" />
              <span>{creatingInviteLink ? 'Generating…' : 'Generate invite link'}</span>
            </button>
            <button
              type="button"
              disabled={!identity || mintingAgent}
              onClick={() => void handleCreateAgentIdentity()}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-[#0F141C] dark:text-slate-200"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>{mintingAgent ? 'Creating…' : 'Legacy key export'}</span>
            </button>
          </div>
          <div className="flex flex-wrap gap-3 text-[11px] text-slate-600 dark:text-slate-300">
            <label className="inline-flex items-center gap-1.5">
              <input
                type="checkbox"
                checked={agentScopes.includes('chat')}
                onChange={() => handleToggleAgentScope('chat')}
              />
              <span>Chat &amp; coordination</span>
            </label>
            <label className="inline-flex items-center gap-1.5">
              <input
                type="checkbox"
                checked={agentScopes.includes('propose-branch')}
                onChange={() => handleToggleAgentScope('propose-branch')}
              />
              <span>Branch proposals</span>
            </label>
            <label className="inline-flex items-center gap-1.5">
              <input
                type="checkbox"
                checked={agentScopes.includes('read-custody')}
                onChange={() => handleToggleAgentScope('read-custody')}
              />
              <span>Read shared packages</span>
            </label>
          </div>

          {freshInviteLink && (
            <div
              data-testid="helper-invite-link-card"
              className="space-y-2 rounded-xl border border-emerald-200 bg-emerald-50/50 p-3 text-xs dark:border-emerald-900/60 dark:bg-emerald-950/25"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium text-emerald-900 dark:text-emerald-200">
                  One-time invite link: {freshInviteLink.record.label} ({freshInviteLink.record.inviteId})
                </span>
                <button
                  type="button"
                  onClick={() => setFreshInviteLink(null)}
                  className="text-[11px] text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
                >
                  Dismiss
                </button>
              </div>
              <p className="text-[11px] text-slate-600 dark:text-slate-300">
                Send this link to your helper. The helper pulls the verified MCP runtime through the link,
                generates its own keypair locally, and sends a join notification here for your approval.
              </p>
              <div className="flex items-center gap-1.5">
                <input
                  type="text"
                  readOnly
                  value={freshInviteLink.url}
                  aria-label="Helper invite URL"
                  className="min-w-0 flex-1 rounded border border-slate-200 bg-white px-2 py-1 font-mono text-[10px] text-slate-700 dark:border-slate-700 dark:bg-[#0F141C] dark:text-slate-200"
                />
                <button
                  type="button"
                  onClick={() => void handleCopyAgentSecret('invite-url', freshInviteLink.url)}
                  className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-200 bg-white px-2 py-1 text-[10px] font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#0F141C] dark:text-slate-200"
                >
                  {copiedSecret === 'invite-url' ? (
                    <Check className="h-3 w-3 text-emerald-500" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                  <span>{copiedSecret === 'invite-url' ? 'Copied' : 'Copy link'}</span>
                </button>
              </div>
            </div>
          )}

          {pendingJoins.length > 0 && (
            <div
              data-testid="settings-pending-helper-joins"
              className="space-y-1.5 rounded-xl border border-amber-300/80 bg-amber-50/70 p-2.5 text-xs dark:border-amber-700/60 dark:bg-amber-950/30"
            >
              <div className="font-semibold text-amber-950 dark:text-amber-200">
                Pending helper join requests ({pendingJoins.length})
              </div>
              {pendingJoins.map((req) => (
                <div
                  key={req.requestId}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-white/90 px-2.5 py-2 dark:bg-[#0F141C]"
                >
                  <div className="min-w-0 flex-1">
                    <div className="font-medium text-slate-900 dark:text-slate-100">
                      {req.label} <span className="font-mono text-[10px] text-slate-500">({req.helperPrismId})</span>
                    </div>
                    <div className="truncate font-mono text-[10px] text-slate-500">
                      Scopes: {req.scopes.join(', ')} · Mailbox: {req.helperIpnsMailbox}
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => void handleApproveHelperJoin(req.requestId)}
                      className="rounded-lg bg-emerald-700 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-emerald-600"
                    >
                      Approve
                    </button>
                    <button
                      type="button"
                      onClick={() => handleRejectHelperJoin(req.requestId)}
                      className="rounded-lg border border-rose-200 bg-white px-2 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-50 dark:border-rose-900/60 dark:bg-[#0F141C] dark:text-rose-300"
                    >
                      Reject
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}

          {authorizedHelpers.length > 0 && (
            <ul className="space-y-1.5" data-testid="authorized-helpers-list">
              {authorizedHelpers.map((helper) => {
                const activeGrants = helperContactGrants.filter(
                  (g) => g.helperPrismId === helper.helperPrismId && !g.revokedAt,
                );
                const grantedContactRecipientIds = new Set(
                  activeGrants
                    .filter((g) => (g.scope ?? 'contact') === 'contact')
                    .map((g) => g.recipientPrismId),
                );
                const grantableHumans = humanContacts.filter(
                  (c) => !grantedContactRecipientIds.has(c.prismId),
                );
                const selectedRecipient = grantRecipientByHelper[helper.helperPrismId] ?? '';
                return (
                  <li
                    key={helper.helperPrismId}
                    className="space-y-1.5 rounded-lg border border-emerald-200/80 bg-emerald-50/40 px-2.5 py-2 text-[11px] dark:border-emerald-900/50 dark:bg-emerald-950/20"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-1.5">
                          <span className="truncate font-medium text-slate-900 dark:text-slate-100">
                            {helper.label}
                          </span>
                          <span className="truncate font-mono text-[10px] text-slate-500 dark:text-slate-400">
                            {helper.helperPrismId}
                          </span>
                          <span className="rounded-full bg-emerald-100 px-1.5 py-0.5 text-[9px] font-medium text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300">
                            Authorized
                          </span>
                        </div>
                        <div className="truncate font-mono text-[10px] text-slate-500">
                          {helper.scopes.join(', ')} · {helper.helperIpnsMailbox}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => void handleRevokeAgent(helper.helperPrismId, helper.helperIpnsMailbox)}
                        className="rounded border border-rose-200 px-2 py-0.5 text-[10px] font-medium text-rose-700 hover:bg-rose-50 dark:border-rose-900/60 dark:text-rose-300"
                      >
                        Revoke
                      </button>
                    </div>

                    <div className="space-y-1 border-t border-emerald-200/60 pt-1.5 dark:border-emerald-900/40">
                      <div className="text-[10px] text-slate-600 dark:text-slate-300">
                        Only people you authorize can add this helper as a contact:
                      </div>
                      {activeGrants.length > 0 && (
                        <div className="flex flex-wrap gap-1">
                          {activeGrants.map((grant) => {
                            const recipientName =
                              humanContacts.find((c) => c.prismId === grant.recipientPrismId)?.name ??
                              grant.recipientPrismId;
                            return (
                              <span
                                key={grant.grantId}
                                data-testid={`helper-contact-grant-${helper.helperPrismId}-${grant.recipientPrismId}`}
                                className="inline-flex items-center gap-1 rounded-full border border-emerald-300/80 bg-white px-2 py-0.5 text-[10px] text-slate-700 dark:border-emerald-800 dark:bg-[#0F141C] dark:text-slate-200"
                              >
                                <span>
                                  {recipientName}
                                  {grant.scope === 'thread' ? ' (thread only)' : ''}
                                </span>
                                <button
                                  type="button"
                                  onClick={() => void handleRevokeHelperContact(grant)}
                                  className="text-rose-600 hover:text-rose-800 dark:text-rose-400"
                                >
                                  Remove
                                </button>
                              </span>
                            );
                          })}
                        </div>
                      )}
                      {grantableHumans.length > 0 && (
                        <div className="flex items-center gap-1.5">
                          <select
                            aria-label={`Choose a person who can add ${helper.label} as a contact`}
                            value={selectedRecipient}
                            onChange={(e) =>
                              setGrantRecipientByHelper((prev) => ({
                                ...prev,
                                [helper.helperPrismId]: e.target.value,
                              }))
                            }
                            className="min-w-0 flex-1 rounded border border-slate-200 bg-white px-2 py-0.5 text-[10px] text-slate-700 dark:border-slate-700 dark:bg-[#0F141C] dark:text-slate-200"
                          >
                            <option value="">Allow a person to add as contact…</option>
                            {grantableHumans.map((person) => (
                              <option key={person.prismId} value={person.prismId}>
                                {person.name}
                              </option>
                            ))}
                          </select>
                          <button
                            type="button"
                            disabled={!selectedRecipient}
                            onClick={() => void handleGrantHelperContact(helper.helperPrismId)}
                            className="rounded border border-emerald-300 bg-white px-2 py-0.5 text-[10px] font-medium text-emerald-800 hover:bg-emerald-50 disabled:opacity-40 dark:border-emerald-800 dark:bg-[#0F141C] dark:text-emerald-300"
                          >
                            Allow contact
                          </button>
                        </div>
                      )}
                    </div>
                  </li>
                );
              })}
            </ul>
          )}

          {freshAgentBundle && (
            <div className="space-y-2 rounded-xl border border-emerald-200 bg-emerald-50/50 p-3 text-xs dark:border-emerald-900/60 dark:bg-emerald-950/25">
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium text-emerald-900 dark:text-emerald-200">
                  New agent: {freshAgentBundle.publicRecord.label} ({freshAgentBundle.publicRecord.prismId})
                </span>
                <button
                  type="button"
                  onClick={() => setFreshAgentBundle(null)}
                  className="text-[11px] text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
                >
                  Clear secrets
                </button>
              </div>
              <div className="truncate font-mono text-[10px] text-slate-600 dark:text-slate-300">
                Mailbox: {freshAgentBundle.publicRecord.ipnsName}
              </div>
              <div className="space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[10px] font-semibold text-slate-700 dark:text-slate-200">
                    VERDANT_AGENT_IDENTITY
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      void handleCopyAgentSecret('identity', freshAgentBundle.identityJsonLine)
                    }
                    className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-0.5 text-[10px] font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#0F141C] dark:text-slate-200"
                  >
                    {copiedSecret === 'identity' ? (
                      <Check className="h-3 w-3 text-emerald-500" />
                    ) : (
                      <Copy className="h-3 w-3" />
                    )}
                    <span>{copiedSecret === 'identity' ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
                <input
                  type="text"
                  readOnly
                  value={freshAgentBundle.identityJsonLine}
                  aria-label="VERDANT_AGENT_IDENTITY one-line JSON"
                  className="w-full rounded border border-slate-200 bg-white px-2 py-1 font-mono text-[10px] text-slate-700 dark:border-slate-700 dark:bg-[#0F141C] dark:text-slate-200"
                />
              </div>
              <div className="space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[10px] font-semibold text-slate-700 dark:text-slate-200">
                    VERDANT_AGENT_MAILBOX_KEY
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      void handleCopyAgentSecret('mailbox', freshAgentBundle.mailboxKeyJsonLine)
                    }
                    className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-0.5 text-[10px] font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#0F141C] dark:text-slate-200"
                  >
                    {copiedSecret === 'mailbox' ? (
                      <Check className="h-3 w-3 text-emerald-500" />
                    ) : (
                      <Copy className="h-3 w-3" />
                    )}
                    <span>{copiedSecret === 'mailbox' ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
                <input
                  type="text"
                  readOnly
                  value={freshAgentBundle.mailboxKeyJsonLine}
                  aria-label="VERDANT_AGENT_MAILBOX_KEY one-line JSON"
                  className="w-full rounded border border-slate-200 bg-white px-2 py-1 font-mono text-[10px] text-slate-700 dark:border-slate-700 dark:bg-[#0F141C] dark:text-slate-200"
                />
              </div>
            </div>
          )}

          {mintedAgents.length > 0 && (
            <ul className="space-y-1">
              {mintedAgents.map((agent) => (
                <li
                  key={agent.prismId}
                  className="flex items-center justify-between gap-2 rounded-lg border border-slate-200/80 bg-slate-50/60 px-2.5 py-1.5 text-[11px] dark:border-slate-800 dark:bg-[#141B26]/70"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5">
                      <span className="truncate font-medium text-slate-900 dark:text-slate-100">
                        {agent.label}
                      </span>
                      <span className="truncate font-mono text-[10px] text-slate-500 dark:text-slate-400">
                        {agent.prismId}
                      </span>
                      {agent.revokedAt && (
                        <span className="rounded-full bg-rose-100 px-1.5 py-0.5 text-[9px] font-medium text-rose-700 dark:bg-rose-950/60 dark:text-rose-300">
                          Revoked
                        </span>
                      )}
                    </div>
                    <div className="truncate font-mono text-[10px] text-slate-500 dark:text-slate-400">
                      {agent.ipnsName}
                    </div>
                  </div>
                  {!agent.revokedAt && (
                    <button
                      type="button"
                      onClick={() => void handleRevokeAgent(agent.prismId, agent.ipnsName)}
                      className="shrink-0 rounded border border-rose-200 bg-rose-50 px-2 py-0.5 text-[10px] font-medium text-rose-700 hover:bg-rose-100 dark:border-rose-900/60 dark:bg-rose-950/40 dark:text-rose-300"
                    >
                      Revoke
                    </button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="flex items-center justify-between border-t border-slate-100 pt-3 text-xs dark:border-slate-800/80">
          <span className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300">
            <WifiOff className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
            <span>Offline status</span>
          </span>
          <span className="font-medium text-emerald-700 dark:text-emerald-400">
            {offlineReady ? 'Available offline' : 'Preparing offline copy'}
          </span>
        </div>

        <p className="text-xs leading-relaxed text-slate-500 dark:text-slate-400">
          Your work stays private to your identity across your browser, phone, and local device.
          Public repositories are kept only as reproducible mirror copies.
        </p>

        <div className="flex flex-wrap gap-2 pt-1">
          <button
            type="button"
            disabled={!identity}
            onClick={() => void handleExportSync()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <Download className="h-3.5 w-3.5" />
            <span>Export sync bundle</span>
          </button>

          <button
            type="button"
            disabled={!identity}
            onClick={() => syncInputRef.current?.click()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <Upload className="h-3.5 w-3.5" />
            <span>Import sync bundle</span>
          </button>

          <button
            type="button"
            disabled={hostingBusy}
            onClick={() => void handleJoinVerdantBootstrap()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-600 disabled:opacity-50"
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            <span>{hostingBusy ? 'Verifying packages…' : 'Help host Verdant on this device'}</span>
          </button>

          <button
            type="button"
            onClick={() => shardInputRef.current?.click()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-200 bg-emerald-50/60 px-3 py-1.5 text-xs font-medium text-emerald-800 hover:bg-emerald-100/70 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-300 dark:hover:bg-emerald-950/50"
          >
            <Upload className="h-3.5 w-3.5" />
            <span>Import local files</span>
          </button>

          <button
            type="button"
            onClick={() => void handleCopyPersonalDeviceLink()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <Link2 className="h-3.5 w-3.5" />
            <span>Sync my own devices</span>
          </button>

          <button
            type="button"
            onClick={() => void handleRotateSyncChannel()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-amber-200 bg-amber-50/70 px-3 py-1.5 text-xs font-medium text-amber-900 hover:bg-amber-100/70 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-200"
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            <span>Rotate personal sync code</span>
          </button>

          <button
            type="button"
            onClick={() => setLinkPanelOpen((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-200 bg-emerald-50/70 px-3 py-1.5 text-xs font-medium text-emerald-900 hover:bg-emerald-100/70 dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-200"
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            <span>{linkPanelOpen ? 'Hide site linking' : 'Link another site'}</span>
          </button>

          <button
            type="button"
            onClick={() => setPeerPanelOpen((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <Link2 className="h-3.5 w-3.5" />
            <span>{peerPanelOpen ? 'Hide device pairing' : 'Connect to a peer'}</span>
          </button>
        </div>

        {linkPanelOpen && (
          <div className="space-y-3 rounded-xl border border-emerald-200/80 bg-emerald-50/40 p-3 text-xs dark:border-emerald-900/50 dark:bg-emerald-950/20">
            <div className="flex items-center justify-between gap-2">
              <span className="font-medium text-slate-900 dark:text-slate-100">
                Link a new site with a 6-digit check (your recovery file never leaves your trusted device)
              </span>
              <button
                type="button"
                onClick={() => void handleStartLinkOffer()}
                className="shrink-0 rounded-md bg-emerald-700 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-emerald-600"
              >
                Create link offer
              </button>
            </div>

            {linkOffer && (
              <div className="space-y-2 rounded-lg border border-slate-200 bg-white p-2.5 dark:border-slate-800 dark:bg-[#0F141C]">
                <div className="flex flex-wrap items-start gap-3">
                  <svg
                    viewBox={`0 0 ${linkOffer.qr.size + 8} ${linkOffer.qr.size + 8}`}
                    className="h-24 w-24 shrink-0 rounded border border-slate-200 bg-white p-1"
                    role="img"
                    aria-label="Device link QR code"
                  >
                    <rect width="100%" height="100%" fill="#ffffff" />
                    {linkOffer.qr.modules.map((row, y) =>
                      row.map((dark, x) =>
                        dark ? <rect key={`${x}-${y}`} x={x + 4} y={y + 4} width={1} height={1} fill="#0f172a" /> : null,
                      ),
                    )}
                  </svg>
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="text-[11px] font-medium text-slate-700 dark:text-slate-200">
                      1. Copy this one-time offer onto the new site:
                    </div>
                    <textarea
                      readOnly
                      rows={2}
                      value={linkOffer.uri}
                      aria-label="One-time site link offer"
                      className="w-full rounded border border-slate-200 bg-slate-50 p-1.5 font-mono text-[10px] text-slate-700 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200"
                    />
                  </div>
                </div>
                <div className="flex flex-wrap gap-2">
                  <input
                    type="text"
                    value={incomingJoinRequest}
                    onChange={(e) => setIncomingJoinRequest(e.target.value)}
                    placeholder="2. Paste join request from the new site"
                    className="min-w-0 flex-1 rounded border border-slate-200 bg-slate-50 px-2 py-1 font-mono text-[11px] text-slate-700 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200"
                  />
                  <input
                    type="text"
                    value={confirmDigits}
                    onChange={(e) => setConfirmDigits(e.target.value)}
                    placeholder="6-digit code"
                    maxLength={6}
                    className="w-28 rounded border border-slate-200 bg-slate-50 px-2 py-1 font-mono text-[11px] text-slate-700 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200"
                  />
                  <button
                    type="button"
                    onClick={() => void handleApproveJoin()}
                    className="rounded bg-emerald-700 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-emerald-600"
                  >
                    Approve site
                  </button>
                </div>
                {linkReplyText && (
                  <textarea
                    readOnly
                    rows={2}
                    value={linkReplyText}
                    aria-label="Approval reply for new site"
                    className="w-full rounded border border-emerald-200 bg-emerald-50/40 p-1.5 font-mono text-[10px] text-slate-700 dark:border-emerald-900 dark:bg-[#141B26] dark:text-slate-200"
                  />
                )}
              </div>
            )}

            <div className="space-y-1.5 border-t border-emerald-200/70 pt-2 dark:border-emerald-900/40">
              <div className="text-[11px] font-medium text-slate-700 dark:text-slate-200">
                Or link this site to an existing trusted device:
              </div>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={incomingOfferUri}
                  onChange={(e) => setIncomingOfferUri(e.target.value)}
                  placeholder="Paste one-time offer from your trusted device"
                  className="min-w-0 flex-1 rounded border border-slate-200 bg-white px-2 py-1 font-mono text-[11px] text-slate-700 dark:border-slate-700 dark:bg-[#0F141C] dark:text-slate-200"
                />
                <button
                  type="button"
                  onClick={() => void handleJoinFromOffer()}
                  className="shrink-0 rounded bg-slate-800 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-slate-700 dark:bg-slate-200 dark:text-slate-900"
                >
                  Prepare join
                </button>
              </div>
              {linkJoin && (
                <div className="space-y-1.5 rounded border border-slate-200 bg-white p-2 dark:border-slate-800 dark:bg-[#0F141C]">
                  <div className="text-[11px] font-semibold text-emerald-700 dark:text-emerald-400">
                    6-digit check code: {linkJoin.confirmCode}
                  </div>
                  <textarea
                    readOnly
                    rows={2}
                    value={JSON.stringify(linkJoin.request)}
                    aria-label="Join request for your trusted device"
                    className="w-full rounded border border-slate-200 bg-slate-50 p-1.5 font-mono text-[10px] text-slate-700 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200"
                  />
                  <div className="flex gap-2">
                    <input
                      type="text"
                      value={incomingLinkReply}
                      onChange={(e) => setIncomingLinkReply(e.target.value)}
                      placeholder="Paste approval reply from your trusted device"
                      className="min-w-0 flex-1 rounded border border-slate-200 bg-slate-50 px-2 py-1 font-mono text-[11px] text-slate-700 dark:border-slate-700 dark:bg-[#141B26] dark:text-slate-200"
                    />
                    <button
                      type="button"
                      onClick={() => void handleFinishLink()}
                      className="shrink-0 rounded bg-emerald-700 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-emerald-600"
                    >
                      Finish linking
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {peerPanelOpen && (
          <div className="space-y-2 rounded-xl border border-slate-200 bg-slate-50/70 p-3 text-xs dark:border-slate-800 dark:bg-[#141B26]">
            <div className="flex items-center justify-between gap-2">
              <span className="font-medium text-slate-800 dark:text-slate-100">
                Direct browser-to-browser exchange (no server)
              </span>
              <button
                type="button"
                onClick={() => void handleCreatePeerInvite()}
                className="rounded-md border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-[#0F141C] dark:text-slate-200"
              >
                Create invite
              </button>
            </div>
            {localInvite && (
              <textarea
                id="verdant-peer-local-invite"
                name="verdantPeerLocalInvite"
                readOnly
                value={localInvite}
                rows={2}
                aria-label="Your invite or reply code"
                className="w-full rounded-lg border border-slate-200 bg-white p-2 font-mono text-[10px] text-slate-700 dark:border-slate-700 dark:bg-[#0F141C] dark:text-slate-200"
              />
            )}
            <div className="flex gap-2">
              <input
                id="verdant-peer-remote-invite"
                name="verdantPeerRemoteInvite"
                type="text"
                value={remoteInvite}
                onChange={(e) => setRemoteInvite(e.target.value)}
                placeholder="Paste invite or reply from another device"
                className="min-w-0 flex-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-[11px] text-slate-700 dark:border-slate-700 dark:bg-[#0F141C] dark:text-slate-200"
              />
              <button
                type="button"
                onClick={() => void handleConnectPeer()}
                className="shrink-0 rounded-lg bg-emerald-700 px-3 py-1.5 text-[11px] font-medium text-white hover:bg-emerald-600"
              >
                Connect
              </button>
            </div>
          </div>
        )}

        <input
          ref={syncInputRef}
          type="file"
          accept=".json,application/json"
          className="hidden"
          onChange={(e) => void handleImportSync(e)}
        />
        <input
          ref={shardInputRef}
          type="file"
          multiple
          accept=".json,.stch"
          className="hidden"
          onChange={(e) => void handleImportPackage(e)}
        />

        {inventory.length > 0 && (
          <div className="rounded-xl bg-slate-50 px-3 py-2 text-xs text-slate-600 dark:bg-[#141B26] dark:text-slate-300">
            <div className="font-medium text-slate-800 dark:text-slate-100">
              Verified packages held locally ({inventory.length})
            </div>
            <ul className="mt-1 space-y-0.5">
              {inventory.map((item) => (
                <li key={item.capsuleKappa} className="flex items-center justify-between gap-2 font-mono text-[11px]">
                  <span className="truncate">{item.name}</span>
                  <span className="shrink-0">
                    {item.held.length}/{item.totalShardsN}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        )}

        {statusMessage && (
          <div className="rounded-lg bg-slate-100 px-3 py-2 text-xs text-slate-700 dark:bg-[#141B26] dark:text-slate-200">
            {statusMessage}
          </div>
        )}
      </div>
    </section>
  );
};

export default DeviceSyncSection;
