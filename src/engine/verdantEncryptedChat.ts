/**
 * End-to-End Encrypted Chat & Custody Archive (`src/engine/verdantEncryptedChat.ts`)
 *
 * Thin host glue over Studio's verified `src/generated/studio/push-engine.mjs`
 * (RFC 9180 HPKE `DHKEM(X25519,HKDF-SHA256)/HKDF-SHA256/ChaCha20Poly1305`):
 *   - Seals chat events and thread updates per-recipient so NO plaintext message
 *     bodies, titles, or attachments ever appear on public IPNS or wire logs.
 *   - Persists encrypted chat history in IndexedDB (`verdant-encrypted-archive-v1`)
 *     sealed to the browser profile's own HKDF-derived HPKE key so migrated history
 *     survives reloads and unlinking of legacy plaintext IPNS heads.
 */

import * as PushEngine from '../generated/studio/push-engine.mjs';

export const ENCRYPTED_CHAT_SCHEMA = 'verdant/encrypted-chat/1' as const;
export const SUBSTRATE_PROFILE_SCHEMA = 'verdant/substrate-profile/1' as const;
export const CONTACT_ACCEPT_SCHEMA = 'verdant/contact-accept/1' as const;
export const HPKE_SUITE_ID =
  'DHKEM(X25519,HKDF-SHA256)/HKDF-SHA256/ChaCha20Poly1305' as const;

export interface ContactAcceptPayload {
  readonly type: typeof CONTACT_ACCEPT_SCHEMA;
  readonly inResponseToInviteId: string;
  readonly profile: SubstrateProfileRecord;
}

export interface SubstrateProfileRecord {
  readonly schema: typeof SUBSTRATE_PROFILE_SCHEMA;
  readonly prismId: string;
  readonly peerId?: string;
  readonly label?: string;
  readonly kind?: 'human' | 'agent';
  readonly substrates?: readonly string[];
  readonly transports?: readonly string[];
  readonly inboundReach?: string;
  readonly hpkePublicKey: string;
  readonly vapidPublicKey?: string;
  readonly ipnsMailbox?: string;
  readonly publicKeyJwk?: JsonWebKey;
  readonly updatedAt: string;
}

export interface SealedRecipientBox {
  readonly enc: string;
  readonly ct: string;
}

export interface SealedChatEnvelopePayload {
  readonly type: typeof ENCRYPTED_CHAT_SCHEMA;
  readonly schema: typeof ENCRYPTED_CHAT_SCHEMA;
  readonly suite: typeof HPKE_SUITE_ID;
  readonly threadId: string;
  readonly senderPrismId: string;
  readonly at: string;
  readonly recipients: Readonly<Record<string, SealedRecipientBox>>;
}

const te = new TextEncoder();
const td = new TextDecoder();

/**
 * Seals an inner thread payload (create, update, or signed thread-event) to each
 * participant's advertised X25519 HPKE public key via Studio's `sealOffer`.
 */
export async function sealChatPayload(params: {
  readonly threadId: string;
  readonly senderPrismId: string;
  readonly innerPayload: Readonly<Record<string, unknown>>;
  readonly recipientHpkeKeys: Readonly<Record<string, string>>;
  readonly at?: string;
}): Promise<SealedChatEnvelopePayload> {
  const entries = Object.entries(params.recipientHpkeKeys).filter(
    ([id, pk]) => id.startsWith('prism:') && typeof pk === 'string' && pk.length > 0,
  );
  if (entries.length === 0) {
    throw new Error('refused ERR_NO_RECIPIENT_KEYS: at least one recipient HPKE public key is required');
  }
  const plaintext = te.encode(JSON.stringify(params.innerPayload));
  const recipients: Record<string, SealedRecipientBox> = {};
  for (const [prismId, pkB64u] of entries) {
    const pkBytes = PushEngine.unb64u(pkB64u);
    const { enc, ct } = await PushEngine.sealOffer(pkBytes, plaintext);
    recipients[prismId] = {
      enc: PushEngine.b64u(enc),
      ct: PushEngine.b64u(ct),
    };
  }
  return {
    type: ENCRYPTED_CHAT_SCHEMA,
    schema: ENCRYPTED_CHAT_SCHEMA,
    suite: HPKE_SUITE_ID,
    threadId: params.threadId,
    senderPrismId: params.senderPrismId,
    at: params.at ?? new Date().toISOString(),
    recipients,
  };
}

/**
 * Opens a `verdant/encrypted-chat/1` payload for any matching Prism ID in `recipientPrismIds`
 * using the profile's HKDF-derived X25519 HPKE private JWK. Returns `null` if not addressed to us.
 */
export async function openChatPayload<T = Record<string, unknown>>(params: {
  readonly sealed: SealedChatEnvelopePayload;
  readonly recipientPrismIds: readonly string[];
  readonly hpkePrivateJwk: JsonWebKey;
}): Promise<T | null> {
  if (!params.sealed || params.sealed.schema !== ENCRYPTED_CHAT_SCHEMA || !params.sealed.recipients) {
    return null;
  }
  const matchId = params.recipientPrismIds.find((id) =>
    Object.prototype.hasOwnProperty.call(params.sealed.recipients, id),
  );
  if (!matchId) return null;
  const box = params.sealed.recipients[matchId];
  if (!box?.enc || !box?.ct || !params.hpkePrivateJwk?.d) return null;
  const sk = await PushEngine.x25519Private(PushEngine.unb64u(params.hpkePrivateJwk.d));
  const pt = await PushEngine.openOffer(sk, PushEngine.unb64u(box.enc), PushEngine.unb64u(box.ct));
  return JSON.parse(td.decode(pt)) as T;
}

const ARCHIVE_DB_NAME = 'verdant-encrypted-archive-v1';
const ARCHIVE_STORE_NAME = 'sealed';
const memoryArchive = new Map<string, SealedRecipientBox>();

function openArchiveDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(ARCHIVE_DB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(ARCHIVE_STORE_NAME)) {
        db.createObjectStore(ARCHIVE_STORE_NAME);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('IndexedDB archive open failed'));
  });
}

/**
 * Persists encrypted chat history in IndexedDB sealed to the profile's own HPKE key.
 */
export async function saveEncryptedChatArchive(
  key: string,
  data: unknown,
  hpkePublicB64u: string,
): Promise<void> {
  const pk = PushEngine.unb64u(hpkePublicB64u);
  const { enc, ct } = await PushEngine.sealOffer(pk, te.encode(JSON.stringify(data)));
  const box: SealedRecipientBox = { enc: PushEngine.b64u(enc), ct: PushEngine.b64u(ct) };
  if (typeof indexedDB === 'undefined') {
    memoryArchive.set(key, box);
    return;
  }
  const db = await openArchiveDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(ARCHIVE_STORE_NAME, 'readwrite');
    tx.objectStore(ARCHIVE_STORE_NAME).put(box, key);
    tx.oncomplete = () => {
      db.close();
      resolve();
    };
    tx.onerror = () => {
      db.close();
      reject(tx.error ?? new Error('IndexedDB archive put failed'));
    };
  });
}

/**
 * Loads and decrypts archived chat history from IndexedDB using the profile's own HPKE key.
 */
export async function loadEncryptedChatArchive<T = unknown>(
  key: string,
  hpkePrivateJwk: JsonWebKey,
): Promise<T | null> {
  if (!hpkePrivateJwk?.d) return null;
  let box: SealedRecipientBox | null = null;
  if (typeof indexedDB === 'undefined') {
    box = memoryArchive.get(key) ?? null;
  } else {
    try {
      const db = await openArchiveDb();
      box = await new Promise<SealedRecipientBox | null>((resolve, reject) => {
        const tx = db.transaction(ARCHIVE_STORE_NAME, 'readonly');
        const req = tx.objectStore(ARCHIVE_STORE_NAME).get(key);
        req.onsuccess = () => resolve((req.result as SealedRecipientBox | undefined) ?? null);
        req.onerror = () => reject(req.error ?? new Error('IndexedDB archive get failed'));
        tx.oncomplete = () => db.close();
      });
    } catch {
      return null;
    }
  }
  if (!box?.enc || !box?.ct) return null;
  try {
    const sk = await PushEngine.x25519Private(PushEngine.unb64u(hpkePrivateJwk.d));
    const pt = await PushEngine.openOffer(sk, PushEngine.unb64u(box.enc), PushEngine.unb64u(box.ct));
    return JSON.parse(td.decode(pt)) as T;
  } catch {
    return null;
  }
}
