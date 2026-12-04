const DB_NAME = 'mattermost-e2ee-db';
const DB_VERSION = 1;
const STORE_IDENTITY = 'identity';
const STORE_CHANNELS = 'channel_keys';

function openDB(): Promise<IDBDatabase> {
    return new Promise((resolve, reject) => {
        const req = indexedDB.open(DB_NAME, DB_VERSION);
        req.onupgradeneeded = () => {
            const db = req.result;
            if (!db.objectStoreNames.contains(STORE_IDENTITY)) {
                db.createObjectStore(STORE_IDENTITY);
            }
            if (!db.objectStoreNames.contains(STORE_CHANNELS)) {
                db.createObjectStore(STORE_CHANNELS);
            }
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
    });
}

export async function saveIdentityKeyPair(userId: string, keyPair: CryptoKeyPair): Promise<void> {
    const db = await openDB();
    return new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_IDENTITY, 'readwrite');
        tx.objectStore(STORE_IDENTITY).put(keyPair, userId);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
    });
}

export async function loadIdentityKeyPair(userId: string): Promise<CryptoKeyPair | null> {
    const db = await openDB();
    return new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_IDENTITY, 'readonly');
        const req = tx.objectStore(STORE_IDENTITY).get(userId);
        req.onsuccess = () => resolve((req.result as CryptoKeyPair) || null);
        req.onerror = () => reject(req.error);
    });
}

export async function saveChannelKey(channelId: string, key: CryptoKey): Promise<void> {
    const db = await openDB();
    return new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_CHANNELS, 'readwrite');
        tx.objectStore(STORE_CHANNELS).put(key, channelId);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
    });
}

export async function loadChannelKey(channelId: string): Promise<CryptoKey | null> {
    const db = await openDB();
    return new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_CHANNELS, 'readonly');
        const req = tx.objectStore(STORE_CHANNELS).get(channelId);
        req.onsuccess = () => resolve((req.result as CryptoKey) || null);
        req.onerror = () => reject(req.error);
    });
}
