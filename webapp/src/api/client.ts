import {EncryptedBackupPayload, WrappedKeyPayload} from '../crypto/e2ee';

const PLUGIN_ID = 'com.mattermost.e2ee';
const BASE_URL = `/plugins/${PLUGIN_ID}/api/v1`;

export interface PublicKeyRecord {
    user_id: string;
    public_key: JsonWebKey;
    fingerprint: string;
    updated_at: number;
}

export interface ChannelStatus {
    channel_id: string;
    enabled: boolean;
    can_enable?: boolean;
    key_id?: string;
    updated_by?: string;
}

export interface WrappedChannelKeyRecord extends WrappedKeyPayload {
    channel_id: string;
    user_id: string;
    sender_id: string;
    key_id: string;
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
    const resp = await fetch(`${BASE_URL}${path}`, {
        ...options,
        credentials: 'include',
        headers: {
            'Content-Type': 'application/json',
            'X-Requested-With': 'XMLHttpRequest',
            ...(options.headers || {}),
        },
    });
    if (!resp.ok) {
        const text = await resp.text();
        throw new Error(text || `HTTP ${resp.status}`);
    }
    return resp.json() as Promise<T>;
}

export async function uploadPublicKey(publicKey: JsonWebKey, fingerprint: string): Promise<PublicKeyRecord> {
    return request<PublicKeyRecord>('/keys/public', {
        method: 'POST',
        body: JSON.stringify({public_key: publicKey, fingerprint, updated_at: Date.now()}),
    });
}

export async function fetchPublicKeys(userIds: string[]): Promise<Record<string, PublicKeyRecord>> {
    if (userIds.length === 0) {
        return {};
    }
    return request<Record<string, PublicKeyRecord>>(`/keys/public?user_ids=${encodeURIComponent(userIds.join(','))}`);
}

export async function getChannelStatus(channelId: string): Promise<ChannelStatus> {
    return request<ChannelStatus>(`/channels/${encodeURIComponent(channelId)}/status`);
}

export async function setChannelStatus(channelId: string, enabled: boolean, keyId?: string): Promise<ChannelStatus> {
    return request<ChannelStatus>(`/channels/${encodeURIComponent(channelId)}/status`, {
        method: 'POST',
        body: JSON.stringify({enabled, key_id: keyId, updated_at: Date.now()}),
    });
}

export async function storeChannelKeys(
    channelId: string,
    keys: Array<{user_id: string; key_id: string} & WrappedKeyPayload>
): Promise<{stored: number}> {
    return request<{stored: number}>(`/channels/${encodeURIComponent(channelId)}/keys`, {
        method: 'POST',
        body: JSON.stringify(keys),
    });
}

export async function getMyChannelKey(channelId: string): Promise<WrappedChannelKeyRecord> {
    return request<WrappedChannelKeyRecord>(`/channels/${encodeURIComponent(channelId)}/keys/me`);
}

export async function saveKeyBackup(backup: EncryptedBackupPayload): Promise<{status: string}> {
    return request<{status: string}>('/keys/backup', {
        method: 'POST',
        body: JSON.stringify({...backup, updated_at: Date.now()}),
    });
}

export async function getKeyBackup(): Promise<EncryptedBackupPayload> {
    return request<EncryptedBackupPayload>('/keys/backup');
}
