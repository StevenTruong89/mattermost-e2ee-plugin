// Portable, passphrase-encrypted identity key files for local backup/restore.

import {EncryptedBackupPayload} from './e2ee';

export const KEY_FILE_FORMAT = 'mattermost-e2ee-keyfile';
export const KEY_FILE_VERSION = 1;

export interface KeyFile {
    format: string;
    version: number;
    user_id: string;
    fingerprint: string;
    public_key: JsonWebKey;
    created_at: string;
    backup: EncryptedBackupPayload;
}

export interface KeyFileContents {
    user_id: string;
    fingerprint: string;
    public_key: JsonWebKey;
    backup: EncryptedBackupPayload;
}

export function serializeKeyFile(contents: KeyFileContents): string {
    const file: KeyFile = {
        format: KEY_FILE_FORMAT,
        version: KEY_FILE_VERSION,
        created_at: new Date().toISOString(),
        ...contents,
    };
    return JSON.stringify(file, null, 2);
}

export function parseKeyFile(text: string): KeyFile {
    let parsed: unknown;
    try {
        parsed = JSON.parse(text);
    } catch {
        throw new Error('Selected file is not valid JSON.');
    }
    if (!parsed || typeof parsed !== 'object') {
        throw new Error('Selected file is not a Mattermost E2EE key file.');
    }

    const file = parsed as Partial<KeyFile>;
    if (file.format !== KEY_FILE_FORMAT) {
        throw new Error('Selected file is not a Mattermost E2EE key file.');
    }
    if (file.version !== KEY_FILE_VERSION) {
        throw new Error(`Unsupported key file version: ${String(file.version)}.`);
    }

    const backup = file.backup;
    if (
        !backup ||
        typeof backup.salt !== 'string' ||
        typeof backup.iv !== 'string' ||
        typeof backup.ciphertext !== 'string'
    ) {
        throw new Error('Key file is missing its encrypted backup payload.');
    }

    return {
        format: file.format,
        version: file.version,
        user_id: typeof file.user_id === 'string' ? file.user_id : '',
        fingerprint: typeof file.fingerprint === 'string' ? file.fingerprint : '',
        public_key: (file.public_key || {}) as JsonWebKey,
        created_at: typeof file.created_at === 'string' ? file.created_at : '',
        backup: {
            salt: backup.salt,
            iv: backup.iv,
            ciphertext: backup.ciphertext,
        },
    };
}
