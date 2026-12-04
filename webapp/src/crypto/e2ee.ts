// WebCrypto E2EE primitives: ECDH P-256 + HKDF-SHA256 + AES-GCM-256

export interface WrappedKeyPayload {
    ephemeral_pub: string;
    iv: string;
    ciphertext: string;
}

export interface EncryptedMessagePayload {
    iv: string;
    ciphertext: string;
}

export interface EncryptedBackupPayload {
    salt: string;
    iv: string;
    ciphertext: string;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function toBase64(buf: ArrayBuffer | Uint8Array): string {
    const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
}

export function fromBase64(b64: string): Uint8Array {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
}

export async function generateIdentityKeyPair(): Promise<CryptoKeyPair> {
    return crypto.subtle.generateKey(
        {name: 'ECDH', namedCurve: 'P-256'},
        true,
        ['deriveBits']
    );
}

export async function exportPublicKeyJwk(publicKey: CryptoKey): Promise<JsonWebKey> {
    return crypto.subtle.exportKey('jwk', publicKey);
}

export async function fingerprintPublicKey(jwk: JsonWebKey): Promise<string> {
    const canonical = JSON.stringify({crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y});
    const hash = await crypto.subtle.digest('SHA-256', textEncoder.encode(canonical));
    return Array.from(new Uint8Array(hash))
        .slice(0, 8)
        .map((b) => b.toString(16).padStart(2, '0'))
        .join(':');
}

export async function generateChannelKey(): Promise<CryptoKey> {
    return crypto.subtle.generateKey(
        {name: 'AES-GCM', length: 256},
        true,
        ['encrypt', 'decrypt']
    );
}

async function deriveWrappingKey(
    privateKey: CryptoKey,
    publicKey: CryptoKey,
    salt: Uint8Array
): Promise<CryptoKey> {
    const sharedBits = await crypto.subtle.deriveBits(
        {name: 'ECDH', public: publicKey},
        privateKey,
        256
    );
    const hkdfKey = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
        {
            name: 'HKDF',
            hash: 'SHA-256',
            salt: salt.buffer as ArrayBuffer,
            info: textEncoder.encode('mattermost-e2ee-v1'),
        },
        hkdfKey,
        {name: 'AES-GCM', length: 256},
        false,
        ['encrypt', 'decrypt']
    );
}

export async function wrapChannelKeyForRecipient(
    channelKey: CryptoKey,
    recipientPubJwk: JsonWebKey
): Promise<WrappedKeyPayload> {
    const recipientPub = await crypto.subtle.importKey(
        'jwk',
        recipientPubJwk,
        {name: 'ECDH', namedCurve: 'P-256'},
        false,
        []
    );
    const ephemeral = await generateIdentityKeyPair();
    const ephemeralPubJwk = await exportPublicKeyJwk(ephemeral.publicKey);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const wrappingKey = await deriveWrappingKey(ephemeral.privateKey, recipientPub, iv);

    const rawChannelKey = await crypto.subtle.exportKey('raw', channelKey);
    const ciphertext = await crypto.subtle.encrypt(
        {name: 'AES-GCM', iv},
        wrappingKey,
        rawChannelKey
    );

    return {
        ephemeral_pub: toBase64(textEncoder.encode(JSON.stringify(ephemeralPubJwk))),
        iv: toBase64(iv),
        ciphertext: toBase64(ciphertext),
    };
}

export async function unwrapChannelKey(
    wrapped: WrappedKeyPayload,
    myPrivateKey: CryptoKey
): Promise<CryptoKey> {
    const ephJwk = JSON.parse(textDecoder.decode(fromBase64(wrapped.ephemeral_pub))) as JsonWebKey;
    const ephPub = await crypto.subtle.importKey(
        'jwk',
        ephJwk,
        {name: 'ECDH', namedCurve: 'P-256'},
        false,
        []
    );
    const iv = fromBase64(wrapped.iv);
    const wrappingKey = await deriveWrappingKey(myPrivateKey, ephPub, iv);

    const rawChannelKey = await crypto.subtle.decrypt(
        {name: 'AES-GCM', iv: iv.buffer as ArrayBuffer},
        wrappingKey,
        fromBase64(wrapped.ciphertext).buffer as ArrayBuffer
    );

    return crypto.subtle.importKey(
        'raw',
        rawChannelKey,
        {name: 'AES-GCM', length: 256},
        true,
        ['encrypt', 'decrypt']
    );
}

export async function encryptMessage(
    plaintext: string,
    channelKey: CryptoKey
): Promise<EncryptedMessagePayload> {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt(
        {name: 'AES-GCM', iv},
        channelKey,
        textEncoder.encode(plaintext)
    );
    return {
        iv: toBase64(iv),
        ciphertext: toBase64(ciphertext),
    };
}

export async function decryptMessage(
    ivB64: string,
    ciphertextB64: string,
    channelKey: CryptoKey
): Promise<string> {
    const iv = fromBase64(ivB64);
    const ciphertext = fromBase64(ciphertextB64);
    const plaintextBuf = await crypto.subtle.decrypt(
        {name: 'AES-GCM', iv: iv.buffer as ArrayBuffer},
        channelKey,
        ciphertext.buffer as ArrayBuffer
    );
    return textDecoder.decode(plaintextBuf);
}

async function deriveBackupKey(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
    const baseKey = await crypto.subtle.importKey(
        'raw',
        textEncoder.encode(passphrase),
        'PBKDF2',
        false,
        ['deriveKey']
    );
    return crypto.subtle.deriveKey(
        {
            name: 'PBKDF2',
            salt: salt.buffer as ArrayBuffer,
            iterations: 200000,
            hash: 'SHA-256',
        },
        baseKey,
        {name: 'AES-GCM', length: 256},
        false,
        ['encrypt', 'decrypt']
    );
}

export async function encryptPrivateKeyBackup(
    keyPair: CryptoKeyPair,
    passphrase: string
): Promise<EncryptedBackupPayload> {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const backupKey = await deriveBackupKey(passphrase, salt);

    const payload = JSON.stringify({
        privateKey: await crypto.subtle.exportKey('jwk', keyPair.privateKey),
        publicKey: await crypto.subtle.exportKey('jwk', keyPair.publicKey),
    });

    const ciphertext = await crypto.subtle.encrypt(
        {name: 'AES-GCM', iv},
        backupKey,
        textEncoder.encode(payload)
    );

    return {
        salt: toBase64(salt),
        iv: toBase64(iv),
        ciphertext: toBase64(ciphertext),
    };
}

export async function decryptPrivateKeyBackup(
    backup: EncryptedBackupPayload,
    passphrase: string
): Promise<CryptoKeyPair> {
    const salt = fromBase64(backup.salt);
    const iv = fromBase64(backup.iv);
    const backupKey = await deriveBackupKey(passphrase, salt);

    const plaintextBuf = await crypto.subtle.decrypt(
        {name: 'AES-GCM', iv: iv.buffer as ArrayBuffer},
        backupKey,
        fromBase64(backup.ciphertext).buffer as ArrayBuffer
    );
    const parsed = JSON.parse(textDecoder.decode(plaintextBuf)) as {
        privateKey: JsonWebKey;
        publicKey: JsonWebKey;
    };

    const privateKey = await crypto.subtle.importKey(
        'jwk',
        parsed.privateKey,
        {name: 'ECDH', namedCurve: 'P-256'},
        true,
        ['deriveBits']
    );
    const publicKey = await crypto.subtle.importKey(
        'jwk',
        parsed.publicKey,
        {name: 'ECDH', namedCurve: 'P-256'},
        true,
        []
    );
    return {privateKey, publicKey};
}
