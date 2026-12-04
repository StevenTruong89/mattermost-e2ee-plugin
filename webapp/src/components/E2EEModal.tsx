import React, {useEffect, useState} from 'react';
import {
    decryptPrivateKeyBackup,
    encryptPrivateKeyBackup,
    exportPublicKeyJwk,
    fingerprintPublicKey,
    generateChannelKey,
    generateIdentityKeyPair,
    unwrapChannelKey,
    wrapChannelKeyForRecipient,
} from '../crypto/e2ee';
import {
    loadChannelKey,
    loadIdentityKeyPair,
    saveChannelKey,
    saveIdentityKeyPair,
} from '../crypto/keystore';
import {
    fetchPublicKeys,
    getChannelStatus,
    getKeyBackup,
    getMyChannelKey,
    saveKeyBackup,
    setChannelStatus,
    storeChannelKeys,
    uploadPublicKey,
} from '../api/client';

interface Props {
    visible: boolean;
    onClose: () => void;
    currentUserId: string;
    channelId: string;
    channelMemberIds: string[];
    onChannelStatusChanged: (channelId: string, enabled: boolean) => void;
}

export const E2EEModal: React.FC<Props> = ({
    visible,
    onClose,
    currentUserId,
    channelId,
    channelMemberIds,
    onChannelStatusChanged,
}) => {
    const [fingerprint, setFingerprint] = useState<string | null>(null);
    const [channelEnabled, setChannelEnabled] = useState(false);
    const [passphrase, setPassphrase] = useState('');
    const [statusMsg, setStatusMsg] = useState<string | null>(null);
    const [busy, setBusy] = useState(false);

    useEffect(() => {
        if (!visible) {
            return;
        }
        (async () => {
            const id = await loadIdentityKeyPair(currentUserId);
            if (id) {
                const jwk = await exportPublicKeyJwk(id.publicKey);
                setFingerprint(await fingerprintPublicKey(jwk));
            } else {
                setFingerprint(null);
            }
            if (channelId) {
                try {
                    const st = await getChannelStatus(channelId);
                    setChannelEnabled(st.enabled);
                } catch {
                    setChannelEnabled(false);
                }
            }
        })();
    }, [visible, currentUserId, channelId]);

    if (!visible) {
        return null;
    }

    const handleGenerateIdentity = async () => {
        setBusy(true);
        setStatusMsg(null);
        try {
            const kp = await generateIdentityKeyPair();
            await saveIdentityKeyPair(currentUserId, kp);
            const jwk = await exportPublicKeyJwk(kp.publicKey);
            const fp = await fingerprintPublicKey(jwk);
            await uploadPublicKey(jwk, fp);
            setFingerprint(fp);
            setStatusMsg('Identity keypair generated and public key published.');
        } catch (err) {
            setStatusMsg(`Error: ${err instanceof Error ? err.message : String(err)}`);
        } finally {
            setBusy(false);
        }
    };

    const fetchAllChannelMemberIds = async (): Promise<string[]> => {
        try {
            const resp = await fetch(`/api/v4/channels/${encodeURIComponent(channelId)}/members?per_page=200`, {
                credentials: 'include',
                headers: {'X-Requested-With': 'XMLHttpRequest'},
            });
            if (resp.ok) {
                const members = (await resp.json()) as Array<{user_id: string}>;
                return Array.from(new Set([...members.map((m) => m.user_id), ...channelMemberIds, currentUserId]));
            }
        } catch {
            // fallback to Redux list
        }
        return Array.from(new Set([...channelMemberIds, currentUserId]));
    };

    const shareChannelKeyWithMembers = async (chKey: CryptoKey): Promise<number> => {
        const memberIds = await fetchAllChannelMemberIds();
        const pubKeys = await fetchPublicKeys(memberIds);
        const wrappedList = [];
        for (const uid of Object.keys(pubKeys)) {
            const wrapped = await wrapChannelKeyForRecipient(chKey, pubKeys[uid].public_key);
            wrappedList.push({
                user_id: uid,
                key_id: 'v1',
                ...wrapped,
            });
        }
        if (wrappedList.length > 0) {
            await storeChannelKeys(channelId, wrappedList);
        }
        return wrappedList.length;
    };

    const handleToggleChannelE2EE = async () => {
        if (!channelId) {
            return;
        }
        setBusy(true);
        setStatusMsg(null);
        try {
            if (!channelEnabled) {
                let chKey = await loadChannelKey(channelId);
                if (!chKey) {
                    try {
                        const identity = await loadIdentityKeyPair(currentUserId);
                        if (identity) {
                            const wrapped = await getMyChannelKey(channelId);
                            chKey = await unwrapChannelKey(wrapped, identity.privateKey);
                            await saveChannelKey(channelId, chKey);
                        }
                    } catch {
                        // No existing key on server; will generate a new one
                    }
                }
                if (!chKey) {
                    chKey = await generateChannelKey();
                    await saveChannelKey(channelId, chKey);
                }
                const count = await shareChannelKeyWithMembers(chKey);
                await setChannelStatus(channelId, true, 'v1');
                setChannelEnabled(true);
                onChannelStatusChanged(channelId, true);
                setStatusMsg(`E2EE enabled for channel (${count} member key(s) wrapped).`);
            } else {
                await setChannelStatus(channelId, false);
                setChannelEnabled(false);
                onChannelStatusChanged(channelId, false);
                setStatusMsg('E2EE disabled for channel.');
            }
        } catch (err) {
            setStatusMsg(`Error: ${err instanceof Error ? err.message : String(err)}`);
        } finally {
            setBusy(false);
        }
    };

    const handleSyncMemberKeys = async () => {
        if (!channelId) {
            return;
        }
        setBusy(true);
        setStatusMsg(null);
        try {
            const chKey = await loadChannelKey(channelId);
            if (!chKey) {
                throw new Error('No local channel key found.');
            }
            const count = await shareChannelKeyWithMembers(chKey);
            setStatusMsg(`Synced channel key with ${count} member(s) who have published public keys.`);
        } catch (err) {
            setStatusMsg(`Error: ${err instanceof Error ? err.message : String(err)}`);
        } finally {
            setBusy(false);
        }
    };

    const handleBackupKey = async () => {
        if (!passphrase) {
            setStatusMsg('Enter a passphrase first.');
            return;
        }
        setBusy(true);
        try {
            const kp = await loadIdentityKeyPair(currentUserId);
            if (!kp) {
                throw new Error('No local identity key to backup.');
            }
            const backup = await encryptPrivateKeyBackup(kp, passphrase);
            await saveKeyBackup(backup);
            setStatusMsg('Encrypted private key backup saved to server.');
        } catch (err) {
            setStatusMsg(`Error: ${err instanceof Error ? err.message : String(err)}`);
        } finally {
            setBusy(false);
        }
    };

    const handleRestoreKey = async () => {
        if (!passphrase) {
            setStatusMsg('Enter your backup passphrase first.');
            return;
        }
        setBusy(true);
        try {
            const backup = await getKeyBackup();
            const kp = await decryptPrivateKeyBackup(backup, passphrase);
            await saveIdentityKeyPair(currentUserId, kp);
            const jwk = await exportPublicKeyJwk(kp.publicKey);
            const fp = await fingerprintPublicKey(jwk);
            await uploadPublicKey(jwk, fp);
            setFingerprint(fp);
            setStatusMsg('Identity key restored from encrypted backup.');
        } catch (err) {
            setStatusMsg(`Error: ${err instanceof Error ? err.message : String(err)}`);
        } finally {
            setBusy(false);
        }
    };

    return (
        <div style={{
            position: 'fixed',
            inset: 0,
            backgroundColor: 'rgba(0, 0, 0, 0.5)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 9999,
        }}>
            <div style={{
                backgroundColor: '#ffffff',
                color: '#3d3c40',
                borderRadius: '10px',
                padding: '24px',
                width: '480px',
                maxWidth: '92vw',
                boxShadow: '0 12px 36px rgba(0, 0, 0, 0.25)',
                fontFamily: 'inherit',
            }}>
                <div style={{display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '14px'}}>
                    <h3 style={{margin: 0, fontSize: '18px', fontWeight: 600}}>🔒 End-to-End Encryption</h3>
                    <button
                        onClick={onClose}
                        aria-label="Close"
                        style={{border: 'none', background: 'transparent', fontSize: '18px', cursor: 'pointer', color: '#666'}}
                    >
                        ✕
                    </button>
                </div>

                <div style={{
                    marginBottom: '16px',
                    padding: '10px 12px',
                    backgroundColor: '#fff8e6',
                    border: '1px solid #f0d78c',
                    borderRadius: '6px',
                    fontSize: '12px',
                    color: '#6b5200',
                    lineHeight: 1.4,
                }}>
                    <strong>Note:</strong> E2EE is supported on <strong>Desktop and Web</strong> only. The Mattermost Mobile app cannot encrypt or decrypt E2EE messages.
                </div>

                <div style={{marginBottom: '14px', padding: '12px 14px', backgroundColor: '#f6f7f9', borderRadius: '8px'}}>
                    <div style={{fontSize: '12px', fontWeight: 600, marginBottom: '6px', textTransform: 'uppercase', letterSpacing: '0.4px', color: '#555'}}>
                        Your Identity Key
                    </div>
                    {fingerprint ? (
                        <div style={{fontFamily: 'monospace', fontSize: '12px', color: '#1b7f56', marginBottom: '8px'}}>
                            Active ({fingerprint})
                        </div>
                    ) : (
                        <div style={{fontSize: '12px', color: '#b94a48', marginBottom: '8px'}}>
                            Not initialized on this browser
                        </div>
                    )}
                    <button
                        disabled={busy}
                        onClick={handleGenerateIdentity}
                        style={{
                            padding: '7px 14px',
                            cursor: 'pointer',
                            backgroundColor: '#1c58d9',
                            color: '#fff',
                            border: 'none',
                            borderRadius: '4px',
                            fontSize: '13px',
                            fontWeight: 600,
                        }}
                    >
                        {fingerprint ? 'Rotate Identity Key' : 'Generate Identity Key'}
                    </button>
                </div>

                {channelId && (
                    <div style={{marginBottom: '14px', padding: '12px 14px', backgroundColor: '#f6f7f9', borderRadius: '8px'}}>
                        <div style={{fontSize: '12px', fontWeight: 600, marginBottom: '6px', textTransform: 'uppercase', letterSpacing: '0.4px', color: '#555'}}>
                            Current Channel / DM
                        </div>
                        <div style={{fontSize: '13px', marginBottom: '10px'}}>
                            Status:{' '}
                            <strong style={{color: channelEnabled ? '#1b7f56' : '#666'}}>
                                {channelEnabled ? '🔒 Encrypted' : '🔓 Disabled'}
                            </strong>
                        </div>
                        <div style={{display: 'flex', gap: '8px', flexWrap: 'wrap'}}>
                            <button
                                disabled={busy || !fingerprint}
                                onClick={handleToggleChannelE2EE}
                                style={{
                                    padding: '7px 14px',
                                    cursor: 'pointer',
                                    backgroundColor: channelEnabled ? '#d24b4e' : '#1c58d9',
                                    color: '#fff',
                                    border: 'none',
                                    borderRadius: '4px',
                                    fontSize: '13px',
                                    fontWeight: 600,
                                }}
                            >
                                {channelEnabled ? 'Disable E2EE' : 'Enable E2EE'}
                            </button>
                            {channelEnabled && (
                                <button
                                    disabled={busy || !fingerprint}
                                    onClick={handleSyncMemberKeys}
                                    style={{
                                        padding: '7px 14px',
                                        cursor: 'pointer',
                                        backgroundColor: '#fff',
                                        color: '#1c58d9',
                                        border: '1px solid #1c58d9',
                                        borderRadius: '4px',
                                        fontSize: '13px',
                                        fontWeight: 600,
                                    }}
                                >
                                    Share Key with Members
                                </button>
                            )}
                        </div>
                    </div>
                )}

                <div style={{marginBottom: '12px', padding: '12px 14px', backgroundColor: '#f6f7f9', borderRadius: '8px'}}>
                    <div style={{fontSize: '12px', fontWeight: 600, marginBottom: '6px', textTransform: 'uppercase', letterSpacing: '0.4px', color: '#555'}}>
                        Encrypted Key Backup (Zero-Knowledge)
                    </div>
                    <input
                        type="password"
                        placeholder="Enter backup passphrase"
                        value={passphrase}
                        onChange={(e) => setPassphrase(e.target.value)}
                        style={{
                            width: '100%',
                            padding: '8px 10px',
                            marginBottom: '10px',
                            boxSizing: 'border-box',
                            border: '1px solid #ccc',
                            borderRadius: '4px',
                            fontSize: '13px',
                        }}
                    />
                    <div style={{display: 'flex', gap: '8px'}}>
                        <button
                            disabled={busy}
                            onClick={handleBackupKey}
                            style={{
                                padding: '7px 12px',
                                cursor: 'pointer',
                                backgroundColor: '#fff',
                                color: '#3d3c40',
                                border: '1px solid #ccc',
                                borderRadius: '4px',
                                fontSize: '13px',
                                fontWeight: 600,
                            }}
                        >
                            Backup Key
                        </button>
                        <button
                            disabled={busy}
                            onClick={handleRestoreKey}
                            style={{
                                padding: '7px 12px',
                                cursor: 'pointer',
                                backgroundColor: '#fff',
                                color: '#3d3c40',
                                border: '1px solid #ccc',
                                borderRadius: '4px',
                                fontSize: '13px',
                                fontWeight: 600,
                            }}
                        >
                            Restore Key
                        </button>
                    </div>
                </div>

                {statusMsg && (
                    <div style={{
                        fontSize: '12px',
                        padding: '8px 10px',
                        backgroundColor: '#eef6ff',
                        border: '1px solid #b8d8ff',
                        borderRadius: '6px',
                        color: '#1a4f8b',
                    }}>
                        {statusMsg}
                    </div>
                )}
            </div>
        </div>
    );
};
