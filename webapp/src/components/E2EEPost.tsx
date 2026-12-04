import React, {useEffect, useState} from 'react';
import {decryptMessage, unwrapChannelKey} from '../crypto/e2ee';
import {loadChannelKey, loadIdentityKeyPair, saveChannelKey} from '../crypto/keystore';
import {getMyChannelKey} from '../api/client';

interface MattermostPost {
    id: string;
    channel_id: string;
    message: string;
    props?: {
        e2ee?: boolean;
        iv?: string;
        ciphertext?: string;
        key_id?: string;
    };
}

interface Props {
    post: MattermostPost;
    currentUserId: string;
}

export const E2EEPost: React.FC<Props> = ({post, currentUserId}) => {
    const [plaintext, setPlaintext] = useState<string | null>(null);
    const [error, setError] = useState<string | null>(null);

    useEffect(() => {
        let cancelled = false;

        async function decrypt() {
            const props = post.props;
            if (!props?.iv || !props?.ciphertext) {
                setError('Missing encryption payload.');
                return;
            }
            try {
                let channelKey = await loadChannelKey(post.channel_id);
                if (!channelKey) {
                    const identity = await loadIdentityKeyPair(currentUserId);
                    if (!identity) {
                        throw new Error('No local E2EE identity key. Open E2EE settings to initialize or restore.');
                    }
                    const wrapped = await getMyChannelKey(post.channel_id);
                    channelKey = await unwrapChannelKey(wrapped, identity.privateKey);
                    await saveChannelKey(post.channel_id, channelKey);
                }
                let text: string;
                try {
                    text = await decryptMessage(props.iv, props.ciphertext, channelKey);
                } catch {
                    // Cached key may be stale if another member shared a newer key; refresh from server
                    const identity = await loadIdentityKeyPair(currentUserId);
                    if (!identity) {
                        throw new Error('Decryption failed and no local identity key.');
                    }
                    const wrapped = await getMyChannelKey(post.channel_id);
                    channelKey = await unwrapChannelKey(wrapped, identity.privateKey);
                    await saveChannelKey(post.channel_id, channelKey);
                    text = await decryptMessage(props.iv, props.ciphertext, channelKey);
                }
                if (!cancelled) {
                    setPlaintext(text);
                }
            } catch (err) {
                if (!cancelled) {
                    setError(err instanceof Error ? err.message : 'Decryption failed');
                }
            }
        }

        decrypt();
        return () => {
            cancelled = true;
        };
    }, [post.id, post.channel_id, post.props?.iv, post.props?.ciphertext, currentUserId]);

    if (error) {
        return (
            <div style={{
                padding: '6px 10px',
                borderLeft: '3px solid #d24b4e',
                backgroundColor: 'rgba(210, 75, 78, 0.08)',
                borderRadius: '4px',
                fontSize: '13px',
            }}>
                <strong>🔒 Encrypted Message</strong>
                <div style={{color: '#d24b4e', marginTop: '2px'}}>{error}</div>
            </div>
        );
    }

    if (plaintext === null) {
        return <span style={{opacity: 0.7, fontStyle: 'italic'}}>🔓 Decrypting...</span>;
    }

    return (
        <div>
            <span
                title="End-to-End Encrypted"
                style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    verticalAlign: 'middle',
                    marginRight: '6px',
                    opacity: 0.65,
                }}
            >
                <svg
                    width="12"
                    height="12"
                    viewBox="0 0 24 24"
                    fill="currentColor"
                    aria-hidden="true"
                >
                    <path d="M18 8h-1V6c0-2.76-2.24-5-5-5S7 3.24 7 6v2H6c-1.1 0-2 .9-2 2v10c0 1.1.9 2 2 2h12c1.1 0 2-.9 2-2V10c0-1.1-.9-2-2-2zm-6 9c-1.1 0-2-.9-2-2s.9-2 2-2 2 .9 2 2-.9 2-2 2zm3.1-9H8.9V6c0-1.71 1.39-3.1 3.1-3.1 1.71 0 3.1 1.39 3.1 3.1v2z" />
                </svg>
            </span>
            <span style={{whiteSpace: 'pre-wrap'}}>{plaintext}</span>
        </div>
    );
};
