import React from 'react';
import {E2EEPost} from './components/E2EEPost';
import {E2EEModal} from './components/E2EEModal';
import {encryptMessage, unwrapChannelKey} from './crypto/e2ee';
import {loadChannelKey, loadIdentityKeyPair, saveChannelKey} from './crypto/keystore';
import {getChannelStatus, getMyChannelKey} from './api/client';

const PLUGIN_ID = 'com.mattermost.e2ee';

interface StoreState {
    entities?: {
        users?: {currentUserId?: string};
        channels?: {
            currentChannelId?: string;
            membersInChannel?: Record<string, Record<string, unknown>>;
            channels?: Record<string, {type?: string}>;
        };
    };
}

interface PluginRegistry {
    registerPostTypeComponent: (typeName: string, component: React.ComponentType<any>) => void;
    registerChannelHeaderButtonAction: (
        icon: React.ReactNode,
        action: (channel: {id: string}) => void,
        dropdownText: string,
        tooltipText: string
    ) => void;
    registerMessageWillBePostedHook: (hook: (post: any) => Promise<{post?: any; error?: {message: string}}>) => void;
    registerRootComponent: (component: React.ComponentType<any>) => void;
}

class E2EEPlugin {
    private channelE2EECache = new Map<string, boolean>();
    private setModalVisible: ((visible: boolean) => void) | null = null;

    private syncHeaderBadge(channelId: string, enabled: boolean, retries = 10) {
        const existing = document.getElementById('e2ee-header-badge');
        if (!enabled || !channelId) {
            if (existing) {
                existing.remove();
            }
            return;
        }
        const titleEl = document.getElementById('channelHeaderTitle') || document.querySelector('.channel-header__title');
        if (!titleEl || !titleEl.parentElement) {
            if (retries > 0) {
                setTimeout(() => this.syncHeaderBadge(channelId, enabled, retries - 1), 300);
            }
            return;
        }
        if (existing) {
            return;
        }
        const badge = document.createElement('span');
        badge.id = 'e2ee-header-badge';
        badge.textContent = '🔒 Encrypted';
        badge.title = 'End-to-End Encryption is enabled in this channel';
        badge.style.display = 'inline-flex';
        badge.style.alignItems = 'center';
        badge.style.marginLeft = '8px';
        badge.style.padding = '2px 8px';
        badge.style.borderRadius = '12px';
        badge.style.fontSize = '11px';
        badge.style.fontWeight = '600';
        badge.style.backgroundColor = 'rgba(61, 184, 135, 0.16)';
        badge.style.color = '#3db887';
        badge.style.verticalAlign = 'middle';
        titleEl.parentElement.insertBefore(badge, titleEl.nextSibling);
    }

    public initialize(registry: PluginRegistry, store: {getState: () => StoreState}) {
        // 1. Register custom post type renderer
        registry.registerPostTypeComponent('custom_e2ee', (props: {post: any}) => {
            const currentUserId = store.getState()?.entities?.users?.currentUserId || '';
            return <E2EEPost post={props.post} currentUserId={currentUserId} />;
        });

        // 2. Register root modal component (subscribes to Redux store for channel changes)
        const ModalContainer: React.FC = () => {
            const [visible, setVisible] = React.useState(false);
            const [channelId, setChannelId] = React.useState(
                store.getState()?.entities?.channels?.currentChannelId || ''
            );
            this.setModalVisible = setVisible;

            React.useEffect(() => {
                const unsubscribe = (store as any).subscribe?.(() => {
                    const nextChannelId = store.getState()?.entities?.channels?.currentChannelId || '';
                    setChannelId((prev) => (prev !== nextChannelId ? nextChannelId : prev));
                });
                return () => {
                    if (typeof unsubscribe === 'function') {
                        unsubscribe();
                    }
                };
            }, []);

            React.useEffect(() => {
                if (!channelId) {
                    this.syncHeaderBadge('', false);
                    return;
                }
                const cached = this.channelE2EECache.get(channelId);
                if (cached !== undefined) {
                    this.syncHeaderBadge(channelId, cached);
                    return;
                }
                let cancelled = false;
                getChannelStatus(channelId)
                    .then((st) => {
                        this.channelE2EECache.set(channelId, st.enabled);
                        if (!cancelled) {
                            this.syncHeaderBadge(channelId, st.enabled);
                        }
                    })
                    .catch(() => {
                        if (!cancelled) {
                            this.syncHeaderBadge(channelId, false);
                        }
                    });
                return () => {
                    cancelled = true;
                };
            }, [channelId]);

            const state = store.getState();
            const currentUserId = state?.entities?.users?.currentUserId || '';
            const membersObj = state?.entities?.channels?.membersInChannel?.[channelId] || {};
            const channelMemberIds = Object.keys(membersObj);
            const channelType = state?.entities?.channels?.channels?.[channelId]?.type || '';

            return (
                <E2EEModal
                    visible={visible}
                    onClose={() => setVisible(false)}
                    currentUserId={currentUserId}
                    channelId={channelId}
                    channelType={channelType}
                    channelMemberIds={channelMemberIds}
                    onChannelStatusChanged={(cid, enabled) => {
                        this.channelE2EECache.set(cid, enabled);
                        this.syncHeaderBadge(cid, enabled);
                    }}
                />
            );
        };
        registry.registerRootComponent(ModalContainer);

        // 3. Register channel header button (icon-only to fit Mattermost's fixed-size header button)
        const ChannelHeaderIcon: React.FC = () => {
            const channelId = store.getState()?.entities?.channels?.currentChannelId || '';
            const [enabled, setEnabled] = React.useState<boolean>(
                channelId ? (this.channelE2EECache.get(channelId) ?? false) : false
            );

            React.useEffect(() => {
                if (!channelId) {
                    setEnabled(false);
                    this.syncHeaderBadge('', false);
                    return;
                }
                const cached = this.channelE2EECache.get(channelId);
                if (cached !== undefined) {
                    setEnabled(cached);
                    this.syncHeaderBadge(channelId, cached);
                    return;
                }
                let cancelled = false;
                getChannelStatus(channelId)
                    .then((st) => {
                        this.channelE2EECache.set(channelId, st.enabled);
                        if (!cancelled) {
                            setEnabled(st.enabled);
                            this.syncHeaderBadge(channelId, st.enabled);
                        }
                    })
                    .catch(() => {
                        if (!cancelled) {
                            setEnabled(false);
                            this.syncHeaderBadge(channelId, false);
                        }
                    });
                return () => {
                    cancelled = true;
                };
            }, [channelId]);

            return (
                <svg
                    width="16"
                    height="16"
                    viewBox="0 0 24 24"
                    fill={enabled ? '#3db887' : 'currentColor'}
                    aria-hidden="true"
                    style={{display: 'block'}}
                >
                    <path d="M18 8h-1V6c0-2.76-2.24-5-5-5S7 3.24 7 6v2H6c-1.1 0-2 .9-2 2v10c0 1.1.9 2 2 2h12c1.1 0 2-.9 2-2V10c0-1.1-.9-2-2-2zm-6 9c-1.1 0-2-.9-2-2s.9-2 2-2 2 .9 2 2-.9 2-2 2zm3.1-9H8.9V6c0-1.71 1.39-3.1 3.1-3.1 1.71 0 3.1 1.39 3.1 3.1v2z" />
                </svg>
            );
        };

        registry.registerChannelHeaderButtonAction(
            <ChannelHeaderIcon />,
            () => {
                if (this.setModalVisible) {
                    this.setModalVisible(true);
                }
            },
            'E2EE Settings',
            'End-to-End Encryption Settings'
        );

        // 4. Intercept outgoing messages in E2EE-enabled channels
        registry.registerMessageWillBePostedHook(async (post: any) => {
            const channelId = post.channel_id;
            if (!channelId || !post.message) {
                return {post};
            }

            let enabled = false;
            try {
                const st = await getChannelStatus(channelId);
                enabled = st.enabled;
                this.channelE2EECache.set(channelId, enabled);
                this.syncHeaderBadge(channelId, enabled);
            } catch {
                enabled = false;
            }

            if (!enabled) {
                return {post};
            }

            try {
                let channelKey = await loadChannelKey(channelId);
                if (!channelKey) {
                    const currentUserId = store.getState()?.entities?.users?.currentUserId || '';
                    const identity = await loadIdentityKeyPair(currentUserId);
                    if (!identity) {
                        return {error: {message: 'E2EE is enabled in this channel, but you have no local identity key.'}};
                    }
                    const wrapped = await getMyChannelKey(channelId);
                    channelKey = await unwrapChannelKey(wrapped, identity.privateKey);
                    await saveChannelKey(channelId, channelKey);
                }

                const encrypted = await encryptMessage(post.message, channelKey);
                return {
                    post: {
                        ...post,
                        type: 'custom_e2ee',
                        message: '🔒 [Encrypted Message]',
                        props: {
                            ...(post.props || {}),
                            e2ee: true,
                            e2ee_v: 1,
                            iv: encrypted.iv,
                            ciphertext: encrypted.ciphertext,
                        },
                    },
                };
            } catch (err) {
                return {
                    error: {
                        message: `Failed to encrypt message: ${err instanceof Error ? err.message : String(err)}`,
                    },
                };
            }
        });
    }
}

(window as any).registerPlugin(PLUGIN_ID, new E2EEPlugin());
