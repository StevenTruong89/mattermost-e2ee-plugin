package main

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/gorilla/mux"
	"github.com/mattermost/mattermost/server/public/model"
)

// PublicKeyRecord stores a user's public JWK and key fingerprint.
type PublicKeyRecord struct {
	UserID      string          `json:"user_id"`
	PublicKey   json.RawMessage `json:"public_key"`
	Fingerprint string          `json:"fingerprint"`
	UpdatedAt   int64           `json:"updated_at"`
}

// WrappedChannelKey stores an AES-GCM channel key wrapped for a specific recipient.
type WrappedChannelKey struct {
	ChannelID    string `json:"channel_id"`
	UserID       string `json:"user_id"`
	SenderID     string `json:"sender_id"`
	EphemeralPub string `json:"ephemeral_pub"`
	IV           string `json:"iv"`
	Ciphertext   string `json:"ciphertext"`
	KeyID        string `json:"key_id"`
	UpdatedAt    int64  `json:"updated_at"`
}

// ChannelStatus tracks whether E2EE is enabled for a channel.
type ChannelStatus struct {
	ChannelID string `json:"channel_id"`
	Enabled   bool   `json:"enabled"`
	CanEnable bool   `json:"can_enable"`
	KeyID     string `json:"key_id,omitempty"`
	UpdatedBy string `json:"updated_by,omitempty"`
	UpdatedAt int64  `json:"updated_at,omitempty"`
}

// KeyBackupRecord stores a client-side passphrase-encrypted private key backup.
type KeyBackupRecord struct {
	UserID     string `json:"user_id"`
	Salt       string `json:"salt"`
	IV         string `json:"iv"`
	Ciphertext string `json:"ciphertext"`
	UpdatedAt  int64  `json:"updated_at"`
}

func (p *Plugin) initRouter() *mux.Router {
	r := mux.NewRouter()
	api := r.PathPrefix("/api/v1").Subrouter()
	api.Use(p.authMiddleware)

	api.HandleFunc("/keys/public", p.handleUpsertPublicKey).Methods(http.MethodPost)
	api.HandleFunc("/keys/public", p.handleGetPublicKeys).Methods(http.MethodGet)

	api.HandleFunc("/keys/backup", p.handleSaveKeyBackup).Methods(http.MethodPost)
	api.HandleFunc("/keys/backup", p.handleGetKeyBackup).Methods(http.MethodGet)

	api.HandleFunc("/channels/{channel_id}/status", p.handleGetChannelStatus).Methods(http.MethodGet)
	api.HandleFunc("/channels/{channel_id}/status", p.handleSetChannelStatus).Methods(http.MethodPost)

	api.HandleFunc("/channels/{channel_id}/keys", p.handleStoreChannelKeys).Methods(http.MethodPost)
	api.HandleFunc("/channels/{channel_id}/keys/me", p.handleGetMyChannelKey).Methods(http.MethodGet)

	return r
}

func (p *Plugin) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userID := r.Header.Get("Mattermost-User-Id")
		if userID == "" {
			writeJSONError(w, http.StatusUnauthorized, "not authorized")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (p *Plugin) ensureChannelMember(w http.ResponseWriter, channelID, userID string) bool {
	if _, appErr := p.API.GetChannelMember(channelID, userID); appErr != nil {
		writeJSONError(w, http.StatusForbidden, "user is not a member of this channel")
		return false
	}
	return true
}

// canEnableE2EE reports whether the user may enable encryption in this channel.
// Public channels are never eligible; private channels require channel-admin
// permissions; direct and group messages have no channel admin, so any member
// may enable E2EE there.
func (p *Plugin) canEnableE2EE(channel *model.Channel, userID string) bool {
	switch channel.Type {
	case model.ChannelTypeDirect, model.ChannelTypeGroup:
		return true
	case model.ChannelTypePrivate:
		return p.API.HasPermissionToChannel(userID, channel.Id, model.PermissionManageChannelRoles)
	default:
		return false
	}
}

func (p *Plugin) handleUpsertPublicKey(w http.ResponseWriter, r *http.Request) {
	userID := r.Header.Get("Mattermost-User-Id")
	var req PublicKeyRecord
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(req.PublicKey) == 0 || req.Fingerprint == "" {
		writeJSONError(w, http.StatusBadRequest, "public_key and fingerprint are required")
		return
	}
	req.UserID = userID

	data, err := json.Marshal(req)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to encode public key")
		return
	}
	if appErr := p.API.KVSet(kvPrefixPublicKey+userID, data); appErr != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to store public key")
		return
	}
	writeJSON(w, http.StatusOK, req)
}

func (p *Plugin) handleGetPublicKeys(w http.ResponseWriter, r *http.Request) {
	rawIDs := strings.TrimSpace(r.URL.Query().Get("user_ids"))
	if rawIDs == "" {
		writeJSON(w, http.StatusOK, map[string]PublicKeyRecord{})
		return
	}

	result := make(map[string]PublicKeyRecord)
	for _, id := range strings.Split(rawIDs, ",") {
		uid := strings.TrimSpace(id)
		if uid == "" {
			continue
		}
		data, appErr := p.API.KVGet(kvPrefixPublicKey + uid)
		if appErr != nil || len(data) == 0 {
			continue
		}
		var rec PublicKeyRecord
		if err := json.Unmarshal(data, &rec); err == nil {
			result[uid] = rec
		}
	}
	writeJSON(w, http.StatusOK, result)
}

func (p *Plugin) handleSaveKeyBackup(w http.ResponseWriter, r *http.Request) {
	if !p.getConfiguration().AllowEncryptedBackup {
		writeJSONError(w, http.StatusForbidden, "encrypted key backup is disabled by administrator")
		return
	}
	userID := r.Header.Get("Mattermost-User-Id")
	var req KeyBackupRecord
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Salt == "" || req.IV == "" || req.Ciphertext == "" {
		writeJSONError(w, http.StatusBadRequest, "salt, iv, and ciphertext are required")
		return
	}
	req.UserID = userID

	data, err := json.Marshal(req)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to encode backup")
		return
	}
	if appErr := p.API.KVSet(kvPrefixKeyBackup+userID, data); appErr != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to save backup")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (p *Plugin) handleGetKeyBackup(w http.ResponseWriter, r *http.Request) {
	if !p.getConfiguration().AllowEncryptedBackup {
		writeJSONError(w, http.StatusForbidden, "encrypted key backup is disabled by administrator")
		return
	}
	userID := r.Header.Get("Mattermost-User-Id")
	data, appErr := p.API.KVGet(kvPrefixKeyBackup + userID)
	if appErr != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to load backup")
		return
	}
	if len(data) == 0 {
		writeJSONError(w, http.StatusNotFound, "no backup found")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (p *Plugin) handleGetChannelStatus(w http.ResponseWriter, r *http.Request) {
	userID := r.Header.Get("Mattermost-User-Id")
	channelID := mux.Vars(r)["channel_id"]
	if !p.ensureChannelMember(w, channelID, userID) {
		return
	}

	channel, appErr := p.API.GetChannel(channelID)
	if appErr != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to load channel")
		return
	}
	if channel.Type == model.ChannelTypeOpen {
		// Public channels must never be encrypted, even if an older version stored an enabled status.
		writeJSON(w, http.StatusOK, ChannelStatus{ChannelID: channelID, Enabled: false, CanEnable: false})
		return
	}

	canEnable := p.canEnableE2EE(channel, userID)

	data, appErr := p.API.KVGet(kvPrefixChannelStat + channelID)
	if appErr != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to load channel status")
		return
	}
	if len(data) == 0 {
		writeJSON(w, http.StatusOK, ChannelStatus{ChannelID: channelID, Enabled: false, CanEnable: canEnable})
		return
	}

	var status ChannelStatus
	if err := json.Unmarshal(data, &status); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to load channel status")
		return
	}
	status.CanEnable = canEnable
	writeJSON(w, http.StatusOK, status)
}

func (p *Plugin) handleSetChannelStatus(w http.ResponseWriter, r *http.Request) {
	userID := r.Header.Get("Mattermost-User-Id")
	channelID := mux.Vars(r)["channel_id"]
	if !p.ensureChannelMember(w, channelID, userID) {
		return
	}

	var req ChannelStatus
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	req.ChannelID = channelID
	req.UpdatedBy = userID

	channel, appErr := p.API.GetChannel(channelID)
	if appErr != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to load channel")
		return
	}
	if req.Enabled {
		switch channel.Type {
		case model.ChannelTypeOpen:
			writeJSONError(w, http.StatusForbidden, "end-to-end encryption is not available for public channels")
			return
		case model.ChannelTypePrivate:
			if !p.API.HasPermissionToChannel(userID, channelID, model.PermissionManageChannelRoles) {
				writeJSONError(w, http.StatusForbidden, "only channel admins can enable end-to-end encryption for this channel")
				return
			}
		}
	}
	// Permission is computed per request and must not be persisted with the status.
	req.CanEnable = false

	data, err := json.Marshal(req)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to encode status")
		return
	}
	if appErr := p.API.KVSet(kvPrefixChannelStat+channelID, data); appErr != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to save channel status")
		return
	}

	msg := "🔓 Encryption has been disabled."
	if req.Enabled {
		msg = "🔒 Messages are encrypted."
	}
	_, _ = p.API.CreatePost(&model.Post{
		UserId:    userID,
		ChannelId: channelID,
		Message:   msg,
	})

	writeJSON(w, http.StatusOK, req)
}

func (p *Plugin) handleStoreChannelKeys(w http.ResponseWriter, r *http.Request) {
	userID := r.Header.Get("Mattermost-User-Id")
	channelID := mux.Vars(r)["channel_id"]
	if !p.ensureChannelMember(w, channelID, userID) {
		return
	}

	var keys []WrappedChannelKey
	if err := json.NewDecoder(r.Body).Decode(&keys); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	for _, k := range keys {
		if k.UserID == "" || k.EphemeralPub == "" || k.IV == "" || k.Ciphertext == "" {
			writeJSONError(w, http.StatusBadRequest, "each wrapped key must include user_id, ephemeral_pub, iv, and ciphertext")
			return
		}
		k.ChannelID = channelID
		k.SenderID = userID
		data, err := json.Marshal(k)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed to encode wrapped key")
			return
		}
		kvKey := kvPrefixChannelKey + channelID + ":" + k.UserID
		if appErr := p.API.KVSet(kvKey, data); appErr != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed to store wrapped key")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]int{"stored": len(keys)})
}

func (p *Plugin) handleGetMyChannelKey(w http.ResponseWriter, r *http.Request) {
	userID := r.Header.Get("Mattermost-User-Id")
	channelID := mux.Vars(r)["channel_id"]
	if !p.ensureChannelMember(w, channelID, userID) {
		return
	}

	kvKey := kvPrefixChannelKey + channelID + ":" + userID
	data, appErr := p.API.KVGet(kvKey)
	if appErr != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to load channel key")
		return
	}
	if len(data) == 0 {
		writeJSONError(w, http.StatusNotFound, "no wrapped key found for user in this channel")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
