package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mattermost/mattermost/server/public/model"
	"github.com/mattermost/mattermost/server/public/plugin/plugintest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func setupTestPlugin() (*Plugin, *plugintest.API, map[string][]byte) {
	kv := make(map[string][]byte)
	api := &plugintest.API{}

	api.On("KVSet", mock.AnythingOfType("string"), mock.Anything).Return(nil).Run(func(args mock.Arguments) {
		key := args.String(0)
		val := args.Get(1).([]byte)
		cp := make([]byte, len(val))
		copy(cp, val)
		kv[key] = cp
	})

	api.On("KVGet", mock.AnythingOfType("string")).Return(
		func(key string) []byte {
			return kv[key]
		},
		func(key string) *model.AppError {
			return nil
		},
	)

	api.On("GetChannelMember", "ch1", "user1").Return(&model.ChannelMember{ChannelId: "ch1", UserId: "user1"}, nil)
	api.On("GetChannelMember", "ch1", "member").Return(&model.ChannelMember{ChannelId: "ch1", UserId: "member", Roles: model.ChannelUserRoleId}, nil)
	api.On("GetChannelMember", "ch1", "outsider").Return(nil, model.NewAppError("GetChannelMember", "not_found", nil, "", http.StatusNotFound))
	api.On("GetChannel", "ch1").Return(&model.Channel{Id: "ch1", Type: model.ChannelTypePrivate}, nil)
	api.On("HasPermissionToChannel", "user1", "ch1", model.PermissionManageChannelRoles).Return(true)
	api.On("HasPermissionToChannel", "member", "ch1", model.PermissionManageChannelRoles).Return(false)
	api.On("GetChannelMember", "public1", "user1").Return(&model.ChannelMember{ChannelId: "public1", UserId: "user1"}, nil)
	api.On("GetChannel", "public1").Return(&model.Channel{Id: "public1", Type: model.ChannelTypeOpen}, nil)
	api.On("CreatePost", mock.AnythingOfType("*model.Post")).Return(&model.Post{}, nil)

	p := &Plugin{}
	p.SetAPI(api)
	_ = p.OnActivate()
	return p, api, kv
}

func TestUnauthorizedRequest(t *testing.T) {
	p, _, _ := setupTestPlugin()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/keys/public?user_ids=user1", nil)
	w := httptest.NewRecorder()
	p.ServeHTTP(nil, w, req)
	assert.Equal(t, http.StatusUnauthorized, w.Code)
}

func TestPublicKeyUpsertAndGet(t *testing.T) {
	p, _, _ := setupTestPlugin()

	body := `{"public_key":{"kty":"EC","crv":"P-256","x":"abc","y":"def"},"fingerprint":"fp123"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/public", bytes.NewBufferString(body))
	req.Header.Set("Mattermost-User-Id", "user1")
	w := httptest.NewRecorder()
	p.ServeHTTP(nil, w, req)
	require.Equal(t, http.StatusOK, w.Code)

	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/keys/public?user_ids=user1,missing", nil)
	getReq.Header.Set("Mattermost-User-Id", "user2")
	getW := httptest.NewRecorder()
	p.ServeHTTP(nil, getW, getReq)
	require.Equal(t, http.StatusOK, getW.Code)

	var res map[string]PublicKeyRecord
	require.NoError(t, json.Unmarshal(getW.Body.Bytes(), &res))
	assert.Contains(t, res, "user1")
	assert.Equal(t, "fp123", res["user1"].Fingerprint)
	assert.NotContains(t, res, "missing")
}

func TestChannelStatusAndKeysMembership(t *testing.T) {
	p, _, _ := setupTestPlugin()

	// Outsider is forbidden
	req := httptest.NewRequest(http.MethodGet, "/api/v1/channels/ch1/status", nil)
	req.Header.Set("Mattermost-User-Id", "outsider")
	w := httptest.NewRecorder()
	p.ServeHTTP(nil, w, req)
	assert.Equal(t, http.StatusForbidden, w.Code)

	// Member enables E2EE
	enableReq := httptest.NewRequest(http.MethodPost, "/api/v1/channels/ch1/status", bytes.NewBufferString(`{"enabled":true,"key_id":"k1"}`))
	enableReq.Header.Set("Mattermost-User-Id", "user1")
	enableW := httptest.NewRecorder()
	p.ServeHTTP(nil, enableW, enableReq)
	require.Equal(t, http.StatusOK, enableW.Code)

	// Member stores wrapped key
	keysBody := `[{"user_id":"user1","ephemeral_pub":"eph","iv":"iv1","ciphertext":"ct1","key_id":"k1"}]`
	storeReq := httptest.NewRequest(http.MethodPost, "/api/v1/channels/ch1/keys", bytes.NewBufferString(keysBody))
	storeReq.Header.Set("Mattermost-User-Id", "user1")
	storeW := httptest.NewRecorder()
	p.ServeHTTP(nil, storeW, storeReq)
	require.Equal(t, http.StatusOK, storeW.Code)

	// Member retrieves their wrapped key
	getKeyReq := httptest.NewRequest(http.MethodGet, "/api/v1/channels/ch1/keys/me", nil)
	getKeyReq.Header.Set("Mattermost-User-Id", "user1")
	getKeyW := httptest.NewRecorder()
	p.ServeHTTP(nil, getKeyW, getKeyReq)
	require.Equal(t, http.StatusOK, getKeyW.Code)

	var wk WrappedChannelKey
	require.NoError(t, json.Unmarshal(getKeyW.Body.Bytes(), &wk))
	assert.Equal(t, "ct1", wk.Ciphertext)
	assert.Equal(t, "k1", wk.KeyID)
}

func TestPublicChannelCannotEnableE2EE(t *testing.T) {
	p, _, kv := setupTestPlugin()

	enableReq := httptest.NewRequest(http.MethodPost, "/api/v1/channels/public1/status", bytes.NewBufferString(`{"enabled":true}`))
	enableReq.Header.Set("Mattermost-User-Id", "user1")
	enableW := httptest.NewRecorder()
	p.ServeHTTP(nil, enableW, enableReq)
	assert.Equal(t, http.StatusForbidden, enableW.Code)
	assert.Contains(t, enableW.Body.String(), "public channels")

	// Disabling remains allowed so an older enabled public channel can be turned off.
	disableReq := httptest.NewRequest(http.MethodPost, "/api/v1/channels/public1/status", bytes.NewBufferString(`{"enabled":false}`))
	disableReq.Header.Set("Mattermost-User-Id", "user1")
	disableW := httptest.NewRecorder()
	p.ServeHTTP(nil, disableW, disableReq)
	assert.Equal(t, http.StatusOK, disableW.Code)

	// Even a stale enabled record from an older version is reported as disabled.
	kv[kvPrefixChannelStat+"public1"] = []byte(`{"channel_id":"public1","enabled":true}`)
	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/channels/public1/status", nil)
	getReq.Header.Set("Mattermost-User-Id", "user1")
	getW := httptest.NewRecorder()
	p.ServeHTTP(nil, getW, getReq)
	require.Equal(t, http.StatusOK, getW.Code)

	var status ChannelStatus
	require.NoError(t, json.Unmarshal(getW.Body.Bytes(), &status))
	assert.False(t, status.Enabled)
	assert.False(t, status.CanEnable)
}

func TestOnlyChannelAdminCanEnableE2EE(t *testing.T) {
	p, _, _ := setupTestPlugin()

	// A regular channel member cannot enable E2EE.
	memberReq := httptest.NewRequest(http.MethodPost, "/api/v1/channels/ch1/status", bytes.NewBufferString(`{"enabled":true}`))
	memberReq.Header.Set("Mattermost-User-Id", "member")
	memberW := httptest.NewRecorder()
	p.ServeHTTP(nil, memberW, memberReq)
	assert.Equal(t, http.StatusForbidden, memberW.Code)
	assert.Contains(t, memberW.Body.String(), "channel admins")

	// The channel admin can enable E2EE.
	adminReq := httptest.NewRequest(http.MethodPost, "/api/v1/channels/ch1/status", bytes.NewBufferString(`{"enabled":true}`))
	adminReq.Header.Set("Mattermost-User-Id", "user1")
	adminW := httptest.NewRecorder()
	p.ServeHTTP(nil, adminW, adminReq)
	require.Equal(t, http.StatusOK, adminW.Code)

	// Status reports whether the requesting user can enable E2EE.
	memberStatusReq := httptest.NewRequest(http.MethodGet, "/api/v1/channels/ch1/status", nil)
	memberStatusReq.Header.Set("Mattermost-User-Id", "member")
	memberStatusW := httptest.NewRecorder()
	p.ServeHTTP(nil, memberStatusW, memberStatusReq)
	require.Equal(t, http.StatusOK, memberStatusW.Code)

	var memberStatus ChannelStatus
	require.NoError(t, json.Unmarshal(memberStatusW.Body.Bytes(), &memberStatus))
	assert.True(t, memberStatus.Enabled)
	assert.False(t, memberStatus.CanEnable)

	adminStatusReq := httptest.NewRequest(http.MethodGet, "/api/v1/channels/ch1/status", nil)
	adminStatusReq.Header.Set("Mattermost-User-Id", "user1")
	adminStatusW := httptest.NewRecorder()
	p.ServeHTTP(nil, adminStatusW, adminStatusReq)
	require.Equal(t, http.StatusOK, adminStatusW.Code)

	var adminStatus ChannelStatus
	require.NoError(t, json.Unmarshal(adminStatusW.Body.Bytes(), &adminStatus))
	assert.True(t, adminStatus.CanEnable)
}
