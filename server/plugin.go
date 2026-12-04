package main

import (
	"net/http"
	"sync"

	"github.com/gorilla/mux"
	"github.com/mattermost/mattermost/server/public/plugin"
)

const (
	kvPrefixPublicKey   = "pubkey:"
	kvPrefixChannelKey  = "chkey:"
	kvPrefixChannelStat = "chstat:"
	kvPrefixKeyBackup   = "backup:"
)

// configuration captures the plugin's runtime settings.
type configuration struct {
	AllowEncryptedBackup bool
}

// Plugin implements the Mattermost server plugin interface for E2EE.
type Plugin struct {
	plugin.MattermostPlugin

	configurationLock sync.RWMutex
	configuration     *configuration

	router *mux.Router
}

// OnActivate initializes the HTTP router when the plugin is activated.
func (p *Plugin) OnActivate() error {
	p.router = p.initRouter()
	return nil
}

// OnConfigurationChange reloads plugin settings from Mattermost.
func (p *Plugin) OnConfigurationChange() error {
	var cfg configuration
	if err := p.API.LoadPluginConfiguration(&cfg); err != nil {
		return err
	}
	p.configurationLock.Lock()
	p.configuration = &cfg
	p.configurationLock.Unlock()
	return nil
}

func (p *Plugin) getConfiguration() *configuration {
	p.configurationLock.RLock()
	defer p.configurationLock.RUnlock()
	if p.configuration == nil {
		return &configuration{AllowEncryptedBackup: true}
	}
	return p.configuration
}

// ServeHTTP routes incoming plugin HTTP requests.
func (p *Plugin) ServeHTTP(_ *plugin.Context, w http.ResponseWriter, r *http.Request) {
	if p.router == nil {
		p.router = p.initRouter()
	}
	p.router.ServeHTTP(w, r)
}
