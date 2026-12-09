package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/certimate-go/certimate/pkg/core"
	upstream "github.com/go-acme/lego/v5/providers/dns/artfiles"
)

const (
	providerType = "artfiles-dns"
	accessType   = "artfiles-dns"
)

type accessConfig struct {
	Username setting `json:"username"`
	Password setting `json:"password"`
}

func (c accessConfig) validate() error {
	if c.Username == "" {
		return fmt.Errorf("DNS access config requires %s", "username")
	}
	if c.Password == "" {
		return fmt.Errorf("DNS access config requires %s", "password")
	}
	return nil
}

type providerConfig struct {
	dnsSettings
	ServerName  setting `json:"serverName"`
	HttpTimeout setting `json:"httpTimeout"`
}

func newChallenger(access accessConfig, opts providerConfig) (core.ACMEChallenger, error) {
	if err := access.validate(); err != nil {
		return nil, err
	}
	values := map[string]string{
		"ARTFILES_USERNAME":     string(access.Username),
		"ARTFILES_PASSWORD":     string(access.Password),
		"ARTFILES_SERVER_NAME":  string(opts.ServerName),
		"ARTFILES_HTTP_TIMEOUT": string(opts.HttpTimeout),
	}
	restore, err := withEnvironment(values)
	if err != nil {
		return nil, err
	}
	defer restore()
	return upstream.NewDNSProvider()
}

func (*server) RuntimeConfig(context.Context) (json.RawMessage, error) {
	defaults := upstream.NewDefaultConfig()
	return json.Marshal(map[string]any{
		"propagation_timeout_seconds":          defaults.PropagationTimeout / time.Second,
		"propagation_polling_interval_seconds": defaults.PollingInterval / time.Second,
		"sequential":                           false,
		"sequence_interval_seconds":            0,
	})
}
