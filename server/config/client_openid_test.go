// Copyright (c) 2015-present Mattermost, Inc. All Rights Reserved.
// See LICENSE.txt for license information.

package config

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/mattermost/mattermost/server/public/model"
)

// The login page reads the OpenID button from the limited client config, so the fork
// relies on these fields being present before login and without a license.
func TestGenerateLimitedClientConfigOpenIDWithoutLicense(t *testing.T) {
	for name, license := range map[string]*model.License{
		"unlicensed":              nil,
		"licensed without OpenId": {Features: &model.Features{OpenId: model.NewPointer(false)}},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &model.Config{}
			cfg.SetDefaults()
			cfg.OpenIdSettings.Enable = model.NewPointer(true)
			cfg.OpenIdSettings.ButtonText = model.NewPointer("Login mit Keycloak")
			cfg.OpenIdSettings.ButtonColor = model.NewPointer("#0052CC")
			if license != nil {
				license.Features.SetDefaults()
				license.Features.OpenId = model.NewPointer(false)
			}

			props := GenerateLimitedClientConfig(cfg, "", license)

			assert.Equal(t, "true", props["EnableSignUpWithOpenId"])
			assert.Equal(t, "Login mit Keycloak", props["OpenIdButtonText"])
			assert.Equal(t, "#0052CC", props["OpenIdButtonColor"])
		})
	}
}

func TestGenerateLimitedClientConfigOpenIDDisabled(t *testing.T) {
	cfg := &model.Config{}
	cfg.SetDefaults()
	cfg.OpenIdSettings.Enable = model.NewPointer(false)

	props := GenerateLimitedClientConfig(cfg, "", nil)

	assert.Equal(t, "false", props["EnableSignUpWithOpenId"])
}
