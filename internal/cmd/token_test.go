package cmd

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/clientcmd/api"

	"github.com/vshn/kharon/v2/internal/pkg/cache"
	"github.com/vshn/kharon/v2/internal/pkg/lieutenant"
)

func TestToken(t *testing.T) {
	executable, err := os.Executable()
	require.NoError(t, err)

	tokenFile := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(tokenFile, []byte("file-token"), 0600))

	for _, tc := range []struct {
		name       string
		auth       api.AuthInfo
		pluginMode string
		want       string
		wantErr    string
	}{
		{
			name: "static token",
			auth: api.AuthInfo{Token: "static-token"},
			want: "static-token",
		},
		{
			name: "token file",
			auth: api.AuthInfo{TokenFile: tokenFile},
			want: "file-token",
		},
		{
			name:    "missing token file",
			auth:    api.AuthInfo{TokenFile: filepath.Join(t.TempDir(), "missing")},
			wantErr: "failed to load kubeconfig",
		},
		{
			name: "exec credential",
			auth: api.AuthInfo{
				Exec: &api.ExecConfig{
					Command:         executable,
					Args:            []string{"-test.run=^TestTokenPlugin$"},
					APIVersion:      "client.authentication.k8s.io/v1",
					InteractiveMode: api.NeverExecInteractiveMode,
				},
			},
			pluginMode: "token",
			want:       "plugin-token",
		},
		{
			name: "exec failure",
			auth: api.AuthInfo{
				Exec: &api.ExecConfig{
					Command:         executable,
					Args:            []string{"-test.run=^TestTokenPlugin$"},
					APIVersion:      "client.authentication.k8s.io/v1",
					InteractiveMode: api.NeverExecInteractiveMode,
				},
			},
			pluginMode: "failure",
			wantErr:    "failed to obtain credentials",
		},
		{
			name:    "no bearer token",
			auth:    api.AuthInfo{},
			wantErr: "does not provide a bearer token",
		},
		{
			name:    "basic authentication",
			auth:    api.AuthInfo{Username: "user", Password: "password"},
			wantErr: "does not provide a bearer token",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.auth.Exec != nil {
				tc.auth.Exec.Env = []api.ExecEnvVar{{Name: "KHARON_TEST_TOKEN_PLUGIN", Value: tc.pluginMode}}
			}
			configPath := filepath.Join(t.TempDir(), "config")
			config := api.Config{
				Clusters:       map[string]*api.Cluster{"cluster": {Server: "https://example.test"}},
				Contexts:       map[string]*api.Context{"context": {Cluster: "cluster", AuthInfo: "user"}},
				AuthInfos:      map[string]*api.AuthInfo{"user": &tc.auth},
				CurrentContext: "context",
			}
			require.NoError(t, clientcmd.WriteToFile(config, configPath))
			t.Setenv("KUBECONFIG", configPath)
			t.Setenv("KHARON_TEST_TOKEN_PLUGIN", tc.pluginMode)

			var output bytes.Buffer
			command := NewTokenCmd()
			command.SetOut(&output)
			command.SilenceUsage = true
			command.SilenceErrors = true
			err = command.Execute()
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				require.Empty(t, output.String())
			} else {
				require.NoError(t, err)
				require.Equal(t, tc.want, output.String())
			}
		})
	}
}

func TestTokenClusterConfig(t *testing.T) {
	inventory := filepath.Join(t.TempDir(), "inventory.json")
	require.NoError(t, cache.WriteInventoryFile(inventory, []lieutenant.Cluster{
		{
			ID:           "c-openshift",
			Facts:        map[string]any{"distribution": "openshift4"},
			DynamicFacts: map[string]any{"openshiftApiURL": "https://api.openshift.example"},
		},
		{
			ID:    "c-talos",
			Facts: map[string]any{"distribution": "talos"},
			DynamicFacts: map[string]any{
				"talosApiURL":  "https://api.talos.example",
				"oidcIssuer":   "https://issuer.example",
				"oidcClientId": "client",
			},
		},
		{
			ID: "c-no-api",
		},
		{
			ID:           "c-bad-auth",
			Facts:        map[string]any{"distribution": "talos"},
			DynamicFacts: map[string]any{"talosApiURL": "https://api.bad.example"},
		},
	}))
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "missing"))

	for _, tc := range []struct {
		name      string
		selection string
		host      string
		wantErr   string
	}{
		{
			name:      "cluster ID",
			selection: "c-openshift",
			host:      "https://api.openshift.example",
		},
		{
			name:      "API URL",
			selection: "https://api.talos.example",
			host:      "https://api.talos.example",
		},
		{
			name:      "unknown cluster",
			selection: "c-unknown",
			wantErr:   "not found in inventory",
		},
		{
			name:      "missing API",
			selection: "c-no-api",
			wantErr:   "no known API URL",
		},
		{
			name:      "invalid authentication",
			selection: "c-bad-auth",
			wantErr:   "failed to build authentication configuration",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, err := tokenClusterConfig(tc.selection, inventory)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.host, config.Host)
		})
	}
}

func TestTokenPlugin(t *testing.T) {
	switch os.Getenv("KHARON_TEST_TOKEN_PLUGIN") {
	case "token":
		if os.Getenv("KUBERNETES_EXEC_INFO") == "" {
			os.Exit(1)
		}
		fmt.Print(`{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","status":{"token":"plugin-token"}}`)
		os.Exit(0)
	case "failure":
		os.Exit(1)
	}
}
