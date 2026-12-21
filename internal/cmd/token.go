package cmd

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/spf13/cobra"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/vshn/kharon/v2/internal/pkg/cache"
	"github.com/vshn/kharon/v2/internal/pkg/completion"
	"github.com/vshn/kharon/v2/internal/pkg/kubeconfig"
	"github.com/vshn/kharon/v2/internal/pkg/lieutenant"
)

const tokenCmdLongDesc = `Print the bearer token for a cluster from the inventory, or the current Kubernetes context if no cluster is specified.
Credential plugins may open a browser to authenticate. This command does not directly modify the kubeconfig.

Works on the inventory downloaded by the 'update' command, so it does not require access to the Lieutenant API.`

type tokenCmdFlags struct {
	InventoryFile string
}

func NewTokenCmd() *cobra.Command {
	flags := tokenCmdFlags{}
	tokenCmd := &cobra.Command{
		Use:   "token [c-cluster-id | https://api.example.com:6443]",
		Short: "Print a Kubernetes cluster login token.",
		Long:  tokenCmdLongDesc,
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runToken(cmd, flags, args)
		},
		ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
			return completion.ClusterID(flags.InventoryFile, true, func(cluster lieutenant.Cluster) bool {
				api, _, _ := cluster.ApiURL()
				return api != ""
			})(cmd, args, toComplete)
		},
	}
	tokenCmd.Flags().StringVar(&flags.InventoryFile, "inventory-file", inventoryFilePath(), "Path to the inventory file that should be used by this command.")
	return tokenCmd
}

func init() {
	RootCmd.AddCommand(NewTokenCmd())
}

func runToken(cmd *cobra.Command, flags tokenCmdFlags, args []string) error {
	cluster := ""
	if len(args) > 0 {
		cluster = args[0]
	}

	var config *rest.Config
	if cluster == "" {
		c, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
			clientcmd.NewDefaultClientConfigLoadingRules(),
			&clientcmd.ConfigOverrides{},
		).ClientConfig()
		if err != nil {
			return fmt.Errorf("failed to load kubeconfig: %w", err)
		}
		config = c
	} else {
		c, err := tokenClusterConfig(cluster, flags.InventoryFile)
		if err != nil {
			return fmt.Errorf("failed to load cluster configuration: %w", err)
		}
		config = c
	}

	// Resolves the client-go credentials without sending them to the cluster.
	var authorization string
	transport, err := rest.HTTPWrappersForConfig(config, callbackRoundTripper(func(req *http.Request) (*http.Response, error) {
		authorization = req.Header.Get("Authorization")
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody, Request: req}, nil
	}))
	if err != nil {
		return fmt.Errorf("failed to configure authentication: %w", err)
	}
	req, err := http.NewRequestWithContext(cmd.Context(), http.MethodGet, config.Host, nil)
	if err != nil {
		return fmt.Errorf("failed to prepare local authentication request: %w", err)
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return fmt.Errorf("failed to obtain credentials from round tripper: %w", err)
	}
	_ = resp.Body.Close()

	scheme, token, ok := strings.Cut(authorization, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		if cluster == "" {
			return fmt.Errorf("current Kubernetes context does not provide a bearer token")
		}
		return fmt.Errorf("cluster %q does not provide a bearer token", cluster)
	}
	if _, err := fmt.Fprint(cmd.OutOrStdout(), token); err != nil {
		return fmt.Errorf("failed to write token: %w", err)
	}
	return nil
}

func tokenClusterConfig(clusterIDOrURL, inventoryFile string) (*rest.Config, error) {
	if inventoryFile == "" {
		return nil, fmt.Errorf("inventory file path is required")
	}
	clusters, err := cache.ReadInventoryFile(inventoryFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read inventory file; you might need to run the `update` command first: %w", err)
	}

	var cluster lieutenant.Cluster
	var found bool
	if strings.HasPrefix(clusterIDOrURL, "http://") || strings.HasPrefix(clusterIDOrURL, "https://") {
		cluster, found = lieutenant.FindByAPIURL(clusters, clusterIDOrURL)
	} else {
		cluster, found = lieutenant.FindByID(clusters, clusterIDOrURL)
	}
	if !found {
		return nil, fmt.Errorf("cluster %q not found in inventory", clusterIDOrURL)
	}
	apiURL, _, err := cluster.ApiURL()
	if err != nil {
		return nil, fmt.Errorf("failed to get API URL for cluster %q: %w", cluster.ID, err)
	}
	if apiURL == "" {
		return nil, fmt.Errorf("cluster %q has no known API URL", cluster.ID)
	}

	kc := kubeconfig.FromClusters([]lieutenant.Cluster{cluster}, "", cluster.ID)
	if kc.Contexts[cluster.ID] == nil {
		return nil, fmt.Errorf("failed to build authentication configuration for cluster %q; check its inventory facts", cluster.ID)
	}
	config, err := clientcmd.NewDefaultClientConfig(*kc, &clientcmd.ConfigOverrides{}).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("failed to build client configuration for cluster %q: %w", cluster.ID, err)
	}
	return config, nil
}

type callbackRoundTripper func(*http.Request) (*http.Response, error)

func (f callbackRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}
