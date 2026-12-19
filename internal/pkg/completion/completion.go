package completion

import (
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vshn/kharon/v2/internal/pkg/cache"
	"github.com/vshn/kharon/v2/internal/pkg/lieutenant"
)

const EnvKharonClusterIDCompletionDisablePrefixMatch = "KHARON_CLUSTER_ID_COMPLETION_DISABLE_PREFIX_MATCH"

// ClusterID returns a cobra.CompletionFunc that provides cluster IDs from the inventory file as suggestions.
// The suggestions are filtered by the provided filter function and the current input prefix.
func ClusterID(clustersInventoryFile string, stopAfterFirst bool, filter func(lieutenant.Cluster) bool) cobra.CompletionFunc {
	return func(_ *cobra.Command, args []string, cur string) ([]string, cobra.ShellCompDirective) {
		if stopAfterFirst && len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}

		clusters, err := cache.ReadInventoryFile(clustersInventoryFile)
		if err != nil {
			slog.Error("Failed to read inventory file. You might need to run the `update` command first.", "error", err)
			return nil, cobra.ShellCompDirectiveNoFileComp | cobra.ShellCompDirectiveError
		}

		prefixMatchDisabled := prefixMatchDisabled()
		suggestions := make([]string, 0, len(clusters))
		for _, cluster := range clusters {
			if cluster.ID == "" {
				continue
			}
			if filter != nil && !filter(cluster) {
				continue
			}
			if cur == "" || prefixMatchDisabled || strings.HasPrefix(cluster.ID, cur) {
				suggestions = append(suggestions, cluster.ID)
			}
		}
		slices.Sort(suggestions)

		return suggestions, cobra.ShellCompDirectiveNoFileComp
	}
}

func prefixMatchDisabled() bool {
	if env := os.Getenv(EnvKharonClusterIDCompletionDisablePrefixMatch); env != "" {
		val, _ := strconv.ParseBool(env)
		return val
	}
	return false
}
