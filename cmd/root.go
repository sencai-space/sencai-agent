// Package cmd defines the agent's CLI interface (cobra): enroll / start / status.
package cmd

import (
	"github.com/spf13/cobra"

	"github.com/sencai/sencai-agent/internal/config"
)

// AgentVersion is the agent's version. It is sent to the gateway on enrollment and
// reported by `status`.
//
// var, not const — the release build (Dockerfile, .github/workflows/release.yml)
// overwrites it via `-ldflags "-X github.com/sencai/sencai-agent/cmd.AgentVersion=<version>"`.
// The value below is only a fallback for a build WITHOUT the ldflags override (local
// `go build`, `go run`) — it must stay non-empty, because `--version`/`status`/the
// startup log rely on it regardless of how the binary was built.
var AgentVersion = "0.1.0-dev"

var (
	// cfg is the loaded configuration; nil if the agent is not yet enrolled.
	cfg *config.Config
	// configPath is the path to the configuration file (from --config).
	configPath string
)

var rootCmd = &cobra.Command{
	Use:           "sencai-agent",
	Short:         "Sencai Agent — host agent enrolling with the Sencai agent-gateway",
	Long:          "Sencai Agent enrolls with agent-gateway, sends heartbeats, and receives capability updates and revocation over WSS+mTLS.",
	Version:       AgentVersion,
	SilenceUsage:  true,
	SilenceErrors: true,
	// PersistentPreRunE loads the configuration for every subcommand.
	//
	// Note: for `enroll` the configuration may not exist yet — Load therefore
	// returns (nil, nil) if the file is missing, and an error only for malformed YAML.
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		loaded, err := config.Load(configPath)
		if err != nil {
			return err
		}
		cfg = loaded
		return nil
	},
}

func init() {
	rootCmd.PersistentFlags().StringVar(&configPath, "config", config.DefaultConfigPath, "path to the configuration file")

	rootCmd.AddCommand(enrollCmd)
	rootCmd.AddCommand(startCmd)
	rootCmd.AddCommand(statusCmd)
}

// Execute runs the root command.
func Execute() error {
	return rootCmd.Execute()
}
