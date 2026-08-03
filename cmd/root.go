// Package cmd definuje CLI rozhraní agenta (cobra): enroll / start / status.
package cmd

import (
	"github.com/spf13/cobra"

	"github.com/sencai/sencai-agent/internal/config"
)

// AgentVersion je verze agenta. Posílá se gateway při enrollmentu a hlásí
// se v `status`.
//
// var, ne const — release build (Dockerfile, .github/workflows/release.yml)
// ji přepisuje přes `-ldflags "-X github.com/sencai/sencai-agent/cmd.AgentVersion=<verze>"`.
// Hodnota níže je jen fallback pro build BEZ ldflags override (lokální `go build`,
// `go run`) — musí zůstat neprázdná, protože `--version`/`status`/startup log
// na ni spoléhají bez ohledu na to, jak byla binárka postavena.
var AgentVersion = "0.1.0-dev"

var (
	// cfg je načtená konfigurace; nil, pokud agent ještě není enrollovaný.
	cfg *config.Config
	// configPath je cesta ke konfiguračnímu souboru (z --config).
	configPath string
)

var rootCmd = &cobra.Command{
	Use:           "sencai-agent",
	Short:         "Sencai Agent — host agent enrolling with the Sencai agent-gateway",
	Long:          "Sencai Agent se zaregistruje u agent-gateway, odesílá heartbeaty a přijímá aktualizace schopností a revoke přes WSS+mTLS.",
	Version:       AgentVersion,
	SilenceUsage:  true,
	SilenceErrors: true,
	// PersistentPreRunE načte konfiguraci pro každý subcommand.
	//
	// Pozn.: pro `enroll` konfigurace ještě nemusí existovat — Load proto
	// vrací (nil, nil), pokud soubor chybí, a chybu jen při poškozeném YAML.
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
	rootCmd.PersistentFlags().StringVar(&configPath, "config", config.DefaultConfigPath, "cesta ke konfiguračnímu souboru")

	rootCmd.AddCommand(enrollCmd)
	rootCmd.AddCommand(startCmd)
	rootCmd.AddCommand(statusCmd)
}

// Execute spustí kořenový příkaz.
func Execute() error {
	return rootCmd.Execute()
}
