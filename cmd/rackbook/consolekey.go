package main

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/kazuhahub/rackbook/internal/api"
	"github.com/kazuhahub/rackbook/internal/audit"
	"github.com/kazuhahub/rackbook/internal/infraconsole"
)

func newConsoleKey() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "console-key",
		Short: "Make and show the key of the remote console of infra machines",
		Long: `The remote console (README, "The remote console") proves itself to a machine with a key of its own: a PEM file
with one Ed25519 private key, the format of "openssl genpkey -algorithm ed25519". serve reads it from --infra-console-key-file.
The machine trusts the key's pin, which goes into rackbookKeys in the machine's /etc/infra/console.json (docs/fleet/console.md);
the configuration repository's agent role writes that file.`,
	}
	initCmd := &cobra.Command{
		Use:   "init --key-file PATH",
		Short: "Make a new console key and print its pin",
		Long: `Makes a new key at PATH, readable by its owner only, and prints its pin on standard output. It never overwrites a file:
if PATH exists, nothing is changed.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			path, _ := cmd.Flags().GetString("key-file")
			if path == "" {
				return errors.New("--key-file is required")
			}
			key, err := infraconsole.CreateKeyFile(path)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), infraconsole.Pin(key.Public().(ed25519.PublicKey)))
			fmt.Fprintln(cmd.ErrOrStderr(), "put this pin into rackbookKeys in /etc/infra/console.json on the machines (docs/fleet/console.md)")
			return nil
		},
	}
	pin := &cobra.Command{
		Use:   "pin --key-file PATH",
		Short: "Print the pin of a console key",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			path, _ := cmd.Flags().GetString("key-file")
			if path == "" {
				return errors.New("--key-file is required")
			}
			key, err := infraconsole.LoadKey(path)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), infraconsole.Pin(key.Public().(ed25519.PublicKey)))
			return nil
		},
	}
	for _, c := range []*cobra.Command{initCmd, pin} {
		c.Flags().String("key-file", "", "the console key file (PEM, PKCS#8 Ed25519)")
		cmd.AddCommand(c)
	}
	return cmd
}

// consoleFlagNames are the flags that only make sense with --infra-console.
var consoleFlagNames = []string{"infra-console-socket", "infra-console-key-file"}

// newInfraConsole builds the remote console of the infra pages from its flags: nil when --infra-console is not given (and then
// neither may be the other two). The key is read here, so that a wrong file stops the start. A socket that is not there yet is
// only a warning: the hub may start later.
func newInfraConsole(f *pflag.FlagSet, auditLog *audit.Log, readOnly bool, logger *slog.Logger) (*api.ConsoleOptions, error) {
	on, _ := f.GetBool("infra-console")
	if !on {
		for _, name := range consoleFlagNames {
			if f.Changed(name) {
				return nil, fmt.Errorf("--%s needs --infra-console", name)
			}
		}
		return nil, nil
	}
	socket, _ := f.GetString("infra-console-socket")
	keyFile, _ := f.GetString("infra-console-key-file")
	if socket == "" || keyFile == "" {
		return nil, errors.New("--infra-console needs --infra-console-socket (the hub's console socket) and --infra-console-key-file (the console key)")
	}
	if auditLog == nil {
		return nil, errors.New("--infra-console needs --state-dir: every action is written to the audit log first, and without a log there is no console")
	}
	key, err := infraconsole.LoadKey(keyFile)
	if err != nil {
		return nil, fmt.Errorf("--infra-console-key-file: %w", err)
	}
	if _, err := os.Stat(socket); err != nil {
		logger.Warn("the hub's console socket is not there yet: the console shows the hub as unavailable until it is", "socket", socket, "err", err)
	}
	if readOnly {
		logger.Warn("--read-only switches the infra console off: no action can be run")
	}
	logger.Info("infra console on", "socket", socket, "pin", infraconsole.Pin(key.Public().(ed25519.PublicKey)))
	return &api.ConsoleOptions{Client: api.NewConsoleClient(&infraconsole.Client{Socket: socket, Key: key})}, nil
}
