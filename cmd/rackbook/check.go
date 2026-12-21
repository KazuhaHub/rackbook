package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/kazuhahub/rackbook/internal/edit"
	"github.com/kazuhahub/rackbook/internal/gitstore"
	"github.com/kazuhahub/rackbook/internal/ledger"
	"github.com/kazuhahub/rackbook/internal/validate"
)

func newCheck() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Validate the ledger (YAML, schemas, rules); exit 1 on errors",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, _ := cmd.Flags().GetString("format")
			if format != "text" && format != "json" {
				return fmt.Errorf("--format must be text or json")
			}
			out := cmd.OutOrStdout()
			var issues []ledger.Issue
			collections, records := 0, 0
			infraDir, _ := cmd.Flags().GetString("infra-dir")
			if infraDir != "" {
				d, err := gitstore.ValidInfraDir(infraDir)
				if err != nil {
					return fmt.Errorf("--infra-dir: %w", err)
				}
				infraDir = d
			}
			cfg, err := loadConfig(cmd)
			// The admin list and auth.auditors are the infra people wherever infra lives in the data repository: with
			// --infra-dir, and whenever the repository has an infra/ directory (the ledger's CI checks it without flags).
			if err == nil && infraDir == "" {
				if st, serr := os.Stat(filepath.Join(cfg.Dir, "infra")); serr == nil && st.IsDir() {
					err = cfg.RequireExactInfraLists()
				}
			}
			if err == nil && infraDir != "" {
				err = cfg.ReserveDirs(infraDir)
				if err == nil {
					err = cfg.RequireExactInfraLists()
				}
				if err == nil && (cfg.Auth.Roles == nil || len(cfg.Auth.Roles.Admin) == 0) {
					cfg.Warnings = append(cfg.Warnings, "auth.roles.admin is empty: with --infra-dir nobody is an infra administrator")
				}
			}
			if err != nil {
				issues = []ledger.Issue{{Rule: ledger.RuleConfig, Message: err.Error()}}
			} else {
				l := ledger.Load(cfg, nil)
				confirmed, _ := gitstore.ConfirmedRecords(cmd.Context(), cfg.Dir, infraDir)
				issues = validate.RunWith(l, validate.Options{Confirmed: func(coll, id string) bool { return confirmed[edit.RecordRef(coll, id)] }})
				for _, w := range cfg.Warnings {
					issues = append(issues, ledger.Issue{Rule: ledger.RuleConfig, Severity: "warning", Message: w})
				}
				collections = len(l.Collections)
				for _, c := range l.Collections {
					records += len(c.Records)
				}
			}
			issues, warnings := validate.Split(issues)
			if format == "json" {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				enc.SetEscapeHTML(false)
				if err := enc.Encode(map[string]any{"ok": len(issues) == 0, "errors": issues, "warnings": warnings}); err != nil {
					return err
				}
			} else if len(issues) == 0 {
				fmt.Fprintf(out, "ok: %d collections, %d records\n", collections, records)
				for _, i := range warnings {
					fmt.Fprintln(out, "warning: "+i.String())
				}
			} else {
				for _, i := range issues {
					fmt.Fprintln(out, i)
				}
				for _, i := range warnings {
					fmt.Fprintln(out, "warning: "+i.String())
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "%d error(s)\n", len(issues))
			}
			if len(issues) > 0 {
				return exitError{1}
			}
			return nil
		},
	}
	cmd.Flags().String("format", "text", "output format: text or json")
	cmd.Flags().String("infra-dir", "", "the server's --infra-dir (a directory of the data repository): no path of the configuration may name or lead into it, and the admin list of auth.roles and auth.auditors (the infra administrators and auditors) may hold exact entries only")
	return cmd
}
