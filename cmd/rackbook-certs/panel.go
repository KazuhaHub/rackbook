package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kazuhahub/rackbook/modsettings"
	"github.com/kazuhahub/rackbook/modules/rbclient"
)

const (
	attemptName = "attempt.json"
	// retryAfter is how long after a run started the next one may start, unless
	// someone asks for one. It covers failed runs and lost reports, with a timer
	// that fires every minute as with an hourly one.
	retryAfter = 55 * time.Minute

	stateError  = "the state directory cannot be written"
	interrupted = "the check was interrupted"
)

type app struct {
	cfg         *Config
	rb          *rbclient.Client
	checker     *checker
	roots       *x509.CertPool
	stateDir    string        // holds attempt.json
	runtimeDir  string        // holds files.json
	checkBudget time.Duration // how long one run may read files and addresses
	now         func() time.Time
	out         io.Writer
	log         *slog.Logger
}

func newApp(cfg *Config, log *slog.Logger, out io.Writer) (*app, error) {
	token, err := rbclient.ReadSecret(cfg.Rackbook.TokenFile)
	if err != nil {
		return nil, fmt.Errorf("rackbook token: %w", err)
	}
	rb, err := rbclient.New(cfg.Rackbook.URL, token)
	if err != nil {
		return nil, err
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		log.Warn("the system root certificates cannot be loaded", "err", err)
		roots = x509.NewCertPool()
	}
	state := firstDir(os.Getenv("STATE_DIRECTORY"))
	if state == "" {
		state = "."
	}
	return &app{cfg: cfg, rb: rb, checker: newChecker(cfg.private), roots: roots,
		stateDir: state, runtimeDir: runtimeDir(), checkBudget: checkBudget, now: time.Now, out: out, log: log}, nil
}

// attempt is the last run that was started, kept in $STATE_DIRECTORY.
type attempt struct {
	Started time.Time `json:"started"`
	Request string    `json:"request,omitempty"` // the "run now" request it answered
}

func (a *app) lastAttempt() attempt {
	var at attempt
	b, err := os.ReadFile(filepath.Join(a.stateDir, attemptName))
	if err == nil {
		err = json.Unmarshal(b, &at)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		a.log.Warn("the last attempt cannot be read", "err", err)
		return attempt{}
	}
	return at
}

func (a *app) saveAttempt(at attempt) error {
	b, err := json.Marshal(at)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(a.stateDir, attemptName+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(a.stateDir, attemptName))
}

// plan is what the settings say about now.
type plan struct {
	due      bool
	settings *modsettings.Certs
	remote   *modsettings.Remote
}

// isDue applies the scheduling rule to the server's decision and the last
// attempt.
func isDue(d modsettings.Decision, last attempt, now time.Time) bool {
	switch since := now.Sub(last.Started); {
	case !d.Run:
		return false
	case d.RunRequest != "" && d.RunRequest != last.Request:
		return true
	case !last.Started.IsZero() && since >= 0 && since < retryAfter:
		return false
	}
	return true
}

// due is what both `rackbook-certs due` and a run ask first. Without the
// settings from the server there is nothing to check: there is no local
// fallback.
func (a *app) due(ctx context.Context) (plan, error) {
	chk := a.rb.CheckRun(ctx, a.cfg.Rackbook.Source, modsettings.TypeCerts, a.now(), modsettings.DefaultSyncAt)
	if chk.Err != nil {
		return plan{}, chk.Err
	}
	set, ok := chk.Settings.(*modsettings.Certs)
	if !ok {
		return plan{}, fmt.Errorf("unexpected settings %T", chk.Settings)
	}
	return plan{due: isDue(chk.Decision, a.lastAttempt(), a.now()), settings: set, remote: chk.Remote}, nil
}

// options are the command line switches that change what one cycle does.
type options struct {
	dry   bool // check now; write and report nothing
	force bool // check now, ignoring the schedule and a pause
}

// cycle reads the settings, decides, checks and reports. It returns whether the
// run failed.
func (a *app) cycle(ctx context.Context, o options) (failed bool) {
	p, err := a.due(ctx)
	if err != nil {
		a.log.Error("the settings cannot be read from the Rackbook console", "err", err)
		return true
	}
	if !p.due && !o.dry && !o.force {
		a.log.Debug("nothing to do")
		return false
	}
	run := modsettings.Run{Started: a.now(), RunRequest: p.remote.RunRequest}
	var res result
	noted := true
	if !o.dry {
		// without the note a failing run would start again every minute, so no run without it
		if err := a.saveAttempt(attempt{Started: run.Started, Request: run.RunRequest}); err != nil {
			noted = false
			res.failures = []string{stateError + ": " + err.Error()}
		}
	}
	if len(res.failures) == 0 {
		res = a.syncOnce(ctx, p.settings, p.remote.Fields, o.dry)
	}
	// Interrupted (a stop or a shutdown): what was not read says nothing. The run
	// fails without results, so the last ones stay, and it answers no "run now"
	// request, so that one is still waiting at the next attempt.
	if ctx.Err() != nil {
		res.failures = append(res.failures, interrupted)
		res.detail, res.counts = nil, modsettings.Counts{Updated: res.counts.Updated}
		run.RunRequest = ""
	}
	run.Finished, run.Status, run.Counts = a.now(), modsettings.StatusOK, res.counts
	if len(res.failures) > 0 {
		run.Status, run.Error = modsettings.StatusFailed, strings.Join(res.failures, "; ")
		a.log.Error("run failed", "err", run.Error)
	}
	a.log.Info("check done", "checked", run.Counts.Checked, "updated", run.Counts.Updated, "problems", run.Counts.Problems, "dry_run", o.dry)
	// Without the note the timer starts the program every minute: report that
	// once, and once for every request, not every time.
	last := p.remote.LastRun
	repeated := !noted && run.RunRequest == "" && last != nil && last.Status == modsettings.StatusFailed && strings.HasPrefix(last.Error, stateError)
	switch {
	case o.dry:
		a.print(res)
	case !repeated:
		if res.detail != nil {
			res.detail.Version = p.remote.Version
		}
		a.report(ctx, modsettings.RunReport{Run: run, Certs: res.detail})
	}
	return run.Status == modsettings.StatusFailed
}

// print writes the outcomes of a dry run.
func (a *app) print(res result) {
	if res.detail != nil {
		for _, c := range res.detail.Checks {
			line := c.Record + ": " + c.State
			if len(c.Notes) > 0 {
				line += " (" + strings.Join(c.Notes, ", ") + ")"
			}
			if c.Other != "" {
				line += " other=" + c.Other
			}
			for _, f := range c.Changed {
				line += fmt.Sprintf(" %s=%q", f, c.Values[f])
			}
			fmt.Fprintln(a.out, line)
			for _, s := range c.Sources {
				switch {
				case s.Error != "":
					fmt.Fprintf(a.out, "  %s %s %s: %s\n", s.Kind, s.Target, s.Address, s.Error)
				case s.Skipped:
					fmt.Fprintf(a.out, "  %s %s %s: skipped, no route\n", s.Kind, s.Target, s.Address)
				}
			}
		}
	}
	for _, f := range res.failures {
		fmt.Fprintln(a.out, "run failed:", f)
	}
}

func (a *app) report(ctx context.Context, rep modsettings.RunReport) {
	// the run is over; a cancelled context must not lose its report
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if left := fit(&rep); len(left) > 0 {
		a.log.Warn("the report is too large for the server; parts were left out", "parts", left)
	}
	dropped, err := a.rb.ReportDetail(rctx, a.cfg.Rackbook.Source, rep)
	if dropped != nil {
		a.log.Warn("the server refused what was found; the run was reported without it", "err", dropped)
	}
	if err != nil {
		a.log.Warn("run not reported", "err", err)
	}
}
