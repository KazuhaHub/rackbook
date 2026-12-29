// Command rackbook-certs keeps certificate records up to date. It reads the
// certificates named in its console settings, from files and from TLS
// addresses, compares them with their records and updates the records an
// administrator handed over to it. It talks to Rackbook only through the
// public HTTP API, and it never creates a record or reads a private key.
//
// It is not an uptime monitor: it sends no HTTP requests and measures no
// availability.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"
)

var version = "dev"

// Exit codes. due has its own, for systemd's ExecCondition: 1 to 254 skips the
// unit without a failure, 255 marks it failed.
const (
	exitOK     = 0
	exitFailed = 1
	exitUsage  = 2

	exitDue    = 0
	exitNotDue = 1
	exitNoDue  = 255 // whether a run is due cannot be told
)

// loopWait is how long the program waits between checks without --once.
const loopWait = time.Minute

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	cmd := ""
	if len(args) > 0 && (args[0] == "due" || args[0] == "collect") {
		cmd, args = args[0], args[1:]
	}
	bad := exitUsage
	if cmd == "due" {
		bad = exitNoDue // 2 would skip the unit and hide the mistake
	}
	fs := flag.NewFlagSet("rackbook-certs", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "/etc/rackbook/certs.yml", "path of the config file")
	var once, dry, force, showVersion bool
	if cmd == "" {
		fs.BoolVar(&once, "once", false, "check once if a check is due, and exit")
		fs.BoolVar(&dry, "dry-run", false, "check now, print the outcomes, write and report nothing")
		fs.BoolVar(&force, "force", false, "check now even if nothing is due or the module is paused in the console")
		fs.BoolVar(&showVersion, "version", false, "print the version and exit")
	}
	if err := fs.Parse(args); err != nil {
		return bad
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unknown argument %q (the commands are due and collect)\n", fs.Arg(0))
		return bad
	}
	if showVersion {
		fmt.Fprintln(stdout, "rackbook-certs", version)
		return exitOK
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		log.Error("config", "err", err)
		return bad
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if cmd == "collect" {
		if err := collect(cfg, runtimeDir()); err != nil {
			log.Error("collect", "err", err)
			return exitFailed
		}
		return exitOK
	}
	a, err := newApp(cfg, log, stdout)
	if err != nil {
		log.Error("setup", "err", err)
		return bad
	}
	if cmd == "due" {
		p, err := a.due(ctx)
		if err != nil {
			log.Error("settings", "err", err)
			return exitNoDue
		}
		if !p.due {
			return exitNotDue
		}
		return exitDue
	}
	log.Info("starting", "version", version, "once", once, "dry_run", dry, "force", force)
	for {
		failed := a.cycle(ctx, options{dry: dry, force: force})
		force = false // the flag asks for one check, not one every minute
		if once || dry {
			if failed {
				return exitFailed
			}
			return exitOK
		}
		select {
		case <-ctx.Done():
			log.Info("stopping")
			return exitOK
		case <-time.After(loopWait):
		}
	}
}
