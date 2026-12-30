package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/kazuhahub/rackbook/internal/accounts"
	"github.com/kazuhahub/rackbook/internal/ansiblerepo"
	"github.com/kazuhahub/rackbook/internal/api"
	"github.com/kazuhahub/rackbook/internal/audit"
	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/auth/oauth"
	"github.com/kazuhahub/rackbook/internal/clientip"
	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/internal/githubapp"
	"github.com/kazuhahub/rackbook/internal/gitstore"
	"github.com/kazuhahub/rackbook/internal/localauth"
	"github.com/kazuhahub/rackbook/internal/login"
	"github.com/kazuhahub/rackbook/internal/mcpauth"
	"github.com/kazuhahub/rackbook/internal/mcpserver"
	"github.com/kazuhahub/rackbook/internal/modules"
	"github.com/kazuhahub/rackbook/internal/oauthserver"
	"github.com/kazuhahub/rackbook/internal/prefs"
	"github.com/kazuhahub/rackbook/internal/roles"
	"github.com/kazuhahub/rackbook/internal/routes"
	"github.com/kazuhahub/rackbook/internal/signinedit"
	"github.com/kazuhahub/rackbook/internal/sops"
	"github.com/kazuhahub/rackbook/internal/sshpropose"
	"github.com/kazuhahub/rackbook/internal/statekey"
	"github.com/kazuhahub/rackbook/internal/tokens"
	"github.com/kazuhahub/rackbook/web"
)

func newServe() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Serve the web console, JSON API and MCP endpoint",
		Long: `Serve the web console, the JSON API (/api), the exports (/llms.txt, /export.md, ...) and MCP (/mcp).

Run it on a clone it owns (--repo): the server fetches and resets that clone to
origin and commits every write. It listens on 127.0.0.1 by default and is meant to
sit behind Cloudflare Tunnel or a reverse proxy; use --auth cloudflare-access to
verify Cloudflare Access tokens, or --auth login (alias: oidc) for the built-in
login (see the README): it needs --base-url (https) and a session key
(RACKBOOK_SESSION_KEY or --session-key-file), and either single sign-on
(auth.oidc in rackbook.yml with RACKBOOK_OIDC_CLIENT_SECRET) or local accounts
(--state-dir with the state key, RACKBOOK_STATE_KEY or --state-key-file), or both.
--tls-cert and --tls-key serve HTTPS directly, for local testing or a host
without a reverse proxy.

Pull request mode (write.mode: pr in rackbook.yml) reads a GitHub token from
RACKBOOK_GITHUB_TOKEN.`,
		Args: cobra.NoArgs,
		RunE: runServe,
	}
	f := cmd.Flags()
	f.String("listen", "127.0.0.1:8080", "address to listen on")
	f.String("repo", "", "data repository directory (default: the directory of the config)")
	f.String("auth", "", "authentication: none, cloudflare-access or login, the built-in login (oidc is an alias); default: auth.mode in rackbook.yml, else none")
	f.String("session-key-file", "", "file with the base64 session signing key (--auth login; alternative to RACKBOOK_SESSION_KEY)")
	f.String("state-key-file", "", "file with the base64 state key that encrypts the local accounts (--auth login; alternative to RACKBOOK_STATE_KEY); without a key there are no local accounts and sign-in is single sign-on only; needs --state-dir; keep it outside --state-dir")
	f.String("oidc-ca-file", "", "extra CA certificates (PEM) to trust for the OIDC issuer, for a private CA (--auth oidc)")
	f.String("tls-cert", "", "TLS certificate file: serve HTTPS (needs --tls-key)")
	f.String("tls-key", "", "TLS private key file")
	f.String("cf-team", "", "Cloudflare Access team name (<team>.cloudflareaccess.com)")
	f.String("cf-aud", "", "Cloudflare Access application audience (AUD) tag")
	f.String("editor", "", `attribute writes to "Name <email>" (auth none)`)
	f.StringSlice("editors", nil, "emails / service-token names allowed to write, added to auth.editors / auth.roles.editor (default: everyone)")
	f.String("accept-remote", "", "accept the remote's rewritten history: the commit hash of the current origin tip, checked first (see docs/design.md, Git)")
	f.Bool("read-only", false, "refuse all writes")
	f.Bool("no-git", false, "edit files in place without Git, even inside a repository")
	f.String("state-dir", "", "directory for runtime state kept across restarts (token last use, module runs, OAuth grants and signing key); outside the data repository; one server holds a lock on it; empty = memory only")
	f.String("audit-addr", "truncate", "how much of the client address the audit log keeps: full, truncate (IPv4 without the last octet, IPv6 first 48 bits) or none; needs --state-dir")
	f.Int("audit-retention-months", 0, "delete audit log months older than this many whole months before the current one (0 = keep everything); needs --state-dir")
	f.Duration("pull-interval", time.Minute, "how often to fetch and fast-forward from origin (0 disables)")
	f.String("committer", gitstore.DefaultCommitter.String(), `committer identity of server commits ("Name <email>")`)
	f.String("base-url", "", "public URL of the console, used in /llms.txt (default: derived from the request)")
	f.Bool("insecure-no-auth", false, "allow --auth none on a non-loopback --listen address (anyone who can reach it can edit)")
	f.String("github-repo", "", "owner/repo for pull requests (default: parsed from the origin URL)")
	f.String("github-api", "", "GitHub REST API base URL (default: derived from the origin host)")
	f.String("github-app-id", "", "GitHub App ID (or "+appIDEnv+"): fetch and push over https with installation tokens narrowed to each repository, for the data repository and --infra-repo, instead of SSH deploy keys; needs the private key from --github-app-key-file, "+appKeyEnv+" or a systemd credential (see README, Creating the GitHub App)")
	f.String("github-app-key-file", "", "private key (PEM) of the GitHub App; never put the key itself on the command line")
	f.String("infra-repo", "", "DEPRECATED, use --infra-dir (infra in the data repository): directory of a git clone of an Ansible + SOPS repository shown under /infra (needs --auth oidc, --infra-admins, --infra-oidc-issuer and --infra-oidc-client-id); Rackbook fetches and resets it to origin on --pull-interval, and writes to it only with --infra-write")
	f.String("infra-dir", "", "directory inside the data repository (for example infra) that /infra reads, instead of a separate --infra-repo clone: one clone, one GitHub App installation, no --infra-branch or --infra-ssh-key. The infra editors (--infra-write) commit only under it, through the data repository's own commit path. Whatever the flags, commits and diffs under infra/ and under this directory are infra content: left out of the ledger's activity, history, exports and MCP tools, and refused to every writer but the infra editors. Needs --auth oidc and cannot be combined with --infra-repo. The infra administrators are the admin list of auth.roles in rackbook.yml and the infra auditors are auth.auditors (exact entries only, read from the live configuration); --infra-admins, --infra-auditors and the --infra-oidc-* and --infra-claims-absolute flags are not used with it")
	f.String("infra-branch", "main", "DEPRECATED with --infra-repo (--infra-dir follows the data repository's own branch): branch of --infra-repo to follow")
	f.String("infra-ssh-key", "", "DEPRECATED with --infra-repo (--infra-dir uses the data repository's own clone and GitHub App): private key (read-only deploy key) Rackbook uses to fetch --infra-repo; only for that clone (a known_hosts file beside it is used when present)")
	f.String("infra-oidc-issuer", "", "DEPRECATED, use RACKBOOK_OIDC_ISSUER (it pins the whole console): issuer URL of the identity provider the infra administrators sign in with; /infra refuses a session issued under any other (pinned here because auth.oidc in rackbook.yml lives in the ledger, which other people can edit); needs --infra-repo")
	f.String("infra-oidc-client-id", "", "DEPRECATED, use RACKBOOK_OIDC_CLIENT_ID: client ID of the sign-in application, pinned like --infra-oidc-issuer; needs --infra-repo")
	f.String("infra-oidc-identity-claim", "preferred_username", "DEPRECATED, replaced by the identity claim pin of the deployment: the ID token claim the administrators' identities are taken from (\"sub\" for subject identities); /infra refuses a session whose identity came from another claim, so auth.oidc.identity_claim in rackbook.yml cannot change who is an administrator; needs --infra-repo")
	f.String("infra-oidc-tenant", "", "DEPRECATED, replaced by the allowed tenants pin of the deployment: the tenant (tid claim) the administrators sign in from; required for an Entra issuer, and a tenant GUID in --infra-oidc-issuer must equal it; /infra refuses a session from another tenant (allowed_tenants in rackbook.yml is not trusted); needs --infra-repo")
	f.Duration("infra-claims-absolute", auth.DefaultClaimsAbsolute, "DEPRECATED, a claim entry lapses with auth.session like every other role: how long after a sign-in the group: or app-role: entry of --infra-admins or --infra-auditors counts (1h to 24h); after that /infra needs a new sign-in. Set here, never read from rackbook.yml")
	f.Bool("infra-write", false, "turn on the infra editors: one commit per edit on --infra-branch (needs --github-app-id with Contents: write on that repository, and --infra-repo)")
	f.String("sops-age-key-file", "", "age identity file Rackbook edits the SOPS secrets of --infra-repo with (its own key, a recipient of every file; needs --infra-write, and the sops and age-keygen binaries); empty = the secrets editor is off")
	f.Duration("infra-write-max-age", auth.DefaultInfraWriteAge, "no longer used: an infra write needs a fresh sign-in, fixed at 12 hours in the code, for every sign-in method")
	f.String("infra-managed-group", "managed", `inventory group whose hosts must each have host_vars and a SOPS file, and that holds every host of every group ("" = no such check)`)
	f.String("infra-agent-group", "infra_agent", `inventory group that must list exactly the managed hosts, checked only when the inventory has it ("" = no such check)`)
	f.StringSlice("infra-admins", nil, "DEPRECATED, use the admin list of auth.roles with --infra-dir: exact identities (comma-separated) who may see /infra, and at most one group:<id> or app-role:<value> entry (the syntax of auth.roles; it needs the --infra-oidc-issuer, -client-id and -tenant pins, and counts for --infra-claims-absolute after the sign-in); they must sign in with --auth oidc (API tokens, MCP and OAuth tokens never count; not read from rackbook.yml)")
	f.StringSlice("infra-auditors", nil, "DEPRECATED, use auth.auditors with --infra-dir: exact identities (comma-separated) who may read /infra but not its secrets and may change nothing; the same rules as --infra-admins, with its own single group:/app-role: entry, independent of the administrators' (OIDC login sessions only, the identity provider pinned by the --infra-oidc-* flags; needs --infra-admins)")
	f.String("hub-status-file", "", "status.json of the infra hub (infra-hub status -o json), shown under /infra; kept fresh by a timer outside Rackbook (needs --infra-repo)")
	f.Bool("infra-console", false, "turn on the remote console of the infra machines (a fixed list of actions run on a machine through the hub: service status and restart, journal, package upgrades, reboot); needs --infra-console-socket, --infra-console-key-file and --state-dir (every action is audited first), and is off under --read-only; an action also needs the fresh sign-in of an infra write (12 hours, any sign-in method)")
	f.String("infra-console-socket", "", "the unix socket of the infra hub's console (the hub's console.socket); needs --infra-console")
	f.String("infra-console-key-file", "", "the console key: a PEM file with one Ed25519 private key readable by its owner only (make it with `rackbook console-key init`); needs --infra-console")
	f.StringArray("module-secret-file", nil, "NAME=PATH: PATH holds the credential of the certs module NAME (under modules: in rackbook.yml) that runs on this host, rbk_ and 43 letters or digits made by the deployment; read once at start; repeatable")
	f.StringSlice("trusted-proxy", nil, "CIDRs (or addresses) of reverse proxies whose CF-Connecting-IP header is believed when rate-limiting failed API-token attempts")
	return cmd
}

func runServe(cmd *cobra.Command, _ []string) error {
	f := cmd.Flags()
	// the CAPTCHA secret of the deployment is read once, first, and taken out of the environment, so that nothing the server starts
	// (git, a helper) inherits it
	envCaptchaSecret := accounts.Secret(os.Getenv("RACKBOOK_CAPTCHA_SECRET"))
	os.Unsetenv("RACKBOOK_CAPTCHA_SECRET")
	pins, err := oidcPins()
	if err != nil {
		return err
	}
	repo, _ := f.GetString("repo")
	path, err := configPath(cmd, repo)
	if err != nil {
		return err
	}
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	if commit, _ := f.GetString("accept-remote"); commit != "" {
		if ro, _ := f.GetBool("read-only"); ro {
			return errors.New("--accept-remote changes the server's clone, so it cannot be combined with --read-only")
		}
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	slog.SetDefault(logger) // the few package-level warnings (fsutil) go to the same log
	secretFiles, _ := f.GetStringArray("module-secret-file")
	hostSecrets, err := tokens.LoadHostSecrets(secretFiles)
	if err != nil {
		return err
	}
	// only a warning: rackbook.yml comes from the ledger, which must not be able to stop the server
	for name := range hostSecrets {
		if !hostSecrets.Serves(name, cfg.Modules[name]) {
			logger.Warn("--module-secret-file: rackbook.yml has no certs module of this name, so the credential is refused", "module", name)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	for _, w := range cfg.Warnings {
		if w != cfg.Auth.Login.PasskeysIgnoredWarning() { // the login service says that one itself
			logger.Warn("rackbook.yml: " + w)
		}
	}

	committerStr, _ := f.GetString("committer")
	committer, err := gitstore.ParseIdentity(committerStr)
	if err != nil {
		return fmt.Errorf("--committer: %w", err)
	}
	noGit, _ := f.GetBool("no-git")
	interval, _ := f.GetDuration("pull-interval")
	ghRepo, _ := f.GetString("github-repo")
	ghAPI, _ := f.GetString("github-api")
	app, err := newGitHubApp(f, ghAPI)
	if err != nil {
		return err
	}
	var appSource gitstore.TokenSource
	if app != nil {
		appSource = app
		logger.Info("GitHub App credentials on", "api", app.API())
	}
	mode, _ := f.GetString("auth")
	if mode == "" {
		mode = cfg.Auth.Mode
	}
	if mode == "" {
		mode = auth.ModeNone
	}
	mode = auth.ParseMode(mode) // login and oidc are one mode
	// The pins fix the provider of the built-in login: the server does not start with a rackbook.yml that differs, and a pulled
	// one that differs is refused like any config that does not load (design-local-accounts.md, 9.3).
	var configCheck func(*config.Config) error
	if mode == auth.ModeOIDC {
		configCheck = checkPins(pins)
		if dir, _ := f.GetString("infra-dir"); dir != "" {
			// With /infra in the data repository the pins are needed whenever single sign-on is configured, at start and for
			// every pulled rackbook.yml: a local-only deployment must not gain an unpinned provider later.
			configCheck = withInfraPins(configCheck, pins)
		}
		if configCheck != nil {
			if err := configCheck(cfg); err != nil {
				return err
			}
		}
	} else if pins.Set() {
		return errors.New("RACKBOOK_OIDC_ISSUER and RACKBOOK_OIDC_CLIENT_ID pin the provider of the built-in login, which needs --auth login")
	}
	// The state directory is prepared first: the audit log lives in it, and the
	// store and the login record into the log from their first request on.
	stateDir, _ := f.GetString("state-dir")
	baseURL, _ := f.GetString("base-url")
	// The built-in login: when a state key is given there are local accounts (design-local-accounts.md, 2.3
	// and 11.1). The key is read before anything is opened, because the retention pin needs it.
	var stateKey *statekey.Key
	if mode == auth.ModeOIDC {
		if stateKey, err = loadStateKey(f, stateDir); err != nil {
			return err
		}
	} else if f.Changed("state-key-file") || strings.TrimSpace(os.Getenv("RACKBOOK_STATE_KEY")) != "" {
		return errors.New("--state-key-file and RACKBOOK_STATE_KEY are for local accounts, which need --auth login")
	}
	if cfg.Auth.MCP.BuiltinIssuer.Enabled && (stateDir == "" || baseURL == "") {
		return errors.New("auth.mcp.builtin_issuer needs --state-dir (it keeps the grants and the signing key there) and --base-url (the public URL, which is the issuer of its tokens)")
	}
	addrMode, retention, err := auditFlags(f)
	if err != nil {
		return err
	}
	var auditLog *audit.Log
	var pin *accounts.Pin
	if stateDir == "" {
		warnAuditWithoutState(logger, addrMode, retention)
	}
	if stateDir != "" {
		unlock, err := prepareStateDir(cfg, stateDir, cfg.Auth.MCP.BuiltinIssuer.Enabled, logger)
		if err != nil {
			return err
		}
		defer unlock()
		// Retention runs while the log opens. The pin holds back the months the account files need: it
		// reads their audit month with the state key, and where there is no key (single sign-on only) it is
		// conservative: no month from the oldest account or secrets change event on is deleted (design-local-accounts.md, 4.6).
		pin = accounts.NewPin(stateDir, stateKey)
		if m := pin.Month(); m != "" && retention > 0 {
			logger.Info("audit retention keeps the months from the oldest account-store change on", "from", m)
		}
		if auditLog, err = audit.Open(filepath.Join(stateDir, "audit"), audit.Options{Addr: addrMode, RetentionMonths: retention, Logger: logger, Pin: pin, InfraPath: filepath.Join(stateDir, "infra-audit.jsonl")}); err != nil {
			return err
		}
		defer auditLog.Close()
	}
	// The account store: its start sequence (4.3) runs now, before anything is served. A refusal stops
	// the server: a wrong key, a log that was rolled back, an account store older than the log.
	var localStore *accounts.Store
	var secretsStore *accounts.Secrets
	if stateKey != nil {
		if localStore, err = openAccounts(stateDir, stateKey, auditLog, pin, logger); err != nil {
			return err
		}
		// secrets.enc (the CAPTCHA secret, design-local-accounts.md, 9.3) runs the same start sequence
		if secretsStore, err = openSecrets(stateDir, stateKey, auditLog, pin, logger); err != nil {
			return err
		}
	}

	// The audit anchors are checked at start and after each pull; audit.anchor: daily also writes
	// them (a loop started below). The hook runs only once the pull loop does.
	anchors := &anchorWiring{log: auditLog, logger: logger}
	infraDirFlag, _ := f.GetString("infra-dir")
	if infraDirFlag != "" {
		if infraRepoFlag, _ := f.GetString("infra-repo"); infraRepoFlag != "" {
			return errors.New("--infra-dir and --infra-repo are two places to read infra from: use one")
		}
		if infraDirFlag, err = gitstore.ValidInfraDir(infraDirFlag); err != nil {
			return fmt.Errorf("--infra-dir: %w", err)
		}
		if err := refuseTwoLists(f); err != nil {
			return err
		}
	}
	store, err := gitstore.Open(ctx, gitstore.Options{GitHubApp: appSource, InfraDir: infraDirFlag, OnCommit: commitHook(auditLog, "ledger", filepath.Base(cfg.Dir)), StateDir: stateDir,
		AfterPull:   anchors.AfterPull,
		ConfigCheck: configCheck,
		ConfigPath:  path, NoGit: noGit, Committer: committer, PullInterval: interval,
		GitHubToken: os.Getenv("RACKBOOK_GITHUB_TOKEN"), GitHubRepo: ghRepo, GitHubAPI: ghAPI, Logger: logger,
	})
	if err != nil {
		return err
	}
	if commit, _ := f.GetString("accept-remote"); commit != "" {
		hash, err := store.AcceptRemote(ctx, commit)
		if err != nil {
			return fmt.Errorf("--accept-remote: %w", err)
		}
		logger.Warn("accepted the remote history", "remote", hash)
	}
	anchors.Start(ctx, store, readOnlyFlag(f))
	go store.Run(ctx)

	// auth.roles and auth.editors are read from the store's current config on every
	// request, so a config reload on pull changes roles without a restart.
	infra, err := newInfra(ctx, f, cfg, store, pins, mode, interval, appSource, committer, readOnlyFlag(f), auditLog, logger)
	if err != nil {
		return err
	}
	team, _ := f.GetString("cf-team")
	aud, _ := f.GetString("cf-aud")
	editor, _ := f.GetString("editor")
	editors, _ := f.GetStringSlice("editors")
	readOnly, _ := f.GetBool("read-only")
	var loginSvc *login.Service
	var envOIDC bool // RACKBOOK_OIDC_CLIENT_SECRET was set
	// Per-person preferences; the file is set below once --state-dir is known
	// (the store reads it on first use).
	prefStore := &prefs.Store{}
	acfg := auth.Config{Mode: mode, Team: team, Audience: aud, Editor: editor, Editors: editors, Config: store.Config, Degraded: func() bool { return store.ConfigProblem() != "" }, InfraState: store.ConfigState}
	var local login.LocalSessions // an interface that holds a nil pointer is not nil
	if localStore != nil {
		local = localStore
		acfg.Local = localStore
	}
	if mode == auth.ModeOIDC {
		caFile, _ := f.GetString("oidc-ca-file")
		var ssoSecrets login.SSOSecrets // an interface that holds a nil pointer is not nil
		if secretsStore != nil {
			ssoSecrets = secretsStore
		}
		if loginSvc, envOIDC, err = newLogin(cfg, store, prefStore, baseURL, caFile, stateKey, local, f, readOnly, auditLog, infra, ssoSecrets, pins, logger); err != nil {
			return err
		}
		acfg.Sessions = loginSvc
	}
	authn, err := auth.New(ctx, acfg)
	if err != nil {
		return err
	}
	if infra != nil && infra.Access != nil {
		infra.Access.Bind(authn) // the one-list form asks the live roles who is an infra administrator
		access := infra.Access
		store.SetInfraWriteGate(func(who *auth.Identity) bool {
			admin, _ := access.Via(who, time.Now())
			return admin != ""
		})
	}
	if loginSvc != nil {
		loginSvc.Bind(authn)
		go loginSvc.Warm()
		if cfg.Auth.Roles == nil && len(cfg.Auth.Editors) == 0 && len(editors) == 0 {
			logger.Warn("auth.roles is not set: everyone who can log in is an editor; with a tenant-wide Entra app that is the whole tenant. Add auth.roles to rackbook.yml")
		}
	}

	dist, err := fs.Sub(web.FS, "dist")
	if err != nil {
		return err
	}
	// Bearer credentials on /mcp (OAuth access tokens of the trusted issuers) and
	// Rackbook API tokens (see docs/api.md); /mcp is an OAuth protected resource.
	proxies, perr := clientip.ParseCIDRs(trustedProxies(f))
	if perr != nil {
		return fmt.Errorf("--trusted-proxy: %w", perr)
	}
	// The sign-in of local accounts (pages, endpoints, the admin channel), beside the built-in login.
	var loginMount interface {
		Mount(mux routes.Mux, static http.Handler)
	}
	var localSvc *localauth.Service
	if loginSvc != nil {
		loginMount = loginSvc
		if localStore != nil {
			if localSvc, err = localauth.New(localauth.Options{
				Store: localStore, Key: stateKey, Audit: auditLog, Login: loginSvc, Config: store.Config, BaseURL: baseURL, Trusted: proxies,
				SSOFunc: loginSvc.SSOAvailable, StateDir: stateDir, Logger: logger, GrantAdmin: grantAdmin(store, localStore),
				// RACKBOOK_CAPTCHA_SECRET wins over the secret stored with `rackbook accounts captcha-secret set` (9.3)
				Secrets: secretsStore, EnvCaptchaSecret: envCaptchaSecret,
				IsAdmin: func(username string) bool {
					return authn.Evaluate(&auth.Identity{ID: roles.LocalPrefix + username, Method: auth.MethodLocal}).EffectiveRole() == roles.Admin
				},
			}); err != nil {
				return err
			}
			defer localSvc.Close()
			loginMount = mounts{loginSvc, localSvc}
			adminSrv, err := localSvc.ServeAdmin()
			if err != nil {
				return fmt.Errorf("the admin channel of the account commands: %w", err)
			}
			defer adminSrv.Close()
		}
	}
	registry := &tokens.Registry{Store: store}
	// what was revoked for a local account is refused at once, from the store's own list, whatever tokens.yml says yet
	var revokedGrant func(id, subject string, approved time.Time) bool
	if localStore != nil {
		registry.Blocked = func(t tokens.Token) bool { return tokenRevoked(localStore, t) }
		revokedGrant = func(id, subject string, approved time.Time) bool {
			return grantRevoked(localStore, id, subject, approved)
		}
	}
	modState := &modules.State{}
	builtin := cfg.Auth.MCP.BuiltinIssuer.Enabled
	if dir := stateDir; dir != "" {
		registry.UsePath = filepath.Join(dir, "token-use.json")
		modState.Path = filepath.Join(dir, "modules.json")
		prefStore.Path = filepath.Join(dir, "preferences.json")
	}
	if infra != nil && stateDir != "" {
		infra.RevealStatePath = filepath.Join(stateDir, "infra-reveals.json")
	}
	resource := &mcpauth.Resource{Config: store.Config, Auth: authn, Verifier: &oauth.Verifier{}, Tokens: registry, HostSecrets: hostSecrets, Limiter: &tokens.Limiter{}, TrustedProxies: proxies, Log: logger}
	var oauthSrv api.OAuthServer
	var grantsSrv *oauthserver.Server
	sshProposalsOn := offersSSHProposals(infra, readOnly, builtin)
	if builtin {
		srv, err := oauthserver.New(oauthserver.Options{SSHProposals: sshProposalsOn, Blocked: revokedGrant, Issuer: baseURL, Resource: cfg.Auth.MCP.Resource, StateDir: stateDir,
			Config: store.Config, Auth: authn, Log: logger, TrustedProxies: proxies, Prefs: prefStore})
		if err != nil {
			return err
		}
		resource.Builtin, oauthSrv = srv, srv
		grantsSrv = srv
	}
	authn.SetBearer(resource)
	meta := resource.MetadataHandler()
	var sshProposals *sshpropose.Store
	if sshProposalsOn {
		sshProposals = newSSHProposals(grantsSrv.GrantsOf, auditLog, logger)
		infra.Proposals = sshProposals
	}
	mcpSrv := mcpserver.NewWithOptions(mcpserver.Options{Source: store.Ledger, Version: version, Title: cfg.MCPDisplayName(), Backend: store, ReadOnly: readOnly, Logger: logger,
		SSHProposals: sshProposals, ConsoleURL: strings.TrimRight(baseURL, "/")})
	// What a local account owns outside the account store is revoked with it: the pending revocations of every account are
	// carried out now, before the server serves, and retried every minute (5.11).
	if localSvc != nil {
		rv := accountRevoker{registry: registry}
		if grantsSrv != nil {
			rv.grants = grantsSrv
		}
		localSvc.SetRevoker(rv)
		// the local layer (the revocation list) is a local write and is done before the server serves; the record in tokens.yml
		// is a commit that can fail or wait, and is made in the background
		if err := localSvc.ApplyAllRevocations(ctx); err != nil {
			logger.Warn("pending revocations of local accounts could not all be applied; they are retried every minute", "err", err)
		}
		go localSvc.RunRevocations(ctx)
	}
	var roster api.LocalRoster
	if localStore != nil {
		roster = ssoOnlyRoster{rosterOf{localStore}, localSvc}
	}
	var captchaSources func(path string) map[string][]string
	if localSvc != nil {
		captchaSources = localSvc.CSPSources
	}
	var signIn api.SignInBackend
	var signInWatch *signinedit.Watcher
	if mode != auth.ModeNone || stateDir != "" {
		sb := &signinBackend{accounts: localStore, secrets: secretsStore, local: localSvc, login: loginSvc, config: store.Config, envOIDC: envOIDC, pins: pins, infraDir: store.InfraDir() != ""}
		if loginSvc != nil {
			signIn = sb
		}
		signInWatch = &signinedit.Watcher{Config: store.Config, Record: auditLog.Record, Head: func() string { return store.HeadCommit(ctx) }}
		signInWatch.Poll() // the settings as they are at start are the ones later changes are compared with
		go runSignInWatch(ctx, signInWatch, loginSvc)
	}
	// local accounts' My account and Users screens: the sign-in service of local accounts is their backend (nil interface without it)
	var accountsConsole api.AccountsBackend
	if localSvc != nil {
		accountsConsole = localSvc
	}
	handler := api.New(api.Options{
		Accounts: accountsConsole, SignIn: signIn, SignInWatch: signInWatch, TrustedProxies: proxies,
		CaptchaSources: captchaSources,
		Local:          roster, Store: store, Auth: authn, ReadOnly: readOnly, BaseURL: baseURL, Web: dist, Logger: logger, RestrictHost: mode == auth.ModeNone, Login: loginMount,
		MCP:    mcpauth.Handler(mcpserver.Handler(mcpSrv, mode != auth.ModeNone || baseURL != "" || cfg.Auth.MCP.Enabled())),
		Public: map[string]http.Handler{mcpauth.MetadataPath: meta, mcpauth.MetadataPathMCP: meta},
		Tokens: registry, HostSecrets: hostSecrets, Modules: modState, Prefs: prefStore, OAuth: oauthSrv, Infra: infra, Audit: auditLog,
	})

	addr, _ := f.GetString("listen")
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	if insecure, _ := f.GetBool("insecure-no-auth"); mode == auth.ModeNone && !isLoopback(ln.Addr().String()) {
		if !insecure {
			ln.Close()
			return fmt.Errorf("refusing to listen on %s without authentication: use --auth cloudflare-access, listen on 127.0.0.1, or pass --insecure-no-auth (RACKBOOK_INSECURE_NO_AUTH=true) to accept the risk", ln.Addr())
		}
		logger.Warn("listening on a non-loopback address with --auth none: anyone who can reach it can read and edit the ledger")
	}
	certFile, _ := f.GetString("tls-cert")
	keyFile, _ := f.GetString("tls-key")
	if (certFile == "") != (keyFile == "") {
		ln.Close()
		return errors.New("--tls-cert and --tls-key go together")
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 2 * time.Minute, IdleTimeout: 2 * time.Minute}
	logger.Info("rackbook serving", "version", version, "title", cfg.Title, "listen", ln.Addr().String(),
		"git", store.GitEnabled(), "remote", store.HasRemote(), "auth", mode, "localAccounts", localStore != nil, "tls", certFile != "", "readOnly", readOnly, "writeMode", cfg.Write.Mode,
		"console", consoleBuilt(dist))

	errc := make(chan error, 1)
	go func() {
		if certFile != "" {
			errc <- srv.ServeTLS(ln, certFile, keyFile)
			return
		}
		errc <- srv.Serve(ln)
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	shutdownErr := srv.Shutdown(shutdown)
	// A console action that is still running is cancelled or waited for, and whatever is left gets its end recorded: before the
	// audit log is closed (the deferred Close), and even when the streams of the browsers kept Shutdown from finishing.
	if infra != nil && infra.Console != nil {
		consoleWait, stop := context.WithTimeout(context.Background(), 30*time.Second)
		infra.Console.Shutdown(consoleWait)
		stop()
	}
	if shutdownErr != nil && !errors.Is(shutdownErr, http.ErrServerClosed) {
		return shutdownErr
	}
	return nil
}

// secureStateDir makes an existing state directory private (0700): it holds
// the grants and the signing key. MkdirAll gives a new one that mode but leaves
// an old one as it was. A directory whose mode cannot be changed is refused when
// the built-in authorization server uses it (strict), else only reported.
func secureStateDir(dir string, strict bool, logger *slog.Logger) error {
	if runtime.GOOS == "windows" {
		return nil // no Unix modes; the profile's ACLs apply
	}
	st, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("--state-dir: %w", err)
	}
	if st.Mode().Perm() == 0o700 {
		return nil
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		if strict {
			return fmt.Errorf("--state-dir %s has mode %v and could not be changed to 0700 (it holds the OAuth signing key and grants): %w", dir, st.Mode().Perm(), err)
		}
		logger.Warn("the state directory is not private and its mode could not be changed", "dir", dir, "mode", st.Mode().Perm().String(), "err", err)
		return nil
	}
	logger.Warn("the state directory mode was changed to 0700", "dir", dir, "was", st.Mode().Perm().String())
	return nil
}

func trustedProxies(f *pflag.FlagSet) []string {
	v, _ := f.GetStringSlice("trusted-proxy")
	return v
}

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func consoleBuilt(dist fs.FS) bool {
	_, err := fs.Stat(dist, "index.html")
	return err == nil
}

// ssoConfigured says auth.oidc names a provider: single sign-on is part of the built-in login.
func ssoConfigured(cfg *config.Config) bool {
	o := cfg.Auth.Login.OIDC
	return o.Issuer != "" || o.ClientID != ""
}

// loadStateKey reads the state key of --auth login (RACKBOOK_STATE_KEY or --state-key-file) before anything is
// opened. nil means none was given: no local accounts, and single sign-on alone. A key needs --state-dir and
// must not be kept inside it; one that equals the session key is refused (when the session key is given by
// then; newLogin checks it again). A state directory that holds account files while no key is given is
// refused: starting without the key would leave the accounts unreadable and their roles silent.
func loadStateKey(f *pflag.FlagSet, stateDir string) (*statekey.Key, error) {
	file, _ := f.GetString("state-key-file")
	env := os.Getenv("RACKBOOK_STATE_KEY")
	if strings.TrimSpace(file) == "" && strings.TrimSpace(env) == "" {
		if stateDir != "" {
			for _, rel := range []string{filepath.Join("accounts", "accounts.enc"), "secrets.enc"} {
				if fileExists(filepath.Join(stateDir, rel)) {
					return nil, fmt.Errorf("--state-dir %s holds %s, which is encrypted under the state key: set RACKBOOK_STATE_KEY or --state-key-file, or the local accounts cannot be read and the server will not start without them", stateDir, rel)
				}
			}
		}
		return nil, nil
	}
	if stateDir == "" {
		return nil, errors.New("local accounts need --state-dir (the account files and the audit log live there)")
	}
	if strings.TrimSpace(file) != "" {
		if err := outsideStateDir(stateDir, file); err != nil {
			return nil, err
		}
	}
	key, err := statekey.LoadKey("RACKBOOK_STATE_KEY", env, file)
	os.Unsetenv("RACKBOOK_STATE_KEY") // read once; it is not passed on to git or anything else the server starts
	if err != nil {
		return nil, err
	}
	skFile, _ := f.GetString("session-key-file")
	if skEnv := os.Getenv("RACKBOOK_SESSION_KEY"); strings.TrimSpace(skFile) != "" || strings.TrimSpace(skEnv) != "" {
		if sk, err := login.LoadSessionKey(skEnv, skFile); err == nil {
			if err := key.DistinctFrom(sk); err != nil {
				return nil, err
			}
		} // a session key that does not load is newLogin's error to give
	}
	return key, nil
}

// openAccounts runs the start sequence of the account store (design-local-accounts.md, 4.3). A refusal
// stops the server, with what the operator can do about it.
func openAccounts(stateDir string, key *statekey.Key, log *audit.Log, pin *accounts.Pin, logger *slog.Logger) (*accounts.Store, error) {
	if log == nil {
		return nil, errors.New("local accounts need --state-dir: their changes are audited before they are made")
	}
	st, err := accounts.Open(accounts.Options{StateDir: stateDir, Key: key, Log: log, Pin: pin, Logger: logger})
	if err == nil {
		return st, nil
	}
	var se *accounts.StartError
	if !errors.As(err, &se) {
		return nil, fmt.Errorf("the account store did not open: %w", err)
	}
	hint := "see docs/design-local-accounts.md, section 4.3 and 4.4"
	switch se.Code {
	case accounts.CodeWrongKey:
		hint = "start with the state key the files were encrypted under (RACKBOOK_STATE_KEY or --state-key-file); an interrupted `rackbook accounts rekey` is finished by running it again"
	case accounts.CodeGap, accounts.CodeAuditTruncated, accounts.CodeMonthPruned:
		hint = "the store and the audit log disagree: stop the server and run `rackbook accounts accept-restore` (see docs/design-local-accounts.md, section 4.4)"
	case accounts.CodeMissing, accounts.CodeCorrupt:
		hint = "restore accounts/accounts.enc from a backup, then `rackbook accounts accept-restore`; `rackbook accounts discard-store` is for a store that no key opens (see docs/design-local-accounts.md, section 4.7)"
	}
	return nil, fmt.Errorf("the account store refused to start (%s): %s\n%s", se.Code, se.Msg, hint)
}

// openSecrets runs the start sequence of secrets.enc (design-local-accounts.md, 4.3: "written the same way"). A refusal stops the
// server, with what the operator can do about it.
func openSecrets(stateDir string, key *statekey.Key, log *audit.Log, pin *accounts.Pin, logger *slog.Logger) (*accounts.Secrets, error) {
	sec, err := accounts.OpenSecrets(accounts.Options{StateDir: stateDir, Key: key, Log: log, Pin: pin, Logger: logger})
	if err == nil {
		return sec, nil
	}
	var se *accounts.StartError
	if !errors.As(err, &se) {
		return nil, fmt.Errorf("secrets.enc did not open: %w", err)
	}
	hint := "see docs/design-local-accounts.md, sections 4.3 and 4.4"
	const lost = "if the key is lost or the file is damaged, restore <state-dir>/secrets.enc from a backup, or run `rackbook accounts discard-store` with the server stopped: it moves aside the files that no key opens, and the CAPTCHA secret is then set again with `rackbook accounts captcha-secret set` (or RACKBOOK_CAPTCHA_SECRET)"
	switch se.Code {
	case accounts.CodeWrongKey:
		hint = "start with the state key secrets.enc was encrypted under (RACKBOOK_STATE_KEY or --state-key-file); " + lost
	case accounts.CodeCorrupt, accounts.CodeMissing:
		hint = "secrets.enc is damaged or gone: " + lost
	case accounts.CodeGap, accounts.CodeAuditTruncated, accounts.CodeMonthPruned:
		hint = "secrets.enc is older than the audit log (restored from a backup, or the log was rolled back): stop the server and run `rackbook accounts accept-restore`, which clears the provider secrets it cannot trust; then set the CAPTCHA secret again with `rackbook accounts captcha-secret set` (docs/design-local-accounts.md, section 4.4)"
	}
	return nil, fmt.Errorf("secrets.enc refused to start (%s): %s\n%s", se.Code, se.Msg, hint)
}

// newLogin builds the built-in login for --auth login. The OIDC client secret comes from RACKBOOK_OIDC_CLIENT_SECRET, which wins
// and then needs the pins RACKBOOK_OIDC_ISSUER and RACKBOOK_OIDC_CLIENT_ID, or from the console (secrets.enc), bound to the issuer and
// client id it was entered for (design-local-accounts.md, 9.3). It is read, with the settings, each time the provider is used, so a
// change in the console takes effect at once. The session key comes from RACKBOOK_SESSION_KEY or --session-key-file.
func newLogin(cfg *config.Config, store *gitstore.Store, prefStore *prefs.Store, baseURL, caFile string, stateKey *statekey.Key, local login.LocalSessions, f *pflag.FlagSet, readOnly bool, auditLog *audit.Log, infra *api.InfraOptions, ssoSecrets login.SSOSecrets, pins login.Pins, logger *slog.Logger) (*login.Service, bool, error) {
	keyFile, _ := f.GetString("session-key-file")
	key, err := login.LoadSessionKey(os.Getenv("RACKBOOK_SESSION_KEY"), keyFile)
	if err != nil {
		return nil, false, err
	}
	// the session key is read here for good: the state key must differ from it (loadStateKey checked it early
	// when the session key was given then; this is the check that cannot be missed)
	if stateKey != nil {
		if err := stateKey.DistinctFrom(key); err != nil {
			return nil, false, err
		}
	}
	os.Unsetenv("RACKBOOK_SESSION_KEY") // read; child processes (git) and /proc/<pid>/environ readers need not see it
	if stateKey == nil && !ssoConfigured(cfg) {
		return nil, false, errors.New("--auth login needs single sign-on (auth.oidc in rackbook.yml) or local accounts (--state-dir with the state key in RACKBOOK_STATE_KEY or --state-key-file): neither is available")
	}
	secret := os.Getenv("RACKBOOK_OIDC_CLIENT_SECRET")
	os.Unsetenv("RACKBOOK_OIDC_CLIENT_SECRET")
	if secret != "" && !pins.Set() {
		// a client secret is a credential for one client at one issuer: the environment secret fixes both, so that rackbook.yml,
		// which other people can edit, cannot send it anywhere else (9.3)
		o := cfg.Auth.Login.OIDC
		return nil, false, fmt.Errorf("RACKBOOK_OIDC_CLIENT_SECRET needs the provider it belongs to pinned: also set RACKBOOK_OIDC_ISSUER=%s and RACKBOOK_OIDC_CLIENT_ID=%s (the values of auth.oidc.issuer and auth.oidc.client_id now in rackbook.yml)", orUnset(o.Issuer), orUnset(o.ClientID))
	}
	if ssoConfigured(cfg) && secret == "" && ssoSecrets == nil {
		return nil, false, errors.New("--auth login needs the client secret in RACKBOOK_OIDC_CLIENT_SECRET when auth.oidc is configured and no state key is given to keep it in (it is never read from rackbook.yml)")
	}
	if ssoConfigured(cfg) && secret == "" {
		if _, ok := ssoSecrets.OIDCClientSecret(cfg.Auth.Login.OIDC.Issuer, cfg.Auth.Login.OIDC.ClientID); !ok {
			logger.Warn("auth.oidc is set but no client secret is available for it (RACKBOOK_OIDC_CLIENT_SECRET, or one entered in the console for this issuer and client id): single sign-on is off until one is set")
		}
	}
	if baseURL == "" {
		return nil, false, errors.New("--auth login needs --base-url (the public https URL of the console; the IdP redirects to <base-url>/auth/oidc/callback)")
	}
	proxies, err := clientip.ParseCIDRs(trustedProxies(f))
	if err != nil {
		return nil, false, fmt.Errorf("--trusted-proxy: %w", err)
	}
	o := login.Options{
		TrustedProxies: proxies, Login: cfg.Auth.Login, Config: store.Config, BaseURL: baseURL, Key: key, ClientSecret: secret, CAFile: caFile,
		ReadOnly: readOnly, Logger: logger, Prefs: prefStore, Audit: auditLog, Local: local, Secrets: ssoSecrets, Pins: pins,
	}
	if infra != nil {
		o.Infra = infra.Access
		if o.Infra == nil {
			o.Infra = &auth.InfraAccess{Admins: infra.Admins, Auditors: infra.Auditors}
		}
	}
	// auth.passkeys is ignored under OIDC (login.New says so), so no credential store is given
	svc, err := login.New(o)
	return svc, secret != "", err
}

func orUnset(v string) string {
	if v == "" {
		return "<the issuer / client id>"
	}
	return v
}

// newInfra sets up the /infra pages from the --infra-* flags: nil when neither
// --infra-repo nor --infra-dir is given (and then none of the others may be).
// withInfraPins adds the --infra-dir pin rules to a config check.
func withInfraPins(base func(*config.Config) error, pins login.Pins) func(*config.Config) error {
	return func(c *config.Config) error {
		if base != nil {
			if err := base(c); err != nil {
				return err
			}
		}
		return requireInfraPins(pins, c.Auth.Login.OIDC, ssoConfigured(c))
	}
}

// requireInfraPins is the start check of /infra in the data repository (--infra-dir) when single sign-on is configured:
// everything that decides who a sign-in is must be fixed by the deployment, because rackbook.yml, which others can edit,
// also says who is root. The issuer, the client id and the identity claim must be pinned (RACKBOOK_OIDC_ISSUER,
// RACKBOOK_OIDC_CLIENT_ID, RACKBOOK_OIDC_IDENTITY_CLAIM), the identity claim must not be one a user can set, and on Microsoft
// Entra, or whenever the file lists tenants, the allowed tenants too (RACKBOOK_OIDC_ALLOWED_TENANTS). Without single sign-on
// (local accounts and passkeys only) nothing needs pinning.
func requireInfraPins(pins login.Pins, o config.OIDC, sso bool) error {
	if !sso {
		return nil
	}
	if !pins.Set() {
		return errors.New("--infra-dir with single sign-on (auth.oidc) needs the provider pinned by the deployment: set RACKBOOK_OIDC_ISSUER, RACKBOOK_OIDC_CLIENT_ID and RACKBOOK_OIDC_IDENTITY_CLAIM (the values of auth.oidc now in rackbook.yml), so that an edit of the ledger cannot change who signs in as whom")
	}
	if pins.IdentityClaim == "" {
		return fmt.Errorf("--infra-dir with single sign-on needs RACKBOOK_OIDC_IDENTITY_CLAIM set (now %q in rackbook.yml; \"sub\" for subject identities): the claim an identity is taken from decides who is root", o.EffectiveIdentityClaim())
	}
	if claim, risky := o.IdentityClaimRisk(); risky {
		return fmt.Errorf("--infra-dir refuses auth.oidc.identity_claim %q: it may be user-controlled, so anyone who can edit it could become another identity, and the admin list names root. %s", claim, o.IdentityClaimWarning())
	}
	if pins.AllowedTenants == nil && (config.IsEntraIssuer(o.Issuer) || len(o.AllowedTenants) > 0) {
		return errors.New("--infra-dir with a Microsoft Entra or multi-tenant sign-in needs RACKBOOK_OIDC_ALLOWED_TENANTS set (comma-separated tenant IDs, the values of auth.oidc.allowed_tenants): otherwise an edit of rackbook.yml could let in another tenant")
	}
	return nil
}

// refuseTwoLists stops a server that has /infra in the data repository (--infra-dir), whose
// administrators and auditors are the admin list and auth.auditors of rackbook.yml, and is also
// given the old lists: two lists of root would be one too many.
func refuseTwoLists(f *pflag.FlagSet) error {
	var given []string
	for _, name := range []string{"infra-admins", "infra-auditors"} {
		if f.Changed(name) {
			given = append(given, "--"+name)
		}
	}
	if len(given) == 0 {
		return nil
	}
	return fmt.Errorf("--infra-dir with %s: that would be two lists of who is root on the hosts. With --infra-dir the infra administrators are the admin list of auth.roles and the infra auditors are auth.auditors in rackbook.yml; remove %s and put the people there (docs/design-infra-roles.md)", strings.Join(given, " and "), strings.Join(given, " and "))
}

// deprecatedInfraFlags says, for each old infra flag in use, what replaces it. The one-list form
// (--infra-dir) takes none of them but --infra-write and its companions, so the same warning
// tells a deployment what to drop.
var deprecatedInfraFlags = []struct{ flag, use string }{
	{"infra-repo", "use --infra-dir, with the infra tree in a directory of the data repository (one clone, one GitHub App installation)"},
	{"infra-branch", "--infra-dir follows the data repository's own branch"},
	{"infra-ssh-key", "--infra-dir uses the data repository's own clone and GitHub App credentials"},
	{"infra-admins", "with --infra-dir the infra administrators are the admin list of auth.roles in rackbook.yml"},
	{"infra-auditors", "with --infra-dir the infra auditors are auth.auditors in rackbook.yml"},
	{"infra-oidc-issuer", "set RACKBOOK_OIDC_ISSUER, which pins the sign-in provider for the whole console"},
	{"infra-oidc-client-id", "set RACKBOOK_OIDC_CLIENT_ID, which pins the sign-in client for the whole console"},
	{"infra-oidc-identity-claim", "the identity claim is pinned for the whole console by the deployment (RACKBOOK_OIDC_IDENTITY_CLAIM)"},
	{"infra-oidc-tenant", "the allowed tenants are pinned for the whole console by the deployment (RACKBOOK_OIDC_ALLOWED_TENANTS)"},
	{"infra-claims-absolute", "a group or app-role entry lapses with the session (auth.session) like every other role"},
}

// warnDeprecatedInfraFlags logs one warning for each old infra flag that is in use. Release N keeps
// them working; a later release stops the server that still has them.
func warnDeprecatedInfraFlags(f *pflag.FlagSet, logger *slog.Logger) {
	for _, d := range deprecatedInfraFlags {
		if f.Changed(d.flag) {
			logger.Warn("--"+d.flag+" is deprecated and will stop the server in a later release: "+d.use, "flag", "--"+d.flag)
		}
	}
}

func newInfra(ctx context.Context, f *pflag.FlagSet, cfg *config.Config, store *gitstore.Store, pins login.Pins, mode string, interval time.Duration, app gitstore.TokenSource, committer gitstore.Identity, readOnly bool, auditLog *audit.Log, logger *slog.Logger) (*api.InfraOptions, error) {
	ledgerDir := cfg.Dir
	dir, _ := f.GetString("infra-repo")
	sharedDir := store.InfraDir() // --infra-dir, cleaned
	if dir != "" && sharedDir != "" {
		return nil, errors.New("--infra-dir and --infra-repo are two places to read infra from: use one")
	}
	flagName := "--infra-repo"
	if sharedDir != "" {
		flagName = "--infra-dir"
		dir = filepath.Join(ledgerDir, filepath.FromSlash(sharedDir))
		for _, name := range []string{"infra-branch", "infra-ssh-key"} {
			if f.Changed(name) {
				return nil, fmt.Errorf("--%s is for --infra-repo: with --infra-dir the data repository's own clone and credentials are used", name)
			}
		}
		if !store.GitEnabled() {
			return nil, errors.New("--infra-dir needs the data repository to be a Git clone (not --no-git): the infra pages read its history")
		}
		if err := refuseTwoLists(f); err != nil {
			return nil, err
		}
	}
	admins, _ := f.GetStringSlice("infra-admins")
	status, _ := f.GetString("hub-status-file")
	key, _ := f.GetString("infra-ssh-key")
	if dir == "" {
		for _, name := range []string{"infra-admins", "infra-auditors", "hub-status-file", "infra-ssh-key", "infra-oidc-issuer", "infra-oidc-client-id", "infra-oidc-identity-claim", "infra-oidc-tenant", "infra-write", "sops-age-key-file", "infra-write-max-age", "infra-claims-absolute", "infra-managed-group", "infra-agent-group", "infra-console", "infra-console-socket", "infra-console-key-file"} {
			if f.Changed(name) {
				return nil, fmt.Errorf("--%s needs --infra-repo (or --infra-dir)", name)
			}
		}
		return nil, nil
	}
	if mode != auth.ModeOIDC {
		return nil, errors.New(flagName + " needs --auth oidc (or its name login): /infra is open only to people who signed in with the console login")
	}
	console, cerr := newInfraConsole(f, auditLog, readOnly, logger)
	if cerr != nil {
		return nil, cerr
	}
	if f.Changed("infra-write-max-age") {
		logger.Warn("--infra-write-max-age is ignored: infra writes need a fresh sign-in, fixed at 12 hours in the code")
	}
	var (
		ia, infraAuditors *auth.InfraAdmins
		access            *auth.InfraAccess
		issuer            string
		maxAge            time.Duration
		err               error
	)
	if sharedDir != "" {
		// The one-list form: the infra administrators are the admin role of auth.roles and the
		// auditors are auth.auditors, read from the live configuration (auth.InfraAccess). The old
		// provider pins have no use here; the deployment pins the provider for the whole console.
		access = &auth.InfraAccess{OneList: true}
		cur := store.Config()
		if err := requireInfraPins(pins, cur.Auth.Login.OIDC, ssoConfigured(cur)); err != nil {
			return nil, err
		}
		// A single sign-on session counts for /infra only under the pins (none pinned: none counts, so a provider
		// that is set up later changes nothing until the deployment pins it).
		access.Pins = &auth.OIDCPins{Issuer: pins.Issuer, ClientID: pins.ClientID, IdentityClaim: pins.IdentityClaim, AllowedTenants: pins.AllowedTenants}
		for _, name := range []string{"infra-oidc-issuer", "infra-oidc-client-id", "infra-oidc-identity-claim", "infra-oidc-tenant", "infra-claims-absolute"} {
			if f.Changed(name) {
				logger.Warn("--"+name+" is ignored with --infra-dir: the sign-in provider is pinned for the whole console by RACKBOOK_OIDC_ISSUER and RACKBOOK_OIDC_CLIENT_ID, and a group or app-role entry lapses with the session", "flag", "--"+name)
			}
		}
		if r := store.Config().Auth.Roles; r == nil || len(r.Admin) == 0 {
			logger.Warn("auth.roles.admin of rackbook.yml is empty: with --infra-dir nobody is an infra administrator, so nobody can write infra, reveal a secret or open the console")
		}
	} else {
		warnDeprecatedInfraFlags(f, logger)
		if ia, err = auth.NewInfraAdmins(admins); err != nil {
			return nil, err
		}
		issuer, _ = f.GetString("infra-oidc-issuer")
		clientID, _ := f.GetString("infra-oidc-client-id")
		maxAge, _ = f.GetDuration("infra-write-max-age")
		claim, _ := f.GetString("infra-oidc-identity-claim")
		tenant, _ := f.GetString("infra-oidc-tenant")
		if err := ia.Pin(issuer, clientID, claim, tenant, maxAge); err != nil {
			return nil, err
		}
		// a claim entry lapses this long after the sign-in: a deployment flag, never rackbook.yml
		claimsAbs, _ := f.GetDuration("infra-claims-absolute")
		if err := ia.SetClaimsAbsolute(claimsAbs); err != nil {
			return nil, err
		}
		if f.Changed("infra-auditors") {
			auditors, _ := f.GetStringSlice("infra-auditors")
			if infraAuditors, err = auth.NewInfraAuditors(auditors); err != nil {
				return nil, err
			}
			// the same pinned provider, client, claim and tenant as the administrators
			if err := infraAuditors.Pin(issuer, clientID, claim, tenant, maxAge); err != nil {
				return nil, err
			}
			if err := infraAuditors.SetClaimsAbsolute(claimsAbs); err != nil {
				return nil, err
			}
		}
		for _, l := range []struct {
			flag string
			list *auth.InfraAdmins
		}{{"--infra-admins", ia}, {"--infra-auditors", infraAuditors}} {
			if l.list.WarnGroupNames() {
				logger.Warn(l.flag+" names a group: this issuer is not recognised as Microsoft Entra, so a group name may not be unique and people may be able to create a group with it; prefer an app-role: entry", "entry", l.list.ClaimEntry())
			}
		}
		li := cfg.Auth.Login.OIDC
		liClaim, _ := li.ClaimsOrDefault()
		if li.BySubject() {
			liClaim = "sub"
		}
		if li.Issuer != issuer || li.ClientID != clientID || liClaim != claim {
			logger.Warn("the console login (auth.oidc in rackbook.yml) is not the identity provider pinned for /infra: nobody can open /infra until they match",
				"login_issuer", li.Issuer, "login_client_id", li.ClientID, "login_identity_claim", liClaim, "pinned_issuer", issuer, "pinned_client_id", clientID, "pinned_identity_claim", claim)
		}
	}
	write, _ := f.GetBool("infra-write")
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", flagName, err)
	}
	if sharedDir == "" && (inside(ledgerDir, absDir) || inside(absDir, ledgerDir)) {
		return nil, fmt.Errorf("--infra-repo %s and the data repository %s must be separate directories", dir, ledgerDir)
	}
	branch, _ := f.GetString("infra-branch")
	if sharedDir != "" {
		branch = store.Branch()
	}
	managed, _ := f.GetString("infra-managed-group")
	agentGroup, _ := f.GetString("infra-agent-group")
	rules := ansiblerepo.DefaultRules()
	rules.ManagedGroup, rules.AgentGroup = managed, agentGroup
	// The entries stay in the server log (AuditLog); with --state-dir they also go to the audit log.
	var infraAudit ansiblerepo.Auditor = &ansiblerepo.AuditLog{Log: logger}
	if auditLog != nil {
		infraAudit = &audit.InfraAuditor{Log: auditLog, Next: infraAudit}
	}
	opts := ansiblerepo.Options{Dir: absDir, Branch: branch, Interval: interval, Logger: logger, Committer: committer, Rules: rules, Audit: infraAudit,
		OnCommit: func(hash string, who *auth.Identity, scope string) {
			infraCommitHook(auditLog, filepath.Base(absDir), hash, who, scope)
		}}
	if write && app == nil {
		return nil, errors.New("--infra-write needs --github-app-id: the editors push with an installation token that has Contents: write")
	}
	if sharedDir != "" {
		// the data repository's own clone and credentials do the fetching and the pushing
		opts.Shared, opts.SharedWrite = store, write
	} else if app != nil {
		if key != "" {
			return nil, errors.New("--infra-ssh-key and --github-app-id are two ways to fetch --infra-repo: use one")
		}
		// Reading uses a token with contents: read. Only the editors (--infra-write) ever ask for contents: write.
		opts.Auth = &gitstore.GitAuth{Source: app, Perms: githubapp.Permissions{Contents: "read"}}
		if write {
			opts.WriteAuth = &gitstore.GitAuth{Source: app, Perms: githubapp.Permissions{Contents: "write"}}
		}
	}
	if key != "" && sharedDir == "" {
		opts.SSHKey = key
		if kh := filepath.Join(filepath.Dir(key), "known_hosts"); fileExists(kh) {
			opts.KnownHosts = kh
		}
	}
	if keyFile, _ := f.GetString("sops-age-key-file"); keyFile != "" {
		if !write {
			return nil, errors.New("--sops-age-key-file needs --infra-write: a secret is edited by a commit")
		}
		if sd, _ := f.GetString("state-dir"); sd == "" {
			return nil, errors.New("--sops-age-key-file needs --state-dir: the limits on revealing secrets are kept there across restarts")
		}
		runner, err := sops.New(ctx, sops.Options{KeyFile: keyFile})
		if err != nil {
			return nil, fmt.Errorf("--sops-age-key-file: %w", err)
		}
		opts.Sops = runner
		logger.Info("secrets editor on", "recipient", runner.PublicKey())
	}
	repo, err := ansiblerepo.New(opts)
	if err != nil {
		return nil, err
	}
	go func() {
		if sharedDir != "" { // the data repository's store keeps the clone fresh
			return
		}
		if interval <= 0 { // --pull-interval 0: refreshed once, at start
			if err := repo.Refresh(ctx); err != nil {
				logger.Warn("infra repository refresh failed", "err", err)
			}
			return
		}
		repo.Run(ctx)
	}()
	if access != nil {
		logger.Info("infra pages on", "repo", absDir, "branch", branch, "who", "auth.roles admin and auth.auditors of rackbook.yml", "hubStatus", status != "", "editors", write && !readOnly)
	} else {
		logger.Info("infra pages on", "repo", absDir, "branch", branch, "admins", ia.Len(), "adminClaim", ia.ClaimEntry(), "auditors", infraAuditors.Len(), "auditorClaim", infraAuditors.ClaimEntry(), "hubStatus", status != "", "editors", write && !readOnly, "issuer", issuer, "writeMaxAge", ia.WriteAge().String())
	}
	return &api.InfraOptions{Repo: repo, Access: access, Admins: ia, Auditors: infraAuditors, StatusFile: status, Write: write, Audit: infraAudit, Console: console}, nil
}

// inside reports whether path is dir or below it.
func inside(dir, path string) bool {
	dir, _ = filepath.Abs(dir)
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

func readOnlyFlag(f *pflag.FlagSet) bool {
	v, _ := f.GetBool("read-only")
	return v
}

// rosterOf adapts the account store to what the API's role editor asks of it.
type rosterOf struct{ s *accounts.Store }

func (r rosterOf) Roster() []api.LocalAccount {
	es := r.s.Roster()
	out := make([]api.LocalAccount, len(es))
	for i, e := range es {
		out[i] = api.LocalAccount{Username: e.Username, Name: e.Name, State: e.State}
	}
	return out
}

// runSignInWatch records, every few seconds, the settings that changed without the console (a pull), and what stopped single
// sign-on from being usable (design-local-accounts.md, 2.1 and 10).
func runSignInWatch(ctx context.Context, w *signinedit.Watcher, lg *login.Service) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if lg != nil {
				w.Poll(lg.PollSSO) // under the watcher's lock: never between a commit of the console and its secret
			} else {
				w.Poll()
			}
		}
	}
}
