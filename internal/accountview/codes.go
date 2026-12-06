package accountview

// The codes the account endpoints answer with (docs/api.md). The console words every one of them in the three languages
// (web/src/i18n/accounts/*.ts, "errors"), and never shows the sentence the server sends with it: scripts/check-i18n.mts reads this file
// and fails when a code has no words, and codes_test.go fails when the sources use a code that is not listed here.
const (
	CodeAuditUnavailable = "audit_unavailable"
	CodeLastFactor       = "last_factor"
	CodeNoSuchFactor     = "no_such_factor"
	CodeTooManyPasskeys  = "too_many_passkeys"
	CodePasskeyUsed      = "passkey_used"
	// CodeChangedSignedOut is answered with status 200 as {ok: true, signed_out: true}: the change was made, the browser is signed out.
	CodeChangedSignedOut   = "changed_signed_out"
	CodeUnknownNetwork     = "unknown_network_locks_out"
	CodeLoginRequired      = "login_required"
	CodeNotLive            = "not_live"
	CodeNoSuchAccount      = "no_such_account"
	CodeBadCode            = "bad_code"
	CodeBusy               = "busy"
	CodePasskeyFailed      = "passkey_failed"
	CodeBadName            = "bad_name"
	CodeInternal           = "internal"
	CodeLocalOnly          = "local_only"
	CodeLocalUnavailable   = "local_unavailable"
	CodeForbidden          = "forbidden"
	CodeBadRequest         = "bad_request"
	CodeConflict           = "conflict"
	CodeCrossSite          = "cross_site"
	CodeUsernameUsed       = "username_used"
	CodeLastLocalAdmin     = "last_local_admin"
	CodeBadState           = "bad_state"
	CodeNotYourself        = "not_yourself"
	CodeRevocationsPending = "revocations_pending"
	CodeNoRevoker          = "no_revoker"
	CodeRevocationsFailed  = "revocations_failed"
	CodeBadScope           = "bad_scope"
	CodeBadUsername        = "bad_username"
	CodeBadRole            = "bad_role"
	CodeHasRole            = "has_role"
	CodeReadOnly           = "read_only"
	CodeNoRolesBlock       = "no_roles_block"
	CodeWriteFailed        = "write_failed"
	CodeCLIOnly            = "cli_only"
	CodeLastAdmin          = "last_admin"
	CodeSelfLockout        = "self_lockout"
	CodeConfigDegraded     = "config_degraded"
	// CodePasswordRules is answered with the rule that was broken (too_short, too_long, common, weak, contains_username, contains_host)
	// and the minimum length; the console words the rule.
	CodePasswordRules = "password_rules"
	// CodeReauthRequired sends the console to re-authenticate (a page, not a message).
	CodeReauthRequired = "reauth_required"
)
