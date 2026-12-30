package gitstore

import (
	"fmt"
	"strings"

	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/internal/edit"
	"github.com/kazuhahub/rackbook/internal/roles"
)

// WriteOptionsFor decides how a write by who reaches the repository.
//
// Console users (any method but MCPHub and tokens) follow write.mode. A write
// made with an MCPHub access token or a Rackbook API token is contributor
// level: it opens a pull request (branch rackbook/mcp/<user>/<time> or
// rackbook/token/<name>/<time>), unless the credential may push directly and
// the change is a create or an update. Deletes are always a pull request.
//
// Direct push is granted to an MCPHub user by auth.mcp.direct_push (users or
// roles, plus the collection), and to a token by write_mode push, which only
// counts while its creator is still an admin (Identity.DirectPush).
func WriteOptionsFor(who *auth.Identity, cfg *config.Config, kind edit.Kind, collection string) WriteOptions {
	if who == nil {
		return WriteOptions{}
	}
	var opts WriteOptions
	switch who.Method {
	case auth.MethodMCPHub, auth.MethodOAuth:
		opts = WriteOptions{ForcePR: true, BranchPrefix: "rackbook/mcp/" + Slug(who.ID)}
	case auth.MethodToken:
		opts = WriteOptions{ForcePR: true, BranchPrefix: "rackbook/token/" + Slug(who.Token)}
	default:
		return WriteOptions{}
	}
	if kind == edit.Delete {
		return opts
	}
	direct := who.Method == auth.MethodToken && who.DirectPush
	if _, m := ModuleFor(who, cfg); m != nil && m.DirectPush && m.Collection == collection && who.Role == roles.Admin {
		direct = true // a module's creates and updates, while its token's creator is an admin
	}
	if (who.Method == auth.MethodMCPHub || who.Method == auth.MethodOAuth) && cfg != nil {
		direct = directPushListed(who, cfg.Auth.MCP, collection)
	}
	if direct {
		opts.ForcePR = false
	}
	return opts
}

// WriteOptionsForAll decides for a batch: it goes straight to the branch only
// when every one of its changes may; otherwise the whole batch is one pull
// request.
func WriteOptionsForAll(who *auth.Identity, cfg *config.Config, ops []edit.Op) WriteOptions {
	var opts WriteOptions
	for _, op := range ops {
		if o := WriteOptionsFor(who, cfg, op.Kind, op.Collection); o.ForcePR || opts == (WriteOptions{}) {
			opts = o
		}
	}
	return opts
}

// ModuleFor returns the module whose token or host credential the request used,
// or nil. A host credential names its module, so a changed token name in
// rackbook.yml does not move it to another one.
func ModuleFor(who *auth.Identity, cfg *config.Config) (string, *config.Module) {
	if who == nil || who.Method != auth.MethodToken {
		return "", nil
	}
	if who.Module != "" {
		if cfg == nil || cfg.Modules[who.Module] == nil {
			return "", nil
		}
		return who.Module, cfg.Modules[who.Module]
	}
	return cfg.ModuleForToken(who.Token)
}

// ModuleGuard applies the module allow list to a write: for a module token it
// refuses deletes and writes to other collections (as *edit.ModuleError, a 403)
// and sets the rule that edit.Apply enforces on the record itself. Other
// identities pass unchanged.
func ModuleGuard(who *auth.Identity, cfg *config.Config, op edit.Op) (edit.Op, error) {
	name, m := ModuleFor(who, cfg)
	if m == nil {
		// a host credential is nothing without its module: the config may have changed since the request was authenticated
		if who != nil && who.Module != "" {
			return op, &edit.ModuleError{Message: fmt.Sprintf("module %q is no longer in rackbook.yml", who.Module)}
		}
		return op, nil
	}
	switch {
	case op.Collection != m.Collection:
		return op, &edit.ModuleError{Message: fmt.Sprintf("module %q may only write to %s", name, m.Collection)}
	case op.Kind == edit.Delete:
		return op, &edit.ModuleError{Message: fmt.Sprintf("module %q may not delete records; mark the record revoked instead", name)}
	}
	op.Module = &edit.ModuleRule{Name: name, Fields: m.Fields}
	return op, nil
}

// MayConfirm says whether who may confirm "this is not a secret" on a write.
// Editors and OAuth/MCP identities with write rights may; an API token never
// may when its write becomes a pull request (a token is contributor level: no
// one reviews a confirmation made by a script). The role check has already
// happened.
func MayConfirm(who *auth.Identity, cfg *config.Config, kind edit.Kind, collection string) bool {
	return MayConfirmWith(who, cfg, WriteOptionsFor(who, cfg, kind, collection))
}

// MayConfirmWith is MayConfirm for a write already decided by opts, such as a
// batch: a token may not confirm when the batch becomes a pull request.
func MayConfirmWith(who *auth.Identity, cfg *config.Config, opts WriteOptions) bool {
	if who == nil || who.Method != auth.MethodToken {
		return true
	}
	pr := opts.ForcePR || (!opts.Direct && cfg != nil && cfg.Write.Mode == "pr")
	return !pr
}

// directPushListed matches by method: mcphub:<user> only an MCPHub identity,
// oauth:<alias>:<user> only that issuer's, an e-mail address only with
// match_email and a verified e-mail on the identity. Role names work for both.
func directPushListed(who *auth.Identity, m config.AuthMCP, collection string) bool {
	id := roles.FoldASCII(who.ID)
	role := who.EffectiveRole().String()
	for _, r := range m.DirectPush {
		onCollection := false
		for _, c := range r.Collections {
			onCollection = onCollection || c == "*" || c == collection
		}
		if !onCollection {
			continue
		}
		for _, u := range r.Users {
			u = roles.FoldASCII(strings.TrimSpace(u))
			switch {
			case strings.HasPrefix(u, "mcphub:"):
				if who.Method == auth.MethodMCPHub && u == "mcphub:"+id {
					return true
				}
			case strings.HasPrefix(u, "oauth:"):
				if who.Method == auth.MethodOAuth && u == "oauth:"+roles.FoldASCII(who.Issuer)+":"+id {
					return true
				}
			case m.MatchEmail && who.Email != "" && u == roles.FoldASCII(who.Email):
				return true
			}
		}
		for _, rr := range r.Roles {
			if rr == role {
				return true
			}
		}
	}
	return false
}
