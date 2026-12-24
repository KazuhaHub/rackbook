package gitstore

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/kazuhahub/rackbook/internal/githubapp"
)

var scpLike = regexp.MustCompile(`^(?:[^@/]+@)?([^:/]+):(.+)$`)

// ParseRemote extracts host, owner and repository from a Git remote URL
// (https, ssh:// or scp-like syntax).
func ParseRemote(raw string) (host, owner, repo string, err error) {
	var path string
	switch {
	case strings.Contains(raw, "://"):
		u, perr := url.Parse(raw)
		if perr != nil || u.Host == "" {
			return "", "", "", fmt.Errorf("cannot parse remote %q", raw)
		}
		host, path = u.Hostname(), strings.TrimPrefix(u.Path, "/")
	case scpLike.MatchString(raw) && !strings.HasPrefix(raw, "/"):
		m := scpLike.FindStringSubmatch(raw)
		host, path = m[1], m[2]
	default:
		return "", "", "", fmt.Errorf("remote %q is not a GitHub URL", raw)
	}
	path = strings.TrimSuffix(strings.TrimSuffix(path, "/"), ".git")
	parts := strings.Split(path, "/")
	if len(parts) < 2 {
		return "", "", "", fmt.Errorf("cannot find owner/repo in remote %q", raw)
	}
	return host, parts[len(parts)-2], parts[len(parts)-1], nil
}

// createPR opens a pull request and returns its URL.
func (s *Store) createPR(ctx context.Context, head, base, title, body string) (string, error) {
	owner, repo, api := s.ghOwner, s.ghRepo, s.ghAPI
	if api == "" && s.app != nil {
		api = s.app.API() // the App's own API endpoint (github.com unless --github-api)
	}
	if owner == "" || api == "" {
		host, o, r, err := ParseRemote(s.remote)
		if err != nil {
			if owner == "" {
				return "", err
			}
			return "", fmt.Errorf("cannot tell which GitHub host to send the token to (%v): set --github-api", err)
		}
		if owner == "" {
			owner, repo = o, r
		}
		if api == "" {
			if host != "github.com" && host != "www.github.com" {
				return "", fmt.Errorf("refusing to send RACKBOOK_GITHUB_TOKEN to %s: set --github-api to its REST API URL to allow it", host)
			}
			api = githubapp.DefaultAPI
		}
	}
	token := s.token
	if s.app != nil {
		// Contents: read as well: GitHub resolves head and base with this token, and
		// in a private repository answers 422 when it cannot read them.
		t, err := s.app.Token(ctx, owner, repo, githubapp.Permissions{Contents: "read", PullRequests: "write"})
		if err != nil {
			return "", err
		}
		token = t
	}
	payload, _ := json.Marshal(map[string]string{"title": title, "head": head, "base": base, "body": body})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/repos/%s/%s/pulls", strings.TrimRight(api, "/"), owner, repo), bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "rackbook")
	resp, err := s.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusCreated {
		var e struct {
			Message string `json:"message"`
			Errors  []struct {
				Message string `json:"message"`
				Field   string `json:"field"`
				Code    string `json:"code"`
			} `json:"errors"`
		}
		_ = json.Unmarshal(data, &e)
		if e.Message == "" {
			e.Message = strings.TrimSpace(string(data))
		}
		// "Validation Failed" alone says nothing: the reason is in errors.
		for _, d := range e.Errors {
			if d.Message == "" {
				d.Message = strings.TrimSpace(d.Field + " " + d.Code)
			}
			if d.Message != "" {
				e.Message += ": " + d.Message
			}
		}
		return "", fmt.Errorf("github: create pull request: %s: %s", resp.Status, e.Message)
	}
	var out struct {
		HTMLURL string `json:"html_url"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.HTMLURL == "" {
		return "", fmt.Errorf("github: unexpected response: %s", strings.TrimSpace(string(data)))
	}
	return out.HTMLURL, nil
}
