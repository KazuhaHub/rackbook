package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Config is the content of certs.yml. It holds no secret. The root step
// (collect) obeys it, so it must be writable by root only.
type Config struct {
	Rackbook RackbookConfig `yaml:"rackbook"`
	Files    FilesConfig    `yaml:"files"`
	Online   OnlineConfig   `yaml:"online"`

	private []netip.Prefix // Online.Private, parsed
}

// RackbookConfig says which server to use and who the module is.
type RackbookConfig struct {
	URL        string `yaml:"url"`
	TokenFile  string `yaml:"token_file"`
	Collection string `yaml:"collection"`
	Source     string `yaml:"source"`
}

// FilesConfig is the allow list of certificate files.
type FilesConfig struct {
	Allow []string `yaml:"allow"`
}

// OnlineConfig limits the addresses that may be checked.
type OnlineConfig struct {
	// Private lists the loopback and private ranges that may be checked.
	// Absent means loopback only; an empty list means none.
	Private *[]string `yaml:"private"`
}

var defaultPrivate = []string{"127.0.0.0/8", "::1/128"}

var sourceRe = regexp.MustCompile(`^[a-z0-9._-]{1,32}$`)

func loadConfig(file string) (*Config, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return parseConfig(b)
}

func parseConfig(b []byte) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("config is empty")
		}
		return nil, fmt.Errorf("config: %w", err)
	}
	r := &c.Rackbook
	if r.Collection == "" {
		r.Collection = "credentials"
	}
	if r.Source == "" {
		r.Source = "certs"
	}
	if r.URL == "" {
		return nil, errors.New("config: rackbook.url is required")
	}
	if r.TokenFile == "" {
		return nil, errors.New("config: rackbook.token_file is required")
	}
	if !sourceRe.MatchString(r.Source) || r.Source == "manual" {
		return nil, fmt.Errorf("config: rackbook.source %q must be 1-32 characters of a-z 0-9 . _ - and not \"manual\"", r.Source)
	}
	for _, p := range c.Files.Allow {
		if err := checkPattern(p); err != nil {
			return nil, fmt.Errorf("config: files.allow: %w", err)
		}
	}
	private := defaultPrivate
	if c.Online.Private != nil {
		private = *c.Online.Private
	}
	for _, s := range private {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("config: online.private: %q is not a range such as 10.0.0.0/8", s)
		}
		c.private = append(c.private, p.Masked())
	}
	return &c, nil
}

var certExts = []string{".pem", ".crt", ".cer", ".cert"}

// checkPattern checks one entry of files.allow: an absolute path, possibly with
// * ? [ ] wildcards (none of which crosses a /), of certificate files.
func checkPattern(p string) error {
	if !path.IsAbs(p) || path.Clean(p) != p {
		return fmt.Errorf("%q is not an absolute, clean path", p)
	}
	if _, err := path.Match(p, p); err != nil {
		return fmt.Errorf("%q is not a valid pattern", p)
	}
	if !slices.Contains(certExts, path.Ext(p)) {
		return fmt.Errorf("%q must end in %s", p, strings.Join(certExts, ", "))
	}
	if strings.Contains(strings.ToLower(path.Base(p)), "key") {
		return fmt.Errorf("%q: the file name pattern must not contain \"key\"", p)
	}
	return nil
}

// allowed says whether a file is on the allow list.
func (c *Config) allowed(file string) bool {
	return slices.ContainsFunc(c.Files.Allow, func(p string) bool {
		ok, _ := path.Match(p, file)
		return ok
	})
}
