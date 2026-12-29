package main

import (
	"strings"
	"testing"
)

const minimalConfig = "rackbook: {url: https://rackbook.example.org, token_file: rackbook-token}\n"

func TestConfig(t *testing.T) {
	c, err := parseConfig([]byte(minimalConfig))
	if err != nil {
		t.Fatal(err)
	}
	if c.Rackbook.Source != "certs" || c.Rackbook.Collection != "credentials" || len(c.private) != 2 {
		t.Fatalf("%+v", c)
	}
	if c, err = parseConfig([]byte(minimalConfig + "online: {private: []}\n")); err != nil || len(c.private) != 0 {
		t.Fatalf("an empty list means none: %v %v", c, err)
	}
	c, err = parseConfig([]byte(minimalConfig + `files: {allow: ["/srv/certs/*/fullchain.pem"]}`))
	if err != nil {
		t.Fatal(err)
	}
	for file, ok := range map[string]bool{"/srv/certs/www/fullchain.pem": true, "/srv/certs/a/b/fullchain.pem": false,
		"/srv/certs/www/privkey.pem": false, "/srv/certs/www/../x/fullchain.pem": false} {
		if c.allowed(file) != ok {
			t.Errorf("allowed(%q) = %v", file, !ok)
		}
	}
	for name, extra := range map[string]string{
		"relative":     `files: {allow: ["certs/*.pem"]}`,
		"not clean":    `files: {allow: ["/srv/../etc/*.pem"]}`,
		"extension":    `files: {allow: ["/srv/certs/*"]}`,
		"key":          `files: {allow: ["/srv/certs/privKEY*.pem"]}`,
		"bad pattern":  `files: {allow: ["/srv/certs/[.pem"]}`,
		"bad range":    `online: {private: ["10.0.0.0"]}`,
		"unknown key":  `secret: x`,
		"manual":       "",
		"empty config": "",
	} {
		text := minimalConfig + extra
		switch name {
		case "manual":
			text = strings.Replace(minimalConfig, "}", ", source: manual}", 1)
		case "empty config":
			text = ""
		}
		if _, err := parseConfig([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
