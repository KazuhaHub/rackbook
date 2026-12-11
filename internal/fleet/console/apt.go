//go:build linux

package console

import (
	"bufio"
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"unicode/utf8"
)

// What apt.upgradable puts in one answer. The whole done line must fit MaxLine, so the list is cut: at most
// maxUpgradable packages, and at most upgradableBudget bytes of their JSON; each text is cut at upgradableField bytes.
const (
	maxUpgradable    = 300
	upgradableBudget = 40 << 10
	upgradableField  = 200
)

// upgradableRe matches a line of `apt-get --simulate upgrade`, such as
//
//	Inst base-files [12.4+deb12u5] (12.4+deb12u6 Debian:12.6/stable [amd64])
//	Inst libnew (2.0 Debian:12/stable [amd64])
//
// The current version is in the first brackets (missing for a new package); the origin follows the candidate version,
// before the architecture in brackets.
var upgradableRe = regexp.MustCompile(`^Inst (\S+) (?:\[([^\]]+)\] )?\((\S+) (.+?)(?: \[[^\]]+\])?\)`)

// upgradable is one package that apt would install.
type upgradable struct {
	Name      string `json:"name"`
	Current   string `json:"current"`
	Candidate string `json:"candidate"`
	Origin    string `json:"origin"`
}

// parseUpgradable lists the packages of a simulated upgrade, in the order apt printed them. The list is never nil.
func parseUpgradable(out []byte) []upgradable {
	list := []upgradable{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		m := upgradableRe.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		list = append(list, upgradable{Name: m[1], Current: m[2], Candidate: m[3], Origin: m[4]})
	}
	return list
}

// clipField shortens s to at most upgradableField bytes, at a character boundary, and makes it valid UTF-8.
func clipField(s string) string {
	s = strings.ToValidUTF8(s, "\ufffd")
	if len(s) <= upgradableField {
		return s
	}
	n := upgradableField
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// upgradableResult is the result of apt.upgradable: the packages that fit, the number there are, and whether the list
// is cut. The size of the JSON of the shown packages never exceeds upgradableBudget.
func upgradableResult(all []upgradable) map[string]any {
	shown := make([]upgradable, 0, min(len(all), maxUpgradable))
	size := 0
	for _, u := range all {
		if len(shown) >= maxUpgradable {
			break
		}
		u = upgradable{Name: clipField(u.Name), Current: clipField(u.Current), Candidate: clipField(u.Candidate), Origin: clipField(u.Origin)}
		b, err := json.Marshal(u)
		if err != nil || size+len(b)+1 > upgradableBudget {
			break
		}
		size += len(b) + 1
		shown = append(shown, u)
	}
	return map[string]any{"packages": shown, "total": len(all), "more": len(shown) < len(all)}
}
