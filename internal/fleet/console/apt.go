//go:build linux

package console

import (
	"bufio"
	"bytes"
	"regexp"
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
