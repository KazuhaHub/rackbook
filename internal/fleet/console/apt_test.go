//go:build linux

package console

import (
	"reflect"
	"testing"
)

const ubuntuSimulation = `NOTE: This is only a simulation!
      apt-get needs root privileges for real execution.
      Keep also in mind that locking is deactivated,
      so don't depend on the relevance to the real current situation!
Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
The following NEW packages will be installed:
  linux-image-5.15.0-130-generic
The following packages will be upgraded:
  libc6 openssl
2 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.
Inst libc6 [2.35-0ubuntu3.7] (2.35-0ubuntu3.8 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])
Inst openssl [3.0.2-0ubuntu1.15] (3.0.2-0ubuntu1.16 Ubuntu:22.04/jammy-updates [amd64])
Inst linux-image-5.15.0-130-generic (5.15.0-130.140 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])
Conf libc6 (2.35-0ubuntu3.8 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])
Conf openssl (3.0.2-0ubuntu1.16 Ubuntu:22.04/jammy-updates [amd64])
`

const debianSimulation = `NOTE: This is only a simulation!
Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
The following packages will be upgraded:
  base-files libssl3 tzdata
3 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.
Inst base-files [12.4+deb12u5] (12.4+deb12u6 Debian:12.6/stable [amd64])
Inst libssl3 [3.0.11-1~deb12u2] (3.0.13-1~deb12u1 Debian-Security:12/stable-security [amd64]) []
Inst tzdata [2024a-0+deb12u1] (2024b-0+deb12u1 Debian:12.7/stable [all])
Remv oldthing [1.0]
Conf base-files (12.4+deb12u6 Debian:12.6/stable [amd64])
`

func TestParseUpgradableUbuntu(t *testing.T) {
	want := []upgradable{
		{"libc6", "2.35-0ubuntu3.7", "2.35-0ubuntu3.8", "Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security"},
		{"openssl", "3.0.2-0ubuntu1.15", "3.0.2-0ubuntu1.16", "Ubuntu:22.04/jammy-updates"},
		// A package that is new has no current version.
		{"linux-image-5.15.0-130-generic", "", "5.15.0-130.140", "Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security"},
	}
	if got := parseUpgradable([]byte(ubuntuSimulation)); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
}

func TestParseUpgradableDebian(t *testing.T) {
	want := []upgradable{
		{"base-files", "12.4+deb12u5", "12.4+deb12u6", "Debian:12.6/stable"},
		{"libssl3", "3.0.11-1~deb12u2", "3.0.13-1~deb12u1", "Debian-Security:12/stable-security"},
		{"tzdata", "2024a-0+deb12u1", "2024b-0+deb12u1", "Debian:12.7/stable"},
	}
	if got := parseUpgradable([]byte(debianSimulation)); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
}

func TestParseUpgradableEmpty(t *testing.T) {
	got := parseUpgradable([]byte("Reading package lists...\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"))
	if got == nil || len(got) != 0 {
		t.Errorf("got %#v, want an empty list that is not nil", got)
	}
}
