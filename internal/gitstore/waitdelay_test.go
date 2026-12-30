//go:build !windows

package gitstore

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

// A git that is stopped at its deadline returns although a child of it still holds the output pipes, as a hung ssh does.
func TestCancelledGitDoesNotWaitForItsChildren(t *testing.T) {
	dir := t.TempDir()
	for _, a := range [][]string{{"init", "-q"}, {"config", "core.sshCommand", "sleep 20;:"}, {"config", "ssh.variant", "ssh"}, {"remote", "add", "origin", "ssh://host.invalid/x"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, a...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", a, err, out)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, err := RealRunner().Run(ctx, Cmd{Dir: dir, Args: []string{"fetch", "--quiet", "origin"}})
	if err == nil || ctx.Err() == nil {
		t.Fatalf("want git stopped at the deadline, got: %v", err)
	}
	if d := time.Since(start); d > 12*time.Second {
		t.Fatalf("returned after %v", d)
	}
}

// A git that succeeded stays a success when a child it left behind still holds the output, as a shared ssh connection does.
func TestGitThatLeavesAChildBehindSucceeds(t *testing.T) {
	src, dir := t.TempDir(), t.TempDir()
	for _, a := range [][]string{
		{"-C", src, "init", "-q"}, {"-C", src, "-c", "user.name=a", "-c", "user.email=a@example.com", "commit", "-q", "--allow-empty", "-m", "x"},
		{"-C", dir, "init", "-q"}, {"-C", dir, "remote", "add", "origin", src},
		{"-C", dir, "config", "remote.origin.uploadpack", "sleep 15 >/dev/null & git-upload-pack"},
	} {
		if out, err := exec.Command("git", a...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", a, err, out)
		}
	}
	start := time.Now()
	if _, stderr, err := RealRunner().Run(context.Background(), Cmd{Dir: dir, Args: []string{"fetch", "--quiet", "origin"}}); err != nil {
		t.Fatalf("fetch: %v %s", err, stderr)
	}
	if d := time.Since(start); d < 4*time.Second || d > 12*time.Second {
		t.Fatalf("returned after %v: the child did not hold the output, or was waited for", d)
	}
}
