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
