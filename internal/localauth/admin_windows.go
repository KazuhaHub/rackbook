//go:build windows

package localauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The admin channel on Windows: a named pipe \\.\pipe\rackbook-<first 16 hex of SHA-256 of the state directory's
// absolute path>, created with FILE_FLAG_FIRST_PIPE_INSTANCE and a security descriptor that grants access only to the
// server's account and Administrators. If a pipe of that name already exists the server refuses to start, so nothing
// else can stand in for the server's end. The protocol above it is the one of the other systems.

func pipeName(stateDir string) (string, error) {
	abs, err := filepath.Abs(stateDir)
	if err != nil {
		return "", err
	}
	if r, err := filepath.EvalSymlinks(abs); err == nil {
		abs = r
	}
	sum := sha256.Sum256([]byte(abs))
	return `\\.\pipe\rackbook-` + hex.EncodeToString(sum[:8]), nil
}

// securityDescriptor allows GENERIC_ALL to the account of this process and to Administrators, and nothing to anyone else.
func securityDescriptor() (*windows.SECURITY_DESCRIPTOR, error) {
	tok := windows.GetCurrentProcessToken()
	user, err := tok.GetTokenUser()
	if err != nil {
		return nil, err
	}
	sddl := fmt.Sprintf("D:P(A;;GA;;;%s)(A;;GA;;;BA)", user.User.Sid.String())
	return windows.SecurityDescriptorFromString(sddl)
}

type pipeListener struct {
	name  string
	sd    *windows.SECURITY_DESCRIPTOR
	mu    sync.Mutex
	next  windows.Handle // the instance waiting for a client
	done  chan struct{}
	once  sync.Once
	first bool

	// The instance an Accept is waiting on, if any. Accept takes it out of next and owns it; Close cancels the wait while
	// pending is still it, and Accept clears pending, under mu, before it closes or uses the handle, so a cancel is never
	// made on a handle that has been closed (and whose value may be reused).
	pending windows.Handle
}

func (l *pipeListener) create(first bool) (windows.Handle, error) {
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: l.sd}
	// FILE_FLAG_OVERLAPPED: the instance is non-blocking. With a synchronous handle a pending ConnectNamedPipe or ReadFile
	// blocks CloseHandle from another thread (the server then never shuts down) and the deadlines of the connection do
	// nothing. os.NewFile sees that the handle is overlapped and puts it on the runtime poller, which has both.
	mode := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
	if first {
		mode |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	name, err := windows.UTF16PtrFromString(l.name)
	if err != nil {
		return 0, err
	}
	return windows.CreateNamedPipe(name, mode, windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		windows.PIPE_UNLIMITED_INSTANCES, 64<<10, 64<<10, 0, sa)
}

func listenAdmin(stateDir string) (net.Listener, func(), error) {
	name, err := pipeName(stateDir)
	if err != nil {
		return nil, nil, err
	}
	sd, err := securityDescriptor()
	if err != nil {
		return nil, nil, err
	}
	l := &pipeListener{name: name, sd: sd, done: make(chan struct{})}
	h, err := l.create(true)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return nil, nil, fmt.Errorf("another process holds the admin pipe %s", name)
		}
		return nil, nil, err
	}
	l.next = h
	return l, nil, nil
}

type pipeConn struct {
	f *os.File
}

func (c *pipeConn) Read(b []byte) (int, error)         { return c.f.Read(b) }
func (c *pipeConn) Write(b []byte) (int, error)        { return c.f.Write(b) }
func (c *pipeConn) Close() error                       { return c.f.Close() }
func (c *pipeConn) LocalAddr() net.Addr                { return pipeAddr("pipe") }
func (c *pipeConn) RemoteAddr() net.Addr               { return pipeAddr("pipe") }
func (c *pipeConn) SetDeadline(t time.Time) error      { return c.f.SetDeadline(t) }
func (c *pipeConn) SetReadDeadline(t time.Time) error  { return c.f.SetReadDeadline(t) }
func (c *pipeConn) SetWriteDeadline(t time.Time) error { return c.f.SetWriteDeadline(t) }

type pipeAddr string

func (pipeAddr) Network() string  { return "pipe" }
func (a pipeAddr) String() string { return string(a) }

// connect waits for a client on the instance h. The wait ends when a client comes or when Close cancels it.
func connect(h windows.Handle) error {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(ev)
	ov := &windows.Overlapped{HEvent: ev}
	err = windows.ConnectNamedPipe(h, ov)
	switch {
	case err == nil, errors.Is(err, windows.ERROR_PIPE_CONNECTED):
		return nil
	case errors.Is(err, windows.ERROR_IO_PENDING):
		var n uint32
		return windows.GetOverlappedResult(h, ov, &n, true) // returns when a client comes or the wait is cancelled
	}
	return err
}

// Accept is called by one goroutine at a time.
func (l *pipeListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	h := l.next
	l.next = 0
	l.mu.Unlock()
	if h == 0 {
		// After a failed Accept there is no waiting instance; make one, unless the listener is closed. A Close that comes
		// after this check is seen by the check under mu below, which then closes h.
		select {
		case <-l.done:
			return nil, net.ErrClosed
		default:
		}
		var err error
		if h, err = l.create(false); err != nil {
			return nil, err
		}
	}
	for {
		// Closed is checked and pending is set in one step under mu: a Close that has closed done and then looks at pending
		// either finds this wait or is seen here, and never leaves a wait that nothing cancels.
		l.mu.Lock()
		select {
		case <-l.done:
			l.mu.Unlock()
			windows.CloseHandle(h)
			return nil, net.ErrClosed
		default:
		}
		l.pending = h
		l.mu.Unlock()
		err := connect(h)
		l.mu.Lock()
		l.pending = 0
		l.mu.Unlock()
		if err == nil {
			break
		}
		select {
		case <-l.done:
			windows.CloseHandle(h)
			return nil, net.ErrClosed
		default:
		}
		if errors.Is(err, windows.ERROR_NO_DATA) {
			// a client connected and went away before it was accepted: free the instance and wait again
			if derr := windows.DisconnectNamedPipe(h); derr != nil {
				// the instance cannot be reused, and waiting on it again would only return the same error: give it up,
				// and the next Accept makes a new one
				windows.CloseHandle(h)
				return nil, derr
			}
			continue
		}
		windows.CloseHandle(h)
		return nil, err
	}
	next, err := l.create(false)
	if err != nil {
		windows.CloseHandle(h) // l.next is already 0: nothing else refers to h
		return nil, err
	}
	l.mu.Lock()
	closed := false
	select {
	case <-l.done:
		closed = true
	default:
		l.next = next
	}
	l.mu.Unlock()
	if closed {
		windows.CloseHandle(next)
	}
	return &pipeConn{f: os.NewFile(uintptr(h), l.name)}, nil
}

func (l *pipeListener) Close() error {
	l.once.Do(func() {
		close(l.done)
		l.mu.Lock()
		idle, p := l.next, l.pending
		l.next = 0
		l.mu.Unlock()
		if idle != 0 {
			windows.CloseHandle(idle)
		}
		// An Accept is waiting on p. A cancel that arrives before its wait has begun finds nothing to cancel, so it is
		// repeated, but only while p is still pending: once Accept has cleared it, the handle is Accept's, and may be
		// closed any moment.
		for p != 0 {
			l.mu.Lock()
			still := l.pending == p
			if still {
				_ = windows.CancelIoEx(p, nil)
			}
			l.mu.Unlock()
			if !still {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr(l.name) }

func dialAdmin(ctx context.Context, stateDir string) (net.Conn, error) {
	name, err := pipeName(stateDir)
	if err != nil {
		return nil, err
	}
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if err == nil {
			return &pipeConn{f: os.NewFile(uintptr(h), name)}, nil
		}
		switch {
		case errors.Is(err, windows.ERROR_FILE_NOT_FOUND):
			return nil, ErrNoServer
		case errors.Is(err, windows.ERROR_PIPE_BUSY) && time.Now().Before(deadline):
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(50 * time.Millisecond):
			}
		default:
			return nil, err
		}
	}
}
