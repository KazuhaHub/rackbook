//go:build linux

package console

import (
	"io"
	"net"
	"sync"
	"time"
)

// streamConn is a net.Conn over the two bodies of one HTTP/2 request: it reads the response body and writes the request
// body (an io.PipeWriter). It exists because crypto/tls needs a net.Conn. The deadline methods do nothing: every
// timeout of the console is a timer or a context that calls Close.
type streamConn struct {
	r      io.ReadCloser
	w      io.WriteCloser
	cancel func()
	once   sync.Once
}

func newStreamConn(r io.ReadCloser, w io.WriteCloser, cancel func()) *streamConn {
	return &streamConn{r: r, w: w, cancel: cancel}
}

func (c *streamConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *streamConn) Write(p []byte) (int, error) { return c.w.Write(p) }

// Close ends the request body and the response body, and the request. It may be called more than once.
func (c *streamConn) Close() error {
	c.once.Do(func() {
		c.w.Close()
		c.r.Close()
		if c.cancel != nil {
			c.cancel()
		}
	})
	return nil
}

type streamAddr struct{}

func (streamAddr) Network() string { return "console" }
func (streamAddr) String() string  { return "console" }

func (c *streamConn) LocalAddr() net.Addr                { return streamAddr{} }
func (c *streamConn) RemoteAddr() net.Addr               { return streamAddr{} }
func (c *streamConn) SetDeadline(t time.Time) error      { return nil }
func (c *streamConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *streamConn) SetWriteDeadline(t time.Time) error { return nil }
