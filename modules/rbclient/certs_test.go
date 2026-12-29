package rbclient

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/modsettings"
)

func TestReportDetailFallsBackToThePlainRun(t *testing.T) {
	for _, c := range []struct {
		refuse       int
		calls        int
		dropped, bad bool
	}{{0, 1, false, false}, {400, 2, true, false}, {413, 2, true, false}, {500, 1, false, true}} {
		var bodies []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			bodies = append(bodies, string(b))
			if c.refuse != 0 && strings.Contains(string(b), `"certs"`) {
				w.WriteHeader(c.refuse)
				return
			}
			w.WriteHeader(http.StatusCreated)
		}))
		cl, err := New(srv.URL, "rbk_test")
		if err != nil {
			t.Fatal(err)
		}
		dropped, err := cl.ReportDetail(context.Background(), "certs", modsettings.RunReport{Run: modsettings.Run{Status: "ok"}, Certs: &modsettings.CertsDetail{Version: "v"}})
		srv.Close()
		if len(bodies) != c.calls || (dropped != nil) != c.dropped || (err != nil) != c.bad {
			t.Errorf("%d: calls=%d dropped=%v err=%v", c.refuse, len(bodies), dropped, err)
		}
		if !strings.Contains(bodies[0], `"status":"ok"`) {
			t.Errorf("the run must be flat in the report: %s", bodies[0])
		}
	}
}
