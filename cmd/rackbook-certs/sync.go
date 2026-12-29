package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kazuhahub/rackbook/modsettings"
	"github.com/kazuhahub/rackbook/modules/rbclient"
)

const (
	// The run stops checking after checkBudget and stops writing after
	// writeBudget, and always reports.
	checkBudget = 8 * time.Minute
	writeBudget = 12 * time.Minute

	maxSuggest = 5

	// The server takes a report of at most 1 MiB.
	maxReport = 1<<20 - 8<<10
)

// result is what one run found and did.
type result struct {
	detail   *modsettings.CertsDetail // nil when nothing was checked
	counts   modsettings.Counts
	failures []string // why the run failed; a certificate problem is not one
}

// certList collects each certificate of a report once.
type certList struct {
	certs []modsettings.CertInfo
	index map[string]int
}

func (l *certList) add(c *x509.Certificate) *int {
	if c == nil {
		return nil
	}
	fp := fingerprint(c)
	i, ok := l.index[fp]
	if !ok {
		i = len(l.certs)
		l.index[fp] = i
		l.certs = append(l.certs, info(c))
	}
	return &i
}

// fit leaves out as much of a report as it takes to stay within what the server
// accepts: first the files found, then what the certificates say, then the
// sources of the checks. The checks themselves always stay. It returns what was
// left out.
func fit(rep *modsettings.RunReport) (dropped []string) {
	d := rep.Certs
	if d == nil {
		return nil
	}
	tooLarge := func() bool {
		b, err := json.Marshal(rep)
		return err == nil && len(b) > maxReport
	}
	// eachCert visits every reference of a check to a certificate
	eachCert := func(f func(**int)) {
		for i := range d.Checks {
			f(&d.Checks[i].Cert)
			for j := range d.Checks[i].Sources {
				f(&d.Checks[i].Sources[j].Cert)
			}
		}
	}
	if len(d.Found) > 0 && tooLarge() {
		d.Found, dropped = nil, append(dropped, "found")
		// keep only the certificates the checks refer to
		kept, index := []modsettings.CertInfo{}, map[int]int{}
		eachCert(func(p **int) {
			if *p == nil {
				return
			}
			i, ok := index[**p]
			if !ok {
				i = len(kept)
				index[**p] = i
				kept = append(kept, d.Certs[**p])
			}
			*p = &i
		})
		d.Certs = kept
	}
	if len(d.Certs) > 0 && tooLarge() {
		d.Certs, dropped = []modsettings.CertInfo{}, append(dropped, "certificates")
		eachCert(func(p **int) { *p = nil })
	}
	if tooLarge() {
		dropped = append(dropped, "sources")
		for i := range d.Checks {
			d.Checks[i].Sources = []modsettings.CertSource{}
		}
	}
	return dropped
}

// shown is the values of a check as the report carries them.
func shown(values map[string]string) map[string]string {
	v := maps.Clone(values)
	if s, ok := v["serial"]; ok {
		v["serial"] = clip(s, maxSerialShown)
	}
	return v
}

// syncOnce checks every monitored certificate and updates the records that are
// due an update. With dry it writes nothing.
func (a *app) syncOnce(ctx context.Context, set *modsettings.Certs, fields []string, dry bool) result {
	var res result
	start := time.Now()
	wctx, cancel := context.WithDeadline(ctx, start.Add(writeBudget))
	defer cancel()

	records, err := a.rb.List(wctx, a.cfg.Rackbook.Collection)
	if err != nil {
		res.failures = []string{fmt.Sprintf("list %s: %v", a.cfg.Rackbook.Collection, err)}
		return res
	}
	hasFiles := slices.ContainsFunc(set.Certificates, func(m modsettings.CertMonitor) bool { return len(m.Files) > 0 })
	hasOnline := slices.ContainsFunc(set.Certificates, func(m modsettings.CertMonitor) bool { return len(m.Online) > 0 })
	files, err := loadCollected(a.runtimeDir)
	old := files != nil && a.now().Sub(files.Collected) > maxCollectedAge
	if old {
		files = nil // a renewed file would not be seen
	}
	switch {
	case hasFiles && err != nil:
		res.failures = append(res.failures, "the collected files cannot be read: "+err.Error())
	case hasFiles && old:
		res.failures = append(res.failures, "the collector's output is more than an hour old, so no file was read (run rackbook-certs collect before each check)")
	case hasFiles && files == nil:
		res.failures = append(res.failures, "the collector left no output, so no file was read (rackbook-certs collect runs before the check)")
	}
	if hasOnline && (a.roots == nil || a.roots.Equal(x509.NewCertPool())) {
		res.failures = append(res.failures, "there are no system root certificates, so no chain can be verified (install ca-certificates)")
	}

	// read every address first, many at a time
	cctx, ccancel := context.WithDeadline(ctx, start.Add(a.checkBudget))
	defer ccancel()
	online := make([][][]reading, len(set.Certificates))
	var wg sync.WaitGroup
	for i, m := range set.Certificates {
		online[i] = make([][]reading, len(m.Online))
		for j, o := range m.Online {
			wg.Add(1)
			go func() {
				defer wg.Done()
				online[i][j] = a.checker.check(cctx, o)
			}()
		}
	}
	wg.Wait()

	byPath := map[string]collectedFile{}
	if files != nil {
		for _, f := range files.Files {
			byPath[f.Path] = f
		}
	}
	list := &certList{certs: []modsettings.CertInfo{}, index: map[string]int{}}
	detail := &modsettings.CertsDetail{Checks: []modsettings.CertCheck{}, Allow: a.cfg.Files.Allow}
	for i, m := range set.Certificates {
		var readings []reading
		for _, path := range m.Files {
			readings = append(readings, a.fileReading(path, files, byPath))
		}
		for _, r := range online[i] {
			readings = append(readings, r...)
		}
		o := a.apply(wctx, m.Record, readings, &records, fields, dry, &res)

		check := modsettings.CertCheck{Record: m.Record, State: o.state, Notes: o.notes, Problem: o.problem, Since: a.now().UTC(),
			Values: shown(o.values), Changed: o.changed, Other: o.other, Cert: list.add(o.cert), Sources: []modsettings.CertSource{}}
		for j, r := range readings {
			s := modsettings.CertSource{Kind: r.kind, Target: r.target, Address: r.address, Error: r.code, Skipped: r.skipped, Trusted: o.trusted[j]}
			if leaf := r.leaf(); leaf != nil {
				s.Cert = list.add(leaf)
				if r.kind == modsettings.SourceOnline {
					ok := leaf.VerifyHostname(r.serverName) == nil
					s.NameOK = &ok
				}
			}
			check.Sources = append(check.Sources, s)
		}
		detail.Checks = append(detail.Checks, check)
		res.counts.Checked++
		if o.problem {
			res.counts.Problems++
		}
	}
	if files != nil {
		detail.Found = found(files, records, list)
	}
	detail.Certs = list.certs
	detail.Finished = a.now().UTC()
	res.detail = detail
	return res
}

// apply decides about one record and writes it when the decision says so. On a
// conflict it reloads the collection and decides once more.
func (a *app) apply(ctx context.Context, id string, readings []reading, records *[]rbclient.Record, fields []string, dry bool, res *result) outcome {
	for attempt := 1; ; attempt++ {
		i := slices.IndexFunc(*records, func(r rbclient.Record) bool { return r.ID == id })
		var rec *rbclient.Record
		if i >= 0 {
			rec = &(*records)[i]
		}
		o := decide(rec, readings, env{all: *records, fields: fields, module: a.cfg.Rackbook.Source, roots: a.roots, now: a.now()})
		if !o.write || dry {
			return o
		}
		data := updatedRecord(rec.Data, o)
		saved, err := a.rb.Update(ctx, a.cfg.Rackbook.Collection, rec.ID, rec.Hash, data)
		if err == nil {
			(*records)[i] = rbclient.Record{ID: id, Hash: saved.Hash, Data: data}
			res.counts.Updated++
			a.log.Info("updated", "record", id, "fields", o.changed)
			return o
		}
		if rbclient.IsConflict(err) && attempt == 1 {
			fresh, lerr := a.rb.List(ctx, a.cfg.Rackbook.Collection)
			if lerr == nil {
				*records = fresh
				continue
			}
			err = lerr
		}
		a.log.Error("write failed", "record", id, "err", err)
		// an answer of Rackbook that refuses the write is a problem of the record; anything else fails the run
		var refused *rbclient.Error
		if !errors.As(err, &refused) || refused.Status >= 500 || refused.Status == 429 {
			res.failures = append(res.failures, fmt.Sprintf("write %s: %v", id, err))
		}
		o.state, o.problem, o.write = modsettings.CertWriteRefused, true, false
		return o
	}
}

// updatedRecord is the record with the changed fields set to what the
// certificate says. o.changed holds only fields the module may write.
func updatedRecord(old map[string]any, o outcome) map[string]any {
	d := maps.Clone(old)
	for _, f := range o.changed {
		d[f] = o.values[f]
	}
	return d
}

// fileReading is what the collector read from one monitored file.
func (a *app) fileReading(path string, files *collected, byPath map[string]collectedFile) reading {
	r := reading{kind: modsettings.SourceFile, target: path}
	f, ok := byPath[path]
	switch {
	case !a.cfg.allowed(path):
		r.code = modsettings.ErrFileNotAllowed
	case files == nil, !ok && files.Truncated:
		r.code = modsettings.ErrNotCollected
	case !ok:
		r.code = modsettings.ErrFileMissing
	default:
		r.chain, r.code = parseCollected(f)
	}
	return r
}

// parseCollected parses the certificates of a collected file, the leaf first.
func parseCollected(f collectedFile) ([]*x509.Certificate, string) {
	if f.Error != "" {
		return nil, f.Error
	}
	var chain []*x509.Certificate
	for _, der := range f.Certs {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, modsettings.ErrParseFailed
		}
		chain = append(chain, c)
	}
	if len(chain) == 0 {
		return nil, modsettings.ErrNoCertificate
	}
	return chain, ""
}

// found lists the collected files, with the records each certificate could
// belong to: those that have it already, else those with the same names.
func found(files *collected, records []rbclient.Record, list *certList) []modsettings.CertFound {
	var out []modsettings.CertFound
	for _, f := range files.Files[:min(len(files.Files), modsettings.MaxCertFound)] {
		e := modsettings.CertFound{Path: f.Path}
		chain, code := parseCollected(f)
		if code != "" {
			e.Error = code
			out = append(out, e)
			continue
		}
		leaf := chain[0]
		e.Cert = list.add(leaf)
		var same, named []string
		for _, r := range records {
			switch {
			case revoked(r):
			case strings.EqualFold(str(r.Data, "fingerprint"), fingerprint(leaf)):
				same = append(same, r.ID)
			case slices.Equal(recordNames(r.Data), certNames(leaf)):
				named = append(named, r.ID)
			}
		}
		if len(same) == 0 {
			same = named
		}
		e.Suggest = same[:min(len(same), maxSuggest)]
		out = append(out, e)
	}
	return out
}
