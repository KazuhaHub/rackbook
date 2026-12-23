package ansiblerepo

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// FileDiff is the change of one file, as a unified diff.
type FileDiff struct {
	Path string `json:"path"`
	// Status is "added", "modified" or "removed".
	Status string `json:"status"`
	Diff   string `json:"diff"`
}

const diffContext = 3

// maxDiffCells bounds the work of the line diff; a larger pair is first split
// at the lines both sides have once, and without any shown as a full replacement.
const maxDiffCells = 4_000_000

func splitLines(b []byte) []string {
	if len(b) == 0 {
		return nil
	}
	s := strings.TrimSuffix(string(b), "\n")
	return strings.Split(s, "\n")
}

const noFinalNewline = "\n\\ No newline at end of file"

// diffLines are the lines of one side of a diff, with what may be a secret hidden.
func diffLines(b []byte, v fileView, salt []byte) []string {
	lines := redactLines(splitLines(b), salt)
	if v.mask != nil {
		lines = splitLines(v.mask.text)
		kept, k := v.mask.kept, 0
		for i, l := range lines {
			if k < len(kept) && l == kept[k].line {
				// the number is left out (it moves); the mark differs when the hidden lines do
				lines[i] = placeholderRe.ReplaceAllString(l, hideMark(strings.Join(kept[k].lines, "\n"), salt))
				k++
			}
		}
	}
	if n := len(lines); n > 0 && b[len(b)-1] != '\n' {
		lines[n-1] += noFinalNewline
	}
	return lines
}

// compareFiles compares two versions of a file. What looks like a secret is
// hidden: a preview must not copy a value out of the repository. shown is false
// when the content is withheld. stored is false when after is text somebody is
// editing (see viewFile).
func compareFiles(path string, before, after []byte, stored bool) (d FileDiff, shown bool) {
	if isSecretsPath(path) { // encrypted: only the lines are looked at
		return compareViews(path, before, after, fileView{}, fileView{}, stored)
	}
	return compareViews(path, before, after, viewFile(before, true), viewFile(after, stored), stored)
}

// compareViews is compareFiles with what may be shown of each side.
func compareViews(path string, before, after []byte, va, vb fileView, stored bool) (d FileDiff, shown bool) {
	d = FileDiff{Path: path, Status: "modified"}
	switch {
	case before == nil && after != nil:
		d.Status = "added"
	case before != nil && after == nil:
		d.Status = "removed"
	}
	// what a file that does not parse holds cannot be told: beside a version with hidden values it may be the same ones
	if va.withheld || vb.withheld || (va.broken && vb.hidden > 0) || (vb.broken && va.hidden > 0) ||
		(stored && (reveals(before, after, va, vb) || reveals(after, before, vb, va))) {
		d.Diff = fmt.Sprintf("--- %s\n+++ %s\n@@ the file changes; its content is not shown because it may hold secrets @@\n", pathOrNull(before, "a/"+path), pathOrNull(after, "b/"+path))
		return d, false
	}
	salt := newSalt()
	a, b := diffLines(before, va, salt), diffLines(after, vb, salt)
	ops := diffOps(a, b)
	var sb strings.Builder
	fmt.Fprintf(&sb, "--- %s\n+++ %s\n", pathOrNull(before, "a/"+path), pathOrNull(after, "b/"+path))
	// group ops into hunks with context
	type span struct{ lo, hi int } // indexes into ops
	var hunks []span
	for i, o := range ops {
		if o.kind == ' ' {
			continue
		}
		lo, hi := max(0, i-diffContext), min(len(ops), i+1+diffContext)
		if n := len(hunks); n > 0 && lo <= hunks[n-1].hi {
			hunks[n-1].hi = hi
		} else {
			hunks = append(hunks, span{lo, hi})
		}
	}
	oldLine, newLine, at := 1, 1, 0
	for _, h := range hunks {
		oldLine, newLine = oldLine+h.lo-at, newLine+h.lo-at // unchanged lines between two hunks
		var oldN, newN int
		for _, o := range ops[h.lo:h.hi] {
			if o.kind != '+' {
				oldN++
			}
			if o.kind != '-' {
				newN++
			}
		}
		fmt.Fprintf(&sb, "@@ -%d,%d +%d,%d @@\n", oldLine, oldN, newLine, newN)
		for _, o := range ops[h.lo:h.hi] {
			sb.WriteByte(o.kind)
			sb.WriteString(o.line)
			sb.WriteByte('\n')
		}
		oldLine, newLine, at = oldLine+oldN, newLine+newN, h.hi
	}
	d.Diff = sb.String()
	return d, true
}

// reveals reports whether a text hidden in the stored file a, and not shown
// there, is shown in the stored file b (a key that is renamed, for example).
func reveals(a, b []byte, va, vb fileView) bool {
	if va.hidden == 0 || len(b) == 0 {
		return false
	}
	inA, inB := va.shownText(a), vb.shownText(b)
	return slices.ContainsFunc(hiddenTexts(a), func(s string) bool { return inB(s) && !inA(s) })
}

func pathOrNull(b []byte, p string) string {
	if b == nil {
		return "/dev/null"
	}
	return p
}

var keyedLineRe = regexp.MustCompile(`^(\s*(?:-\s+)?[^\s#:][^:#]*:\s+)(\S.*)$`)

// plainValueRe is a line whose value is a plain boolean or empty: that is no
// secret, whatever its key is called.
var plainValueRe = regexp.MustCompile(`^\s*(?:-\s+)?[^\s#:][^:#]*:\s+(?:true|True|TRUE|false|False|FALSE|""|''|\[\]|\{\})\s*(#.*)?$`)

func plainValue(l string) bool {
	m := plainValueRe.FindStringSubmatch(l)
	return m != nil && !commentSecret(m[1])
}

// newSalt makes the markers of the hidden lines of one diff: two different
// secrets show as a change, an unchanged one as unchanged. Every diff has its
// own, shared by its two sides: with one for all diffs a marker could be
// compared with those of guesses in another diff.
func newSalt() []byte {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return b
}

func hideMark(l string, salt []byte) string {
	m := hmac.New(sha256.New, salt)
	m.Write([]byte(l))
	return Hidden + ":" + hex.EncodeToString(m.Sum(nil))[:6]
}

var pemBegin = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*-----`)
var pemEnd = regexp.MustCompile(`-----END [A-Z0-9 ]*-----`)

// redactLines hides what looks like a secret in the lines of a YAML file: a
// whole PEM block (the BEGIN line, everything up to the END line, and the END
// line), a value under a secret-looking key, a token-looking value and a comment
// that carries one. Each hidden line keeps a marker that differs when the line differs.
func redactLines(lines []string, salt []byte) []string {
	out := make([]string, len(lines))
	inPEM := false
	for i, l := range lines {
		switch {
		case inPEM:
			out[i] = leadingSpace(l) + hideMark(l, salt)
			if pemEnd.MatchString(l) {
				inPEM = false
			}
		case pemBegin.MatchString(l) && strings.Contains(strings.ToUpper(l), "PRIVATE KEY"):
			out[i] = leadingSpace(l) + hideMark(l, salt)
			inPEM = !pemEnd.MatchString(l)
		default:
			out[i] = redactLine(l, salt)
		}
	}
	return out
}

// redactLine hides what looks like a secret in one line of YAML.
func redactLine(l string, salt []byte) string {
	t := strings.TrimSpace(l)
	if strings.HasPrefix(t, "#") {
		if commentSecret(t) {
			return leadingSpace(l) + "# " + hideMark(l, salt)
		}
		return l
	}
	if m := keyedLineRe.FindStringSubmatch(l); m != nil && secretKeyRe.MatchString(m[1]) && !plainValue(l) {
		return m[1] + hideMark(m[2], salt)
	}
	if secretValueRe.MatchString(l) {
		return leadingSpace(l) + hideMark(l, salt)
	}
	return l
}

func leadingSpace(l string) string { return l[:len(l)-len(strings.TrimLeft(l, " \t"))] }

type diffOp struct {
	kind byte // ' ', '-', '+'
	line string
}

// diffOps is the shortest edit script between a and b (common prefix and
// suffix trimmed, longest common subsequence in between).
func diffOps(a, b []string) []diffOp {
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < len(a)-pre && suf < len(b)-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
		suf++
	}
	var ops []diffOp
	for _, l := range a[:pre] {
		ops = append(ops, diffOp{' ', l})
	}
	ma, mb := a[pre:len(a)-suf], b[pre:len(b)-suf]
	if len(ma)*len(mb) <= maxDiffCells {
		ops = append(ops, lcsOps(ma, mb)...)
	} else if pairs := uniquePairs(ma, mb); len(pairs) > 0 {
		i, j := 0, 0
		for _, p := range pairs {
			ops = append(append(ops, diffOps(ma[i:p[0]], mb[j:p[1]])...), diffOp{' ', ma[p[0]]})
			i, j = p[0]+1, p[1]+1
		}
		ops = append(ops, diffOps(ma[i:], mb[j:])...)
	} else {
		for _, l := range ma {
			ops = append(ops, diffOp{'-', l})
		}
		for _, l := range mb {
			ops = append(ops, diffOp{'+', l})
		}
	}
	for _, l := range a[len(a)-suf:] {
		ops = append(ops, diffOp{' ', l})
	}
	return ops
}

// uniquePairs are the lines that both a and b have exactly once, as indexes, in
// the longest order they share.
func uniquePairs(a, b []string) [][2]int {
	type seen struct{ inA, inB, at int }
	in := map[string]*seen{}
	for _, l := range a {
		if in[l] == nil {
			in[l] = &seen{}
		}
		in[l].inA++
	}
	for j, l := range b {
		if s := in[l]; s != nil {
			s.inB, s.at = s.inB+1, j
		}
	}
	// the longest increasing run of positions in b
	var pairs [][2]int
	var ends, prev []int // ends[n]: the pair a run of n+1 ends with; prev: the pair before each
	for i, l := range a {
		s := in[l]
		if s.inA != 1 || s.inB != 1 {
			continue
		}
		n := sort.Search(len(ends), func(k int) bool { return pairs[ends[k]][1] > s.at })
		before := -1
		if n > 0 {
			before = ends[n-1]
		}
		if n == len(ends) {
			ends = append(ends, 0)
		}
		ends[n] = len(pairs)
		pairs, prev = append(pairs, [2]int{i, s.at}), append(prev, before)
	}
	out := make([][2]int, len(ends))
	if len(ends) > 0 {
		for n, k := len(ends)-1, ends[len(ends)-1]; n >= 0; n-- {
			out[n], k = pairs[k], prev[k]
		}
	}
	return out
}

func lcsOps(a, b []string) []diffOp {
	n, m := len(a), len(b)
	w := m + 1
	t := make([]int32, (n+1)*w)
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				t[i*w+j] = t[(i+1)*w+j+1] + 1
			} else {
				t[i*w+j] = max(t[(i+1)*w+j], t[i*w+j+1])
			}
		}
	}
	var ops []diffOp
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case a[i] == b[j]:
			ops = append(ops, diffOp{' ', a[i]})
			i++
			j++
		case t[(i+1)*w+j] >= t[i*w+j+1]:
			ops = append(ops, diffOp{'-', a[i]})
			i++
		default:
			ops = append(ops, diffOp{'+', b[j]})
			j++
		}
	}
	for ; i < n; i++ {
		ops = append(ops, diffOp{'-', a[i]})
	}
	for ; j < m; j++ {
		ops = append(ops, diffOp{'+', b[j]})
	}
	return ops
}
