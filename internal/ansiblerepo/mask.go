package ansiblerepo

// Editing around hidden values. A host or group variables file that holds
// something that looks like a secret is shown with each such part replaced by
// one "(hidden-N)" line; a save puts the original lines back, byte for byte.
// Everything here fails closed: what cannot be masked with certainty is not
// shown and not edited.

import (
	"bytes"
	"errors"
	"index/suffixarray"
	"io"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// keptBlock is one hidden part: the line shown in its place and the original
// lines it stands for.
type keptBlock struct {
	line  string
	lines []string
}

// hiddenMarker starts every placeholder. A file that already holds this text is
// not masked, so that each occurrence in an edited text is a placeholder.
const hiddenMarker = "(hidden"

// maxMasked is the largest file that is masked. The time grows with the size: at
// this one a mask takes up to about 1 s and the diff of two versions about 3 s
// on a busy machine, and one request makes several. A larger file with something
// to hide is withheld; one without needs no mask and has no such limit.
const maxMasked = 512 << 10

var placeholderRe = regexp.MustCompile(`\(hidden-\d+\)`)

// region is a run of lines to replace by one placeholder.
type region struct {
	from, to int    // line indexes, inclusive
	prefix   string // the placeholder up to the marker
}

type masker struct {
	lines   []string // without "\n"; a "\r" stays
	flagged []bool   // lines a line-based scan would hide
	anchors map[string]bool
	regions []region
	entries []*yaml.Node // the values replaced as a whole
	places  []string     // the JSON pointer of each of them, in file order
	trimmed []int        // lines left visible at the end of a hidden part
}

func isComment(l string) bool { return strings.HasPrefix(strings.TrimLeft(l, " \t"), "#") }

// flagLines marks what the line-based redaction hides, and lines with a
// secret-looking trailing comment (the parser does not keep every one).
func flagLines(lines []string) []bool {
	clean := make([]string, len(lines))
	for i, l := range lines {
		clean[i] = strings.TrimSuffix(l, "\r")
	}
	red := redactLines(clean, nil)
	out := make([]bool, len(lines))
	for i, l := range clean {
		out[i] = red[i] != l
		// the first "#" after a space: its rest holds every later one, so one look is enough
		for j := 1; !out[i] && j < len(l); j++ {
			if l[j] == '#' && (l[j-1] == ' ' || l[j-1] == '\t') {
				out[i] = commentSecret(l[j:])
				break
			}
		}
	}
	return out
}

// secretAnchorsOf are the anchors a secret-looking key reaches through an alias (as hide does).
func secretAnchorsOf(doc *yaml.Node) map[string]bool {
	out := map[string]bool{}
	var collect func(n *yaml.Node, under bool)
	collect = func(n *yaml.Node, under bool) {
		switch n.Kind {
		case yaml.AliasNode:
			if under && n.Alias != nil {
				out[n.Alias.Anchor] = true
			}
		case yaml.MappingNode:
			for i := 0; i+1 < len(n.Content); i += 2 {
				collect(n.Content[i+1], under || secretKeyRe.MatchString(n.Content[i].Value))
			}
		default:
			for _, c := range n.Content {
				collect(c, under)
			}
		}
	}
	collect(doc, false)
	return out
}

// secretScalar is the rule redact applies to a value.
func secretScalar(n *yaml.Node, under bool) bool {
	return n.Kind == yaml.ScalarNode && ((under && n.Value != "" && n.Tag != "!!bool") || secretValueRe.MatchString(n.Value))
}

func nodeCommentSecret(n *yaml.Node) bool {
	return commentSecret(n.HeadComment) || commentSecret(n.LineComment) || commentSecret(n.FootComment)
}

// holdsSecret reports whether hide would hide anything in the subtree.
func (m *masker) holdsSecret(n *yaml.Node, under bool) bool {
	under = under || (n.Anchor != "" && m.anchors[n.Anchor])
	if nodeCommentSecret(n) || secretScalar(n, under) {
		return true
	}
	for i, c := range n.Content {
		u := under
		if n.Kind == yaml.MappingNode {
			u = i%2 == 1 && (under || secretKeyRe.MatchString(n.Content[i-1].Value))
		}
		if m.holdsSecret(c, u) {
			return true
		}
	}
	return false
}

func hasBlockScalar(n *yaml.Node) bool {
	if n.Kind == yaml.ScalarNode && n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		return true
	}
	return slices.ContainsFunc(n.Content, hasBlockScalar)
}

// byteOffset is the byte position of the 1-based character column col in l.
func byteOffset(l string, col int) (int, bool) {
	n := 1
	for i := range l {
		if n == col {
			return i, true
		}
		n++
	}
	return len(l), n == col
}

// rawKey is the key as written at the start of s, up to (not including) its colon.
func rawKey(s, key string) (string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] != ':' || (i+1 < len(s) && s[i+1] != ' ' && s[i+1] != '\t') {
			continue
		}
		var n yaml.Node
		if yaml.Unmarshal([]byte(s[:i]), &n) == nil && len(n.Content) == 1 && n.Content[0].Kind == yaml.ScalarNode && n.Content[0].Value == key {
			return s[:i], true
		}
	}
	return "", false
}

// pointer is seg as a segment of a JSON pointer, as the secret scan writes it.
func pointer(seg string) string {
	return "/" + strings.ReplaceAll(strings.ReplaceAll(seg, "~", "~0"), "/", "~1")
}

// reach is the last line to hide with a value that starts at line from, col and
// ends before line end: a trailing comment belongs to it when it is indented
// deeper than the key, or stands where the dashes of the hidden list are.
func (m *masker) reach(from, end, col int, v *yaml.Node) int {
	dash := -1
	if v.Kind == yaml.SequenceNode && v.Style&yaml.FlowStyle == 0 && len(v.Content) > 0 {
		if _, off, ok := m.dash(v.Content[0]); ok {
			dash = off
		}
	}
	for to := end - 1; to > from; to-- {
		l := m.lines[to]
		t := strings.TrimSpace(l)
		lead := len(leadingSpace(l))
		if t == "" || t == "..." || (strings.HasPrefix(t, "#") && lead <= col && lead != dash) {
			continue
		}
		return to
	}
	return from
}

// last is the last line of a value that starts at line from, col and ends
// before line end: trailing blank and comment lines are not part of it.
func (m *masker) last(from, end, col int, v *yaml.Node) int {
	block := hasBlockScalar(v)
	to := end - 1
	for to > from {
		l := strings.TrimRight(m.lines[to], "\r")
		t := strings.TrimSpace(l)
		if t == "" || t == "..." || (strings.HasPrefix(t, "#") && (!block || indentOf(l) <= col)) {
			to--
			continue
		}
		break
	}
	return to
}

func (m *masker) anyFlagged(from, to int) bool {
	return slices.Contains(m.flagged[from:to+1], true)
}

func (m *masker) add(from, end int, prefix string, col int, v *yaml.Node, place string) {
	to := m.reach(from, end, col, v)
	for i := to + 1; i < end; i++ {
		m.trimmed = append(m.trimmed, i)
	}
	m.regions = append(m.regions, region{from, to, prefix})
	m.entries = append(m.entries, v)
	m.places = append(m.places, place)
}

var errNoMask = errors.New("cannot be masked")

// mapping walks a block mapping whose content ends before line end.
func (m *masker) mapping(n *yaml.Node, end int, under bool, at string) error {
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Kind != yaml.ScalarNode || secretValueRe.MatchString(k.Value) {
			return errNoMask
		}
		from, entryEnd := k.Line-1, end
		if i+2 < len(n.Content) {
			entryEnd = n.Content[i+2].Line - 1
		}
		if from < 0 || from >= entryEnd || entryEnd > len(m.lines) {
			return errNoMask
		}
		u := under || secretKeyRe.MatchString(k.Value) || (v.Anchor != "" && m.anchors[v.Anchor])
		var whole bool
		switch {
		case v.Kind == yaml.ScalarNode || v.Kind == yaml.AliasNode:
			whole = secretScalar(v, u) || m.anyFlagged(from, m.last(from, entryEnd, k.Column-1, v))
		case v.Style&yaml.FlowStyle != 0:
			whole = m.holdsSecret(v, u) || m.anyFlagged(from, m.last(from, entryEnd, k.Column-1, v))
		default:
			whole = (u && m.holdsSecret(v, u)) || m.flagged[from]
		}
		whole = whole || commentSecret(k.LineComment) || commentSecret(v.LineComment)
		if !whole {
			if err := m.node(v, entryEnd, u, at+pointer(k.Value)); err != nil {
				return err
			}
			continue
		}
		off, ok := byteOffset(m.lines[from], k.Column)
		if !ok {
			return errNoMask
		}
		key, ok := rawKey(strings.TrimSuffix(m.lines[from][off:], "\r"), k.Value)
		if !ok {
			return errNoMask
		}
		m.add(from, entryEnd, m.lines[from][:off]+key+": ", k.Column-1, v, at+pointer(k.Value))
	}
	return nil
}

// dash finds the "-" of a block sequence item.
func (m *masker) dash(item *yaml.Node) (line, off int, ok bool) {
	i := item.Line - 1
	if i < 0 || i >= len(m.lines) {
		return 0, 0, false
	}
	at, ok := byteOffset(m.lines[i], item.Column)
	if !ok {
		return 0, 0, false
	}
	s := strings.TrimRight(m.lines[i][:at], " \t")
	for {
		if strings.HasSuffix(s, "-") {
			return i, len(s) - 1, true
		}
		if s != "" && strings.TrimSpace(s) != "" {
			return 0, 0, false
		}
		// the dash is alone on an earlier line
		if i--; i < 0 {
			return 0, 0, false
		}
		s = strings.TrimRight(m.lines[i], " \t\r")
		if t := strings.TrimSpace(s); t == "" || strings.HasPrefix(t, "#") {
			s = ""
		} else if !strings.HasSuffix(s, "-") {
			return 0, 0, false
		}
	}
}

func (m *masker) node(n *yaml.Node, end int, under bool, at string) error {
	if n.Style&yaml.FlowStyle != 0 {
		return nil // anything to hide in it made the whole entry hidden
	}
	switch n.Kind {
	case yaml.MappingNode:
		return m.mapping(n, end, under, at)
	case yaml.SequenceNode:
		for i, c := range n.Content {
			from, off, ok := m.dash(c)
			if !ok {
				return errNoMask
			}
			itemEnd := end
			if i+1 < len(n.Content) {
				if itemEnd, _, ok = m.dash(n.Content[i+1]); !ok {
					return errNoMask
				}
			}
			if from >= itemEnd || itemEnd > len(m.lines) {
				return errNoMask
			}
			u := under || (c.Anchor != "" && m.anchors[c.Anchor])
			var whole bool
			switch {
			case c.Kind == yaml.ScalarNode || c.Kind == yaml.AliasNode:
				whole = secretScalar(c, u) || m.anyFlagged(from, m.last(from, itemEnd, off, c))
			case c.Style&yaml.FlowStyle != 0:
				whole = m.holdsSecret(c, u) || m.anyFlagged(from, m.last(from, itemEnd, off, c))
			default:
				whole = u && m.holdsSecret(c, u)
			}
			whole = whole || commentSecret(c.LineComment)
			if whole {
				m.add(from, itemEnd, m.lines[from][:off]+"- ", off, c, at+pointer(strconv.Itoa(i)))
				continue
			}
			if err := m.node(c, itemEnd, u, at+pointer(strconv.Itoa(i))); err != nil {
				return err
			}
		}
	}
	return nil
}

// comments hides each block of comment lines that carries something secret.
func (m *masker) comments() {
	taken := make([]bool, len(m.lines))
	for _, r := range m.regions {
		for i := r.from; i <= r.to; i++ {
			taken[i] = true
		}
	}
	free := func(i int) bool { return i < len(m.lines) && !taken[i] && isComment(m.lines[i]) }
	for i := 0; i < len(m.lines); i++ {
		if !free(i) {
			continue
		}
		j := i
		for free(j) {
			j++
		}
		if m.anyFlagged(i, j-1) {
			l := m.lines[i]
			m.regions = append(m.regions, region{i, j - 1, l[:len(l)-len(strings.TrimLeft(l, " \t"))] + "# "})
		}
		i = j - 1
	}
}

// splitRaw splits on "\n" only, keeping every other byte.
func splitRaw(b []byte) (lines []string, finalNewline bool) {
	s := string(b)
	t := strings.TrimSuffix(s, "\n")
	return strings.Split(t, "\n"), t != s
}

func joinRaw(lines []string, finalNewline bool) []byte {
	s := strings.Join(lines, "\n")
	if finalNewline {
		s += "\n"
	}
	return []byte(s)
}

// oddBreaks reports bytes that make the parser count lines or columns another way.
func oddBreaks(b []byte) bool {
	s := string(b)
	return !utf8.Valid(b) || strings.ContainsAny(s, "\u0085\u2028\u2029\ufeff") || strings.Count(s, "\r") != strings.Count(s, "\r\n")
}

// fileMask is a file with every part that may hold a secret replaced by a
// placeholder line.
type fileMask struct {
	text   []byte
	kept   []keptBlock   // what each placeholder stands for; none = nothing is hidden
	places []string      // the JSON pointers of the values hidden as a whole
	values []hiddenValue // what hide hides in the file
	lines  []string      // the lines of text without the placeholders
	root   *yaml.Node    // text parsed, with the placeholders emptied
}

// maskText masks a file. ok is false when that cannot be done with certainty.
func maskText(content []byte) (mask *fileMask, ok bool) {
	if len(bytes.TrimSpace(content)) == 0 || oddBreaks(content) || bytes.Contains(content, []byte(hiddenMarker)) {
		return nil, false
	}
	doc, root, iss := parseMapDoc("", content)
	if len(iss) > 0 {
		return nil, false
	}
	lines, nl := splitRaw(content)
	m := &masker{lines: lines, flagged: flagLines(lines)}
	values := hiddenValues(doc)
	if len(values) == 0 && !slices.Contains(m.flagged, true) {
		return &fileMask{text: content, lines: lines, root: root}, true
	}
	if len(content) > maxMasked {
		return nil, false
	}
	if root != nil {
		if root.Style&yaml.FlowStyle != 0 && m.holdsSecret(root, false) {
			return nil, false
		}
		m.anchors = secretAnchorsOf(root)
		if err := m.node(root, len(lines), false, ""); err != nil {
			return nil, false
		}
	}
	m.comments()
	sort.Slice(m.regions, func(i, j int) bool { return m.regions[i].from < m.regions[j].from })

	mask = &fileMask{places: m.places, values: values}
	var out, unhidden []string // unhidden has an empty line for each placeholder
	next := 0
	for n, r := range m.regions {
		if r.from < next || r.to < r.from {
			return nil, false
		}
		line := r.prefix + "(hidden-" + strconv.Itoa(n+1) + ")"
		if strings.HasSuffix(lines[r.from], "\r") {
			line += "\r"
		}
		out = append(append(out, lines[next:r.from]...), line)
		unhidden = append(append(unhidden, lines[next:r.from]...), "")
		mask.lines = append(append(mask.lines, lines[next:r.from]...), r.prefix)
		mask.kept = append(mask.kept, keptBlock{line: line, lines: slices.Clone(lines[r.from : r.to+1])})
		next = r.to + 1
	}
	mask.text = joinRaw(append(out, lines[next:]...), nl)
	mask.lines = append(mask.lines, lines[next:]...)
	if slices.Contains(flagLines(append(unhidden, lines[next:]...)), true) || !commentsKept(values, mask.kept) || !m.verify(mask, doc, root, nl) {
		return nil, false
	}
	return mask, true
}

// verify checks independently of how the mask was built that it means what the
// file means once hidden, and that hide finds nothing more in it. It hides doc
// in place and sets mask.root.
func (m *masker) verify(mask *fileMask, doc, root *yaml.Node, nl bool) bool {
	// what was left visible after a hidden part is no part of the data
	if len(m.trimmed) > 0 {
		drop := make([]bool, len(m.lines))
		for _, i := range m.trimmed {
			drop[i] = true
		}
		var rest []string
		for i, l := range m.lines {
			if !drop[i] {
				rest = append(rest, l)
			}
		}
		if got, iss := parseMapFile("", joinRaw(rest, nl)); len(iss) > 0 || !sameTree(got, root) {
			return false
		}
	}
	got, iss := parseMapFile("", mask.text)
	if len(iss) > 0 {
		return false
	}
	for _, e := range m.entries {
		*e = yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: Hidden}
	}
	hide(doc)
	var marks []*yaml.Node
	eachScalar(got, func(n *yaml.Node) {
		if isPlaceholder(n.Value) {
			n.Value = Hidden
			marks = append(marks, n)
		}
	})
	if !sameTree(got, root) {
		return false
	}
	for _, n := range marks {
		n.Value = ""
	}
	mask.root = got
	return got == nil || hide(got) == 0
}

func isPlaceholder(s string) bool { return s != "" && placeholderRe.FindString(s) == s }

func eachScalar(n *yaml.Node, f func(*yaml.Node)) {
	if n == nil {
		return
	}
	if n.Kind == yaml.ScalarNode {
		f(n)
	}
	for _, c := range n.Content {
		eachScalar(c, f)
	}
}

// sameTree reports whether two files hold the same data. It takes linear time,
// which decoding a mapping does not, and follows no alias.
func sameTree(a, b *yaml.Node) bool {
	anchors := map[*yaml.Node]*yaml.Node{} // the same anchor in b
	var same func(a, b *yaml.Node) bool
	same = func(a, b *yaml.Node) bool {
		if a.Kind != b.Kind || a.Value != b.Value || len(a.Content) != len(b.Content) {
			return false
		}
		if a.Kind == yaml.AliasNode {
			return b.Alias != nil && anchors[a.Alias] == b.Alias
		}
		if a.ShortTag() != b.ShortTag() {
			return false
		}
		if a.Anchor != "" {
			anchors[a] = b
		}
		for i, c := range a.Content {
			if !same(c, b.Content[i]) {
				return false
			}
		}
		return true
	}
	if a == nil || b == nil {
		return a == b
	}
	return same(a, b)
}

// shownText finds text in what a view shows of the file b: in its lines, and in
// its values as they read once decoded.
func (v fileView) shownText(b []byte) func(string) bool {
	text := string(b)
	if v.parts != nil {
		var sb strings.Builder
		sb.WriteString(strings.Join(v.parts.lines, "\n"))
		eachScalar(v.parts.root, func(n *yaml.Node) { sb.WriteString("\n" + n.Value) })
		text = sb.String()
	}
	ix := suffixarray.New([]byte(text))
	return func(s string) bool { return len(ix.Lookup([]byte(s), 1)) > 0 }
}

// longLines are the lines of a hidden text that are long enough to be told from
// other text when they show elsewhere.
func longLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); len(l) >= 4 {
			out = append(out, l)
		}
	}
	return out
}

// hiddenTexts are the texts hidden in a file, whether it can be masked or not:
// the values hide hides in each document, and what follows the secret-looking
// name in the lines the line-based scan hides.
func hiddenTexts(b []byte) []string {
	var out []string
	dec := yaml.NewDecoder(bytes.NewReader(b))
	for {
		var doc yaml.Node
		if dec.Decode(&doc) != nil {
			break
		}
		for _, v := range hiddenValues(&doc) {
			if !v.comment {
				out = append(out, longLines(v.value)...)
			}
		}
	}
	lines, _ := splitRaw(b)
	for i, f := range flagLines(lines) {
		if !f {
			continue
		}
		l := lines[i]
		if at := commentAssignRe.FindStringIndex(l); at != nil {
			l = l[at[1]:]
		}
		out = append(out, longLines(strings.Trim(l, " \t\r\"'"))...)
	}
	return out
}

// commentsKept reports whether every line of the comments hide hides is in a
// kept block. The parser can join comments that stand apart in the file, and
// hide then hides all of them.
func commentsKept(values []hiddenValue, kept []keptBlock) bool {
	need, seen := map[string]int{}, map[string]bool{}
	for _, v := range values {
		if !v.comment || seen[v.value] {
			continue
		}
		seen[v.value] = true
		for _, l := range strings.Split(v.value, "\n") {
			if l = strings.TrimSpace(l); l != "" {
				need[l]++
			}
		}
	}
	if len(need) == 0 {
		return true
	}
	have := map[string]int{}
	for _, b := range kept {
		for _, l := range b.lines {
			l = strings.TrimSpace(l)
			// a comment may start at any "#" (one in a quoted value is not told apart); a line with very many is not looked through
			for j, n := 0, 0; j < len(l) && n < 32; j++ {
				if l[j] == '#' && (j == 0 || l[j-1] == ' ' || l[j-1] == '\t') {
					have[l[j:]]++
					n++
				}
			}
		}
	}
	for c, n := range need {
		if have[c] < n {
			return false
		}
	}
	return true
}

type hiddenValue struct {
	comment bool
	path    string // the JSON pointer of the value
	value   string
}

// hiddenValues lists what hide hides in a document, with where it is.
func hiddenValues(doc *yaml.Node) []hiddenValue {
	anchors := secretAnchorsOf(doc)
	var out []hiddenValue
	var walk func(n *yaml.Node, path string, under bool)
	walk = func(n *yaml.Node, path string, under bool) {
		for _, c := range []string{n.HeadComment, n.LineComment, n.FootComment} {
			if commentSecret(c) {
				out = append(out, hiddenValue{comment: true, value: c})
			}
		}
		under = under || (n.Anchor != "" && anchors[n.Anchor])
		switch n.Kind {
		case yaml.DocumentNode:
			for _, c := range n.Content {
				walk(c, path, under)
			}
		case yaml.SequenceNode:
			for i, c := range n.Content {
				walk(c, path+pointer(strconv.Itoa(i)), under)
			}
		case yaml.MappingNode:
			for i := 0; i+1 < len(n.Content); i += 2 {
				p := path + pointer(n.Content[i].Value)
				walk(n.Content[i], p, false)
				walk(n.Content[i+1], p, under || secretKeyRe.MatchString(n.Content[i].Value))
			}
		case yaml.ScalarNode:
			if secretScalar(n, under) {
				out = append(out, hiddenValue{path: path, value: n.Value})
			}
		}
	}
	walk(doc, "", false)
	return out
}

// sameHidden reports whether b holds exactly the hidden parts of a: the same
// values at the same places, in the same lines.
func sameHidden(a, b *fileMask) bool {
	return a != nil && b != nil && slices.Equal(a.values, b.values) && slices.Equal(a.places, b.places) &&
		slices.EqualFunc(a.kept, b.kept, func(x, y keptBlock) bool {
			return x.line == y.line && slices.Equal(x.lines, y.lines)
		})
}

var (
	errNotMasked   = errors.New("the file holds values that look like secrets and is not edited here")
	errPlaceholder = errors.New(`keep every "(hidden-N)" line exactly as it is, where it is, once each; change hidden values in Git`)
	errHiddenMoved = errors.New(`this edit would change what is hidden: keep the "(hidden-N)" lines as they are, where they are, with the lines around them that they belong to, and do not add values or comments that look like secrets; change those in Git`)
)

// allCRLF reports whether every line of the file ends in "\r\n".
func allCRLF(b []byte) bool {
	n := bytes.Count(b, []byte("\r\n"))
	return n > 0 && n == bytes.Count(b, []byte("\n"))
}

// unmask puts the hidden lines of cur, the file the mask is of, back into an
// edited masked text. What it answers depends on the placeholders and on the
// visible text alone, never on whether that text equals something hidden: an
// answer that did would confirm a guess.
func (mask *fileMask) unmask(cur, edited []byte) ([]byte, error) {
	kept := mask.kept
	_, curNL := splitRaw(cur)
	lines, nl := splitRaw(edited)
	// an editor sends "\n" line ends and a final one: keep what the file had
	if allCRLF(cur) {
		for i := range lines {
			if (i < len(lines)-1 || curNL) && !strings.HasSuffix(lines[i], "\r") {
				lines[i] += "\r"
			}
		}
	}
	nl = nl && curNL
	var out []string
	next := 0
	for _, l := range lines {
		if !strings.Contains(l, hiddenMarker) {
			out = append(out, l)
			continue
		}
		if next >= len(kept) || strings.TrimSuffix(l, "\r") != strings.TrimSuffix(kept[next].line, "\r") {
			return nil, errPlaceholder
		}
		out = append(out, kept[next].lines...)
		next++
	}
	if next != len(kept) {
		return nil, errPlaceholder
	}
	// the text as typed is checked first: an error in the result alone would tell about the hidden lines
	if _, iss := parseMapFile("", joinRaw(lines, nl)); len(iss) > 0 {
		return nil, errors.New("the text is not one valid YAML mapping, or repeats a key")
	}
	res := joinRaw(out, nl)
	// the result must be hidden in exactly the way the editor saw it
	m, ok := maskText(res)
	if !ok || !sameHidden(mask, m) {
		return nil, errHiddenMoved
	}
	got, _ := splitRaw(m.text)
	if !slices.EqualFunc(got, lines, func(a, b string) bool { return strings.TrimSuffix(a, "\r") == strings.TrimSuffix(b, "\r") }) {
		return nil, errHiddenMoved
	}
	return res, nil
}

// fileView is what the console may show of a YAML file of the repository. It is
// the one rule for "this file has something hidden".
type fileView struct {
	hidden int       // values and comments hidden; 0 = the file is shown as it is
	mask   *fileMask // the masked file; nil when nothing is hidden or the file is withheld
	// withheld: something is hidden and cannot be told apart with certainty, so
	// nothing of the file is shown, and it is not edited.
	withheld bool
	// broken: the file is not one YAML mapping.
	broken bool
	// parts is the mask, also when nothing is hidden or a stored file is withheld
	// because a hidden value shows elsewhere in it. It is for comparing two
	// versions, not for showing; nil when the file could not be masked.
	parts *fileMask
}

// viewFile decides what may be shown. Only a stored file is withheld for a
// hidden value that also shows elsewhere in it: for text somebody is editing
// (stored is false) that would tell whoever typed a guess that it is right.
func viewFile(b []byte, stored bool) fileView {
	m, ok := maskText(b)
	if !ok {
		root, iss := parseMapFile("", b)
		n := suspects(b)
		return fileView{hidden: n, withheld: n > 0, broken: root == nil && len(iss) > 0}
	}
	v := fileView{parts: m}
	if len(m.kept) == 0 {
		return v
	}
	if v.hidden = len(m.values); v.hidden == 0 { // a line looks like a secret where the parsed value does not
		v.hidden = len(m.kept)
	}
	if stored {
		shows := v.shownText(b)
		for _, h := range m.values {
			if !h.comment && slices.ContainsFunc(longLines(h.value), shows) {
				v.withheld = true
				return v
			}
		}
	}
	v.mask = m
	return v
}

// page is the masked file with "(hidden)" for each placeholder, parsed.
func (mask *fileMask) page() *yaml.Node {
	var doc yaml.Node
	// the masked text parsed before, and only the text of its placeholders changes
	_ = yaml.Unmarshal(placeholderRe.ReplaceAll(mask.text, []byte(Hidden)), &doc)
	return &doc
}

// brokenKeyRe finds a secret-looking key anywhere in a line of a file that does
// not parse: its value may be on the lines below.
var brokenKeyRe = regexp.MustCompile(`(?i)(secret|token|passw|passphrase|private|credential|api[_-]?key)[^:=]*[:=]|^\s*\?.*(secret|token|passw|passphrase|private|credential|api[_-]?key)`)

// suspects counts what may be a secret in a file that cannot be masked: in each
// of its documents, and line by line.
func suspects(b []byte) int {
	n, unread := 0, false
	dec := yaml.NewDecoder(bytes.NewReader(b))
	for {
		var doc yaml.Node
		if err := dec.Decode(&doc); err != nil {
			unread = err != io.EOF
			break
		}
		n += hide(&doc)
	}
	lines, _ := splitRaw(b)
	flagged := 0
	for i, f := range flagLines(lines) {
		l := strings.TrimSuffix(lines[i], "\r")
		if f || unread && !isComment(l) && !plainValue(l) && brokenKeyRe.MatchString(l) {
			flagged++
		}
	}
	return max(n, flagged)
}

// EditRaw is the new content of a variables file for a text typed in the raw
// editor: with the hidden lines put back when the file has any.
func EditRaw(cur, content []byte) ([]byte, error) {
	v := viewFile(cur, true)
	switch {
	case v.withheld:
		return nil, errNotMasked
	case v.mask != nil:
		return v.mask.unmask(cur, content)
	case placeholderRe.Match(content) && !placeholderRe.Match(cur):
		return nil, errors.New(`the file has no hidden values: take the "(hidden-N)" lines out`)
	}
	return content, nil
}

// EditFeature is SetFeature for a file that may hold hidden values: an edit
// that would remove or rewrite one of them is refused.
func EditFeature(cur []byte, name string, enabled bool, settings []Setting, known []string) ([]byte, error) {
	v := viewFile(cur, true)
	if v.withheld {
		return nil, errNotMasked
	}
	next, err := SetFeature(cur, name, enabled, settings, known)
	if err != nil {
		return nil, err
	}
	if allCRLF(cur) { // SetFeature writes "\n" and a final one
		next = bytes.ReplaceAll(bytes.ReplaceAll(next, []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n"))
		if !bytes.HasSuffix(cur, []byte("\n")) {
			next = bytes.TrimSuffix(next, []byte("\r\n"))
		}
	}
	if v.hidden > 0 && !bytes.Equal(cur, next) {
		if m, ok := maskText(next); !ok || !sameHidden(v.mask, m) {
			return nil, errors.New("this change would remove or rewrite a hidden value; make it in Git")
		}
	}
	return next, nil
}
