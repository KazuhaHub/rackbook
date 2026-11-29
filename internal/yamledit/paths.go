package yamledit

import (
	"fmt"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// PathChange sets the scalar at a dotted path (auth.captcha.provider) to Value.
type PathChange struct {
	Path  string
	Value any // string, bool or int
}

// SetPaths sets the scalar at each path, touching only the line of the key it changes (or the
// lines it adds): comments, key order and layout stay as they are.
//
//   - a key that exists as a plain or quoted scalar on one line is replaced in place, with a
//     comment after it kept, in a block mapping and in a one-line flow mapping alike;
//   - a key with no value (`key:`) is filled in;
//   - a key that is missing is added at the end of its mapping, in the style of the mapping;
//     a mapping that is missing too is added, with the keys under it, at the end of the nearest
//     mapping that exists (the file's top level included);
//   - a key that holds a mapping or a list, an alias, a tagged or anchored scalar, a block scalar or a
//     scalar over several lines is refused with ErrUnsupported (so the caller can say "edit it by hand").
//
// The result is checked to decode to the original document with the values set; if it does not,
// nothing is returned. The changes are applied in order.
func SetPaths(src []byte, changes []PathChange) ([]byte, error) {
	if rest, ok := cutBOM(src); ok {
		out, err := SetPaths(rest, changes)
		return withBOM(out, err)
	}
	out := src
	for _, c := range changes {
		var err error
		if out, err = setPath(out, c.Path, c.Value); err != nil {
			return nil, err
		}
	}
	return verifyTree(src, out, func(tree map[string]any) error {
		for _, c := range changes {
			segs := strings.Split(c.Path, ".")
			m := tree
			for _, s := range segs[:len(segs)-1] {
				next, ok := m[s].(map[string]any)
				if !ok {
					next = map[string]any{}
					m[s] = next
				}
				m = next
			}
			m[segs[len(segs)-1]] = normalize(c.Value)
		}
		return nil
	})
}

func scalarText(v any, flow bool, hint yaml.Style) (string, error) {
	switch x := v.(type) {
	case string:
		return scalar(x, flow, hint), nil
	case bool:
		return strconv.FormatBool(x), nil
	case int:
		return strconv.Itoa(x), nil
	}
	return "", fmt.Errorf("%w: only a string, a bool or an int can be set (got %T)", ErrUnsupported, v)
}

func setPath(src []byte, path string, value any) ([]byte, error) {
	doc, err := Parse(src)
	if err != nil {
		return nil, err
	}
	segs := strings.Split(path, ".")
	if len(segs) == 0 || path == "" {
		return nil, fmt.Errorf("%w: empty path", ErrPath)
	}
	if doc.Root == nil || doc.Root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%w: the file has no top-level mapping", ErrUnsupported)
	}
	cur, depth := doc.Root, 0
	for depth < len(segs)-1 {
		k, v, _ := pair(cur, segs[depth])
		if v == nil {
			break
		}
		switch {
		case v.Kind == yaml.AliasNode || v.Anchor != "":
			return nil, fmt.Errorf("%w: %s is an alias or has an anchor; edit it by hand", ErrUnsupported, strings.Join(segs[:depth+1], "."))
		case v.Kind == yaml.ScalarNode && v.Tag == "!!null" && v.Value == "":
			return fillEmptyMapping(doc, src, k, segs[depth+1:], value)
		case v.Kind != yaml.MappingNode:
			return nil, fmt.Errorf("%w: %s is not a mapping; edit it by hand", ErrUnsupported, strings.Join(segs[:depth+1], "."))
		}
		cur, depth = v, depth+1
	}
	leaf := segs[len(segs)-1]
	if depth < len(segs)-1 { // a mapping on the way is missing: add it with what goes under it
		return insertNested(doc, src, cur, segs[depth:], value)
	}
	k, v, _ := pair(cur, leaf)
	if k == nil {
		return insertNested(doc, src, cur, []string{leaf}, value)
	}
	switch {
	case v.Kind == yaml.ScalarNode && v.Tag == "!!null" && v.Value == "":
		text, err := scalarText(value, false, 0)
		if err != nil {
			return nil, err
		}
		line := doc.line(k.Line - 1)
		colon, ok := keyColon(line, byteCol(line, k.Column-1))
		if !ok {
			return nil, fmt.Errorf("%w: cannot find the colon of %s", ErrUnsupported, path)
		}
		at := doc.offset(k.Line-1) + colon + 1
		return splice(src, at, at, " "+text), nil
	case v.Kind == yaml.ScalarNode:
		return replaceScalar(doc, src, v, cur.Style&yaml.FlowStyle != 0, path, value)
	}
	return nil, fmt.Errorf("%w: %s holds a mapping, a list or an alias; edit it by hand", ErrUnsupported, path)
}

// replaceScalar replaces the text of the one-line scalar n.
func replaceScalar(doc *Doc, src []byte, n *yaml.Node, flow bool, path string, value any) ([]byte, error) {
	if n.Anchor != "" || maxLine(n) != n.Line || n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		return nil, fmt.Errorf("%w: %s is written over several lines, with an anchor or as a block scalar; edit it by hand", ErrUnsupported, path)
	}
	line := doc.line(n.Line - 1)
	start := byteCol(line, n.Column-1)
	if start >= len(line) || line[start] == '!' || line[start] == '&' || line[start] == '*' || line[start] == '|' || line[start] == '>' {
		return nil, fmt.Errorf("%w: %s has a tag, an anchor or a block scalar; edit it by hand", ErrUnsupported, path)
	}
	end := start
	switch line[start] {
	case '"', '\'':
		c, ok := closeQuote(line, start)
		if !ok {
			return nil, fmt.Errorf("%w: the value of %s is not closed on its line; edit it by hand", ErrUnsupported, path)
		}
		end = c + 1
	default:
		end = len(line)
		for i := start; i < len(line); i++ {
			if line[i] == '#' && i > start && (line[i-1] == ' ' || line[i-1] == '\t') {
				end = i
				break
			}
			if flow && (line[i] == ',' || line[i] == '}' || line[i] == ']') {
				end = i
				break
			}
		}
		for end > start && (line[end-1] == ' ' || line[end-1] == '\t') {
			end--
		}
	}
	text, err := scalarText(value, flow, n.Style)
	if err != nil {
		return nil, err
	}
	base := doc.offset(n.Line - 1)
	return splice(src, base+start, base+end, text), nil
}

// insertNested adds the keys segs (the last one holds value) to the mapping parent: as one line in a
// flow mapping, as block lines at the end of a block mapping.
func insertNested(doc *Doc, src []byte, parent *yaml.Node, segs []string, value any) ([]byte, error) {
	if parent.Style&yaml.FlowStyle != 0 {
		return insertFlow(doc, src, parent, segs, value)
	}
	if len(parent.Content) == 0 {
		return nil, fmt.Errorf("%w: cannot add %s to an empty mapping; add it by hand", ErrUnsupported, segs[0])
	}
	indent := parent.Content[0].Column - 1
	at := doc.offset(doc.spanEnd(parent.Content[len(parent.Content)-1]))
	text, err := nestedBlock(segs, indent, value)
	if err != nil {
		return nil, err
	}
	return splice(src, at, at, ensureNL(src[:at], text)), nil
}

// nestedBlock renders segs as nested block mappings, the first key at column indent.
func nestedBlock(segs []string, indent int, value any) (string, error) {
	var b strings.Builder
	for i, s := range segs {
		if i == len(segs)-1 {
			t, err := scalarText(value, false, 0)
			if err != nil {
				return "", err
			}
			b.WriteString(pad(indent+2*i) + keyScalar(s, false) + ": " + t + "\n")
			break
		}
		b.WriteString(pad(indent+2*i) + keyScalar(s, false) + ":\n")
	}
	return b.String(), nil
}

// fillEmptyMapping writes the keys under a key that has no value (`captcha:`): as block lines right
// below it, indented two columns more.
func fillEmptyMapping(doc *Doc, src []byte, k *yaml.Node, rest []string, value any) ([]byte, error) {
	text, err := nestedBlock(rest, k.Column-1+2, value)
	if err != nil {
		return nil, err
	}
	at := doc.offset(k.Line) // the line after the key's
	return splice(src, at, at, ensureNL(src[:at], text)), nil
}

func flowNested(segs []string, value any) (string, error) {
	t, err := scalarText(value, true, 0)
	if err != nil {
		return "", err
	}
	out := keyScalar(segs[len(segs)-1], true) + ": " + t
	for i := len(segs) - 2; i >= 0; i-- {
		out = keyScalar(segs[i], true) + ": {" + out + "}"
	}
	return out, nil
}

// insertFlow adds `key: value` before the closing brace of the one-line flow mapping parent.
func insertFlow(doc *Doc, src []byte, parent *yaml.Node, segs []string, value any) ([]byte, error) {
	if maxLine(parent) != parent.Line {
		return nil, fmt.Errorf("%w: a mapping in flow style over several lines; edit it by hand", ErrUnsupported)
	}
	line := doc.line(parent.Line - 1)
	open := byteCol(line, parent.Column-1)
	if open >= len(line) || line[open] != '{' {
		return nil, fmt.Errorf("%w: cannot find the mapping on its line; edit it by hand", ErrUnsupported)
	}
	end, depth := -1, 0
scan:
	for i := open; i < len(line); i++ {
		switch line[i] {
		case '"', '\'':
			c, ok := closeQuote(line, i)
			if !ok {
				break scan
			}
			i = c
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				end = i
				break scan
			}
		}
	}
	if end < 0 {
		return nil, fmt.Errorf("%w: the mapping is not closed on its line; edit it by hand", ErrUnsupported)
	}
	text, err := flowNested(segs, value)
	if err != nil {
		return nil, err
	}
	if len(parent.Content) > 0 {
		text = ", " + text
	}
	// put it right after the last item, before any spaces that precede the brace
	at := end
	for at > open+1 && line[at-1] == ' ' {
		at--
	}
	base := doc.offset(parent.Line - 1)
	return splice(src, base+at, base+at, text), nil
}
