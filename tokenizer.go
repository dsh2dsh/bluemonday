package bluemonday

import (
	"errors"
	"fmt"
	"io"
	"unsafe"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

var errTokenizer = errors.New("bluemonday: tokenizer")

type tokenizer struct {
	*html.Tokenizer

	w     io.StringWriter
	token Token

	addSpaces bool
	autoClose bool
	comments  bool
	unsafe    bool

	skipClosingTags []closingTag

	err error
}

type closingTag struct {
	Atom  atom.Atom
	Depth int
}

func newTokenizer(r io.Reader, w io.Writer) *tokenizer {
	self := &tokenizer{
		Tokenizer: html.NewTokenizer(r),

		token: Token{
			Token: html.Token{Attr: []html.Attribute{}},

			hideDepth: -1,
			index:     make(map[string]int),
		},
	}

	buff, ok := w.(io.StringWriter)
	if !ok {
		buff = &stringWriter{w}
	}
	self.w = buff
	return self
}

func (self *tokenizer) WithAddSpaces(addSpaces bool) *tokenizer {
	self.addSpaces = addSpaces
	return self
}

func (self *tokenizer) WithAutoClose(autoClose bool) *tokenizer {
	self.autoClose = autoClose
	return self
}

func (self *tokenizer) WithComments(comments bool) *tokenizer {
	self.comments = comments
	return self
}

func (self *tokenizer) WithUnsafe(unsafe bool) *tokenizer {
	self.unsafe = unsafe
	return self
}

func (self *tokenizer) NextToken() (*Token, error) {
	if self.err != nil {
		return nil, fmt.Errorf("%w: %w", errTokenizer, self.err)
	}

	if tt := self.Next(); tt != html.ErrorToken {
		return self.Token(), nil
	}

	err := self.Err()
	if errors.Is(err, io.EOF) {
		// End of input means end of processing
		return nil, nil
	}
	// Raw tokenizer error
	return nil, fmt.Errorf("%w: %w", errTokenizer, err)
}

func (self *tokenizer) Next() html.TokenType {
	t := &self.token

	switch t.Type {
	case html.StartTagToken:
		t.pushParent()
	case html.EndTagToken:
		t.popParent()
		self.validateClosingTags()
		if t.AutoClosed() {
			return t.Type
		}
	}

	t.Reset()
	t.Type = self.Tokenizer.Next()

	if t.Type == html.ErrorToken && self.closingDocument() {
		t.Type = html.EndTagToken
	}
	return t.Type
}

func (self *tokenizer) closingDocument() bool {
	return self.autoClose &&
		errors.Is(self.Tokenizer.Err(), io.EOF) &&
		self.token.ParentAtom() != 0
}

func (self *tokenizer) validateClosingTags() {
	t := &self.token
	for i := range self.skipClosingTags {
		if self.skipClosingTags[i].Depth > t.depth() {
			self.skipClosingTags = self.skipClosingTags[:i]
			break
		}
	}
}

func (self *tokenizer) Token() *Token {
	t := &self.token
	if self.closingDocument() {
		t.CloseParent()
		return t
	} else if t.RestoreAutoClosed() {
		return t
	}

	switch t.Type {
	case html.TextToken, html.CommentToken, html.DoctypeToken:
		t.Data = unsafeBytesToString(self.Text())

	case html.StartTagToken, html.SelfClosingTagToken, html.EndTagToken:
		name, moreAttr := self.TagName()
		t.DataAtom, t.Data = atomString(name)

		for moreAttr {
			var key, val []byte
			key, val, moreAttr = self.TagAttr()
			keyAtom, keyStr := atomString(key)
			if keyAtom == atom.Hidden {
				t.hide()
			}
			t.Attr = append(t.Attr,
				html.Attribute{Key: keyStr, Val: unsafeBytesToString(val)})
		}
		t.withComputedType()
	}

	autoClose := self.autoClose && t.Type == html.EndTagToken &&
		t.ParentAtom() != t.DataAtom
	if autoClose {
		t.AutoClose()
	}
	return t
}

// This conversion *does not* copy data. Note that casting via
// "(string)([]byte)" *does* copy data. Also note that you *should not* change
// the byte slice after conversion, because Go strings are treated as immutable.
// This would cause a segmentation violation panic.
//
// https://www.reddit.com/r/golang/comments/14xvgoj/converting_string_byte/
func unsafeBytesToString(b []byte) string {
	n := len(b)
	if n == 0 {
		return ""
	}
	return unsafe.String(unsafe.SliceData(b), n)
}

func atomString(b []byte) (atom.Atom, string) {
	if a := atom.Lookup(b); a != 0 {
		return a, a.String()
	}
	return 0, unsafeBytesToString(b)
}

func (self *tokenizer) SkipClosingTag() {
	t := &self.token
	if t.Type != html.StartTagToken {
		return
	}
	self.skipClosingTags = append(self.skipClosingTags, closingTag{
		Atom:  t.DataAtom,
		Depth: t.depth() + 1,
	})
}

func (self *tokenizer) Skipped() bool {
	t := &self.token
	switch {
	case t.Type != html.EndTagToken:
		return false
	case t.voidElement() || !t.hasParent():
		return true
	case len(self.skipClosingTags) == 0:
		return false
	}

	last := len(self.skipClosingTags) - 1
	if t.depth() > self.skipClosingTags[last].Depth {
		return false
	}

	for ; last >= 0; last-- {
		skip := &self.skipClosingTags[last]
		if skip.Atom == t.DataAtom {
			self.skipClosingTags = self.skipClosingTags[:last]
			return true
		}
	}
	return false
}

func (self *tokenizer) WriteComments() {
	// Comments are ignored by default
	if !self.comments {
		return
	}
	// But if allowed then write the comment out as-is
	self.WriteToken()
}

func (self *tokenizer) WriteToken() {
	self.writeString(self.token.String())
}

func (self *tokenizer) writeString(s string) {
	if _, err := self.w.WriteString(s); err != nil {
		self.err = fmt.Errorf("write string: %w", err)
	}
}

func (self *tokenizer) WriteText() {
	switch self.token.ParentAtom() {
	case atom.Script, atom.Style:
		// not encouraged, but if a policy allows JavaScript or CSS styles we
		// should not HTML escape it as that would break the output
		//
		// requires p.AllowUnsafe()
		if self.unsafe {
			self.writeString(self.token.Data)
		}
		return
	}

	// HTML escape the text
	self.WriteToken()
}

func (self *tokenizer) WriteSkipped() {
	if self.addSpaces {
		self.writeString(" ")
	}
}
