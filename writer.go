package bluemonday

import (
	"io"
	"unsafe"
)

type stringWriter struct {
	io.Writer
}

var _ io.StringWriter = (*stringWriter)(nil)

func (a *stringWriter) WriteString(s string) (int, error) {
	n := len(s)
	if n == 0 {
		return 0, nil
	}

	b := unsafe.Slice(unsafe.StringData(s), n)
	return a.Write(b) //nolint:wrapcheck // call forwarder
}
