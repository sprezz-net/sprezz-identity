package http

import (
	"io"
	"net/http"
)

// errTooManyFields is what a body reader reports when a form has more fields than the limit. It wraps the error that
// http.MaxBytesReader gives, so that code which looks for an oversized body (isBodyTooLarge) sees this as one too.
var errTooManyFields = &http.MaxBytesError{Limit: 0}

// fieldCountingBody counts the fields of a url-encoded form as it is read, and fails the read when there are more than
// the request's limit. It leaves the bytes alone: a JSON body, which has no '&', is never affected.
//
// A form of 64 KiB can hold over 30,000 fields of one letter each, and parsing them costs CPU and memory long before the
// bytes add up to anything. net/http has no limit on the number of fields, so this is where it is made.
type fieldCountingBody struct {
	io.ReadCloser
	fields int
	limit  int
}

func (b *fieldCountingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if b.limit > 0 {
		for _, c := range p[:n] {
			if c == '&' {
				b.fields++
			}
		}
		// n separators make n+1 fields.
		if b.fields+1 > b.limit {
			return n, errTooManyFields
		}
	}
	return n, err
}

// forFields gives the reader the field limit of the request it belongs to.
func (b *fieldCountingBody) forFields(limit int) *fieldCountingBody {
	b.limit = limit
	return b
}
