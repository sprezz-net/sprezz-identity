package http

import (
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/views/public"
)

const (
	// messageBodyTooLarge is what a person is told on a page. It names no limit and no field.
	messageBodyTooLarge = "The request is too large."
	// messageUnsupportedBody is what is said to a form that is sent as multipart.
	messageUnsupportedBody = "This kind of request is not supported."
)

// bodyGate limits what a client may send in the body of a request. It is shared by pointer, like the rate gate: the
// adapter is built before the limits are known to it, and until then a gate that was never configured uses the limits of
// a fresh server, so no request is ever read without a cap.
type bodyGate struct {
	limits port.BodyLimits
	// rates, when set, counts every request the gate refuses against the address that sent it.
	rates *rateGate
}

// defaultBodyLimits are used when nothing configures the gate. They are the defaults of the configuration.
func defaultBodyLimits() port.BodyLimits {
	return port.BodyLimits{
		Default: 64 << 10, OAuth: 64 << 10, Registration: 64 << 10, Form: 16 << 10, Admin: 256 << 10, MaxFormFields: 200,
	}
}

func newBodyGate() *bodyGate { return &bodyGate{limits: defaultBodyLimits()} }

func (g *bodyGate) configure(l port.BodyLimits) { g.limits = l }

// countRefusals makes a client that keeps sending what the gate refuses pay for it: past the rule the answer is a 429
// before the request is looked at, so sending oversized bodies is not free.
func (g *bodyGate) countRefusals(rates *rateGate) { g.rates = rates }

// middleware caps every request before anything reads it.
//
//   - A request that declares a body larger than its limit is refused at once, before a byte of it is read.
//   - Otherwise the body is wrapped in http.MaxBytesReader with the real ResponseWriter, which makes net/http close the
//     connection after the answer instead of reading on through the rest of an oversized upload. A body that has no
//     declared length (chunked) is cut off when it reaches the limit, and the reader that was asked for it sees the error.
//   - multipart/form-data is refused. No handler parses it, and ParseMultipartForm would hold 32 MiB in memory by default.
//   - A query string with more fields than allowed is refused, because it is parsed on every request.
//
// It runs first in the chain, ahead of the tenant lookup and of client authentication, which parses the form of every
// OAuth request and ignores what it cannot read.
func (g *bodyGate) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		class := port.ClassOfPath(r.URL.Path)
		if over, wait := g.overRefusalLimit(r); over {
			if wantsJSON(class) {
				refuseJSON(w, wait)
			} else {
				refusePage(w, r, wait)
			}
			return
		}
		limit := g.limits.For(class)

		if r.ContentLength > limit {
			g.refuseTooLarge(w, r, class)
			return
		}
		if isMultipart(r) {
			g.refuseUnsupported(w, r, class)
			return
		}
		if strings.Count(r.URL.RawQuery, "&")+1 > g.limits.MaxFormFields && r.URL.RawQuery != "" {
			g.refuseTooLarge(w, r, class)
			return
		}

		if r.Body != nil && r.Body != http.NoBody {
			body := http.MaxBytesReader(w, r.Body, limit)
			if isURLEncodedForm(r) {
				// Only a form has fields to count; the "&" of a JSON string is not a separator.
				body = (&fieldCountingBody{ReadCloser: body}).forFields(g.limits.MaxFormFields)
			}
			r.Body = body
		}
		next.ServeHTTP(w, r)
	})
}

// oversizedKey is what is counted for a client that sends what the gate refuses.
func (g *bodyGate) oversizedKey(r *http.Request) string {
	return keyOf("oversized_request", g.rates.address(r))
}

// overRefusalLimit asks, without counting, whether the sender has already been refused too often, and if so for how long
// to wait.
func (g *bodyGate) overRefusalLimit(r *http.Request) (bool, time.Duration) {
	if g.rates == nil {
		return false, 0
	}
	ok, wait := g.rates.within(r.Context(), "oversized_request", g.oversizedKey(r), g.rates.rules().Oversized)
	return !ok, wait
}

// noteRefusal spends one event of the sender for a request that was refused.
func (g *bodyGate) noteRefusal(r *http.Request) {
	if g.rates != nil {
		g.rates.count(r.Context(), "oversized_request", g.oversizedKey(r), g.rates.rules().Oversized)
	}
}

func isURLEncodedForm(r *http.Request) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get(model.HeaderContentType))
	return err == nil && mediaType == "application/x-www-form-urlencoded"
}

func isMultipart(r *http.Request) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get(model.HeaderContentType))
	return err == nil && strings.HasPrefix(mediaType, "multipart/")
}

// refuseTooLarge answers a request whose body or query is over its limit: 413, as JSON for the API endpoints and as a
// page for a browser.
func (g *bodyGate) refuseTooLarge(w http.ResponseWriter, r *http.Request, class port.BodyClass) {
	slog.Warn("request refused: body too large", "path", r.URL.Path, "declared_length", r.ContentLength, "limit", g.limits.For(class))
	g.auditOversized(r, class, http.StatusRequestEntityTooLarge, "too_large")
	g.refuse(w, r, class, http.StatusRequestEntityTooLarge, messageBodyTooLarge)
}

func (g *bodyGate) refuseUnsupported(w http.ResponseWriter, r *http.Request, class port.BodyClass) {
	slog.Warn("request refused: multipart body", "path", r.URL.Path)
	g.auditOversized(r, class, http.StatusUnsupportedMediaType, "unsupported_media_type")
	g.refuse(w, r, class, http.StatusUnsupportedMediaType, messageUnsupportedBody)
}

func (g *bodyGate) refuse(w http.ResponseWriter, r *http.Request, class port.BodyClass, status int, message string) {
	g.noteRefusal(r)
	w.Header().Set("Connection", "close") // the rest of the body is not read, so the connection is not reused
	w.Header().Set("Cache-Control", "no-store")
	if wantsJSON(class) {
		w.Header().Set(model.HeaderContentType, model.ContentTypeJSON)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error":"invalid_request","error_description":"` + message + `"}`))
		return
	}
	w.Header().Set(model.HeaderContentType, model.ContentTypeHTML)
	w.WriteHeader(status)
	_ = public.Error(message).Render(r.Context(), w)
}

// wantsJSON is whether the endpoints of a class are API endpoints, which are answered in JSON.
func wantsJSON(class port.BodyClass) bool {
	return class == port.BodyClassOAuth || class == port.BodyClassRegistration
}

// isBodyTooLarge reports whether an error from reading a request body is the cap of the gate.
func isBodyTooLarge(err error) bool {
	var tooLarge *http.MaxBytesError
	return errors.As(err, &tooLarge)
}
