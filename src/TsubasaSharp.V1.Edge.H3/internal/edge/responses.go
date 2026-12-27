package edge

import (
	"io"
	"net/http"
	"strconv"
)

// writeStatus writes a fixed, header-free-of-input error response. Every
// authentication failure uses the identical 401 representation.
func writeStatus(w http.ResponseWriter, status int) {
	var body string
	switch status {
	case http.StatusBadRequest:
		body = "bad request\n"
	case http.StatusNotFound:
		body = "not found\n"
	case http.StatusUnauthorized:
		body = "unauthorized\n"
	case http.StatusRequestEntityTooLarge:
		body = "content too large\n"
	case http.StatusBadGateway:
		body = "bad gateway\n"
	case http.StatusServiceUnavailable:
		body = "service unavailable\n"
	case http.StatusGatewayTimeout:
		body = "gateway timeout\n"
	default:
		status = http.StatusInternalServerError
		body = "internal error\n"
	}
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	if status == http.StatusUnauthorized {
		h.Set("WWW-Authenticate", "Bearer")
	}
	if status == http.StatusServiceUnavailable {
		h.Set("Retry-After", "1")
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}
