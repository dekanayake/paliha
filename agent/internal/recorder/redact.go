// Package recorder keeps, per pod, the recent events and inbound requests
// the attack recorder attaches to a violation. Secrets are redacted on the
// node, before anything is sent.
package recorder

import (
	"bytes"
	"regexp"
)

const redacted = "[REDACTED]"

var (
	// Header lines whose whole value is a credential.
	secretHeader = regexp.MustCompile(`(?im)^((?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token)[ \t]*:[ \t]*)[^\r\n]*`)
	// key=value in a query string or form body.
	secretParam = regexp.MustCompile(`(?i)((?:^|[?&\s])(?:access_token|refresh_token|id_token|token|password|passwd|pwd|secret|client_secret|api_key|apikey|session|sessionid)=)[^&\s]*`)
	// "key": "value" in JSON.
	secretJSON = regexp.MustCompile(`(?i)("(?:access_token|refresh_token|id_token|token|password|passwd|secret|client_secret|api_key|apikey)"\s*:\s*)"(?:[^"\\]|\\.)*"`)
)

// Redact replaces credential values in an HTTP request (or any text).
func Redact(b []byte) []byte {
	b = secretHeader.ReplaceAll(b, []byte("${1}"+redacted))
	b = secretParam.ReplaceAll(b, []byte("${1}"+redacted))
	b = secretJSON.ReplaceAll(b, []byte(`${1}"`+redacted+`"`))
	return b
}

// IsHTTPRequestStart reports whether b starts an HTTP/1.x request.
func IsHTTPRequestStart(b []byte) bool {
	for _, m := range []string{"GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "HEAD ", "OPTIONS "} {
		if bytes.HasPrefix(b, []byte(m)) {
			return true
		}
	}
	return false
}
