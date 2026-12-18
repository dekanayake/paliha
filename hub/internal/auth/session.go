package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Sessions are signed cookies: base64(JSON) "." base64(HMAC-SHA256). The
// hub keeps no session table, so any replica can check them.
type sessionCodec struct{ key []byte }

type session struct {
	User    User  `json:"u"`
	Expires int64 `json:"exp"`
}

func (c sessionCodec) encode(v any) string {
	b, _ := json.Marshal(v)
	p := base64.RawURLEncoding.EncodeToString(b)
	m := hmac.New(sha256.New, c.key)
	m.Write([]byte(p))
	return p + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (c sessionCodec) decode(s string, v any) error {
	p, sig, ok := strings.Cut(s, ".")
	if !ok {
		return errors.New("malformed")
	}
	want, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil {
		return err
	}
	m := hmac.New(sha256.New, c.key)
	m.Write([]byte(p))
	if !hmac.Equal(want, m.Sum(nil)) {
		return errors.New("bad signature")
	}
	b, err := base64.RawURLEncoding.DecodeString(p)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func (c sessionCodec) user(cookie string, now time.Time) (User, bool) {
	var s session
	if c.decode(cookie, &s) != nil || now.Unix() > s.Expires {
		return User{}, false
	}
	return s.User, true
}
