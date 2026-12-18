package recorder

import (
	"bytes"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	MaxEvents      = 256      // per pod
	MaxRequests    = 8        // per pod
	MaxRequestSize = 16 << 10 // bytes kept per request
	joinWindow     = 2 * time.Second
)

// Event is one thing the agent saw a pod do.
type Event struct {
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"` // exec | lib | jar | module | write | connect | func | violation
	Detail string    `json:"detail"`
	PID    uint32    `json:"pid,omitempty"`
}

// Request is inbound data read from a socket, redacted. Body holds text;
// binary data is kept base64 in Raw instead.
type Request struct {
	Time      time.Time `json:"time"`
	PID       uint32    `json:"pid"`
	HTTP      bool      `json:"http"`
	Text      string    `json:"text,omitempty"`
	Raw       []byte    `json:"raw,omitempty"`
	Truncated bool      `json:"truncated,omitempty"`

	fd   uint32
	last time.Time
	buf  []byte
}

// Record is what is attached to a violation.
type Record struct {
	Events   []Event   `json:"events"`
	Requests []Request `json:"requests"`
}

type pod struct {
	events   []Event // ring, oldest first after Snapshot
	next     int
	requests []*Request
}

// Recorder holds rings for every pod on the node.
type Recorder struct {
	mu   sync.Mutex
	pods map[string]*pod
}

func New() *Recorder { return &Recorder{pods: map[string]*pod{}} }

func (r *Recorder) get(uid string) *pod {
	p := r.pods[uid]
	if p == nil {
		p = &pod{}
		r.pods[uid] = p
	}
	return p
}

// AddEvent appends to the pod's ring of the last MaxEvents events.
func (r *Recorder) AddEvent(podUID string, e Event) {
	if podUID == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.get(podUID)
	if len(p.events) < MaxEvents {
		p.events = append(p.events, e)
		return
	}
	p.events[p.next] = e
	p.next = (p.next + 1) % MaxEvents
}

// AddRead adds data a pod read from a socket. A read that starts an HTTP
// request, or comes from another pid/fd or after a pause, starts a new
// request; otherwise it continues the last one (headers and body often
// arrive in separate reads).
func (r *Recorder) AddRead(podUID string, pid, fd uint32, at time.Time, data []byte) {
	if podUID == "" || len(data) == 0 {
		return
	}
	// Kubelet health checks arrive every few seconds; they would push real
	// requests out of the ring.
	if IsHTTPRequestStart(data) && bytes.Contains(data, []byte("\nUser-Agent: kube-probe/")) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.get(podUID)
	var cur *Request
	if n := len(p.requests); n > 0 {
		last := p.requests[n-1]
		if last.PID == pid && last.fd == fd && at.Sub(last.last) < joinWindow && !IsHTTPRequestStart(data) {
			cur = last
		}
	}
	if cur == nil {
		cur = &Request{Time: at, PID: pid, fd: fd, HTTP: IsHTTPRequestStart(data)}
		p.requests = append(p.requests, cur)
		if len(p.requests) > MaxRequests {
			p.requests = p.requests[1:]
		}
	}
	cur.last = at
	room := MaxRequestSize - len(cur.buf)
	if len(data) > room {
		data, cur.Truncated = data[:room], true
	}
	cur.buf = append(cur.buf, data...)
}

// Snapshot returns the pod's recent events (oldest first) and requests,
// redacted.
func (r *Recorder) Snapshot(podUID string) Record {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.pods[podUID]
	if p == nil {
		return Record{}
	}
	rec := Record{Events: make([]Event, 0, len(p.events))}
	rec.Events = append(rec.Events, p.events[p.next:]...)
	rec.Events = append(rec.Events, p.events[:p.next]...)
	for _, q := range p.requests {
		out := Request{Time: q.Time, PID: q.PID, HTTP: q.HTTP, Truncated: q.Truncated}
		b := Redact(append([]byte(nil), q.buf...))
		if utf8.Valid(b) {
			out.Text = string(b)
		} else {
			out.Raw = b
		}
		rec.Requests = append(rec.Requests, out)
	}
	return rec
}

// Prune drops pods that are gone.
func (r *Recorder) Prune(alive func(string) bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for uid := range r.pods {
		if !alive(uid) {
			delete(r.pods, uid)
		}
	}
}
