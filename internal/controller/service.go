package controller

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/probelabs/miso/internal/guest"
	"github.com/probelabs/miso/internal/policy"
)

type request struct {
	Preferences *policy.Preferences `json:"preferences,omitempty"`
	Generation  string              `json:"generation"`
	Seconds     int                 `json:"seconds,omitempty"`
	Size        string              `json:"size,omitempty"`
}
type result struct {
	Policy         *policy.Effective `json:"policy,omitempty"`
	sleepRequested bool
	Power          string       `json:"power"`
	Guest          guest.Status `json:"guest"`
	Size           string       `json:"size"`
	Request        string       `json:"request,omitempty"`
	RequestedSize  string       `json:"requested_size,omitempty"`
	RequestedAt    time.Time    `json:"requested_at,omitzero"`
}

var errBusy = errors.New("busy")

type guestCall func(context.Context, string, any) (guest.Status, error)

func remote(s Seat, cert tls.Certificate, ca *x509.CertPool) guestCall {
	tr := &http.Transport{TLSClientConfig: &tls.Config{ServerName: s.Slot + "-" + s.Generation + ".internal", RootCAs: ca, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 8192}
	return func(ctx context.Context, path string, payload any) (guest.Status, error) {
		var st guest.Status
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		method := "GET"
		var body io.Reader
		if payload != nil {
			method = "POST"
			buf, err := json.Marshal(payload)
			if err != nil {
				return st, err
			}
			body = bytes.NewReader(buf)
		}
		req, err := http.NewRequestWithContext(ctx, method, "https://"+net.JoinHostPort(s.IP, "9443")+"/v1/"+path, body)
		if err != nil {
			return st, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := tr.RoundTrip(req)
		if err != nil {
			return st, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 && resp.StatusCode != 409 {
			return st, errors.New("guest unavailable")
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&st); err != nil || st.Generation != s.Generation {
			return guest.Status{}, errors.New("unexpected guest")
		}
		if resp.StatusCode == 409 {
			return st, errBusy
		}
		return st, nil
	}
}

type machine struct {
	guestPin       string
	transition     transition
	events         chan point
	sleepRequested bool
	wakeStarted    time.Time
	Seat
	gate                  chan struct{}
	call                  guestCall
	startAfter, requested time.Time
	tunnels               chan struct{} // bound both waiting and connected clients
	admitted              atomic.Int32
}
type Service struct {
	metrics             metricSink
	fleetMu             sync.RWMutex
	startMonitor        func(*machine)
	relayCert           tls.Certificate
	tailnet             string
	pool                []PoolSlot
	pilot               PilotIdentity
	banner              func(context.Context, string) bool
	fleet               map[string]*machine
	cloud               Cloud
	who                 Whois
	ip, dir, policyPath string
}

func New(c Config, cloud Cloud, who Whois, cert tls.Certificate, ca *x509.CertPool, dir string) (*Service, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	srv := &Service{fleet: map[string]*machine{}, cloud: cloud, who: who, ip: c.ControllerIP, dir: dir, tailnet: c.Tailnet, relayCert: cert}
	if c.Enrollment != nil {
		srv.pool = c.Enrollment.available()
		if c.Enrollment.Pilot != nil {
			srv.pilot = *c.Enrollment.Pilot
		}
	}
	for _, seat := range c.Seats {
		srv.fleet[seat.DeviceSHA256] = srv.newMachine(seat, ca)
	}
	return srv, nil
}

func (s *Service) act(ctx context.Context, m *machine, op string, q request) (result, error) {
	var r result
	select {
	case m.gate <- struct{}{}:
		defer func() { <-m.gate }()
	case <-ctx.Done():
		return r, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return r, err
	}
	// Preference writes have no cloud or power side effects, even when
	// the workstation is asleep. Only this route accepts a new policy.
	if op == "preferences" {
		var err error
		r.Policy, _, err = s.resolve(m, q.Preferences, time.Now())
		return r, err
	}
	if op == "hold" {
		limits, err := s.limits()
		if err != nil {
			return r, err
		}
		maxHold, _ := time.ParseDuration(limits.MaxHoldDuration)
		if q.Seconds > int(maxHold/time.Second) {
			return r, errLimit
		}
	}
	stateCtx, stop := context.WithTimeout(ctx, 5*time.Second)
	power, err := s.cloud.State(stateCtx, m.Seat)
	stop()
	if err != nil {
		return r, err
	}
	r.Power, r.Size = power, m.Size
	r.sleepRequested = m.sleepRequested
	var window guest.SleepWindow
	switch op {
	case "resize":
		if sizes[q.Size] == "" {
			return r, errBusy
		}
		change, err := s.requestChange(m, q.Size)
		if err != nil {
			return r, err
		}
		r.RequestedSize, r.RequestedAt = change.RequestedSize, change.RequestedAt
		r.Request = "recorded for operator review"
		if q.Size == m.Size {
			r.Request = "current size"
		}
		return r, nil
	case "status", "check", "open":
		r.Policy, window, err = s.resolve(m, nil, time.Now())
		if err != nil {
			m.transition = transition{}
			if op != "open" {
				return r, err
			}
			// Do not lock a developer out of a machine on a policy error.
			slog.Warn("idle policy unavailable", "slot", m.Slot)
			err = nil
		}
		change := m.pendingResize(s.dir)
		r.RequestedSize, r.RequestedAt = change.RequestedSize, change.RequestedAt
	case "create":
		r.Request = "already provisioned"
		return r, nil
	}
	switch power {
	case "stopped":
		if op == "open" && !time.Now().Before(m.startAfter) {
			m.requested = time.Now()
			m.startAfter = m.requested.Add(90 * time.Second)
			if err = s.cloud.Start(ctx, m.Seat); err != nil {
				m.startAfter = time.Now().Add(10 * time.Second)
				m.requested = time.Time{}
				return r, err
			}
			m.wakeStarted = m.requested
			r.Power = "pending"
		}
	case "stopping", "pending":
	case "running":
		if op == "open" {
			r.Guest, err = m.call(ctx, "attach", map[string]any{"device_ip": s.ip, "seconds": 90})
		} else if op == "hold" {
			r.Guest, err = m.call(ctx, "hold", map[string]int{"seconds": q.Seconds})
		} else {
			// SSH checks the guest identity and readiness here. Only a
			// successful TCP dial can request admission in relay.
			var timers any
			if op == "check" || op == "status" {
				timers = window
			}
			r.Guest, err = m.call(ctx, "status", timers)
			// Protect already-issued images that predate the in-guest check.
			r.Guest.CheckHeadroom()
			if op != "sleep" && r.Guest.Reason == "eligible" && time.Now().Before(m.transition.until) {
				r.Guest.Reason = "grace"
			}
			if err == nil && (op == "sleep" || op == "check" && r.Guest.Reason == "eligible" && r.Guest.Auto) {
				if r.Guest.Nonce == "" || m.admitted.Load() > 0 {
					r.Guest.Nonce = ""
					return r, errBusy
				}
				if op == "check" {
					// Recheck the operator file and schedule after guest I/O.
					_, latest, e := s.resolve(m, nil, time.Now())
					if e != nil || latest != window {
						r.Guest.Nonce = ""
						return r, errPolicy
					}
				}
				r.Guest, err = m.call(ctx, "sleep", map[string]any{"nonce": r.Guest.Nonce, "manual": op == "sleep"})
				if err == nil {
					m.trackSleep(s.dir, true)
					slog.Info("hibernate_requested", "slot", m.Slot, "manual", op == "sleep")
				}
			}
		}
		r.Guest.Nonce = ""
		if err == nil && r.Guest.State == "ready" && m.sleepRequested {
			if r.Guest.Resume == "warm" && r.Guest.Auto {
				m.event("HibernateSuccess", 1)
			} else {
				m.event("HibernateFailure", 1)
				if r.Guest.Resume == "cold" {
					m.event("ColdFallback", 1)
				}
			}
			m.trackSleep(s.dir, false)
		}
		m.expireWake()
		if err == nil && r.Guest.State == "ready" && !m.requested.IsZero() {
			m.event("ResumeSeconds", time.Since(m.requested).Seconds())
			slog.Info("ready", "slot", m.Slot, "elapsed_ms", time.Since(m.requested).Milliseconds(), "resume", r.Guest.Resume)
			m.requested = time.Time{}
		}
		return r, err
	default:
		return r, errors.New("unexpected power state")
	}
	if op != "status" && op != "open" && op != "check" {
		return r, errBusy
	}
	return r, nil
}

// Run installs a single monitor per machine. Sharing the publication lock
// with AddSeat covers assignments restored before or during service startup.
func (s *Service) Run(ctx context.Context) {
	s.fleetMu.Lock()
	defer s.fleetMu.Unlock()
	if s.startMonitor != nil {
		return
	}
	s.startMonitor = func(m *machine) { go s.monitor(ctx, m) }
	for _, m := range s.fleet {
		s.startMonitor(m)
	}
}

// Validated guest addresses end in .132 through .190. Spread the AWS
// queries and metrics subprocesses across the minute, one per second.
func nextSample(now time.Time, ip string) time.Time {
	second := netip.MustParseAddr(ip).As4()[3] - 132
	next := now.Truncate(time.Minute).Add(time.Duration(second) * time.Second)
	if !next.After(now) {
		next = next.Add(time.Minute)
	}
	return next
}

func (s *Service) monitor(ctx context.Context, m *machine) {
	var scheduled time.Time
	for {
		c, cancel := context.WithTimeout(ctx, 15*time.Second)
		r, err := s.act(c, m, "check", request{})
		cancel()
		m.publish(ctx, r, scheduled, s.metrics)
		st := r.Guest
		slog.Info("sample", "slot", m.Slot, "size", m.Size, "power", r.Power, "healthy", err == nil,
			"state", st.State, "awake", st.Reason, "auto", st.Auto, "cpu", st.CPU, "memory", st.Memory, "disk", st.Disk, "resume", st.Resume)
		scheduled = nextSample(time.Now(), m.IP)
		select {
		case <-time.After(time.Until(scheduled)):
		case <-ctx.Done():
			return
		}
	}
}

func (s *Service) VerifyDevice(cs tls.ConnectionState) error {
	if s.lookup(&cs) == nil {
		return errors.New("unenrolled certificate")
	}
	return nil
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()
	m := s.lookup(r.TLS)
	if m == nil || !m.allows(ctx, s.who, r.RemoteAddr, r.TLS) {
		http.Error(w, "forbidden", 403)
		return
	}
	op, ok := validRoute(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	var q request
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	d.DisallowUnknownFields()
	if d.Decode(&q) != nil || d.Decode(new(any)) != io.EOF || q.Generation != m.Generation ||
		(q.Preferences != nil) != (op == "preferences") || (q.Seconds != 0 && op != "hold") || (q.Size != "" && op != "resize") ||
		(op == "hold" && (q.Seconds < 1 || q.Seconds > 14400)) ||
		(op == "resize" && sizes[q.Size] == "") {
		http.Error(w, "invalid or stale request", 400)
		return
	}
	if op == "ssh" {
		select {
		case m.tunnels <- struct{}{}:
			defer func() { <-m.tunnels }()
		default:
			http.Error(w, "connection limit", 429)
			return
		}
	}
	out, err := s.act(ctx, m, op, q)
	if op == "open" && err == nil && out.Guest.State == "ready" && s.banner != nil {
		if !s.banner(ctx, m.IP) {
			http.Error(w, "ssh not ready", 503)
			return
		}
		select {
		case m.gate <- struct{}{}:
			m.expireWake()
			if !m.wakeStarted.IsZero() {
				m.event("SSHReadySeconds", time.Since(m.wakeStarted).Seconds())
				m.wakeStarted = time.Time{}
			}
			<-m.gate
		case <-ctx.Done():
			return
		}
	}
	if errors.Is(err, errPolicy) {
		http.Error(w, "idle policy unavailable", http.StatusFailedDependency)
		return
	}
	if errors.Is(err, errLimit) {
		http.Error(w, "outside hibernation policy", http.StatusUnprocessableEntity)
		return
	}
	if err != nil && !errors.Is(err, errBusy) {
		http.Error(w, "unavailable", 503)
		return
	}
	if op == "ssh" && err == nil && out.Guest.State == "ready" {
		s.relay(ctx, w, r, m)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err != nil || op == "ssh" {
		w.WriteHeader(409)
	}
	_ = json.NewEncoder(w).Encode(out)
}
