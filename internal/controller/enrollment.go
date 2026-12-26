package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/probelabs/miso/internal/deployment"
)

// Only operator-selected slots can be requested. Removing a slot from Pool
// prevents its recovery on restart. Never recycle a slot or its files.
type PoolSlot struct{ Slot, Generation, IP string }
type EnrollmentConfig struct {
	Pool    []PoolSlot
	Retired []string       `json:",omitempty"`
	Pilot   *PilotIdentity `json:",omitempty"`
}

// Retired slots remain in the deployment inventory. Never restore their
// reservations, authorize a guest or allocate the slot to a different user.
func (c *EnrollmentConfig) available() []PoolSlot {
	return slices.DeleteFunc(slices.Clone(c.Pool), func(slot PoolSlot) bool {
		return slices.Contains(c.Retired, slot.Slot)
	})
}

// PilotIdentity is accepted only by the dedicated single-seat controller.
// Values come from the operator's trusted configuration, never the request.
type PilotIdentity struct {
	Login, Node string
	UserID      int64
}

var pilotNode = regexp.MustCompile("^[A-Za-z0-9_-]{1,128}$")

func (p PilotIdentity) valid() bool {
	return p.Login == deployment.PilotLogin && login.MatchString(p.Login) && p.UserID > 0 && pilotNode.MatchString(p.Node)
}

func (p PilotIdentity) matches(login, node string, userID int64) bool {
	return p == (PilotIdentity{Login: login, Node: node, UserID: userID})
}

// Require each exact field once. Reject aliases, duplicate keys and unknown
// properties rather than silently accepting a partial identity.
func (p *PilotIdentity) UnmarshalJSON(data []byte) error {
	var v PilotIdentity
	fields := map[string]any{"Login": &v.Login, "Node": &v.Node, "UserID": &v.UserID}
	d := json.NewDecoder(bytes.NewReader(data))
	invalid := errors.New("invalid pilot identity")
	if first, err := d.Token(); err != nil || first != json.Delim('{') {
		return invalid
	}
	for d.More() {
		k, err := d.Token()
		key, ok := k.(string)
		if err != nil || !ok || fields[key] == nil || d.Decode(fields[key]) != nil {
			return invalid
		}
		delete(fields, key)
	}
	if last, err := d.Token(); err != nil || last != json.Delim('}') || len(fields) != 0 || !v.valid() {
		return invalid
	}
	*p = v
	return nil
}

func validSlot(slot, gen, addr string) bool {
	ip, err := netip.ParseAddr(addr)
	return err == nil && netip.MustParsePrefix(deployment.PrimaryNetwork+".128/26").Contains(ip) && ip.As4()[3] >= 132 && ip.As4()[3] <= 190 && name.MatchString(slot) && name.MatchString(gen)
}
func (c Config) validatePool(seen map[string]bool) error {
	if c.Enrollment == nil {
		return nil
	}
	slots := c.Enrollment.Pool
	if len(slots) == 0 || len(slots)+len(c.Seats) > maxFleetSize {
		return errors.New("invalid enrollment capacity")
	}
	for _, s := range slots {
		if !validSlot(s.Slot, s.Generation, s.IP) {
			return errors.New("invalid enrollment slot")
		}
		for _, k := range []string{"slot/" + s.Slot, "alias/" + s.Slot + "-" + s.Generation, s.IP} {
			if seen[k] {
				return errors.New("duplicate enrollment slot")
			}
			seen[k] = true
		}
	}
	return nil
}

type deviceRequest struct {
	Certificate string `json:"client_cert_pem"`
	SSH         string `json:"ssh_public_key"`
}
type claim struct {
	PoolSlot
	Owner, Size, Login, Node string
	UserID                   int64
}
type reservation struct {
	Seat    claim         `json:"seat"`
	Device  deviceRequest `json:"device"`
	Tailnet string        `json:"tailnet"`
}
type provisioned struct {
	Seat      Seat   `json:"seat"`
	HostKey   string `json:"ssh_host_public_key"`
	GuestCert string `json:"guest_cert_pem"`
}

func validSSH(s string, other []byte) bool {
	const prefix = "ssh-ed25519 "
	raw, err := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(s, prefix))
	return err == nil && len(raw) == 51 && bytes.Equal(raw[:19], []byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20")) &&
		!bytes.Equal(raw[19:], other) && prefix+base64.StdEncoding.EncodeToString(raw) == s
}

// TLS 1.3 CertificateVerify already proves possession against a fresh
// transcript. No session tickets, application bearer token or reusable code.
func (d deviceRequest) fingerprint() string {
	b, rest := pem.Decode([]byte(d.Certificate))
	if b == nil || len(rest) != 0 || b.Type != "CERTIFICATE" || len(b.Headers) != 0 || string(pem.EncodeToMemory(b)) != d.Certificate {
		return ""
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return ""
	}
	k, ok := c.PublicKey.(ed25519.PublicKey)
	if !ok || !c.BasicConstraintsValid || c.IsCA || len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth ||
		len(c.Extensions) != 3 || len(c.DNSNames) != 1 || c.DNSNames[0] != "device.internal" || c.Subject.String() != "CN=device.internal" ||
		c.NotAfter.Sub(c.NotBefore) > 30*24*time.Hour+5*time.Minute || !c.NotAfter.After(c.NotBefore) ||
		c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) != nil || !validSSH(d.SSH, k) {
		return ""
	}
	// Expired persisted requests still reserve their original slot. Expiry
	// is checked on all incoming TLS connections, including enrollment.
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

type Enrollment struct {
	service                             *Service
	config                              Config
	requests, ready, address, serverPEM string
	mu                                  sync.Mutex
	claims                              map[string]reservation
	active                              map[string]provisioned
}

func readRecord(path string, dst any) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0037 != 0 || info.Size() > 16384 {
		return errors.New("invalid enrollment file")
	}
	data, err := io.ReadAll(io.LimitReader(f, 16385))
	if err != nil || len(data) > 16384 {
		return errors.New("invalid enrollment file")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("invalid enrollment data")
	}
	return nil
}

// Publish whole files. Link provides no-clobber semantics across retries.
// Only the time-limited authorization heartbeat may be replaced.
func publishRecord(path string, data []byte, replace bool) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".pending-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(0640)
	}
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if replace {
		err = os.Rename(f.Name(), path)
	} else {
		err = os.Link(f.Name(), path)
		if err == nil {
			err = os.Remove(f.Name())
		}
	}
	if err != nil {
		return err
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}

// NewEnrollment restores reservations, never their authorization. A restarted
// worker needs a recent authenticated poll before creating any infrastructure.
func (s *Service) NewEnrollment(c Config, dir, address, serverPEM string) (*Enrollment, error) {
	if c.Enrollment == nil || c.validate() != nil || serverPEM == "" ||
		c.Tailnet != s.tailnet || c.ControllerIP != s.ip || !slices.Equal(s.pool, c.Enrollment.available()) ||
		(c.Enrollment.Pilot != nil && *c.Enrollment.Pilot != s.pilot) {
		return nil, errors.New("invalid enrollment configuration")
	}
	a, err := netip.ParseAddrPort(address)
	if err != nil || a.Port() != 443 || !netip.MustParsePrefix("100.64.0.0/10").Contains(a.Addr()) {
		return nil, errors.New("invalid enrollment controller")
	}
	e := &Enrollment{service: s, config: c, requests: filepath.Join(dir, "requests"), ready: filepath.Join(dir, "ready"), address: address, serverPEM: serverPEM, claims: map[string]reservation{}, active: map[string]provisioned{}}
	for _, d := range []string{e.requests, e.ready} {
		f, err := os.Lstat(d)
		if err != nil || !f.IsDir() || f.Mode().Perm()&0027 != 0 {
			return nil, errors.New("invalid enrollment exchange directory")
		}
	}
	for _, slot := range s.pool {
		var q reservation
		err := readRecord(filepath.Join(e.requests, slot.Slot+".json"), &q)
		if errors.Is(err, os.ErrNotExist) {
			// Never reallocate if the worker still has a result for this slot.
			if _, err := os.Lstat(filepath.Join(e.ready, slot.Slot+".json")); !errors.Is(err, os.ErrNotExist) {
				return nil, errors.New("orphaned ready record")
			}
			continue
		}
		if s.pilot != (PilotIdentity{}) && !s.pilot.matches(q.Seat.Login, q.Seat.Node, q.Seat.UserID) {
			return nil, errors.New("reservation outside pilot identity")
		}
		if err != nil || q.Tailnet != c.Tailnet || q.Seat.PoolSlot != slot || q.Seat.Size != "standard" || len(q.Seat.Owner) != 32 || !owner.MatchString(q.Seat.Owner) || !login.MatchString(q.Seat.Login) || q.Seat.Node == "" || q.Seat.UserID <= 0 || q.Device.fingerprint() == "" || e.conflicts(q) {
			return nil, errors.New("corrupt or conflicting enrollment")
		}
		e.claims[slot.Slot] = q
	}
	return e, nil
}

func (e *Enrollment) conflicts(q reservation) bool {
	a := q.Seat
	for _, b := range e.config.Seats {
		if a.UserID == b.UserID || a.Node == b.Node || strings.EqualFold(a.Login, b.Login) || a.Owner == b.Owner || q.Device.fingerprint() == b.DeviceSHA256 {
			return true
		}
	}
	for _, r := range e.claims {
		b := r.Seat
		if a.UserID == b.UserID || a.Node == b.Node || strings.EqualFold(a.Login, b.Login) || a.Owner == b.Owner || q.Device.Certificate == r.Device.Certificate || q.Device.SSH == r.Device.SSH {
			return true
		}
	}
	return false
}

func (e *Enrollment) reserve(q reservation) (reservation, int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, r := range e.claims {
		if q.Seat.UserID == r.Seat.UserID && q.Seat.Node == r.Seat.Node && q.Seat.Login == r.Seat.Login && q.Device == r.Device {
			return r, http.StatusAccepted
		}
	}
	if e.conflicts(q) {
		return q, http.StatusConflict
	}
	for _, slot := range e.service.pool {
		if _, ok := e.claims[slot.Slot]; ok {
			continue
		}
		q.Seat.PoolSlot = slot
		data, err := json.Marshal(q)
		if err != nil || publishRecord(filepath.Join(e.requests, slot.Slot+".json"), data, false) != nil {
			return q, http.StatusServiceUnavailable
		}
		e.claims[slot.Slot] = q
		e.event(q.Seat, "reserved")
		return q, http.StatusAccepted
	}
	return q, http.StatusTooManyRequests
}

func (e *Enrollment) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "POST" || r.URL.RequestURI() != "/v1/enroll" || r.Header.Get("Content-Type") != "application/json" {
		http.NotFound(w, r)
		return
	}
	id := certificateID(r.TLS)
	if id == "" || r.TLS.DidResume {
		w.WriteHeader(403)
		return
	}
	var d deviceRequest
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil || json.Unmarshal(data, &d) != nil || d.fingerprint() != id {
		w.WriteHeader(400)
		return
	}
	// The client sends exactly the canonical public request. In particular no
	// e-mail, destination, pool choice, extra properties or duplicate keys.
	canonical, _ := json.Marshal(d)
	if !bytes.Equal(data, canonical) {
		w.WriteHeader(400)
		return
	}
	p := currentPeer(r.Context(), e.service.who, r.RemoteAddr)
	if p == nil {
		w.WriteHeader(403)
		return
	}
	allowed := p.CapMap.HasCapability(enrollmentCapability)
	if pilot := e.service.pilot; pilot != (PilotIdentity{}) {
		allowed = pilot.matches(p.UserProfile.LoginName, string(p.Node.StableID), int64(p.UserProfile.ID))
	}
	if !allowed {
		w.WriteHeader(403)
		return
	}
	var token [16]byte
	rand.Read(token[:])
	q, code := e.reserve(reservation{Seat: claim{Owner: hex.EncodeToString(token[:]), Size: "standard", Login: p.UserProfile.LoginName, Node: string(p.Node.StableID), UserID: int64(p.UserProfile.ID)}, Device: d, Tailnet: e.config.Tailnet})
	if code != http.StatusAccepted {
		w.WriteHeader(code)
		return
	}
	slot := q.Seat.Slot
	e.mu.Lock()
	result, ok := e.active[slot]
	admitted := len(e.active)
	e.mu.Unlock()
	if !ok {
		if err := publishRecord(filepath.Join(e.requests, slot+".lease"), []byte(strconv.FormatInt(time.Now().Unix(), 10)), true); err != nil {
			w.WriteHeader(503)
			return
		}
		var stamp int64
		if readRecord(filepath.Join(e.ready, slot+".error"), &stamp) == nil && stamp >= time.Now().Unix()-90 {
			w.WriteHeader(503)
			return
		}
		w.Header().Set("Miso-Admissions", strconv.Itoa(admitted))
		w.WriteHeader(202)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"slot": slot, "generation": q.Seat.Generation, "address": e.address, "server_ca_pem": e.serverPEM, "client_cert_pem": d.Certificate, "ssh_host_public_key": result.HostKey})
}

// Reconcile also restores monitoring for workstations whose laptop is offline.
func (e *Enrollment) Reconcile(ctx context.Context) {
	e.mu.Lock()
	var pending []reservation
	for slot, q := range e.claims {
		if _, ok := e.active[slot]; !ok {
			pending = append(pending, q)
		}
	}
	e.mu.Unlock()
	for _, q := range pending {
		var out provisioned
		err := readRecord(filepath.Join(e.ready, q.Seat.Slot+".json"), &out)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		expected := Seat{Slot: q.Seat.Slot, Generation: q.Seat.Generation, Owner: q.Seat.Owner, IP: q.Seat.IP, Size: q.Seat.Size, Node: q.Seat.Node, Login: q.Seat.Login, UserID: q.Seat.UserID, Instance: out.Seat.Instance, DeviceSHA256: q.Device.fingerprint()}
		if err != nil || out.Seat != expected || !validSSH(out.HostKey, nil) || out.HostKey == q.Device.SSH {
			slog.Error("unexpected enrollment result", "slot", q.Seat.Slot)
			continue
		}
		check, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = e.service.AddSeat(check, out.Seat, out.GuestCert)
		cancel()
		if err != nil {
			slog.Warn("workstation admission pending", "slot", q.Seat.Slot)
			continue
		}
		e.mu.Lock()
		e.active[q.Seat.Slot] = out
		e.mu.Unlock()
		e.event(q.Seat, "admitted")
	}
}
func (e *Enrollment) Run(ctx context.Context) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		e.Reconcile(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
