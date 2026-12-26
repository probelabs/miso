package controller

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/probelabs/miso/internal/deployment"
	"tailscale.com/tailcfg"
)

func teamConfig() Config {
	c := Config{Tailnet: "T", ControllerIP: teamControllerIP, Enrollment: &EnrollmentConfig{}}
	for n := 2; n <= 21; n++ {
		c.Enrollment.Pool = append(c.Enrollment.Pool, PoolSlot{fmt.Sprintf("miso%02d", n), "g1", fmt.Sprintf(deployment.TeamNetwork+".%d", 132+n)})
	}
	return c
}

func TestTeamStartup(t *testing.T) {
	base, fixed, _, _, _ := fixture(t)
	old := Config{Tailnet: base.tailnet, ControllerIP: base.ip, Seats: base.Seats()}
	pin := []byte(fleetPin(t, fixed.Seat, nil))
	for _, test := range []struct {
		cfg  Config
		pem  []byte
		host string
	}{
		{old, pin, deployment.PrimaryHost},
		{isolatedPilot(), nil, deployment.PilotHost},
		{teamConfig(), nil, deployment.TeamHost},
	} {
		got, roots, err := test.cfg.Startup(test.pem)
		if err != nil || got != test.host || roots == nil {
			t.Fatalf("%s: got hostname %q, err %v", test.host, got, err)
		}
		other := pin
		if len(test.pem) > 0 {
			other = nil
		}
		if _, _, err := test.cfg.Startup(other); err == nil {
			t.Errorf("%s accepted wrong guest trust", test.host)
		}
	}
	for label, change := range map[string]func(*Config){
		"tailnet":  func(c *Config) { c.Tailnet = "" },
		"old":      func(c *Config) { c.ControllerIP = old.ControllerIP },
		"isolated": func(c *Config) { c.ControllerIP = isolatedPilot().ControllerIP },
		"pilot":    func(c *Config) { c.Enrollment.Pilot = isolatedPilot().Enrollment.Pilot },
		"fixed":    func(c *Config) { c.Seats = old.Seats },
		"no pool":  func(c *Config) { c.Enrollment = nil },
		"short":    func(c *Config) { c.Enrollment.Pool = c.Enrollment.Pool[:19] },
		"long": func(c *Config) {
			c.Enrollment.Pool = append(c.Enrollment.Pool, PoolSlot{"miso22", "g1", deployment.TeamNetwork + ".154"})
		},
		"pilot slot":       func(c *Config) { c.Enrollment.Pool[0] = PoolSlot{"miso01", "g1", deployment.TeamNetwork + ".133"} },
		"duplicate":        func(c *Config) { c.Enrollment.Pool[19] = c.Enrollment.Pool[0] },
		"wrong subnet":     func(c *Config) { c.Enrollment.Pool[0].IP = deployment.PrimaryNetwork + ".134" },
		"wrong address":    func(c *Config) { c.Enrollment.Pool[19].IP = deployment.TeamNetwork + ".154" },
		"wrong generation": func(c *Config) { c.Enrollment.Pool[7].Generation = "g2" },
	} {
		cfg := teamConfig()
		change(&cfg)
		if _, _, err := cfg.Startup(nil); err == nil {
			t.Errorf("accepted %s", label)
		}
	}
}

func TestTeamEnrollmentAtCapacity(t *testing.T) {
	exerciseEnrollmentPool(t, teamConfig())
}

func TestTeamGrantAndDuplicateIdentity(t *testing.T) {
	t.Setenv(deployment.OTLPEnv, "")
	base, _, cloud, _, peer := fixture(t)
	cloud.power = "stopped"
	cfg := teamConfig()
	exchange := t.TempDir()
	for _, part := range []string{"requests", "ready"} {
		if err := os.Mkdir(filepath.Join(exchange, part), 0700); err != nil {
			t.Fatal(err)
		}
	}
	start := func() (*Enrollment, error) {
		s, err := New(cfg, cloud, base.who, tls.Certificate{}, nil, base.dir)
		if err != nil {
			t.Fatal(err)
		}
		return s.NewEnrollment(cfg, exchange, "100.68.90.1:443", "controller")
	}
	e, err := start()
	if err != nil {
		t.Fatal(err)
	}
	d, conn := signupDevice(t)
	check := func(want int) {
		t.Helper()
		if got := signup(e, d, conn).Code; got != want {
			t.Fatalf("got HTTP %d, want %d", got, want)
		}
	}
	peer.UserProfile.LoginName = "pilot@" + deployment.Domain
	check(403)
	grant := tailcfg.PeerCapMap{deployment.Domain + "/miso": nil}
	peer.CapMap = grant
	peer.UserProfile.LoginName = "someone@other.invalid"
	check(403)
	if len(e.claims) != 0 {
		t.Fatal("ineligible login claimed team capacity")
	}
	peer.UserProfile.LoginName = "pilot@" + deployment.Domain
	check(202)
	reserved := e.claims["miso02"]
	q := reserved.Seat
	seat := Seat{Slot: q.Slot, Generation: q.Generation, Owner: q.Owner, IP: q.IP, Size: q.Size, Login: q.Login, Node: q.Node, UserID: q.UserID, DeviceSHA256: certificateID(conn), Instance: "i-00000000000000002"}
	pin := fleetPin(t, seat, nil)
	for _, change := range []func(*Seat){
		func(s *Seat) { s.Login = "bad@other.invalid" },
		func(s *Seat) { s.IP = deployment.PrimaryNetwork + ".134" },
		func(s *Seat) { s.Slot = "miso01" },
	} {
		bad := seat
		change(&bad)
		if e.service.AddSeat(t.Context(), bad, pin) == nil || cloud.stateCalls != 0 {
			t.Fatal("invalid admission reached cloud")
		}
	}
	host, _ := signupDevice(t)
	raw, err := json.Marshal(provisioned{seat, host.SSH, pin})
	if err != nil {
		t.Fatal(err)
	}
	if err := publishRecord(filepath.Join(e.ready, seat.Slot+".json"), raw, false); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		e.Reconcile(t.Context())
		check(200)
		// Fresh device material must never allocate another seat, even if
		// the original user changed machines or their login changed case.
		other, cert := signupDevice(t)
		for _, mode := range []string{"same account", "same login", "same node"} {
			peer.Node.StableID = "other"
			peer.Node.User, peer.UserProfile.ID = 4, 4
			peer.UserProfile.LoginName = "other@" + deployment.Domain
			switch mode {
			case "same account":
				peer.Node.User, peer.UserProfile.ID = 3, 3
			case "same login":
				peer.UserProfile.LoginName = "Pilot@" + deployment.Domain
			case "same node":
				peer.Node.StableID = "node1"
			}
			if signup(e, other, cert).Code != 409 || len(e.claims) != 1 || e.claims["miso02"] != reserved {
				t.Fatalf("%s: duplicate assignment", mode)
			}
		}
		peer.Node.StableID = "node1"
		peer.Node.User, peer.UserProfile.ID = 3, 3
		peer.UserProfile.LoginName = "pilot@" + deployment.Domain
		m := e.service.lookup(conn)
		if m == nil || !m.requireGrant || post(e.service, conn, "status", current).Code != 200 {
			t.Fatal("missing active grant")
		}
		peer.CapMap = nil
		check(403)
		before := cloud.stateCalls
		if m.allows(t.Context(), base.who, "100.70.0.1:2323", conn) || post(e.service, conn, "open", current).Code != 403 || cloud.stateCalls != before || cloud.starts != 0 {
			t.Fatal("revoked grant allowed control or active SSH")
		}
		peer.CapMap = grant
		e, err = start()
		if err != nil {
			t.Fatal(err)
		}
	}
	reserved.Tailnet = "foreign"
	raw, err = json.Marshal(reserved)
	if err != nil {
		t.Fatal(err)
	}
	if err := publishRecord(filepath.Join(e.requests, seat.Slot+".json"), raw, true); err != nil {
		t.Fatal(err)
	}
	if _, err := start(); err == nil {
		t.Fatal("recovered reservation from another tailnet")
	}
}

func TestRetiredTeamSlot(t *testing.T) {
	t.Setenv(deployment.OTLPEnv, "")
	base, _, cloud, _, peer := fixture(t)
	peer.UserProfile.LoginName = "pilot@" + deployment.Domain
	peer.CapMap = tailcfg.PeerCapMap{deployment.Domain + "/miso": nil}
	cfg := teamConfig()
	dir := t.TempDir()
	for _, sub := range []string{"requests", "ready"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	start := func() *Enrollment {
		s, err := New(cfg, cloud, base.who, tls.Certificate{}, nil, base.dir)
		if err != nil {
			t.Fatal(err)
		}
		e, err := s.NewEnrollment(cfg, dir, "100.68.90.1:443", "controller")
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	d, c := signupDevice(t)
	old := start()
	if signup(old, d, c).Code != 202 || old.claims["miso02"].Seat.Slot != "miso02" {
		t.Fatal("initial")
	}
	for _, r := range [][]string{{"miso02", "miso02"}, {"other"}} {
		cfg.Enrollment.Retired = r
		if cfg.validate() == nil {
			t.Fatal("bad retired list allowed")
		}
	}
	cfg.Enrollment.Retired = []string{"miso02"}
	for range 2 {
		e := start()
		if len(e.service.pool) != 19 || e.service.pool[0].Slot != "miso03" || len(cfg.Enrollment.Pool) != 20 {
			t.Fatal("inventory changed")
		}
		if signup(e, d, c).Code != 202 || len(e.claims) != 1 || e.claims["miso03"].Seat.Slot != "miso03" {
			t.Fatal("retired slot reused")
		}
	}
	cfg.Enrollment.Retired = nil
	s, err := New(cfg, cloud, base.who, tls.Certificate{}, nil, base.dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.NewEnrollment(cfg, dir, "100.68.90.1:443", "controller"); err == nil {
		t.Fatal("duplicate user allowed after removal of retirement")
	}
}
