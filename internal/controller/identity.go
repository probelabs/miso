// Package controller authorizes the peer before choosing a fixed workstation.
// No user-provided host, account, URL or resource ID participates in routing.
package controller

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/probelabs/miso/internal/deployment"
	"tailscale.com/client/tailscale/apitype"
)

// One guest per usable address in the deployment’s /26 (.132 through .190).
const maxFleetSize = 59

const (
	primaryIP        = deployment.PrimaryNetwork + ".36"
	pilotIP          = deployment.TeamNetwork + ".36"
	teamControllerIP = deployment.TeamNetwork + ".37"
)

type Config struct {
	Tailnet      string
	ControllerIP string
	Seats        []Seat
	Enrollment   *EnrollmentConfig `json:",omitempty"`
}
type Seat struct {
	Slot, Generation, Owner, Instance, IP, Size string
	Login, Node, DeviceSHA256                   string
	UserID                                      int64
	requireGrant                                bool
}

var (
	login       = regexp.MustCompile("^[a-zA-Z0-9._+-]+@" + regexp.QuoteMeta(deployment.Domain) + "$")
	name        = regexp.MustCompile("^[a-z0-9][a-z0-9-]{0,23}$")
	owner       = regexp.MustCompile("^[A-Za-z0-9_-]{4,64}$")
	instance    = regexp.MustCompile("^i-[0-9a-f]{17}$")
	fingerprint = regexp.MustCompile("^[a-f0-9]{64}$")
	sizes       = map[string]string{"standard": "m6a.2xlarge", "memory": "r7i.2xlarge", "large": "m6a.4xlarge"}
)

func (s Seat) validIdentity() bool {
	return instance.MatchString(s.Instance) && owner.MatchString(s.Owner) && sizes[s.Size] != "" && fingerprint.MatchString(s.DeviceSHA256) && s.UserID > 0 && login.MatchString(s.Login) && s.Node != ""
}

// Startup validates the deployment before starting tsnet. Controllers with
// no fixed seats admit each guest with its own certificate via AddSeat.
func (c Config) Startup(guestPEM []byte) (string, *x509.CertPool, error) {
	if err := c.validate(); err != nil {
		return "", nil, err
	}
	roots := x509.NewCertPool()
	switch c.ControllerIP {
	case teamControllerIP, pilotIP:
		if len(guestPEM) != 0 {
			return "", nil, errors.New("expected empty guest certificate authority")
		}
		if c.ControllerIP == teamControllerIP {
			return deployment.TeamHost, roots, nil
		}
		return deployment.PilotHost, roots, nil
	default:
		if !roots.AppendCertsFromPEM(guestPEM) {
			return "", nil, errors.New("guest certificate authority")
		}
		return deployment.PrimaryHost, roots, nil
	}
}

func (c Config) validate() error {
	if e := c.Enrollment; e != nil && len(e.Retired) > 0 {
		if c.ControllerIP != teamControllerIP || len(e.Retired) >= len(e.Pool) || len(e.available())+len(e.Retired) != len(e.Pool) {
			return errors.New("invalid retired team slots")
		}
	}
	if c.ControllerIP == teamControllerIP {
		if strings.TrimSpace(c.Tailnet) == "" || len(c.Seats) != 0 || c.Enrollment == nil || c.Enrollment.Pilot != nil || len(c.Enrollment.Pool) != deployment.TeamSeats || deployment.TeamSeats < 1 || deployment.TeamSeats > maxFleetSize-2 {
			return errors.New("invalid team controller settings")
		}
		for i, slot := range c.Enrollment.Pool {
			n := i + 2
			if slot != (PoolSlot{fmt.Sprintf("miso%02d", n), "g1", fmt.Sprintf(deployment.TeamNetwork+".%d", 132+n)}) {
				return errors.New("invalid team enrollment slot")
			}
		}
		return nil
	}
	if c.Enrollment != nil && c.Enrollment.Pilot != nil {
		if c.Tailnet == "" || c.ControllerIP != pilotIP || len(c.Seats) != 0 || len(c.Enrollment.Pool) != 1 ||
			c.Enrollment.Pool[0] != (PoolSlot{"miso01", "g1", deployment.TeamNetwork + ".133"}) || !c.Enrollment.Pilot.valid() {
			return errors.New("invalid isolated pilot settings")
		}
		return nil
	}
	if c.Tailnet == "" || (len(c.Seats) == 0 && c.Enrollment == nil) || len(c.Seats) > maxFleetSize || c.ControllerIP != primaryIP {
		return errors.New("invalid controller settings")
	}
	for _, s := range c.Seats {
		if !validSlot(s.Slot, s.Generation, s.IP) {
			return errors.New("invalid seat")
		}
	}
	seen := map[string]bool{}
	if err := validateAssignments(c.Seats, seen); err != nil {
		return err
	}
	return c.validatePool(seen)
}

// Both fixed and dynamically admitted seats must have unique bindings.
// Slot membership is checked against the corresponding deployment first.
func validateAssignments(seats []Seat, seen map[string]bool) error {
	for _, s := range seats {
		if !s.validIdentity() {
			return errors.New("invalid seat")
		}
		for _, v := range []string{"alias/" + s.Slot + "-" + s.Generation, "slot/" + s.Slot, "owner/" + s.Owner, s.Instance, s.IP, s.DeviceSHA256, s.Login, "node/" + s.Node, "user/" + strconv.FormatInt(s.UserID, 10)} {
			if seen[v] {
				return errors.New("duplicate assignment")
			}
			seen[v] = true
		}
	}
	return nil
}

type Whois func(context.Context, string) (*apitype.WhoIsResponse, error)

func certificateID(t *tls.ConnectionState) string {
	if t == nil || len(t.PeerCertificates) != 1 || t.Version != tls.VersionTLS13 {
		return ""
	}
	c := t.PeerCertificates[0]
	now := time.Now()
	if now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
		return ""
	}
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

// Lookup uses only the incoming tsnet socket, never headers or client claims.
func currentPeer(ctx context.Context, who Whois, addr string) *apitype.WhoIsResponse {
	peer, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	p, err := who(ctx, addr)
	if err != nil || p == nil || p.Node == nil || p.UserProfile == nil {
		return nil
	}
	n, u := p.Node, p.UserProfile
	// MachineAuthorized describes the local node. Peer WhoIs may omit it.
	if n.IsJailed || n.IsWireGuardOnly || n.UnsignedPeerAPIOnly || n.IsTagged() || n.Expired || n.Sharer != 0 ||
		!time.Now().Before(n.KeyExpiry) || n.StableID == "" || n.User != u.ID || int64(u.ID) <= 0 || !login.MatchString(u.LoginName) {
		return nil
	}
	for _, a := range n.Addresses {
		if a.IsSingleIP() && a.Addr() == peer.Addr() {
			return p
		}
	}
	return nil
}

const enrollmentCapability = deployment.Domain + "/miso"

func (s Seat) allows(ctx context.Context, who Whois, addr string, conn *tls.ConnectionState) bool {
	if s.DeviceSHA256 == "" || certificateID(conn) != s.DeviceSHA256 {
		return false
	}
	p := currentPeer(ctx, who, addr)
	return p != nil && (!s.requireGrant || p.CapMap.HasCapability(enrollmentCapability)) &&
		string(p.Node.StableID) == s.Node && int64(p.UserProfile.ID) == s.UserID && p.UserProfile.LoginName == s.Login
}
