package tun

// Installed into a copy of Xray's proxy/tun by the build, next to the UDP
// handler it changes (buildtools: follow_xray_udp_owners).
//
// The handler keeps one flow for a local address and port and gives it to the
// router once, with its first packet. The flow outlives the socket it began
// with: it ends minutes after its last packet. A port that one application
// has closed goes to the next one that asks for a port, and the packets of
// that application then joined the flow of the last one and left the way it
// had been routed. With applications split, one that belongs in the VPN went
// around it, or one that was taken out went through it, until the flow ended.
//
// A flow now remembers who owned its port when it began. A packet that
// follows a pause has the owner looked up again, and a port that has changed
// hands starts a new flow, which the router sees like any first packet.

import (
	"os"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/net"
)

// A port cannot change hands while its socket is sending, so only a packet
// that follows this much silence is worth a lookup.
const fcaeOwnerPause = time.Second

// The lookup walks the system's socket table, and on Linux every process as
// well, so it runs only where applications are split: the bridge says so
// before it starts the device.
func fcaeOwnersMatter() bool {
	return os.Getenv("FCAE_XRAY_APP_FLOWS") == "1"
}

type fcaeOwner struct {
	mu   sync.Mutex
	path string
	seen time.Time
	// gone is set once the port has another owner: every packet that still
	// finds this flow starts or joins the new one
	gone bool
}

func fcaeOwnerOf(src net.Destination) string {
	_, _, path, err := net.FindProcess("udp", src.Address.String(), uint16(src.Port), "", 0)
	if err != nil {
		return ""
	}
	return path
}

// fcaeBegin records who owns the port of a new flow. The handler's lock is
// held, so the lookup itself runs beside it: the socket that sent the first
// packet is still the one that is found a moment later.
func (c *udpConn) fcaeBegin() {
	if !c.handler.fcaeOwners {
		return
	}
	owner := &c.fcaeOwner
	owner.seen = time.Now()
	owner.mu.Lock()
	go func() {
		defer owner.mu.Unlock()
		owner.path = fcaeOwnerOf(c.src)
	}()
}

// fcaeChangedHands tells whether the port of the flow belongs to another
// application than the one the flow began with.
func (c *udpConn) fcaeChangedHands() bool {
	if !c.handler.fcaeOwners {
		return false
	}
	owner := &c.fcaeOwner
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if owner.gone {
		return true
	}
	now := time.Now()
	paused := now.Sub(owner.seen) >= fcaeOwnerPause
	owner.seen = now
	if paused && fcaeOwnerOf(c.src) != owner.path {
		owner.gone = true
	}
	return owner.gone
}
