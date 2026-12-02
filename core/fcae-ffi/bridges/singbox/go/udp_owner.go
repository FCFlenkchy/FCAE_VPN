//go:build fcae_singbox

package main

// The UDP flows of sing-box's router, where applications are split.
//
// A TUN keeps one UDP flow for a local address and port and has it routed
// once, with its first packet. The flow outlives the socket it began with by
// minutes. A port that one application has closed goes to the next one that
// asks for a port, and the packets of that application then joined the flow
// of the last one and left the way it had been routed. An application that
// belongs in the VPN went around it, or one that was taken out went through
// it, until the flow ended.
//
// The router hands every flow it has routed to its trackers, together with
// the owner it found. This tracker keeps that owner with the flow. A packet
// that follows a pause has the owner looked up again, and a port that has
// changed hands ends the flow there: the packet is dropped, as a lost
// datagram is, and the next one begins a flow the router sees like any first
// packet.
//
// Used by the sing-box TUN engine and by the sing-tun engine, whose flows the
// same router routes (bridges/sing-tun/go/app_routing.go).

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
	C "github.com/sagernet/sing-box/constant"
	sblog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// A port cannot change hands while its socket is sending, so only a packet
// that follows this much silence is worth a lookup.
const sbOwnerPause = time.Second

type sbOwnerTracker struct {
	ctx      context.Context
	searcher process.Searcher
	logger   sblog.ContextLogger
}

// sbFollowOwners has router end a UDP flow from the TUN once its port belongs
// to another application. It is for a router with application rules, and
// lasts as long as ctx.
func sbFollowOwners(ctx context.Context, router adapter.Router, logger sblog.ContextLogger) {
	searcher, err := process.NewSearcher(process.Config{Logger: logger})
	if err != nil {
		// No lookup on this platform: the router has no owners either.
		return
	}
	context.AfterFunc(ctx, func() { _ = searcher.Close() })
	router.AppendTracker(&sbOwnerTracker{ctx, searcher, logger})
}

func (t *sbOwnerTracker) RoutedConnection(_ context.Context, conn net.Conn, _ adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) net.Conn {
	return conn
}

func (t *sbOwnerTracker) RoutedPacketConnection(_ context.Context, conn N.PacketConn, metadata adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) N.PacketConn {
	// A flow without an owner was not routed for an application: one the
	// router could not find, or traffic this computer forwards for another.
	if metadata.InboundType != C.TypeTun || metadata.ProcessInfo == nil || len(metadata.ProcessInfo.ProcessPaths) == 0 {
		return conn
	}
	return &sbOwnedFlow{PacketConn: conn, tracker: t, source: metadata.Source.AddrPort(), owner: metadata.ProcessInfo.ProcessPaths, seen: time.Now()}
}

// A flow the stack forwards by itself goes to an outbound that takes packets
// as they are. This router has none for UDP: a SOCKS exit and DIRECT.
func (t *sbOwnerTracker) RoutedFlow(context.Context, adapter.InboundContext, adapter.Rule, adapter.Outbound) tun.FlowTracker {
	return nil
}

func (t *sbOwnerTracker) ownerOf(source netip.AddrPort) []string {
	owner, err := t.searcher.FindProcessInfo(t.ctx, N.NetworkUDP, source, netip.AddrPort{})
	if err != nil || owner == nil {
		return nil
	}
	return owner.ProcessPaths
}

// sbSameOwner tells whether the application a flow was routed for still owns
// its port. A socket that several processes hold lists them all, and one of
// them may have left between the lookups; an owner that cannot be found is
// not the one the flow was routed for.
func sbSameOwner(routed, present []string) bool {
	if len(present) == 0 {
		return false
	}
	if len(routed) > len(present) {
		routed, present = present, routed
	}
	for _, path := range routed {
		if !slices.Contains(present, path) {
			return false
		}
	}
	return true
}

// sbOwnedFlow is the application's side of a routed UDP flow. It hides what
// the flow is built on, so the copier reads every packet through ReadPacket.
type sbOwnedFlow struct {
	N.PacketConn
	tracker *sbOwnerTracker
	source  netip.AddrPort
	owner   []string
	seen    time.Time
}

func (c *sbOwnedFlow) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	destination, err := c.PacketConn.ReadPacket(buffer)
	if err != nil {
		return destination, err
	}
	now := time.Now()
	paused := now.Sub(c.seen) >= sbOwnerPause
	c.seen = now
	if paused && !sbSameOwner(c.owner, c.tracker.ownerOf(c.source)) {
		c.tracker.logger.Info("UDP port ", c.source, " has another owner: its flow ends, the next packet begins a new one")
		return M.Socksaddr{}, net.ErrClosed
	}
	return destination, nil
}

// The copier sizes its buffers by the writer's headroom: a reply to the
// application gets its headers in front.
func (c *sbOwnedFlow) FrontHeadroom() int { return N.CalculateFrontHeadroom(c.PacketConn) }
func (c *sbOwnedFlow) RearHeadroom() int  { return N.CalculateRearHeadroom(c.PacketConn) }
