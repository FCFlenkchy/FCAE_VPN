package tunnel

// Installed into a copy of Mihomo's tunnel by the build, next to the UDP
// handler it changes (buildtools: follow_mihomo_udp_owners).
//
// Mihomo keeps one UDP flow for a local address and port and routes it once,
// with its first packet. The flow outlives the socket it began with by a
// minute. A port that one application has closed goes to the next one that
// asks for a port, and the packets of that application then joined the flow
// of the last one and left the way it had been routed. With applications
// split, one that belongs in the VPN went around it, or one that was taken
// out went through it, until the flow ended.
//
// The owner a flow was routed for is kept with its port. A packet that
// follows a pause has the owner looked up again, and a port that has changed
// hands gets a flow of its own, which is routed like any first packet. The
// flow of the last owner is left alone and runs out.

import (
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/component/process"
	C "github.com/metacubex/mihomo/constant"
)

const (
	// A port cannot change hands while its socket is sending, so only a
	// packet that follows this much silence is worth a lookup.
	fcaeOwnerPause = time.Second
	// How long a port that sends nothing is remembered: longer than any flow
	// lasts without packets from its application.
	fcaeOwnerKept = 10 * time.Minute
)

type fcaeOwner struct {
	mu sync.Mutex
	// key is where the flow of this port is in the NAT table
	key string
	// path is the application the flow was routed for; known is false until
	// it has been routed
	path  string
	known bool
	seen  atomic.Int64
}

var (
	fcaeOwners  sync.Map // local address and port -> *fcaeOwner
	fcaeFlows   atomic.Uint64
	fcaeSweptAt atomic.Int64
)

func fcaeOwnerOf(metadata *C.Metadata) string {
	_, path, err := process.FindProcessName(metadata.NetWork.String(), metadata.SrcIP, int(metadata.SrcPort))
	if err != nil {
		return ""
	}
	return path
}

// fcaeFlowKey is the NAT table key of the flow a packet belongs to: the one
// its port has, or a new one once the port has another owner.
func fcaeFlowKey(port string, metadata *C.Metadata) string {
	if metadata.Type != C.TUN {
		return port
	}
	now := time.Now()
	fcaeForget(now)
	value, _ := fcaeOwners.LoadOrStore(port, &fcaeOwner{key: port})
	owner := value.(*fcaeOwner)
	owner.mu.Lock()
	defer owner.mu.Unlock()
	last := owner.seen.Swap(now.UnixNano())
	if owner.known && now.UnixNano()-last >= int64(fcaeOwnerPause) && fcaeOwnerOf(metadata) != owner.path {
		owner.key = port + "#" + strconv.FormatUint(fcaeFlows.Add(1), 10)
		owner.known = false
	}
	return owner.key
}

// fcaeFlowOwner records the application a flow has just been routed for.
func fcaeFlowOwner(key string, metadata *C.Metadata) {
	if metadata.Type != C.TUN {
		return
	}
	port, _, _ := strings.Cut(key, "#")
	value, found := fcaeOwners.Load(port)
	if !found {
		return
	}
	owner := value.(*fcaeOwner)
	owner.mu.Lock()
	if owner.key == key {
		owner.path, owner.known = metadata.ProcessPath, true
	}
	owner.mu.Unlock()
}

// fcaeForget drops the ports that have sent nothing for a long time.
func fcaeForget(now time.Time) {
	last := fcaeSweptAt.Load()
	if now.UnixNano()-last < int64(time.Minute) || !fcaeSweptAt.CompareAndSwap(last, now.UnixNano()) {
		return
	}
	fcaeOwners.Range(func(port, value any) bool {
		if now.UnixNano()-value.(*fcaeOwner).seen.Load() > int64(fcaeOwnerKept) {
			fcaeOwners.Delete(port)
		}
		return true
	})
}
