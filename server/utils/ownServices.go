package utils

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ownServices are the framework's own containers that the api can reach. They are never a target, and
// the docker-broker can run commands in every scanner container. The canary oracle is left out, because
// scans are checked against it, and Caddy, because it is open to the internet anyway. Name only what
// always runs next to the api: looking up a name that does not exist can take the whole second below.
var ownServices = []string{"api", "client", "db", "docker-broker", "mcp-server", "nginx"}

// ownAPIPort is where main.go listens. Nothing else on this machine can have it.
const ownAPIPort = "8443"

const (
	ownServiceAddrsMaxAge = 5 * time.Second
	ownServiceAddrsTooOld = time.Minute
)

var lookupOwnService = func(ctx context.Context, name string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", name)
}

var ownServiceAddrs struct {
	sync.Mutex
	byName     map[string][]netip.Addr
	loaded     time.Time
	refreshing bool
}

func isOwnServiceName(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, name := range ownServices {
		if host == name {
			return true
		}
	}
	return false
}

func lookupOwnServices(known map[string][]netip.Addr) map[string][]netip.Addr {
	// Not the context of the request: one that is cancelled early must not leave the list empty.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	found := make([][]netip.Addr, len(ownServices))
	var wg sync.WaitGroup
	for i, name := range ownServices {
		wg.Add(1)
		go func() {
			defer wg.Done()
			addrs, err := lookupOwnService(ctx, name)
			var dnsErr *net.DNSError
			if err != nil && !(errors.As(err, &dnsErr) && dnsErr.IsNotFound) {
				addrs = known[name] // The lookup failed, so keep what was known.
			}
			found[i] = addrs
		}()
	}
	wg.Wait()
	byName := make(map[string][]netip.Addr, len(ownServices))
	for i, name := range ownServices {
		byName[name] = found[i]
	}
	return byName
}

// loadOwnServiceAddrs makes sure the list is there before a scan. A lookup during a dial uses up the
// dial's own timeout, and an open port would then be missed.
func loadOwnServiceAddrs() { isOwnServiceAddr(netip.Addr{}) }

func isOwnServiceAddr(addr netip.Addr) bool {
	ownServiceAddrs.Lock()
	defer ownServiceAddrs.Unlock()
	switch age := time.Since(ownServiceAddrs.loaded); {
	case age > ownServiceAddrsTooOld:
		ownServiceAddrs.byName = lookupOwnServices(ownServiceAddrs.byName)
		ownServiceAddrs.loaded = time.Now()
	case age > ownServiceAddrsMaxAge && !ownServiceAddrs.refreshing:
		// In the background, so that the thousands of dials of a port scan do not wait for it.
		ownServiceAddrs.refreshing = true
		known := ownServiceAddrs.byName
		go func() {
			byName := lookupOwnServices(known)
			ownServiceAddrs.Lock()
			defer ownServiceAddrs.Unlock()
			ownServiceAddrs.byName, ownServiceAddrs.loaded, ownServiceAddrs.refreshing = byName, time.Now(), false
		}()
	}
	for _, addrs := range ownServiceAddrs.byName {
		for _, own := range addrs {
			if own.Unmap() == addr {
				return true
			}
		}
	}
	return false
}

func isAddrOfThisMachine(addr netip.Addr) bool {
	if addr.IsLoopback() || addr.IsUnspecified() {
		return true
	}
	ifaceAddrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range ifaceAddrs {
		if p, perr := netip.ParsePrefix(a.String()); perr == nil && p.Addr().Unmap() == addr {
			return true
		}
	}
	return false
}

// refuseOwnService is a net.Dialer control function. It sees the address that is really dialled, so
// neither another DNS name nor a redirect gets around it.
func refuseOwnService(_ context.Context, _, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %q is not an address", ErrBlockedDestination, address)
	}
	addr := ap.Addr().Unmap().WithZone("")
	own := false
	if _, port, _ := net.SplitHostPort(address); port == ownAPIPort {
		own = isAddrOfThisMachine(addr)
	}
	// Docker gives containers private addresses, so a public target needs no lookup.
	if !own && !addr.IsLoopback() && IsBlockedAddr(addr) {
		own = isOwnServiceAddr(addr)
	}
	if own {
		return fmt.Errorf("%w: %s belongs to the framework itself", ErrBlockedDestination, address)
	}
	return nil
}
