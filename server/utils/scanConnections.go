package utils

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Most addresses of a network range never answer, and every connection to one of them stays half open
// somewhere on the way: in Docker Desktop, in the connection table of a server, in a router. When that
// place is full, new connections are dropped without an error, and a live host looks exactly like a dead
// one. This file keeps a port scan below that point, and notices when it gets there anyway.
//
// Measured on Docker Desktop 4.53 for Windows: 1,024 connections can be half open at once, and each one
// stays for 21 seconds, also when the container gave up after one. That is 48 dead ports a second for
// everything that runs in Docker. Its own proxy does not have that limit. There the limit is the 16,384
// temporary ports of Windows, which 21 seconds at 780 a second use up.
const (
	connectionsPerSecond        = 400
	connectionsPerSecondProxy   = 300
	connectionsPerSecondDesktop = 45
	connectionsPerSecondLeast   = 20

	controlEvery        = 400 * time.Millisecond
	controlTimeout      = time.Second
	controlRecoveryWait = 2 * time.Minute
)

// Docker Desktop has a small network of its own, on every system it runs on. The computer has its last
// address, 192.168.65.254 unless somebody changed it, and the proxy has the first one. Only the DNS server
// of Docker Desktop knows the name of the proxy. The api container asks other servers, but it has the name
// of the computer in its hosts file.
const (
	dockerDesktopProxy     = "http.docker.internal"
	dockerDesktopProxyPort = "3128"
	dockerDesktopComputer  = "host.docker.internal"
)

// controlPoints always answer. While they do, a host that does not answer is really not there.
var controlPoints = []string{"1.1.1.1:443", "8.8.8.8:443"}

// neverAnswers is in a range that is reserved for documentation. A proxy that says it is connected to it
// says that about everything.
const neverAnswers = "192.0.2.1:443"

var errConnectionLost = errors.New("the internet connection of the framework stopped working")

// connectFunc opens a connection and closes it again. A nil error means that the port is open.
type connectFunc func(ctx context.Context, addr string) error

// portChecker opens the connections of one scan, at a speed the way out can take.
type portChecker struct {
	connect      connectFunc
	controls     []string
	controlEvery time.Duration // controlEvery when 0

	mu        sync.Mutex
	perSecond float64
	fullSpeed float64
	next      time.Time
}

var choosePortChecker = newPortChecker

func newPortChecker(ctx context.Context) *portChecker {
	direct := &portChecker{connect: connectDirectly, perSecond: connectionsPerSecond}
	if proxy := findDockerDesktopProxy(ctx); proxy != "" {
		direct.perSecond = connectionsPerSecondDesktop
		through := &portChecker{connect: connectThrough(proxy), perSecond: connectionsPerSecondProxy}
		through.findControls(ctx)
		if len(through.controls) > 0 && !answersInTime(ctx, viaProxy(proxy), neverAnswers) {
			log.Printf("[PORT-CHECK] Connecting through the proxy of Docker Desktop at %s", proxy)
			return through
		}
		log.Printf("[PORT-CHECK] The proxy of Docker Desktop at %s cannot be used, so this scan is slow", proxy)
	}
	direct.findControls(ctx)
	return direct
}

func findDockerDesktopProxy(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", dockerDesktopProxy); err == nil && len(addrs) > 0 {
		return net.JoinHostPort(addrs[0].Unmap().String(), dockerDesktopProxyPort)
	}
	if addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", dockerDesktopComputer); err == nil && len(addrs) > 0 {
		return proxyBeside(addrs[0].Unmap())
	}
	return ""
}

// proxyBeside returns the proxy for the address of the computer in Docker Desktop's network. Without Docker
// Desktop that name leads to the bridge of Docker, which is the first address of its network and not the last.
func proxyBeside(computer netip.Addr) string {
	ip := computer.As4()
	if ip[3] != 254 {
		return ""
	}
	ip[3] = 1
	return net.JoinHostPort(netip.AddrFrom4(ip).String(), dockerDesktopProxyPort)
}

func connectDirectly(ctx context.Context, addr string) error {
	conn, err := TargetEgressDialContext(&net.Dialer{})(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return conn.Close()
}

// connectThrough sends only public addresses to the proxy. It connects from the computer itself, where
// 127.0.0.1 and the private networks are not the ones the framework guards.
func connectThrough(proxy string) connectFunc {
	proxied := viaProxy(proxy)
	return func(ctx context.Context, addr string) error {
		if target, err := netip.ParseAddrPort(addr); err != nil || IsBlockedAddr(target.Addr()) {
			return connectDirectly(ctx, addr)
		}
		return proxied(ctx, addr)
	}
}

func viaProxy(proxy string) connectFunc {
	return func(ctx context.Context, addr string) error {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", proxy)
		if err != nil {
			return err
		}
		defer conn.Close()
		if deadline, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(deadline)
		}
		defer context.AfterFunc(ctx, func() { conn.Close() })()
		if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr); err != nil {
			return err
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
		if err != nil {
			return err
		}
		if resp.StatusCode != http.StatusOK {
			return errors.New(resp.Status)
		}
		return nil
	}
}

func answersInTime(ctx context.Context, connect connectFunc, addr string) bool {
	ctx, cancel := context.WithTimeout(ctx, controlTimeout)
	defer cancel()
	return connect(ctx, addr) == nil
}

// findControls keeps the control points that answer from here. In a network that lets none of them
// through, the scan runs without the check.
func (c *portChecker) findControls(ctx context.Context) {
	c.controls = nil
	for _, addr := range controlPoints {
		if answersInTime(ctx, c.connect, addr) || answersInTime(ctx, c.connect, addr) {
			c.controls = append(c.controls, addr)
		}
	}
}

func (c *portChecker) rate() float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.perSecond
}

func (c *portChecker) isOpen(ctx context.Context, ip string, port int, timeout time.Duration) bool {
	c.mu.Lock()
	at := time.Now()
	if c.next.After(at) {
		at = c.next
	}
	c.next = at.Add(time.Duration(float64(time.Second) / c.perSecond))
	c.mu.Unlock()
	if sleepCtx(ctx, time.Until(at)) != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return c.connect(ctx, net.JoinHostPort(ip, strconv.Itoa(port))) == nil
}

// connectionHeld runs work and keeps asking the control points meanwhile. It reports false when one in
// ten or more got no answer, because then hosts did not either.
func (c *portChecker) connectionHeld(ctx context.Context, work func()) bool {
	if len(c.controls) == 0 {
		work()
		return true
	}
	done, stopped := make(chan struct{}), make(chan struct{})
	var asked, missed atomic.Int64
	go func() {
		defer close(stopped)
		var asking sync.WaitGroup
		defer asking.Wait()
		for i := 0; ; i++ {
			asking.Go(func() {
				asked.Add(1)
				if !answersInTime(ctx, c.connect, c.controls[i%len(c.controls)]) {
					missed.Add(1)
				}
			})
			select {
			case <-done:
				return
			case <-time.After(cmp.Or(c.controlEvery, controlEvery)):
			}
		}
	}()
	work()
	close(done)
	<-stopped
	return ctx.Err() != nil || missed.Load()*10 < asked.Load()
}

// speedUp takes back a slowDown in small steps, so that one short disturbance does not slow down hours
// of scanning.
func (c *portChecker) speedUp() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.perSecond < c.fullSpeed {
		c.perSecond = math.Min(c.perSecond*1.05, c.fullSpeed)
	}
}

// slowDown halves the speed and waits until a control point answers again.
func (c *portChecker) slowDown(ctx context.Context) error {
	c.mu.Lock()
	c.fullSpeed = max(c.fullSpeed, c.perSecond)
	c.perSecond = max(c.perSecond/2, connectionsPerSecondLeast)
	c.mu.Unlock()
	for giveUp := time.Now().Add(controlRecoveryWait); time.Now().Before(giveUp); {
		for _, addr := range c.controls {
			if answersInTime(ctx, c.connect, addr) {
				return nil
			}
		}
		if err := sleepCtx(ctx, time.Second); err != nil {
			return err
		}
	}
	return errConnectionLost
}

// maxRepeats is how often one part of a scan is done again after the connection failed under it.
const maxRepeats = 6

// repeatUntilHeld runs work until the connection held all the way through it.
func (c *portChecker) repeatUntilHeld(ctx context.Context, work func()) error {
	for range maxRepeats {
		if c.connectionHeld(ctx, work) {
			c.speedUp()
			return ctx.Err()
		}
		if err := c.slowDown(ctx); err != nil {
			return err
		}
	}
	return errConnectionLost
}
