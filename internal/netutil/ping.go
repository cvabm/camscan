package netutil

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// NetHint is a discovered private network family (typically 10.X.0.0/16).
type NetHint struct {
	SecondOctet int      `json:"second_octet"`
	CIDR        string   `json:"cidr"` // e.g. 10.100.0.0/16
	Gateways    []string `json:"gateways"`
}

// PingHost sends one ICMP echo via the OS ping tool (no raw socket / admin needed).
func PingHost(ctx context.Context, ip string, timeout time.Duration) bool {
	if timeout <= 0 {
		timeout = 200 * time.Millisecond
	}
	ms := int(timeout / time.Millisecond)
	if ms < 50 {
		ms = 50
	}

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "ping", "-n", "1", "-w", strconv.Itoa(ms), ip)
	} else {
		sec := ms / 1000
		if sec < 1 {
			sec = 1
		}
		// Linux: -c 1 -W seconds; macOS uses -t for timeout differently — -W works on many
		cmd = exec.CommandContext(ctx, "ping", "-c", "1", "-W", strconv.Itoa(sec), ip)
		if runtime.GOOS == "darwin" {
			cmd = exec.CommandContext(ctx, "ping", "-c", "1", "-t", "1", ip)
		}
	}
	out, _ := cmd.CombinedOutput()
	s := string(out)
	// Success markers across locales
	if strings.Contains(s, "TTL=") || strings.Contains(s, "ttl=") {
		return true
	}
	// some Chinese Windows still print TTL=
	return false
}

// DiscoverTenDotNets pings common gateway addresses across 10.0.0.0/8:
//
//	10.X.0.1, 10.X.1.1, 10.X.0.254, 10.X.1.254  for X=0..255
//
// Returns one NetHint per second-octet that had any reply (as 10.X.0.0/16).
// Always includes local interface 10.X nets even if gateway did not reply.
func DiscoverTenDotNets(ctx context.Context, workers int, pingTimeout time.Duration) ([]NetHint, error) {
	if workers < 1 {
		workers = 128
	}
	if pingTimeout <= 0 {
		pingTimeout = 200 * time.Millisecond
	}

	type target struct {
		ip  string
		sec int
	}
	var targets []target
	for x := 0; x <= 255; x++ {
		targets = append(targets,
			target{fmt.Sprintf("10.%d.0.1", x), x},
			target{fmt.Sprintf("10.%d.1.1", x), x},
			target{fmt.Sprintf("10.%d.0.254", x), x},
			target{fmt.Sprintf("10.%d.1.254", x), x},
		)
	}

	jobs := make(chan target, workers*2)
	var wg sync.WaitGroup
	var mu sync.Mutex
	alive := make(map[int][]string) // sec -> gateways

	worker := func() {
		defer wg.Done()
		for t := range jobs {
			if ctx.Err() != nil {
				continue
			}
			if !PingHost(ctx, t.ip, pingTimeout) {
				continue
			}
			mu.Lock()
			alive[t.sec] = append(alive[t.sec], t.ip)
			mu.Unlock()
		}
	}

	if workers > 256 {
		workers = 256 // OS process spawn limit for ping.exe
	}
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go worker()
	}

	for _, t := range targets {
		select {
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return nil, ctx.Err()
		case jobs <- t:
		}
	}
	close(jobs)
	wg.Wait()

	// Always merge local 10.X nets
	for _, lip := range LocalIPv4Addrs() {
		ip4 := lip.To4()
		if ip4 == nil || ip4[0] != 10 {
			continue
		}
		sec := int(ip4[1])
		if _, ok := alive[sec]; !ok {
			alive[sec] = []string{lip.String() + "(local)"}
		}
	}

	var secs []int
	for s := range alive {
		secs = append(secs, s)
	}
	sort.Ints(secs)

	out := make([]NetHint, 0, len(secs))
	for _, s := range secs {
		gws := uniqueSorted(alive[s])
		out = append(out, NetHint{
			SecondOctet: s,
			CIDR:        fmt.Sprintf("10.%d.0.0/16", s),
			Gateways:    gws,
		})
	}
	return out, nil
}

func uniqueSorted(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	var out []string
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}


