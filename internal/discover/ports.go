package discover

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"camscan/internal/model"
	"camscan/internal/netutil"
	"camscan/internal/rtsp"
)

// PortScan probes RTSP ports, then verifies each hit with an RTSP handshake.
type PortScan struct{}

type openHit struct {
	ip   string
	port int
}

func (p *PortScan) Run(ctx context.Context, cfg Config, nets []*net.IPNet, out chan<- model.Result) error {
	ports := cfg.Ports
	if len(ports) == 0 {
		ports = []int{554, 8554}
	}
	nWorkers := cfg.Workers
	if nWorkers < 1 {
		nWorkers = 2000
	}
	if nWorkers > 4000 {
		nWorkers = 4000
	}
	dialTO := cfg.DialTimeout
	if dialTO <= 0 {
		dialTO = 40 * time.Millisecond
	}

	var hostEstimate int
	for _, n := range nets {
		if n == nil || n.IP.To4() == nil {
			continue
		}
		ones, bits := n.Mask.Size()
		if bits != 32 {
			continue
		}
		hc := 1 << (bits - ones)
		if hc > 65534 {
			hc = 65534
		}
		hostEstimate += hc
	}
	cfg.logger().Printf("RTSP port scan: ~%d hosts × %v, workers=%d dial=%s",
		hostEstimate, ports, nWorkers, dialTO)

	type job struct {
		ip   string
		port int
	}
	jobs := make(chan job, nWorkers*4)
	var wg sync.WaitGroup
	var openCount, doneJobs int64

	type hostPorts struct {
		mu    sync.Mutex
		ports []int
	}
	hosts := sync.Map{}
	self := map[string]struct{}{}
	for _, ip := range netutil.LocalIPv4Addrs() {
		self[ip.String()] = struct{}{}
	}

	worker := func() {
		defer wg.Done()
		for j := range jobs {
			if ctx.Err() != nil {
				continue
			}
			atomic.AddInt64(&doneJobs, 1)
			if !netutil.TCPOpen(j.ip, j.port, dialTO) {
				continue
			}
			atomic.AddInt64(&openCount, 1)
			v, _ := hosts.LoadOrStore(j.ip, &hostPorts{})
			hp := v.(*hostPorts)
			hp.mu.Lock()
			hp.ports = append(hp.ports, j.port)
			hp.mu.Unlock()
		}
	}

	wg.Add(nWorkers)
	for i := 0; i < nWorkers; i++ {
		go worker()
	}

	stopProg := make(chan struct{})
	go func() {
		t := time.NewTicker(3 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stopProg:
				return
			case <-ctx.Done():
				return
			case <-t.C:
				cfg.logger().Printf("port progress jobs=%d open=%d",
					atomic.LoadInt64(&doneJobs), atomic.LoadInt64(&openCount))
			}
		}
	}()

	start := time.Now()
	enqueued := 0
enqueue:
	for _, n := range nets {
		if n == nil || n.IP.To4() == nil {
			continue
		}
		ones, bits := n.Mask.Size()
		if bits != 32 {
			continue
		}
		hostBits := bits - ones
		if hostBits > 16 {
			hostBits = 16
		}
		base := binary.BigEndian.Uint32(n.IP.To4().Mask(n.Mask))
		total := uint32(1) << uint(hostBits)
		first, last := base, base+total-1
		if total > 2 {
			first++
			last--
		}
		for _, port := range ports {
			for ipn := first; ipn <= last; ipn++ {
				if ctx.Err() != nil {
					break enqueue
				}
				b := [4]byte{}
				binary.BigEndian.PutUint32(b[:], ipn)
				ipStr := net.IP(b[:]).String()
				if _, ok := self[ipStr]; ok {
					continue
				}
				select {
				case <-ctx.Done():
					break enqueue
				case jobs <- job{ip: ipStr, port: port}:
					enqueued++
				}
			}
		}
	}
	close(jobs)
	wg.Wait()
	close(stopProg)

	var opens []openHit
	hosts.Range(func(key, value any) bool {
		ip := key.(string)
		hp := value.(*hostPorts)
		hp.mu.Lock()
		for _, port := range hp.ports {
			opens = append(opens, openHit{ip: ip, port: port})
		}
		hp.mu.Unlock()
		return true
	})

	cfg.logger().Printf("port scan done in %s  probes=%d  tcp_open=%d",
		time.Since(start).Round(time.Millisecond), enqueued, len(opens))

	if len(opens) == 0 || ctx.Err() != nil {
		return nil
	}

	// Phase 2: RTSP OPTIONS/DESCRIBE — only keep real RTSP endpoints
	return verifyRTSP(ctx, cfg, opens, out)
}

func verifyRTSP(ctx context.Context, cfg Config, opens []openHit, out chan<- model.Result) error {
	cfg.logger().Printf("RTSP verify: checking %d endpoint(s)...", len(opens))
	start := time.Now()

	type verified struct {
		ip   string
		port int
		pr   rtsp.ProbeResult
	}

	nWorkers := 64
	if len(opens) < nWorkers {
		nWorkers = len(opens)
		if nWorkers < 1 {
			nWorkers = 1
		}
	}
	jobs := make(chan openHit, nWorkers*2)
	var wg sync.WaitGroup
	var okCount, failCount int64
	var mu sync.Mutex
	var goods []verified

	// Group by IP later for merged results
	worker := func() {
		defer wg.Done()
		for h := range jobs {
			if ctx.Err() != nil {
				continue
			}
			pr := rtsp.Probe(ctx, h.ip, h.port, 2*time.Second)
			if !pr.OK {
				atomic.AddInt64(&failCount, 1)
				if cfg.Verbose {
					cfg.logger().Printf("  FAIL %s:%d (not RTSP / no reply)", h.ip, h.port)
				}
				continue
			}
			atomic.AddInt64(&okCount, 1)
			if cfg.Verbose {
				auth := ""
				if pr.AuthRequired {
					auth = " auth"
				}
				cfg.logger().Printf("  OK   %s  status=%d%s", pr.URL, pr.Status, auth)
			}
			mu.Lock()
			goods = append(goods, verified{ip: h.ip, port: h.port, pr: pr})
			mu.Unlock()
		}
	}

	wg.Add(nWorkers)
	for i := 0; i < nWorkers; i++ {
		go worker()
	}
	for _, h := range opens {
		select {
		case <-ctx.Done():
		case jobs <- h:
		}
	}
	close(jobs)
	wg.Wait()

	cfg.logger().Printf("RTSP verify done in %s  ok=%d  fail=%d",
		time.Since(start).Round(time.Millisecond), okCount, failCount)

	// Merge by IP (no password attempts)
	byIP := map[string][]verified{}
	for _, g := range goods {
		byIP[g.ip] = append(byIP[g.ip], g)
	}

	for ip, list := range byIP {
		var ports []int
		var urls []string
		auth := false
		status := 0
		server := ""
		for _, v := range list {
			ports = append(ports, v.port)
			urls = append(urls, v.pr.URL)
			if v.pr.AuthRequired || v.pr.Status == 401 {
				auth = true
			}
			if status == 0 || v.pr.Status == 200 {
				status = v.pr.Status
			}
			if v.pr.Server != "" {
				server = v.pr.Server
			}
		}

		state := "alive"
		conf := 92
		if status == 200 && !auth {
			state = "open"
			conf = 98
		} else if auth || status == 401 {
			state = "auth"
			conf = 95
		}

		extra := map[string]string{
			"rtsp_status": strconv.Itoa(status),
			"rtsp_state":  state,
		}
		if server != "" {
			extra["server"] = server
		}
		if state == "auth" {
			extra["auth"] = "required"
		}
		r := model.Result{
			IP:         ip,
			Ports:      ports,
			Protocols:  []string{"rtsp"},
			URLs:       urls,
			Source:     "rtsp",
			Confidence: conf,
			Extra:      extra,
			Name:       fmt.Sprintf("rtsp-%s", state),
		}
		select {
		case out <- r:
		case <-ctx.Done():
			return nil
		}
	}
	return nil
}
