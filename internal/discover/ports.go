package discover

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"camscan/internal/model"
	"camscan/internal/netutil"
)

// PortScan probes RTSP ports across full CIDRs (pipeline, high concurrency).
type PortScan struct{}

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
	cfg.logger().Printf("RTSP scan: ~%d hosts × ports %v, workers=%d dial=%s",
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
				cfg.logger().Printf("progress jobs=%d open=%d",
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

	cfg.logger().Printf("scan done in %s  probes=%d  open=%d",
		time.Since(start).Round(time.Millisecond), enqueued, atomic.LoadInt64(&openCount))

	hosts.Range(func(key, value any) bool {
		ip := key.(string)
		hp := value.(*hostPorts)
		hp.mu.Lock()
		plist := append([]int(nil), hp.ports...)
		hp.mu.Unlock()
		if len(plist) == 0 {
			return true
		}
		var urls []string
		for _, port := range plist {
			urls = append(urls, fmt.Sprintf("rtsp://%s:%d/", ip, port))
		}
		r := model.Result{
			IP:         ip,
			Ports:      plist,
			Protocols:  []string{"rtsp"},
			URLs:       urls,
			Source:     "rtsp",
			Confidence: 90,
		}
		select {
		case out <- r:
		case <-ctx.Done():
			return false
		}
		return true
	})
	return nil
}
