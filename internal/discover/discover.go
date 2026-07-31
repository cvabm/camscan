package discover

import (
	"context"
	"log"
	"net"
	"sync"
	"time"

	"camscan/internal/model"
	"camscan/internal/netutil"
)

// Config for RTSP wide scan.
type Config struct {
	CIDRs       []string
	Timeout     time.Duration
	DialTimeout time.Duration
	Workers     int
	Ports       []int // default 554,8554
	Verbose     bool
	Log         *log.Logger
}

func (c Config) logger() *log.Logger {
	if c.Log != nil {
		return c.Log
	}
	return log.Default()
}

func (c Config) withDefaults() Config {
	if c.Timeout <= 0 {
		c.Timeout = 15 * time.Minute
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = 40 * time.Millisecond
	}
	if c.Workers <= 0 {
		c.Workers = 2000
	}
	if len(c.Ports) == 0 {
		c.Ports = []int{554, 8554}
	}
	return c
}

// Engine runs the RTSP port scan over given CIDRs.
type Engine struct {
	Config Config
}

func (e *Engine) Run(ctx context.Context) ([]model.Camera, error) {
	cfg := e.Config.withDefaults()
	store := model.NewStore()
	out := make(chan model.Result, 256)

	var collectWG sync.WaitGroup
	collectWG.Add(1)
	go func() {
		defer collectWG.Done()
		for r := range out {
			store.Add(r)
			if cfg.Verbose {
				cfg.logger().Printf("hit %s ports=%v", r.IP, r.Ports)
			}
		}
	}()

	runCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	var nets []*net.IPNet
	for _, c := range cfg.CIDRs {
		parsed, err := netutil.ParseCIDRList(c)
		if err != nil {
			return nil, err
		}
		nets = append(nets, parsed...)
	}
	if len(nets) == 0 {
		return nil, nil
	}

	ps := &PortScan{}
	if err := ps.Run(runCtx, cfg, nets, out); err != nil && runCtx.Err() == nil {
		cfg.logger().Printf("scan: %v", err)
	}
	close(out)
	collectWG.Wait()
	return store.List(), nil
}
