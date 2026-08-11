package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"camscan/internal/discover"
	"camscan/internal/model"
	"camscan/internal/netutil"
)

// Overridable at build time: -ldflags "-X main.version=2.3.0"
var version = "2.3.0"

func main() {
	os.Exit(run())
}

func run() int {
	var (
		showVersion bool
		onlyNets    bool
		timeout     time.Duration
		outFile     string
		format      string
		verbose     bool
	)

	flag.BoolVar(&showVersion, "version", false, "print version")
	flag.BoolVar(&onlyNets, "nets-only", false, "only ping-discover 10.X segments, do not scan")
	flag.DurationVar(&timeout, "timeout", 0, "scan timeout (default: auto by segment count)")
	flag.StringVar(&outFile, "o", "", "write result to file")
	flag.StringVar(&format, "format", "table", "table|json|csv")
	flag.BoolVar(&verbose, "v", false, "verbose")
	flag.Parse()

	if showVersion {
		fmt.Println("camscan", version)
		return 0
	}

	logger := log.New(os.Stderr, "", log.LstdFlags)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	// Step 1: ICMP discover 10.X.0.1 / 1.1 / 0.254 / 1.254
	logger.Printf("camscan %s — step1: ping 10.X gateways", version)
	t0 := time.Now()
	hints, err := netutil.DiscoverTenDotNets(ctx, 128, 200*time.Millisecond)
	if err != nil {
		logger.Printf("discover: %v", err)
		return 1
	}
	logger.Printf("step1 done in %s — %d segment(s)", time.Since(t0).Round(time.Millisecond), len(hints))
	for _, h := range hints {
		logger.Printf("  %s  %s", h.CIDR, strings.Join(h.Gateways, ", "))
	}

	if onlyNets {
		return writeNets(outFile, format, hints)
	}
	if len(hints) == 0 {
		logger.Printf("no segments found")
		return 0
	}

	// Step 2: RTSP 554/8554 on each 10.X.0.0/16
	cidrs := make([]string, len(hints))
	for i, h := range hints {
		cidrs[i] = h.CIDR
	}
	if timeout <= 0 {
		// ~12s per /16 is enough here; clamp 2m..30m
		timeout = time.Duration(len(cidrs)*12) * time.Second
		if timeout < 2*time.Minute {
			timeout = 2 * time.Minute
		}
		if timeout > 30*time.Minute {
			timeout = 30 * time.Minute
		}
	}

	logger.Printf("step2: TCP 554/8554 on %d segment(s), then RTSP handshake verify, timeout=%s", len(cidrs), timeout)
	t1 := time.Now()
	engine := &discover.Engine{Config: discover.Config{
		CIDRs:       cidrs,
		Timeout:     timeout,
		DialTimeout: 40 * time.Millisecond,
		Workers:     2000,
		Ports:       []int{554, 8554},
		Verbose:     verbose,
		Log:         logger,
	}}
	cams, err := engine.Run(ctx)
	if err != nil {
		logger.Printf("scan: %v", err)
		return 1
	}
	logger.Printf("step2 done in %s — %d verified RTSP", time.Since(t1).Round(time.Millisecond), len(cams))
	logger.Printf("total %s", time.Since(t0).Round(time.Millisecond))

	return writeCams(outFile, format, cams)
}

func writeNets(outFile, format string, hints []netutil.NetHint) int {
	w, closer, err := openOut(outFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer closer()

	switch strings.ToLower(format) {
	case "json":
		_ = json.NewEncoder(w).Encode(hints)
	case "csv":
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"cidr", "gateways"})
		for _, h := range hints {
			_ = cw.Write([]string{h.CIDR, strings.Join(h.Gateways, ";")})
		}
		cw.Flush()
	default:
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "CIDR\tGATEWAYS")
		for _, h := range hints {
			fmt.Fprintf(tw, "%s\t%s\n", h.CIDR, strings.Join(h.Gateways, ", "))
		}
		_ = tw.Flush()
	}
	return 0
}

func writeCams(outFile, format string, cams []model.Camera) int {
	w, closer, err := openOut(outFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer closer()

	switch strings.ToLower(format) {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(cams)
	case "csv":
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"ip", "ports", "state", "status", "urls"})
		for _, c := range cams {
			ex := c.Extra
			if ex == nil {
				ex = map[string]string{}
			}
			_ = cw.Write([]string{
				c.IP,
				joinInts(c.Ports),
				ex["rtsp_state"],
				ex["rtsp_status"],
				strings.Join(c.URLs, ";"),
			})
		}
		cw.Flush()
	default:
		if len(cams) == 0 {
			fmt.Fprintln(w, "(no verified RTSP found)")
			return 0
		}
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "IP\tPORTS\tSTATE\tSTATUS\tURLS")
		for _, c := range cams {
			ex := c.Extra
			if ex == nil {
				ex = map[string]string{}
			}
			state := ex["rtsp_state"]
			if state == "" {
				state = "-"
			}
			st := ex["rtsp_status"]
			if st == "" {
				st = "-"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
				c.IP, joinInts(c.Ports), state, st, strings.Join(c.URLs, " "))
		}
		_ = tw.Flush()
	}
	return 0
}

func openOut(path string) (*os.File, func(), error) {
	if path == "" {
		return os.Stdout, func() {}, nil
	}
	f, err := os.Create(path)
	if err != nil {
		return nil, nil, err
	}
	return f, func() { _ = f.Close() }, nil
}

func joinInts(a []int) string {
	if len(a) == 0 {
		return ""
	}
	ss := make([]string, len(a))
	for i, v := range a {
		ss[i] = strconv.Itoa(v)
	}
	return strings.Join(ss, ",")
}
