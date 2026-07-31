package rtsp

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// ProbeResult is the outcome of an RTSP handshake check.
type ProbeResult struct {
	OK           bool
	URL          string
	Status       int
	StatusText   string
	AuthRequired bool
	Server       string
	Method       string
	Path         string
}

// Common RTSP paths on IP cameras / NVRs.
var CommonPaths = []string{
	"/",
	"/11",
	"/12",
	"/Streaming/Channels/101",
	"/Streaming/Channels/1",
	"/Streaming/Channels/102",
	"/h264/ch1/main/av_stream",
	"/cam/realmonitor?channel=1&subtype=0",
	"/live/ch00_0",
	"/stream1",
	"/media/video1",
	"/av0_0",
}

// Probe checks whether host:port answers as RTSP (no password attempts).
func Probe(ctx context.Context, host string, port int, timeout time.Duration) ProbeResult {
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	var best ProbeResult
	for _, path := range CommonPaths {
		if ctx.Err() != nil {
			break
		}
		r := describeOnce(ctx, host, port, path, timeout)
		if r.Status == 0 {
			continue
		}
		r.OK = true
		r.Path = path
		r.URL = fmt.Sprintf("rtsp://%s:%d%s", host, port, path)
		r.Method = "DESCRIBE"
		if r.Status == 200 {
			return r
		}
		if r.Status == 401 {
			r.AuthRequired = true
			return r
		}
		if !best.OK {
			best = r
		}
	}
	return best
}

func describeOnce(ctx context.Context, host string, port int, path string, timeout time.Duration) ProbeResult {
	if path == "" {
		path = "/"
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp4", addr)
	if err != nil {
		return ProbeResult{}
	}
	defer conn.Close()
	deadline := time.Now().Add(timeout)
	_ = conn.SetDeadline(deadline)

	uri := fmt.Sprintf("rtsp://%s:%d%s", host, port, path)
	req := "DESCRIBE " + uri + " RTSP/1.0\r\n" +
		"CSeq: 1\r\n" +
		"User-Agent: camscan/2\r\n" +
		"Accept: application/sdp\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return ProbeResult{}
	}

	br := bufio.NewReaderSize(conn, 4096)
	line, err := br.ReadString('\n')
	if err != nil {
		return ProbeResult{}
	}
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "RTSP/") {
		return ProbeResult{}
	}
	parts := strings.SplitN(line, " ", 3)
	code := 0
	text := ""
	if len(parts) >= 2 {
		code, _ = strconv.Atoi(parts[1])
	}
	if len(parts) >= 3 {
		text = parts[2]
	}
	server := ""
	auth := code == 401
	for {
		_ = conn.SetDeadline(deadline)
		h, err := br.ReadString('\n')
		if err != nil {
			break
		}
		h = strings.TrimSpace(h)
		if h == "" {
			break
		}
		if i := strings.Index(h, ":"); i > 0 {
			k := strings.ToLower(strings.TrimSpace(h[:i]))
			v := strings.TrimSpace(h[i+1:])
			switch k {
			case "www-authenticate":
				auth = true
			case "server":
				server = v
			}
		}
	}
	return ProbeResult{
		Status:       code,
		StatusText:   text,
		AuthRequired: auth || code == 401,
		Server:       server,
	}
}
