package model

import (
	"sort"
	"strings"
	"sync"
	"time"
)

// Camera is a discovered network camera / NVR endpoint.
type Camera struct {
	IP          string            `json:"ip"`
	MAC         string            `json:"mac,omitempty"`
	Hostname    string            `json:"hostname,omitempty"`
	Vendor      string            `json:"vendor,omitempty"`
	Model       string            `json:"model,omitempty"`
	Name        string            `json:"name,omitempty"`
	Protocols   []string          `json:"protocols,omitempty"` // rtsp, onvif, http, ...
	Ports       []int             `json:"ports,omitempty"`
	URLs        []string          `json:"urls,omitempty"`
	Sources     []string          `json:"sources"` // which discoverer found it
	Confidence  int               `json:"confidence"` // 0-100
	Extra       map[string]string `json:"extra,omitempty"`
	FirstSeen   time.Time         `json:"first_seen"`
	LastSeen    time.Time         `json:"last_seen"`
}

// Result holds a partial discovery hit that will be merged by IP.
type Result struct {
	IP         string
	MAC        string
	Hostname   string
	Vendor     string
	Model      string
	Name       string
	Protocols  []string
	Ports      []int
	URLs       []string
	Source     string
	Confidence int
	Extra      map[string]string
}

// Store merges discovery results by IP.
type Store struct {
	mu   sync.Mutex
	byIP map[string]*Camera
}

func NewStore() *Store {
	return &Store{byIP: make(map[string]*Camera)}
}

func (s *Store) Add(r Result) {
	if r.IP == "" {
		return
	}
	ip := strings.TrimSpace(r.IP)
	now := time.Now()

	s.mu.Lock()
	defer s.mu.Unlock()

	c, ok := s.byIP[ip]
	if !ok {
		c = &Camera{
			IP:         ip,
			Extra:      make(map[string]string),
			FirstSeen:  now,
			LastSeen:   now,
			Confidence: r.Confidence,
		}
		s.byIP[ip] = c
	} else {
		c.LastSeen = now
	}

	if r.MAC != "" && c.MAC == "" {
		c.MAC = r.MAC
	}
	if r.Hostname != "" && (c.Hostname == "" || len(r.Hostname) > len(c.Hostname)) {
		c.Hostname = r.Hostname
	}
	if r.Vendor != "" && c.Vendor == "" {
		c.Vendor = r.Vendor
	}
	if r.Model != "" && c.Model == "" {
		c.Model = r.Model
	}
	if r.Name != "" && c.Name == "" {
		c.Name = r.Name
	}
	c.Protocols = mergeStrings(c.Protocols, r.Protocols)
	c.Ports = mergeInts(c.Ports, r.Ports)
	c.URLs = mergeStrings(c.URLs, r.URLs)
	c.Sources = mergeStrings(c.Sources, []string{r.Source})
	if r.Confidence > c.Confidence {
		c.Confidence = r.Confidence
	}
	for k, v := range r.Extra {
		if v != "" {
			if c.Extra == nil {
				c.Extra = make(map[string]string)
			}
			c.Extra[k] = v
		}
	}
}

func (s *Store) List() []Camera {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Camera, 0, len(s.byIP))
	for _, c := range s.byIP {
		cp := *c
		if cp.Extra != nil {
			ex := make(map[string]string, len(cp.Extra))
			for k, v := range cp.Extra {
				ex[k] = v
			}
			cp.Extra = ex
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Confidence != out[j].Confidence {
			return out[i].Confidence > out[j].Confidence
		}
		return ipLess(out[i].IP, out[j].IP)
	})
	return out
}

func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.byIP)
}

func mergeStrings(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, x := range append(a, b...) {
		x = strings.TrimSpace(x)
		if x == "" {
			continue
		}
		k := strings.ToLower(x)
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, x)
	}
	sort.Strings(out)
	return out
}

func mergeInts(a, b []int) []int {
	seen := make(map[int]struct{}, len(a)+len(b))
	out := make([]int, 0, len(a)+len(b))
	for _, x := range append(a, b...) {
		if x <= 0 {
			continue
		}
		if _, ok := seen[x]; ok {
			continue
		}
		seen[x] = struct{}{}
		out = append(out, x)
	}
	sort.Ints(out)
	return out
}

func ipLess(a, b string) bool {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	if len(pa) != 4 || len(pb) != 4 {
		return a < b
	}
	for i := 0; i < 4; i++ {
		var na, nb int
		for _, c := range pa[i] {
			if c >= '0' && c <= '9' {
				na = na*10 + int(c-'0')
			}
		}
		for _, c := range pb[i] {
			if c >= '0' && c <= '9' {
				nb = nb*10 + int(c-'0')
			}
		}
		if na != nb {
			return na < nb
		}
	}
	return false
}
