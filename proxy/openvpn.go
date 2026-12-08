package main

import (
	"bufio"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type InterfaceInfo struct {
	Interface string
	Address   string
}

type PeerStats struct {
	Interface   string
	Endpoint    string
	ConnectedAt time.Time
	CountryCode string
}

var geoCache sync.Map

func lookupCountry(endpoint string) string {
	if endpoint == "" {
		return ""
	}
	ip := endpoint
	if host, _, err := net.SplitHostPort(endpoint); err == nil {
		ip = host
	}
	if v, ok := geoCache.Load(ip); ok {
		return v.(string)
	}
	if _, loaded := geoCache.LoadOrStore(ip+"_inflight", struct{}{}); !loaded {
		go func() {
			cc := fetchCountry(ip)
			if cc != "" {
				geoCache.Store(ip, cc)
			}
			geoCache.Delete(ip + "_inflight")
		}()
	}
	return ""
}

func fetchCountry(ip string) string {
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("https://ipinfo.io/" + ip + "/country")
	if err != nil {
		slog.Debug("geoip lookup failed", "ip", ip, "err", err)
		return ""
	}
	defer resp.Body.Close()
	buf := make([]byte, 8)
	n, _ := resp.Body.Read(buf)
	return strings.TrimSpace(strings.ToUpper(string(buf[:n])))
}

type InterfaceProcStats struct {
	Interface string
	RxBytes   int64
	TxBytes   int64
}

type VPNStats struct {
	Peers       []PeerStats
	ProcStats   map[string]InterfaceProcStats
	CollectedAt time.Time
}

type StatsCollector struct {
	mu      sync.RWMutex
	current VPNStats
	dir     string
	pool    *LeasePool
}

func NewStatsCollector(interval time.Duration, dir string, pool *LeasePool) *StatsCollector {
	sc := &StatsCollector{dir: dir, pool: pool}
	sc.refresh()
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for range t.C {
			sc.refresh()
		}
	}()
	return sc
}

func (sc *StatsCollector) refresh() {
	var peers []PeerStats
	for index, slot := range sc.pool.Snapshots() {
		peer, address, connected, err := readOpenVPNState(filepath.Join(sc.dir, slot.Interface+".sock"), slot.Interface)
		if err != nil {
			slog.Warn("OpenVPN state refresh failed", "interface", slot.Interface, "err", err)
		}
		if connected {
			if err := ensureTunnelRoute(slot.Interface, index); err != nil {
				slog.Warn("OpenVPN route setup failed", "interface", slot.Interface, "err", err)
				connected = false
				address = ""
			} else if err := ensureTunnelIPv6Route(slot.Interface, index); err != nil {
				slog.Warn("OpenVPN IPv6 route unavailable", "interface", slot.Interface, "err", err)
			}
		}
		sc.pool.updateTunnel(slot.Interface, address, connected)
		if connected {
			peer.CountryCode = lookupCountry(peer.Endpoint)
			peers = append(peers, peer)
		}
	}
	proc, err := parseProcNetDev()
	if err != nil {
		slog.Warn("proc/net/dev refresh failed", "err", err)
	}
	sc.mu.Lock()
	sc.current = VPNStats{Peers: peers, ProcStats: proc, CollectedAt: time.Now()}
	sc.mu.Unlock()
}

func ensureTunnelRoute(iface string, index int) error {
	return replaceTunnelRoute(iface, index, "route")
}

func ensureTunnelIPv6Route(iface string, index int) error {
	return replaceTunnelRoute(iface, index, "-6", "route")
}

func replaceTunnelRoute(iface string, index int, prefix ...string) error {
	args := append(prefix, "replace", "default", "dev", iface, "table", strconv.Itoa(10000+index))
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (sc *StatsCollector) Get() VPNStats {
	sc.mu.RLock()
	defer sc.mu.RUnlock()
	return sc.current
}

// readOpenVPNState asks the local management socket for its current state.
func readOpenVPNState(socket, iface string) (PeerStats, string, bool, error) {
	conn, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		return PeerStats{}, "", false, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		return PeerStats{}, "", false, err
	}
	if _, err := fmt.Fprint(conn, "state\n"); err != nil {
		return PeerStats{}, "", false, err
	}
	scanner := bufio.NewScanner(conn)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "END" {
			return PeerStats{}, "", false, fmt.Errorf("management returned no state")
		}
		if strings.HasPrefix(line, ">") {
			continue
		}
		fields := strings.Split(line, ",")
		if len(fields) < 2 {
			return PeerStats{}, "", false, fmt.Errorf("invalid management state %q", line)
		}
		if fields[1] != "CONNECTED" {
			return PeerStats{}, "", false, nil
		}
		if len(fields) < 5 || net.ParseIP(fields[3]) == nil || net.ParseIP(fields[4]) == nil {
			return PeerStats{}, "", false, fmt.Errorf("invalid connected state %q", line)
		}
		epoch, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			return PeerStats{}, "", false, fmt.Errorf("invalid connection time: %w", err)
		}
		endpoint := fields[4]
		if len(fields) > 5 && fields[5] != "" {
			endpoint = net.JoinHostPort(endpoint, fields[5])
		}
		return PeerStats{Interface: iface, Endpoint: endpoint, ConnectedAt: time.Unix(epoch, 0)}, fields[3], true, nil
	}
	if err := scanner.Err(); err != nil {
		return PeerStats{}, "", false, err
	}
	return PeerStats{}, "", false, fmt.Errorf("management connection closed without state")
}

func parseProcNetDev() (map[string]InterfaceProcStats, error) {
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	result := make(map[string]InterfaceProcStats)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		colonIdx := strings.Index(line, ":")
		if colonIdx < 0 {
			continue
		}
		iface := strings.TrimSpace(line[:colonIdx])
		fields := strings.Fields(line[colonIdx+1:])
		if len(fields) < 9 {
			continue
		}
		rxBytes, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid rx counter for %s: %w", iface, err)
		}
		txBytes, err := strconv.ParseInt(fields[8], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid tx counter for %s: %w", iface, err)
		}
		result[iface] = InterfaceProcStats{Interface: iface, RxBytes: rxBytes, TxBytes: txBytes}
	}
	return result, scanner.Err()
}
