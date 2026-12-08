package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadOpenVPNState(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "ovpn-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	tests := []struct {
		name      string
		response  string
		connected bool
		address   string
		endpoint  string
		wantErr   bool
	}{
		{"connected", "1700000000,CONNECTED,SUCCESS,10.8.0.2,203.0.113.1,1194,,\nEND\n", true, "10.8.0.2", "203.0.113.1:1194", false},
		{"ipv6 endpoint", "1700000000,CONNECTED,SUCCESS,10.8.0.2,2001:db8::1,1194,,\nEND\n", true, "10.8.0.2", "[2001:db8::1]:1194", false},
		{"reconnecting", "1700000001,RECONNECTING,ping-restart,,,,,\nEND\n", false, "", "", false},
		{"invalid address", "1700000000,CONNECTED,SUCCESS,,203.0.113.1,1194\nEND\n", false, "", "", true},
		{"empty", "END\n", false, "", "", true},
		{"unexpected response", "ERROR: invalid command\n", false, "", "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, "mgmt.sock")
			listener, err := net.Listen("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			done := make(chan error, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					done <- err
					return
				}
				defer conn.Close()
				line, err := bufio.NewReader(conn).ReadString('\n')
				if err != nil || line != "state\n" {
					done <- fmt.Errorf("unexpected command %q: %v", line, err)
					return
				}
				_, err = fmt.Fprint(conn, ">INFO:OpenVPN Management Interface\n"+tc.response)
				done <- err
			}()
			peer, address, connected, err := readOpenVPNState(path, "tun0")
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tc.wantErr)
			}
			if connected != tc.connected || address != tc.address || peer.Endpoint != tc.endpoint {
				t.Fatalf("got connected=%v address=%q endpoint=%q", connected, address, peer.Endpoint)
			}
			if connected && (peer.Interface != "tun0" || peer.ConnectedAt.Unix() != 1700000000) {
				t.Fatalf("unexpected peer: %+v", peer)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPoolOnlyLeasesConnectedTunnels(t *testing.T) {
	pool := NewLeasePool([]InterfaceInfo{{Interface: "tun0"}, {Interface: "tun1"}}, 100*time.Millisecond)
	pool.updateTunnel("tun1", "10.8.0.2", true)
	slot, err := pool.Acquire(context.Background(), "client")
	if err != nil || slot.Interface != "tun1" {
		t.Fatalf("Acquire = %v, %v", slot, err)
	}
	pool.Release(slot)
	pool.updateTunnel("tun1", "", false)
	if _, err := pool.Acquire(context.Background(), "client"); err == nil {
		t.Fatal("leased a disconnected tunnel")
	}
	pool.updateTunnel("tun0", "10.8.0.3", true)
	slot, err = pool.Acquire(context.Background(), "client")
	if err != nil || slot.Interface != "tun0" {
		t.Fatalf("Acquire after reconnect = %v, %v", slot, err)
	}
	pool.Release(slot)
}

func TestWaitingLeaseWakesWhenTunnelConnects(t *testing.T) {
	pool := NewLeasePool([]InterfaceInfo{{Interface: "tun0"}}, time.Second)
	result := make(chan error, 1)
	go func() {
		slot, err := pool.Acquire(context.Background(), "client")
		if err == nil {
			pool.Release(slot)
		}
		result <- err
	}()
	time.Sleep(20 * time.Millisecond)
	pool.updateTunnel("tun0", "10.8.0.2", true)
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("waiting lease was not woken")
	}
}

func TestTunnelRoutes(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$ROUTE_LOG\"\nexit \"$ROUTE_EXIT\"\n"
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("ROUTE_LOG", filepath.Join(dir, "args"))
	t.Setenv("ROUTE_EXIT", "0")
	if err := ensureTunnelRoute("tun3", 3); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "args"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "route\nreplace\ndefault\ndev\ntun3\ntable\n10003\n" {
		t.Fatalf("unexpected IPv4 route arguments: %q", got)
	}
	if err := ensureTunnelIPv6Route("tun3", 3); err != nil {
		t.Fatal(err)
	}
	got, err = os.ReadFile(filepath.Join(dir, "args"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "-6\nroute\nreplace\ndefault\ndev\ntun3\ntable\n10003\n" {
		t.Fatalf("unexpected IPv6 route arguments: %q", got)
	}
	t.Setenv("ROUTE_EXIT", "1")
	if err := ensureTunnelRoute("tun3", 3); err == nil {
		t.Fatal("expected route failure")
	}
}

func TestStatusReportsOpenVPNState(t *testing.T) {
	pool := NewLeasePool([]InterfaceInfo{{Interface: "tun0"}, {Interface: "tun1"}}, time.Second)
	pool.updateTunnel("tun0", "10.8.0.2", true)
	sc := &StatsCollector{current: VPNStats{
		Peers:     []PeerStats{{Interface: "tun0", Endpoint: "203.0.113.1:1194", ConnectedAt: time.Unix(1700000000, 0)}},
		ProcStats: map[string]InterfaceProcStats{"tun0": {RxBytes: 123, TxBytes: 456}},
	}}
	w := httptest.NewRecorder()
	(&webUIHandler{pool: pool, stats: sc}).handleStatus(w, httptest.NewRequest("GET", "/api/status", nil))
	body := w.Body.String()
	for _, want := range []string{`"status": "free"`, `"status": "disconnected"`, `"address": "10.8.0.2"`, `"connected_at":`, `"rx_bytes": 123`, `"tx_bytes": 456`} {
		if !strings.Contains(body, want) {
			t.Errorf("status missing %s: %s", want, body)
		}
	}
}
