package main

import (
	"encoding/json"
	"net"
	"testing"
	"time"
)

func TestDNSReplacementPreservesTagsAndRules(t *testing.T) {
	var cfg map[string]any
	if err := json.Unmarshal([]byte(`{
		"dns":{"servers":[{"type":"tls","tag":"main","server":"8.8.8.8"}],"final":"main","strategy":"prefer_ipv4"},
		"route":{"final":"direct"}
	}`), &cfg); err != nil {
		t.Fatal(err)
	}
	current, err := simpleDNS(cfg)
	if err != nil || current.String() != "tls://8.8.8.8:853" {
		t.Fatalf("current: %v, %v", current, err)
	}
	next := dnsEndpoint{"udp", "1.1.1.1", 53}
	setDNSReplacement(cfg, next)
	got, err := simpleDNS(cfg)
	if err != nil || got != next {
		t.Fatalf("updated: %v, %v", got, err)
	}
	dns := cfg["dns"].(map[string]any)
	server := dns["servers"].([]any)[0].(map[string]any)
	if server["tag"] != "main" || dns["final"] != "main" || dns["strategy"] != "prefer_ipv4" || cfg["route"].(map[string]any)["final"] != "direct" {
		t.Fatal("lost resolver references or unrelated settings")
	}
}

func TestDNSRejectsUnsupportedConfigs(t *testing.T) {
	for _, servers := range []string{
		`[{"type":"udp","server":"1.1.1.1"},{"type":"tls","server":"8.8.8.8"}]`,
		`[{"type":"udp","server":"1.1.1.1","detour":"http-exit"}]`,
		`[{"type":"tls","server":"8.8.8.8","tls":{"server_name":"dns.google"}}]`,
		`[{"type":"https","server":"1.1.1.1"}]`,
	} {
		var cfg map[string]any
		if err := json.Unmarshal([]byte(`{"dns":{"servers":`+servers+`}}`), &cfg); err != nil {
			t.Fatal(err)
		}
		if _, err := simpleDNS(cfg); err == nil {
			t.Fatalf("accepted custom servers: %s", servers)
		}
	}
}

func TestCheckDNSUsesConfiguredUDPServer(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 512)
		n, peer, err := conn.ReadFrom(buf)
		if err != nil {
			done <- err
			return
		}
		// Echo only the question (not EDNS) and answer with one A record.
		end := 12
		for end < n && buf[end] != 0 {
			end += 1 + int(buf[end])
		}
		if end+5 > n {
			done <- net.ErrClosed
			return
		}
		buf[2], buf[3], buf[7], buf[11] = 0x81, 0x80, 1, 0
		answer := append(buf[:end+5], 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 192, 0, 2, 1)
		_, err = conn.WriteTo(answer, peer)
		done <- err
	}()
	err = checkDNS(dnsEndpoint{"udp", "127.0.0.1", conn.LocalAddr().(*net.UDPAddr).Port})
	if serverErr := <-done; serverErr != nil {
		t.Fatal(serverErr)
	}
	if err != nil {
		t.Fatal(err)
	}
}
