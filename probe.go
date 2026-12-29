package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const (
	probeURL     = "https://api.ipify.org"
	probeTimeout = 25 * time.Second
)

type probeResult struct {
	Status   int
	IP       string
	Duration time.Duration
	Err      error
}

func probeNodes(results []nodeTestResult) {
	// Each probe starts a short-lived client. Bound memory use on small servers.
	slots := make(chan struct{}, 3)
	var wg sync.WaitGroup
	for i := range results {
		if results[i].Err != nil {
			continue
		}
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			results[i].HTTPS = probeNode(results[i].Target)
		}()
	}
	wg.Wait()
}

// Use only the client fields, never the Reality private key or a direct fallback.
func probeOutbound(t nodeTestTarget) (map[string]any, error) {
	if t.Kind == "exit" && t.Exit["type"] == "http" {
		return t.Exit, nil
	}
	p := t.Profile
	if p == nil {
		return nil, errors.New("missing profile")
	}
	out := map[string]any{"server": t.Server, "server_port": t.Port, "tag": "probe"}
	switch p.Type {
	case "ss":
		if p.Password == "" {
			return nil, errors.New("missing SS password")
		}
		out["type"] = "shadowsocks"
		out["method"] = firstNonEmpty(p.Method, "aes-256-gcm")
		out["password"] = p.Password
	case "vless-reality":
		if p.UUID == "" || p.PublicKey == "" || p.ShortID == "" {
			return nil, errors.New("missing Reality client parameters")
		}
		out["type"] = "vless"
		out["uuid"] = p.UUID
		out["tls"] = map[string]any{
			"enabled":     true,
			"server_name": firstNonEmpty(p.SNI, defaultRealitySNI),
			"utls":        map[string]any{"enabled": true, "fingerprint": firstNonEmpty(p.Fingerprint, "chrome")},
			"reality":     map[string]any{"enabled": true, "public_key": p.PublicKey, "short_id": p.ShortID},
		}
	default:
		return nil, errors.New("unsupported profile type")
	}
	return out, nil
}

func probeNode(t nodeTestTarget) probeResult {
	out, err := probeOutbound(t)
	if err != nil {
		return probeResult{Err: err}
	}
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	proxy, stop, err := startProbeClient(ctx, out)
	if err != nil {
		return probeResult{Err: err}
	}
	defer stop()
	transport := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return requestExitIP(ctx, client, probeURL)
}

// Pass the client configuration via stdin, not command-line arguments or files.
// The temporary listener is authenticated and never exposed on a public address.
func startProbeClient(ctx context.Context, outbound map[string]any) (*url.URL, func(), error) {
	token, err := randomBase64URL(24)
	if err != nil {
		return nil, nil, err
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	addr := ln.Addr().(*net.TCPAddr)
	ln.Close()
	cfg, err := json.Marshal(map[string]any{
		"log": map[string]any{"disabled": true},
		"inbounds": []any{map[string]any{
			"type": "http", "listen": "127.0.0.1", "listen_port": addr.Port,
			"users": []any{map[string]any{"username": "hbot", "password": token}},
		}},
		"outbounds": []any{outbound},
		"route":     map[string]any{"final": outbound["tag"]},
	})
	if err != nil {
		return nil, nil, err
	}
	cmd := exec.CommandContext(ctx, "sing-box", "run", "-c", "stdin")
	cmd.Stdin = bytes.NewReader(cfg)
	if err := cmd.Start(); err != nil {
		return nil, nil, fmt.Errorf("start sing-box probe: %w", err)
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	stop := func() {
		_ = cmd.Process.Kill()
		<-done
	}
	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			stop()
			return nil, nil, ctx.Err()
		case <-done:
			return nil, nil, errors.New("sing-box client exited during startup; check version and outbound settings")
		case <-ticker.C:
			conn, err := net.DialTimeout("tcp4", addr.String(), 150*time.Millisecond)
			if err == nil {
				conn.Close()
				return &url.URL{Scheme: "http", Host: addr.String(), User: url.UserPassword("hbot", token)}, stop, nil
			}
		}
	}
}

func requestExitIP(ctx context.Context, client *http.Client, endpoint string) probeResult {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return probeResult{Err: err}
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return probeResult{Err: err}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return probeResult{Err: fmt.Errorf("HTTP %d", resp.StatusCode)}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 65))
	if err != nil {
		return probeResult{Err: err}
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(string(data)))
	if err != nil || len(data) > 64 || ip.Zone() != "" {
		return probeResult{Err: errors.New("invalid exit IP response")}
	}
	return probeResult{Status: resp.StatusCode, IP: ip.String(), Duration: time.Since(start)}
}
