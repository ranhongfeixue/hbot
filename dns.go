package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"time"
)

type dnsEndpoint struct {
	kind, server string
	port         int
}

func (d dnsEndpoint) String() string {
	if d.kind == "" {
		return "system resolver"
	}
	return d.kind + "://" + joinHostPort(d.server, d.port)
}

// Never flatten multi-server DNS, detours, custom TLS options or legacy formats.
func simpleDNS(cfg map[string]any) (dnsEndpoint, error) {
	if cfg["dns"] == nil {
		return dnsEndpoint{}, nil
	}
	dns, ok := cfg["dns"].(map[string]any)
	if !ok {
		return dnsEndpoint{}, errors.New("invalid dns section")
	}
	servers, _ := dns["servers"].([]any)
	if len(servers) != 1 {
		return dnsEndpoint{}, errors.New("DNS check supports a single UDP/TLS resolver; configuration unchanged")
	}
	server, _ := servers[0].(map[string]any)
	for k := range server {
		switch k {
		case "type", "tag", "server", "server_port":
		default:
			return dnsEndpoint{}, errors.New("custom DNS server options; configuration unchanged")
		}
	}
	kind, _ := server["type"].(string)
	ip, _ := server["server"].(string)
	if (kind != "udp" && kind != "tls") || net.ParseIP(ip) == nil {
		return dnsEndpoint{}, errors.New("expected a UDP/TLS DNS server with an IP address; configuration unchanged")
	}
	port := 53
	if kind == "tls" {
		port = 853
	}
	if v, exists := server["server_port"]; exists {
		port, ok = numberAsInt(v)
		if !ok || validatePort(port) != nil {
			return dnsEndpoint{}, errors.New("invalid DNS server port")
		}
	}
	return dnsEndpoint{kind, ip, port}, nil
}

func checkDNS(d dnsEndpoint) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resolver := net.DefaultResolver
	if d.kind != "" {
		addr := joinHostPort(d.server, d.port)
		resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if d.kind == "tls" {
				dialer := tls.Dialer{Config: &tls.Config{ServerName: d.server}}
				return dialer.DialContext(ctx, "tcp", addr)
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}}
	}
	_, err := resolver.LookupIP(ctx, "ip4", "api.ipify.org.")
	return err
}

func reportDNS(w io.Writer, d dnsEndpoint) bool {
	fmt.Fprintf(w, "DNS %s -> api.ipify.org: ", d)
	if err := checkDNS(d); err != nil {
		fmt.Fprintf(w, "FAIL (%s)\n", formatNodeTestError(err))
		return false
	}
	fmt.Fprintln(w, "OK")
	return true
}

func dnsInteractive(app appConfig, reader *bufio.Reader, stdout, stderr io.Writer) error {
	cfg, err := loadConfig(app.configPath)
	if err != nil {
		return err
	}
	current, err := simpleDNS(cfg)
	if err != nil {
		return err
	}
	if reportDNS(stdout, current) {
		fmt.Fprintln(stdout, "DNS lookup succeeded; configuration unchanged.")
		return nil
	}
	candidate := dnsEndpoint{"udp", "1.1.1.1", 53}
	if current == candidate || !reportDNS(stdout, candidate) {
		return errors.New("no working replacement tested; configuration unchanged")
	}
	yes, err := promptYesNo(reader, stdout, "Switch to 1.1.1.1 (unencrypted UDP), back up config and restart sing-box? [y/N]: ", false)
	if err != nil || !yes {
		return err
	}
	if _, err := exec.LookPath("sing-box"); err != nil {
		return errors.New("sing-box not installed; configuration unchanged")
	}
	// Re-read after the network checks and confirmation, keeping unrelated edits.
	cfg, err = loadConfig(app.configPath)
	if err != nil {
		return err
	}
	if latest, err := simpleDNS(cfg); err != nil || latest != current {
		return errors.New("DNS configuration changed; retry")
	}
	setDNSReplacement(cfg, candidate)
	wr, err := writeConfig(app.configPath, cfg)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, "backup:", wr.BackupPath)
	if err := checkSingBoxConfig(app.configPath); err != nil {
		restoreBackup(app.configPath, wr.BackupPath, stderr)
		return err
	}
	if err := restartCheckedService(app, stdout, stderr); err != nil {
		if !restoreBackup(app.configPath, wr.BackupPath, stderr) {
			return fmt.Errorf("restart and rollback failed; restore %s manually: %w", wr.BackupPath, err)
		}
		if retry := restartCheckedService(app, stdout, stderr); retry != nil {
			fmt.Fprintf(stderr, "warning: restart after rollback failed: %v\n", retry)
		}
		return err
	}
	fmt.Fprintln(stdout, "DNS updated. Run test (9) to verify the proxy path.")
	return nil
}

func setDNSReplacement(cfg map[string]any, candidate dnsEndpoint) {
	dns, _ := cfg["dns"].(map[string]any)
	if dns == nil {
		dns = map[string]any{}
		cfg["dns"] = dns
	}
	server := map[string]any{"type": candidate.kind, "server": candidate.server, "server_port": candidate.port}
	if servers, _ := dns["servers"].([]any); len(servers) == 1 {
		old, _ := servers[0].(map[string]any)
		if tag, ok := old["tag"].(string); ok {
			server["tag"] = tag
		}
	}
	dns["servers"] = []any{server}
}
