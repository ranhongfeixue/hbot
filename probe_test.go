package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProbeOutboundUsesOnlyClientFields(t *testing.T) {
	p := profile{
		Type: "vless-reality", Server: "192.0.2.1", SNI: "example.com",
		UUID: "test-id", PublicKey: "public", ShortID: "aabbccdd", PrivateKey: "private",
	}
	target := nodeTestTarget{Kind: "profile", Server: "::1", Port: 11001, Profile: &p}
	out, err := probeOutbound(target)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"private", "192.0.2.1"} {
		if strings.Contains(string(data), key) {
			t.Fatalf("unexpected server field %q", key)
		}
	}
	tls := out["tls"].(map[string]any)
	reality := tls["reality"].(map[string]any)
	if out["type"] != "vless" || out["server"] != "::1" || out["server_port"] != 11001 ||
		out["uuid"] != p.UUID || tls["server_name"] != p.SNI ||
		reality["public_key"] != p.PublicKey || reality["short_id"] != p.ShortID {
		t.Fatal("incorrect Reality client settings")
	}
	p = profile{Type: "ss", Password: "local-test"}
	out, err = probeOutbound(target)
	if err != nil || out["type"] != "shadowsocks" || out["password"] != p.Password || out["method"] != "aes-256-gcm" {
		t.Fatal("incorrect SS client settings")
	}
	p.Password = ""
	if _, err := probeOutbound(target); err == nil {
		t.Fatal("missing password must not fall back to direct")
	}
}

func TestProbeHTTPSRequiresOKAndValidIP(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		want   string
	}{
		{200, "192.0.2.5\n", "192.0.2.5"},
		{200, "2001:db8::1", "2001:db8::1"},
		{200, "<html>blocked</html>", ""},
		{200, "192.0.2.5" + strings.Repeat(" ", 80), ""},
		{503, "192.0.2.5", ""},
	} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			fmt.Fprint(w, tc.body)
		}))
		got := requestExitIP(context.Background(), server.Client(), server.URL)
		server.Close()
		if got.IP != tc.want || (got.Err == nil) != (tc.want != "") {
			t.Fatalf("status=%d body=%q: %+v", tc.status, tc.body, got)
		}
	}
}

func TestTCPAloneCannotPass(t *testing.T) {
	results := []nodeTestResult{{Target: nodeTestTarget{Kind: "profile", Profile: &profile{Type: "ss"}}}}
	probeNodes(results)
	if results[0].HTTPS.Err == nil {
		t.Fatal("TCP success without client credentials must not pass")
	}
}
