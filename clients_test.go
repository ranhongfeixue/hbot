package main

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func clientFixture(t *testing.T, protocol string) (appConfig, profile) {
	t.Helper()
	dir := t.TempDir()
	app := appConfig{statePath: filepath.Join(dir, "state.json"), configPath: filepath.Join(dir, "config.json")}
	var err error
	if protocol == "ss" {
		err = addSS(app, ssAddOptions{Name: "Alice", Server: "example.com", Port: 11001}, io.Discard, io.Discard)
	} else {
		err = addVLESSReality(app, vlessRealityAddOptions{Name: "Alice", Server: "example.com", Port: 11001}, io.Discard, io.Discard)
	}
	if err != nil {
		t.Fatal(err)
	}
	st, err := loadState(app.statePath)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(app.configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, tag := range []string{"http1", "http2"} {
		appendOutbound(cfg, map[string]any{"type": "http", "tag": tag, "server": "127.0.0.1", "server_port": 8080})
	}
	if err := setInboundExitRules(cfg, []string{st.Profiles[0].Tag}, "http1"); err != nil {
		t.Fatal(err)
	}
	if _, err := writeConfig(app.configPath, cfg); err != nil {
		t.Fatal(err)
	}
	return app, st.Profiles[0]
}

func TestSharedPortClientLifecycle(t *testing.T) {
	for _, protocol := range []string{"ss", "vless-reality"} {
		t.Run(protocol, func(t *testing.T) {
			app, original := clientFixture(t, protocol)
			if err := addClient(app, original.Tag, "Bob", "http2", false, io.Discard, io.Discard); err != nil {
				t.Fatal(err)
			}
			read := func(n int) ([]profile, map[string]any) {
				t.Helper()
				st, err := loadState(app.statePath)
				if err != nil || len(st.Profiles) != n {
					t.Fatalf("profiles: got %d, want %d, err %v", len(st.Profiles), n, err)
				}
				cfg, err := loadConfig(app.configPath)
				if err != nil {
					t.Fatal(err)
				}
				if n > 0 {
					if len(cfg["inbounds"].([]any)) != 1 {
						t.Fatal("expected exactly one listener")
					}
					if _, _, err := managedListener(cfg, st.Profiles, original.Tag); err != nil {
						t.Fatal(err)
					}
				}
				return st.Profiles, cfg
			}
			profiles, cfg := read(2)
			a, b := profiles[0], profiles[1]
			if a.Password != original.Password || a.UUID != original.UUID || a.Tag == b.Tag ||
				a.Port != b.Port || a.InboundTag != original.Tag || b.InboundTag != original.Tag {
				t.Fatal("original credentials changed or listener not shared")
			}
			if protocol == "ss" {
				in := cfg["inbounds"].([]any)[0].(map[string]any)
				if in["password"] != nil || b.Password == "" || b.Password == a.Password {
					t.Fatal("expected independent SS passwords in users only")
				}
			} else if a.UUID == b.UUID || !isUUID(b.UUID) || a.SNI != b.SNI || a.PublicKey != b.PublicKey ||
				a.ShortID != b.ShortID || b.PrivateKey != "" {
				t.Fatal("incorrect Reality client settings")
			}
			yaml, err := buildClashConfig(profiles, "example.com")
			if err != nil || strings.Count(yaml, "port: 11001") != 2 ||
				!strings.Contains(yaml, firstNonEmpty(a.Password, a.UUID)) ||
				!strings.Contains(yaml, firstNonEmpty(b.Password, b.UUID)) {
				t.Fatal("expected two usable exports on one port")
			}
			targets, err := collectNodeTestTargets(app)
			if err != nil || len(targets) != 4 || targets[0].Route != "http1" || targets[1].Route != "http2" ||
				targets[0].Profile.Name != "Alice" || targets[1].Profile.Name != "Bob" {
				t.Fatal("incorrect per-client test targets")
			}
			if err := setProfileExitRules(cfg, []profile{a}, "direct"); err != nil {
				t.Fatal(err)
			}
			if exits := profileExitMap(cfg, profiles); exits[a.Tag] != "" || exits[b.Tag] != "http2" {
				t.Fatalf("clearing Alice's exit affected Bob: %v", exits)
			}
			if err := removeProfiles(app, []string{a.Tag}, false, io.Discard, io.Discard); err != nil {
				t.Fatal(err)
			}
			profiles, cfg = read(1)
			if exits := profileExitMap(cfg, profiles); len(exits) != 1 || exits[b.Tag] != "http2" {
				t.Fatalf("removing original account affected Bob: %v", exits)
			}
			if err := addClient(app, original.Tag, "Carol", "direct", false, io.Discard, io.Discard); err != nil {
				t.Fatal(err)
			}
			profiles, cfg = read(2)
			if exits := profileExitMap(cfg, profiles); len(exits) != 1 || exits[b.Tag] != "http2" {
				t.Fatalf("unexpected exit on direct client: %v", exits)
			}
			if err := removeProfiles(app, []string{b.Tag, profiles[1].Tag}, false, io.Discard, io.Discard); err != nil {
				t.Fatal(err)
			}
			_, cfg = read(0)
			if inboundTagExists(cfg, original.Tag) || len(ensureRoute(cfg)["rules"].([]any)) != 0 {
				t.Fatal("last account removal left listener or rules behind")
			}
		})
	}
}

func TestSharedPortRejectsInvalidChanges(t *testing.T) {
	app, original := clientFixture(t, "ss")
	if err := addClient(app, original.Tag, "Bob", "http2", false, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	read := func(path string) string {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	cfg, st := read(app.configPath), read(app.statePath)
	if err := addClient(app, original.Tag, "BOB", "direct", false, io.Discard, io.Discard); err == nil {
		t.Fatal("accepted a duplicate profile")
	}
	if err := addClient(app, original.Tag, "Carol", "missing", false, io.Discard, io.Discard); err == nil {
		t.Fatal("accepted an unknown exit")
	}
	if err := addSS(app, ssAddOptions{Name: "Bob", Port: 11002}, io.Discard, io.Discard); err == nil {
		t.Fatal("reused a shared profile ID for a standalone listener")
	}
	if err := addClientInteractive(app, bufio.NewReader(strings.NewReader("1\nCarol\nq\n")), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if read(app.configPath) != cfg || read(app.statePath) != st {
		t.Fatal("failed or cancelled operation changed config or state")
	}
}

func TestScopeGroupedRule(t *testing.T) {
	cfg := baseConfig()
	route := ensureRoute(cfg)
	route["rules"] = []any{
		map[string]any{"inbound": []any{"ss-a", "ss-b"}, "action": "route", "outbound": "http1"},
	}
	p := profile{Name: "Alice", Tag: "ss-a"}
	if err := scopeOriginalRules(cfg, p); err != nil {
		t.Fatal(err)
	}
	p.InboundTag = p.Tag
	bob := profile{Name: "Bob", Tag: "ss-bob", InboundTag: p.Tag}
	exits := profileExitMap(cfg, []profile{p, bob})
	if exits["ss-b"] != "http1" || exits["ss-a"] != "http1" || exits["ss-bob"] != "" {
		t.Fatalf("grouped rule leaked across users: %v", exits)
	}
}
