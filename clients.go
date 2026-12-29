package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

func (p profile) listenerTag() string {
	return firstNonEmpty(p.InboundTag, p.Tag)
}

func checkProfileID(st stateFile, tag string) error {
	for _, p := range st.Profiles {
		if p.Tag == tag {
			return fmt.Errorf("profile already exists: %s", tag)
		}
	}
	return nil
}

func addClientInteractive(app appConfig, reader *bufio.Reader, stdout, stderr io.Writer) error {
	st, err := loadState(app.statePath)
	if err != nil {
		return err
	}
	if len(st.Profiles) == 0 {
		return errors.New("add a profile first with 1) add")
	}
	var listeners []profile
	names := make(map[string][]string)
	for _, p := range st.Profiles {
		tag := p.listenerTag()
		if len(names[tag]) == 0 {
			listeners = append(listeners, p)
		}
		names[tag] = append(names[tag], p.Name)
	}
	fmt.Fprintln(stdout, "Share an existing port (same protocol, separate credentials):")
	for i, p := range listeners {
		fmt.Fprintf(stdout, "  %d) %s :%d  clients: %s\n", i+1, p.Type, p.Port, strings.Join(names[p.listenerTag()], ", "))
	}
	choice, err := promptLine(reader, stdout, "Listener [0 to cancel]: ")
	if err != nil || choice == "0" || choice == "q" {
		return err
	}
	i, err := strconv.Atoi(choice)
	if err != nil || i < 1 || i > len(listeners) {
		return errors.New("invalid listener number")
	}
	name, err := promptValidated(reader, stdout, "New client name: ", validateProfileName)
	if err != nil {
		return err
	}
	return promptClientExit(app, listeners[i-1].listenerTag(), name, reader, stdout, stderr)
}

func promptClientExit(app appConfig, listener, name string, reader *bufio.Reader, stdout, stderr io.Writer) error {
	cfg, err := loadConfig(app.configPath)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Exit for %s only (q to cancel).\n", name)
	exit, err := promptHTTPOutboundForRule(reader, stdout, httpOutbounds(cfg))
	if err != nil || exit == "" {
		return err
	}
	return addClient(app, listener, name, exit, true, stdout, stderr)
}

// Cross-check the managed accounts before changing a listener. Never discard
// manually added users or silently replace credentials that differ from state.
func managedListener(cfg map[string]any, profiles []profile, tag string) (map[string]any, []any, error) {
	var in map[string]any
	inbounds, _ := cfg["inbounds"].([]any)
	for _, raw := range inbounds {
		item, _ := raw.(map[string]any)
		if item["tag"] == tag {
			in = item
			break
		}
	}
	mismatch := fmt.Errorf("listener %s does not match saved profiles; check config and state before editing", tag)
	if in == nil {
		return nil, nil, mismatch
	}
	port, _ := numberAsInt(in["listen_port"])
	users, _ := in["users"].([]any)
	accounts := make(map[string]profile)
	for _, p := range profiles {
		if p.listenerTag() != tag {
			continue
		}
		if _, exists := accounts[p.Name]; exists || p.Name == "" || p.Port != port {
			return nil, nil, mismatch
		}
		switch p.Type {
		case "ss":
			if in["type"] != "shadowsocks" || p.Method != "aes-256-gcm" || in["method"] != p.Method || p.Password == "" {
				return nil, nil, errors.New("shared SS requires a matching aes-256-gcm listener")
			}
			if p.InboundTag == "" {
				if in["password"] != p.Password || in["users"] != nil {
					return nil, nil, mismatch
				}
				users = []any{map[string]any{"name": p.Name, "password": p.Password}}
			}
		case "vless-reality":
			if in["type"] != "vless" || p.UUID == "" || p.PublicKey == "" || p.ShortID == "" {
				return nil, nil, mismatch
			}
		default:
			return nil, nil, errors.New("unsupported shared listener protocol")
		}
		accounts[p.Name] = p
	}
	if len(accounts) == 0 || len(accounts) != len(users) {
		return nil, nil, mismatch
	}
	for _, raw := range users {
		user, _ := raw.(map[string]any)
		name, _ := user["name"].(string)
		p, ok := accounts[name]
		if !ok || (p.Type == "ss" && user["password"] != p.Password) || (p.Type == "vless-reality" && user["uuid"] != p.UUID) {
			return nil, nil, mismatch
		}
		delete(accounts, name)
	}
	return in, users, nil
}

func addClient(app appConfig, tag, name, exit string, restart bool, stdout, stderr io.Writer) error {
	if err := validateProfileName(name); err != nil {
		return err
	}
	st, err := loadState(app.statePath)
	if err != nil {
		return err
	}
	cfg, err := loadConfig(app.configPath)
	if err != nil {
		return err
	}
	in, users, err := managedListener(cfg, st.Profiles, tag)
	if err != nil {
		return err
	}
	var client profile
	for i, p := range st.Profiles {
		if p.listenerTag() != tag {
			continue
		}
		if p.InboundTag == "" {
			if err := scopeOriginalRules(cfg, p); err != nil {
				return err
			}
			st.Profiles[i].InboundTag = tag
		}
		client = p
		break
	}
	prefix := "ss"
	if client.Type == "vless-reality" {
		prefix = "vless"
	}
	client.Name = name
	client.Tag = uniqueTag(prefix, name)
	client.InboundTag = tag
	client.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	client.PrivateKey = ""
	if err := checkProfileID(st, client.Tag); err != nil {
		return err
	}
	if client.Tag != tag && configTagExists(cfg, client.Tag) {
		return fmt.Errorf("tag already exists: %s", client.Tag)
	}
	user := map[string]any{"name": name}
	if client.Type == "ss" {
		client.Password, err = randomBase64URL(32)
		user["password"] = client.Password
		delete(in, "password")
	} else {
		client.UUID, err = newUUID()
		user["uuid"] = client.UUID
	}
	if err != nil {
		return err
	}
	in["users"] = append(users, user)
	st.Profiles = append(st.Profiles, client)
	if err := setProfileExitRules(cfg, []profile{client}, exit); err != nil {
		return err
	}

	wr, err := writeConfig(app.configPath, cfg)
	if err != nil {
		return err
	}
	if err := checkSingBoxConfig(app.configPath); err != nil {
		restoreBackup(app.configPath, wr.BackupPath, stderr)
		return err
	}
	if err := saveState(app.statePath, st); err != nil {
		restoreBackup(app.configPath, wr.BackupPath, stderr)
		return err
	}
	fmt.Fprintf(stdout, "added client %s on %s :%d  exit=%s\n", name, tag, client.Port, exit)
	printProfileLink(stdout, client)
	if restart {
		return restartSingBox(app, stdout, stderr)
	}
	return nil
}

// Revoke selected accounts, but remove the actual listener only after the last one.
func detachClients(cfg map[string]any, profiles []profile, selected map[string]bool) ([]string, error) {
	var remove []string
	var shared []profile
	byListener := make(map[string]map[string]bool)
	for _, p := range profiles {
		if !selected[p.Tag] {
			continue
		}
		if p.InboundTag == "" {
			remove = append(remove, p.Tag)
			continue
		}
		shared = append(shared, p)
		if byListener[p.InboundTag] == nil {
			byListener[p.InboundTag] = make(map[string]bool)
		}
		byListener[p.InboundTag][p.Name] = true
	}
	for tag, names := range byListener {
		in, users, err := managedListener(cfg, profiles, tag)
		if err != nil {
			return nil, err
		}
		if len(names) == len(users) {
			remove = append(remove, tag)
			continue
		}
		var kept []any
		for _, raw := range users {
			user := raw.(map[string]any)
			if !names[user["name"].(string)] {
				kept = append(kept, raw)
			}
		}
		in["users"] = kept
	}
	if len(shared) > 0 {
		if err := setProfileExitRules(cfg, shared, "direct"); err != nil {
			return nil, err
		}
	}
	return remove, nil
}
