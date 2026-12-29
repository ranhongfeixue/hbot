package main

import (
	"fmt"
	"slices"
)

// Convert the original port-wide rule in place before attaching a second
// account. A grouped rule must still apply to its other listeners.
func scopeOriginalRules(cfg map[string]any, original profile) error {
	route, _ := cfg["route"].(map[string]any)
	rules, _ := route["rules"].([]any)
	var updated []any
	for _, raw := range rules {
		rule, _ := raw.(map[string]any)
		tags := inboundTagsFromRule(rule)
		i := slices.Index(tags, original.Tag)
		if i < 0 {
			updated = append(updated, raw)
			continue
		}
		if !isSimpleInboundRouteRule(rule) {
			return fmt.Errorf("listener %s has custom routing; refusing to change it", original.Tag)
		}
		if len(tags) > 1 {
			other := cloneStringAnyMap(rule)
			other["inbound"] = stringListAsAny(slices.Delete(tags, i, i+1))
			updated = append(updated, other)
		}
		scoped := cloneStringAnyMap(rule)
		scoped["inbound"] = []any{original.Tag}
		scoped["auth_user"] = []any{original.Name}
		updated = append(updated, scoped)
	}
	if len(rules) > 0 {
		route["rules"] = updated
	}
	return nil
}

func setProfileExitRules(cfg map[string]any, profiles []profile, exit string) error {
	if exit != "direct" && !outboundTagExists(cfg, exit) {
		return fmt.Errorf("outbound tag does not exist: %s", exit)
	}
	var single []string
	shared := make(map[string]map[string]bool)
	for _, p := range profiles {
		if p.InboundTag == "" {
			single = append(single, p.Tag)
			continue
		}
		if shared[p.InboundTag] == nil {
			shared[p.InboundTag] = make(map[string]bool)
		}
		shared[p.InboundTag][p.Name] = true
	}
	if len(single) > 0 {
		if err := setInboundExitRules(cfg, single, exit); err != nil {
			return err
		}
	}
	if len(shared) == 0 {
		return nil
	}

	route := ensureRoute(cfg)
	rules := route["rules"].([]any)
	kept := make([]any, 0, len(rules)+len(profiles))
	for _, raw := range rules {
		rule, _ := raw.(map[string]any)
		tags := inboundTagsFromRule(rule)
		users := ruleStrings(rule["auth_user"])
		replace := false
		for _, tag := range tags {
			if shared[tag] == nil {
				continue
			}
			if len(tags) != 1 || len(users) != 1 || !isClientRoute(rule) {
				return fmt.Errorf("listener %s has custom routing; refusing to change it", tag)
			}
			replace = shared[tag][users[0]]
		}
		if !replace {
			kept = append(kept, raw)
		}
	}
	if exit != "direct" {
		for _, p := range profiles {
			if p.InboundTag != "" {
				kept = append(kept, map[string]any{
					"inbound": []any{p.InboundTag}, "auth_user": []any{p.Name},
					"action": "route", "outbound": exit,
				})
			}
		}
	}
	route["rules"] = kept
	return nil
}

func isClientRoute(rule map[string]any) bool {
	plain := cloneStringAnyMap(rule)
	delete(plain, "auth_user")
	return isSimpleInboundRouteRule(plain)
}

// Index by profile ID, not by port: several clients share the same inbound.
func profileExitMap(cfg map[string]any, profiles []profile) map[string]string {
	exits := inboundExitMap(cfg)
	route, _ := cfg["route"].(map[string]any)
	rules, _ := route["rules"].([]any)
	for _, p := range profiles {
		if p.InboundTag == "" {
			continue
		}
		for _, raw := range rules {
			rule, _ := raw.(map[string]any)
			if !slices.Contains(inboundTagsFromRule(rule), p.InboundTag) {
				continue
			}
			users := ruleStrings(rule["auth_user"])
			if len(users) != 0 && !slices.Contains(users, p.Name) {
				continue
			}
			if exit := routeRuleOutbound(rule); exit != "" {
				exits[p.Tag] = exit
				break
			}
		}
	}
	return exits
}
