package main

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
)

type destinationPolicy struct {
	ID     string `json:"id"`
	Prefix string `json:"prefix"`
	Port   uint16 `json:"port,omitempty"`
}

var safeNetworkPolicyID = regexp.MustCompile("^[a-z0-9_-]{1,32}$")

func validateNetworkConfig(channel string, cfg CollectorConfig) error {
	if !cfg.NetworkBlockedOnly && len(cfg.DestinationPolicies) == 0 {
		return nil
	}
	if channel != securityEventChannel || len(cfg.DestinationPolicies) > 16 {
		return fmt.Errorf("invalid network collector settings")
	}
	seen := make(map[string]bool)
	for _, rule := range cfg.DestinationPolicies {
		prefix, err := netip.ParsePrefix(rule.Prefix)
		if err != nil || prefix != prefix.Masked() || prefix.Addr().Is4In6() ||
			!safeNetworkPolicyID.MatchString(rule.ID) || seen[rule.ID] {
			return fmt.Errorf("invalid destination policy")
		}
		seen[rule.ID] = true
	}
	return nil
}

func matchDestination(policies []destinationPolicy, address, port string) string {
	dst, err := netip.ParseAddr(address)
	if err != nil || dst.Zone() != "" {
		return ""
	}
	n, portErr := strconv.ParseUint(port, 10, 16)
	for _, rule := range policies {
		prefix, err := netip.ParsePrefix(rule.Prefix)
		if err == nil && prefix.Contains(dst.Unmap()) && (rule.Port == 0 || portErr == nil && uint64(rule.Port) == n) {
			return rule.ID
		}
	}
	return ""
}
