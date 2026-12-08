// Package egress holds an address rule.
package egress

import "net/netip"

// Provider metadata services inside ULA ranges.
var metadata = []netip.Addr{netip.MustParseAddr("fd00:ec2::254"), netip.MustParseAddr("fd20:ce::254")}

// Denied reports whether address is invalid or zoned, a provider metadata
// address, a loopback, link-local unicast, multicast or unspecified address, or
// inside protected, judging an IPv4-mapped IPv6 address as its IPv4 form.
func Denied(address netip.Addr, protected []netip.Prefix) bool {
	address = address.Unmap()
	if !address.IsValid() || address.Zone() != "" || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsMulticast() || address.IsUnspecified() {
		return true
	}
	for _, m := range metadata {
		if address == m {
			return true
		}
	}
	for _, p := range protected {
		if p.Contains(address) {
			return true
		}
	}
	return false
}
