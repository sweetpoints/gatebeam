package domain

import "net/netip"

// NodeLocalNetworks returns the node-private and query-egress networks that
// compose.yaml gives the containers of every node. Every address in them is
// local to the node, and two nodes can use the same addresses, so the
// protected list that runtimeProtected builds for the edge, management and
// background-jobs roles includes these networks, and management-peer
// registration and the edge's runtime state never take one of their addresses
// as a dynamic management peer.
func NodeLocalNetworks() []netip.Prefix {
	return []netip.Prefix{netip.MustParsePrefix("172.31.0.0/29"), netip.MustParsePrefix("172.29.0.0/29")}
}

// NodeLocal reports whether address lies in NodeLocalNetworks.
func NodeLocal(address netip.Addr) bool {
	address = address.Unmap()
	for _, network := range NodeLocalNetworks() {
		if network.Contains(address) {
			return true
		}
	}
	return false
}
