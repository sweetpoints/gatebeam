package egress

import (
	"net/netip"
	"testing"
)

func TestDeniedRefusesFixedClassesWithoutConfiguration(t *testing.T) {
	for _, raw := range []string{
		"127.0.0.1", "127.0.0.2", "::1", "0.0.0.0", "::",
		"169.254.169.254", "fe80::1", "fd00:ec2::254", "fd20:ce::254",
		"224.0.0.1", "ff02::1", "fd12::1%eth0",
		"::ffff:127.0.0.1", "::ffff:0.0.0.0", "::ffff:169.254.169.254", "::ffff:224.0.0.1",
	} {
		if !Denied(netip.MustParseAddr(raw), nil) {
			t.Errorf("%s allowed", raw)
		}
	}
	if !Denied(netip.Addr{}, nil) {
		t.Error("invalid address allowed")
	}
}

func TestDeniedRefusesProtectedNetworksInEitherForm(t *testing.T) {
	protected := []netip.Prefix{netip.MustParsePrefix("10.1.2.0/24"), netip.MustParsePrefix("fd12:3456::/32")}
	for _, raw := range []string{"10.1.2.3", "::ffff:10.1.2.3", "fd12:3456::7"} {
		if !Denied(netip.MustParseAddr(raw), protected) {
			t.Errorf("%s allowed", raw)
		}
	}
	for _, raw := range []string{"10.1.3.4", "192.0.2.25", "::ffff:192.0.2.25", "2001:db8::1", "fd12:3457::7"} {
		if Denied(netip.MustParseAddr(raw), protected) {
			t.Errorf("%s refused", raw)
		}
	}
}
