package nginxconf

import "testing"

func TestListenAddressesConflictIsOrderIndependent(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		a    string
		b    string
		want bool
	}{
		{name: "same IPv4", a: "127.0.0.1", b: "127.0.0.1", want: true},
		{name: "IPv4 wildcard", a: "0.0.0.0", b: "127.0.0.1", want: true},
		{name: "omitted wildcard", a: "", b: "127.0.0.1", want: true},
		{name: "different IPv4", a: "127.0.0.1", b: "127.0.0.2", want: false},
		{name: "IPv4 and IPv6", a: "127.0.0.1", b: "::", want: false},
		{name: "IPv4 and IPv6 loopback", a: "", b: "::1", want: false},
		{name: "IPv6 wildcard", a: "::", b: "::1", want: true},
		{name: "same IPv6", a: "::1", b: "0:0:0:0:0:0:0:1", want: true},
		{name: "different IPv6", a: "::1", b: "::2", want: false},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if got := listenAddressesConflict(test.a, test.b); got != test.want {
				t.Fatalf("listenAddressesConflict(%q, %q) = %v, want %v",
					test.a, test.b, got, test.want)
			}
			if got := listenAddressesConflict(test.b, test.a); got != test.want {
				t.Fatalf("listenAddressesConflict(%q, %q) = %v, want %v",
					test.b, test.a, got, test.want)
			}
		})
	}
}
