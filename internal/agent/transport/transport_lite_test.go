//go:build lite

package transport

import "testing"

func TestIsHTTP200StatusLine(t *testing.T) {
	cases := []struct {
		line string
		want bool
	}{
		{"HTTP/1.1 200 OK\r\n", true},
		{"HTTP/1.1 200\r\n", true},
		{"HTTP/1.0 200 OK\n", true},
		{"HTTP/1.1 201 Created\r\n", false},
		{"HTTP/1.1 500 Internal Server Error\r\n", false},
		{"HTTP/1.1 2000 OK\r\n", false},
		{"HTTP/1.1 200OK\r\n", false},
		{"ICY 200 OK\r\n", false},
		{"garbage\r\n", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := isHTTP200StatusLine(tc.line); got != tc.want {
			t.Fatalf("isHTTP200StatusLine(%q) = %v, want %v", tc.line, got, tc.want)
		}
	}
}
