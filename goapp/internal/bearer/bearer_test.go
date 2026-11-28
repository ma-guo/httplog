package bearer

import "testing"

func TestHeader(t *testing.T) {
	cases := map[string]string{
		"abc":                    "Bearer abc",
		"  abc  ":                "Bearer abc",
		"Bearer abc":             "Bearer abc",
		"bearer abc":             "Bearer abc",
		"BEARER   abc":           "Bearer abc",
		"Bearer Bearer abc":      "Bearer abc",
		"  Bearer abc  ":         "Bearer abc",
		"eyJhbGciOiJIUzI1NiJ9.x": "Bearer eyJhbGciOiJIUzI1NiJ9.x",
	}
	for in, want := range cases {
		if got := Header(in); got != want {
			t.Errorf("Header(%q) = %q，期望 %q", in, got, want)
		}
	}
}
