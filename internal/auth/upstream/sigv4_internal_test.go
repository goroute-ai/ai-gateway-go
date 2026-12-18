package upstream

import "testing"

func TestCanonicalQuery_SortsAfterPercentEncoding(t *testing.T) {
	t.Parallel()

	// Raw "." (0x2E) < "/" (0x2F), whereas encoded "%2F" (0x25) < "." (0x2E).
	got, err := canonicalQuery("a.b=1&a/b=2&k=.&k=/")
	if err != nil {
		t.Fatalf("canonicalQuery: %v", err)
	}
	const want = "a%2Fb=2&a.b=1&k=%2F&k=."
	if got != want {
		t.Fatalf("canonicalQuery = %q, want %q", got, want)
	}

	if _, err := canonicalQuery("bad=%ZZ"); err == nil {
		t.Fatal("expected error for malformed query string")
	}
}
