package economics

import "testing"

func TestGHSAXwvpCanonicalAuthParamsPreventsFieldSplitting(t *testing.T) {
	if CanonicalAuthParams("A|B", "C") == CanonicalAuthParams("A", "B|C") {
		t.Fatal("pipe-delimited field split collides")
	}
	if CanonicalAuthParams("ab", "c") == CanonicalAuthParams("a", "bc") {
		t.Fatal("bare concatenation field split collides")
	}
	if CanonicalAuthParams("same", "") == CanonicalAuthParams("same") {
		t.Fatal("missing trailing field collides with empty trailing field")
	}
}
