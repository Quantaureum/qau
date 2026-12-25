// Quantaureum Node source, version 1.0.0.
package economics

import (
	"strconv"
	"strings"
)

// CanonicalAuthParams encodes free-form signing parameters with an explicit
// length prefix per field, preventing delimiter-injection collisions between
// different field splits (e.g. ["A|B","C"] vs ["A","B|C"] or ["ab","c"] vs
// ["a","bc"]). GHSA-xwvp-f45j-9xvq (H-06).
func CanonicalAuthParams(fields ...string) string {
	var b strings.Builder
	for _, f := range fields {
		b.WriteString(strconv.Itoa(len(f)))
		b.WriteByte(':')
		b.WriteString(f)
	}
	return b.String()
}
