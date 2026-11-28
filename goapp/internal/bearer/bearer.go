// Package bearer normalizes user-entered API tokens into an Authorization
// header value. Users often paste the whole "Bearer <token>" string from
// documentation; accepting that avoids a doubled scheme on the wire.
package bearer

import "strings"

// Header returns "Bearer <token>" for raw. Surrounding whitespace and any
// leading "Bearer " scheme (case-insensitive, possibly repeated) are removed.
func Header(raw string) string {
	token := strings.TrimSpace(raw)
	for len(token) >= 7 && strings.EqualFold(token[:7], "bearer ") {
		token = strings.TrimSpace(token[7:])
	}
	return "Bearer " + token
}
