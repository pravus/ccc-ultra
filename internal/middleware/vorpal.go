package middleware

import (
	"net/http"
	"net/textproto"
)

func Vorpal(names []string) func(http.Handler) http.Handler {
	canonical := make([]string, len(names))
	for i, name := range names {
		canonical[i] = textproto.CanonicalMIMEHeaderKey(name)
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for _, name := range canonical {
				delete(r.Header, name)
			}
			next.ServeHTTP(w, r)
		})
	}
}
