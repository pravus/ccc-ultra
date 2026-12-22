package handler

import (
	"net/http"
)

func mummify(f http.HandlerFunc) http.Handler {
	return f
}
