package handler

import (
	"net/http"
)

var ExNihilo = mummify(func(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(`connection`, `close`)
	w.WriteHeader(http.StatusCreated)
})
