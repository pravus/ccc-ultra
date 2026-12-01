package handler

import (
	"net/http"
)

const JanusText = `It is that through me, who guard the thresholds, you may have access...`

var Janus = mummify(func(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(`connection`, `close`)
	w.Header().Set(`retry-after`, `Fri, 31 Dec 9999 23:59:59 GMT`)
	http.Error(w, JanusText+"\r\n", http.StatusTooManyRequests)
})
