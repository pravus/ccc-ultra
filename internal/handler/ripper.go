package handler

import (
	"bytes"
	"encoding/json"
	"html/template"
	"net"
	"net/http"
	"strings"
)

var RipperTemplate = template.Must(template.New(`ultra-handler-ripper.html`).Parse(strings.TrimSpace(`
<html>
<head>
<title>{{ .Address }}</title>
</head>
<body>
{{ .Address }}
</body>
</html>
`)))

var Ripper = mummify(func(w http.ResponseWriter, r *http.Request) {
	address, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		address = r.RemoteAddr
	}
	var body []byte
	accept := r.Header.Get(`accept`)
	switch {
	case strings.Contains(accept, `application/json`):
		var err error
		body, err = json.Marshal(map[string]string{`address`: address})
		if err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		w.Header().Set(`content-type`, `application/json`)
	case strings.Contains(accept, `text/html`):
		buffer := bytes.NewBuffer([]byte{})
		if err := RipperTemplate.Execute(buffer, struct {
			Address string
		}{Address: address}); err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		body = buffer.Bytes()
		w.Header().Set(`content-type`, `text/html`)
	default:
		w.Header().Set(`content-type`, `text/plain`)
		body = []byte(address)
	}
	w.WriteHeader(http.StatusOK)
	w.Write(body)
	w.Write([]byte("\r\n"))
})
