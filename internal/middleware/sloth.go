package middleware

import (
	"context"
	"math/rand/v2"
	"net/http"
	"time"

	"ultra/internal/control"
)

func Sloth(log control.Logger, reqMinDelay, reqMaxDelay time.Duration, next http.Handler) http.Handler {
	minDelay := min(reqMinDelay, reqMaxDelay)
	maxDelay := max(reqMinDelay, reqMaxDelay)
	if minDelay >= maxDelay {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher, _ := w.(http.Flusher)

		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(15 * time.Minute)); err != nil {
			log.Error(`sloth: failed to set write deadline: %v`, err)
		}

		w.Header().Set("X-Content-Type-Options", "nosniff")

		slothWriter := &SlothResponseWriter{
			ResponseWriter: w,
			ctx:            r.Context(),
			flusher:        flusher,
			minDelay:       minDelay,
			maxDelay:       maxDelay,
		}

		next.ServeHTTP(slothWriter, r)
	})
}

type SlothResponseWriter struct {
	http.ResponseWriter

	log      control.Logger
	ctx      context.Context
	flusher  http.Flusher
	minDelay time.Duration
	maxDelay time.Duration
}

func (s *SlothResponseWriter) Write(b []byte) (int, error) {
	totalWritten := 0

	for i := range b {
		n, err := s.ResponseWriter.Write(b[i : i+1])
		totalWritten += n
		if err != nil {
			s.log.Error(`@@@: err=%v ctx=%v`, err, s.ctx.Err())
			return totalWritten, err
		}

		if s.flusher != nil {
			s.flusher.Flush()
		}

		diff := int64(s.maxDelay - s.minDelay)
		delay := s.minDelay + time.Duration(rand.Int64N(diff+1))

		select {
		case <-time.After(delay):
		case <-s.ctx.Done():
			return totalWritten, s.ctx.Err()
		}
	}

	return totalWritten, nil
}

func (s *SlothResponseWriter) Unwrap() http.ResponseWriter {
	return s.ResponseWriter
}
