package middleware

import (
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"
)

type ipRecord struct {
	penalty    float64   // Current accumulated penalty score
	lastSeen   time.Time // Timestamp of the last request
	lastAccess time.Time // Used for background cleanup
}

type TarpitLimiter struct {
	mu           sync.Mutex
	records      map[string]*ipRecord
	rampPerHit   float64       // How much penalty to add per request
	decayPerSec  float64       // How much penalty decays per second
	maxDelay     time.Duration // Cap on the maximum delay per request
	cleanupAfter time.Duration // Evict idle IPs to prevent memory leaks
}

func NewTarpitLimiter(rampPerHit, decayPerSec float64, maxDelay time.Duration) *TarpitLimiter {
	tl := &TarpitLimiter{
		records:      make(map[string]*ipRecord),
		rampPerHit:   rampPerHit,
		decayPerSec:  decayPerSec,
		maxDelay:     maxDelay,
		cleanupAfter: 15 * time.Minute,
	}

	// Start a background goroutine to prevent unbounded map growth from random scanner IPs
	go tl.cleanupLoop()
	return tl
}

func (tl *TarpitLimiter) cleanupLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		tl.mu.Lock()
		now := time.Now()
		for ip, rec := range tl.records {
			if now.Sub(rec.lastAccess) > tl.cleanupAfter {
				delete(tl.records, ip)
			}
		}
		tl.mu.Unlock()
	}
}

// MiddlewareAll returns an http.Handler wrapper that delays responses
func (tl *TarpitLimiter) MiddlewareAll(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := getClientIP(r)
		tl.serveWithPenalty(ip, w, r, next)
	})
}

// MiddlewareOK returns an http.Handler wrapper that delays responses if a previous penalty was applied
func (tl *TarpitLimiter) MiddlewareIfExists(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := getClientIP(r)

		tl.mu.Lock()
		_, exists := tl.records[ip]
		tl.mu.Unlock()

		if exists {
			fmt.Printf("@@@ testing: ip exists in tarpit\n")
			tl.serveWithPenalty(ip, w, r, next)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (tl *TarpitLimiter) serveWithPenalty(ip string, w http.ResponseWriter, r *http.Request, next http.Handler) {
	delay := tl.calculateDelay(ip)
	if delay > 0 {
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
			// Delay finished; proceed to serve the request
		case <-r.Context().Done():
			// Scanner hung up early; stop waiting and free the goroutine
			timer.Stop()
			return
		}
	}

	if r.Context().Err() == nil {
		next.ServeHTTP(w, r)
	}
}

func (tl *TarpitLimiter) calculateDelay(ip string) time.Duration {
	tl.mu.Lock()
	defer tl.mu.Unlock()

	now := time.Now()
	rec, exists := tl.records[ip]
	if !exists {
		rec = &ipRecord{
			penalty:    0,
			lastSeen:   now,
			lastAccess: now,
		}
		tl.records[ip] = rec
	}

	// 1. Apply decay based on time elapsed since last request
	elapsed := now.Sub(rec.lastSeen).Seconds()
	rec.penalty -= elapsed * tl.decayPerSec
	if rec.penalty < 0 {
		rec.penalty = 0
	}

	// 2. Calculate the delay using the EXISTING penalty (0 on the first request)
	delay := time.Duration(rec.penalty * float64(time.Second))
	if delay > tl.maxDelay {
		delay = tl.maxDelay
	}

	// 3. Ramp up penalty AFTER calculating the current delay (affects future requests)
	rec.penalty += tl.rampPerHit
	if rec.penalty > tl.maxDelay.Seconds() {
		rec.penalty = tl.maxDelay.Seconds()
	}

	rec.lastSeen = now
	rec.lastAccess = now

	return delay
}

// getClientIP extracts the IP, accounting for reverse proxies if present
func getClientIP(r *http.Request) string {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}
