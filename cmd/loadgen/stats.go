package main

import (
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Result is the measurement of one benchmark step.
type Result struct {
	Name        string  `json:"name"`
	Description string  `json:"description"`
	Operations  int     `json:"operations"`
	Concurrency int     `json:"concurrency"`
	Errors      int     `json:"errors"`
	Seconds     float64 `json:"seconds"`
	OpsPerSec   float64 `json:"ops_per_sec"`
	MeanMS      float64 `json:"mean_ms"`
	P50MS       float64 `json:"p50_ms"`
	P95MS       float64 `json:"p95_ms"`
	P99MS       float64 `json:"p99_ms"`
	MaxMS       float64 `json:"max_ms"`
}

// measure runs op n times across the given number of goroutines and
// records how long each call took. op receives the index of the call, so
// the work done is the same from run to run.
func measure(name, description string, n, concurrency int, op func(i int) error) (Result, error) {
	durations := make([]time.Duration, n)
	var next atomic.Int64
	var failures atomic.Int64
	var firstErr error
	var errOnce sync.Once

	start := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				// Workers pull the next index from a shared counter, so
				// the load stays even when some calls are slower.
				i := int(next.Add(1)) - 1
				if i >= n {
					return
				}
				began := time.Now()
				err := op(i)
				durations[i] = time.Since(began)
				if err != nil {
					failures.Add(1)
					errOnce.Do(func() { firstErr = err })
				}
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)

	sort.Slice(durations, func(a, b int) bool { return durations[a] < durations[b] })
	var total time.Duration
	for _, d := range durations {
		total += d
	}
	ms := func(d time.Duration) float64 { return float64(d.Nanoseconds()) / 1e6 }

	result := Result{
		Name:        name,
		Description: description,
		Operations:  n,
		Concurrency: concurrency,
		Errors:      int(failures.Load()),
		Seconds:     elapsed.Seconds(),
		OpsPerSec:   float64(n) / elapsed.Seconds(),
		MeanMS:      ms(total) / float64(n),
		P50MS:       ms(percentile(durations, 50)),
		P95MS:       ms(percentile(durations, 95)),
		P99MS:       ms(percentile(durations, 99)),
		MaxMS:       ms(durations[n-1]),
	}
	if firstErr != nil {
		// A step with failed calls did less work than it claims, so its
		// numbers are not reported.
		return result, fmt.Errorf("%s: %d of %d calls failed, first error: %w", name, result.Errors, n, firstErr)
	}
	return result, nil
}

// percentile returns the nearest-rank percentile of sorted durations.
func percentile(sorted []time.Duration, p int) time.Duration {
	rank := (len(sorted)*p + 99) / 100 // ceil(n * p / 100)
	if rank < 1 {
		rank = 1
	}
	return sorted[rank-1]
}
