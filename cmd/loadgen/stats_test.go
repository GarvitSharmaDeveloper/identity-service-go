package main

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestPercentile(t *testing.T) {
	// 1ms, 2ms, ... 100ms
	hundred := make([]time.Duration, 100)
	for i := range hundred {
		hundred[i] = time.Duration(i+1) * time.Millisecond
	}

	cases := []struct {
		name   string
		sorted []time.Duration
		p      int
		want   time.Duration
	}{
		{"p50 of 100", hundred, 50, 50 * time.Millisecond},
		{"p95 of 100", hundred, 95, 95 * time.Millisecond},
		{"p99 of 100", hundred, 99, 99 * time.Millisecond},
		{"p100 of 100", hundred, 100, 100 * time.Millisecond},
		{"p99 of 10 is the largest", hundred[:10], 99, 10 * time.Millisecond},
		{"p50 of 3 is the middle", hundred[:3], 50, 2 * time.Millisecond},
		{"single sample", hundred[:1], 99, 1 * time.Millisecond},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := percentile(tc.sorted, tc.p); got != tc.want {
				t.Fatalf("percentile = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestMeasureRunsEveryIndexOnce(t *testing.T) {
	const n = 1000
	seen := make([]atomic.Int32, n)
	result, err := measure("step", "", n, 4, func(i int) error {
		seen[i].Add(1)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := range seen {
		if got := seen[i].Load(); got != 1 {
			t.Fatalf("index %d ran %d times, want once", i, got)
		}
	}
	if result.Operations != n || result.Errors != 0 || result.OpsPerSec <= 0 {
		t.Fatalf("result = %+v", result)
	}
	if result.P50MS > result.P95MS || result.P95MS > result.P99MS || result.P99MS > result.MaxMS {
		t.Fatalf("percentiles are not ordered: %+v", result)
	}
}

func TestMeasureReportsFailures(t *testing.T) {
	boom := errors.New("boom")
	result, err := measure("step", "", 10, 2, func(i int) error {
		if i%5 == 0 {
			return boom
		}
		return nil
	})
	if !errors.Is(err, boom) {
		t.Fatalf("error = %v, want it to wrap the first failure", err)
	}
	if result.Errors != 2 {
		t.Fatalf("Errors = %d, want 2", result.Errors)
	}
}
