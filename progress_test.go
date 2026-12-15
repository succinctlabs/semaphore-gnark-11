package main

import (
	"testing"
	"time"
)

func TestLineShowsABarOnlyForAKnownTotal(t *testing.T) {
	const total = 8_000_000_000
	for name, c := range map[string]struct {
		done, total, base              int64
		elapsed, measured, sinceReport time.Duration
		want                           string
	}{
		"nothing to count":     {0, 0, 0, 3 * time.Second, 3 * time.Second, 0, "3s elapsed"},
		"unknown total":        {2_500_000, 0, 0, 3 * time.Second, 3 * time.Second, 0, "2.5 MB in 3s"},
		"not started":          {0, total, 0, 3 * time.Second, 3 * time.Second, 0, "  0% [                    ] 0.0/8.0 GB in 3s"},
		"a quarter done":       {total / 4, total, 0, time.Minute, time.Minute, 0, " 25% [=====               ] 2.0/8.0 GB in 1m0s, 3m0s left"},
		"only a first report":  {total / 4, total, total / 4, 3 * time.Minute, 0, 10 * time.Second, " 25% [=====               ] 2.0/8.0 GB in 3m0s"},
		"after a slow start":   {total / 4, total, total / 8, 3 * time.Minute, 10 * time.Second, 0, " 25% [=====               ] 2.0/8.0 GB in 3m0s, 1m0s left"},
		"between two reports":  {total / 4, total, total / 8, 3 * time.Minute, 10 * time.Second, 20 * time.Second, " 25% [=====               ] 2.0/8.0 GB in 3m0s, 40s left"},
		"later than estimated": {total / 4, total, total / 8, 5 * time.Minute, 10 * time.Second, 2 * time.Minute, " 25% [=====               ] 2.0/8.0 GB in 5m0s, 0s left"},
		"almost done":          {total - 1, total, 0, time.Minute, time.Minute, 0, " 99% [=================== ] 8.0/8.0 GB in 1m0s, 0s left"},
		"done":                 {total, total, 0, 4 * time.Minute, 4 * time.Minute, 0, "100% [====================] 8.0/8.0 GB in 4m0s"},
		"more than the total":  {total + 32, total, 0, 4 * time.Minute, 4 * time.Minute, 0, "100% [====================] 8.0/8.0 GB in 4m0s"},
		"a small file":         {150_000_000, 300_000_000, 0, 10 * time.Second, 10 * time.Second, 0, " 50% [==========          ] 150.0/300.0 MB in 10s, 10s left"},
		"a tiny file":          {10_000, 40_000, 0, 3 * time.Second, 3 * time.Second, 0, " 25% [=====               ] 10.0/40.0 kB in 3s, 9s left"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := line(c.done, c.total, c.base, c.elapsed, c.measured, c.sinceReport); got != c.want {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}
