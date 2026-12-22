package limiter_test

import (
	"math"
	"testing"

	"github.com/v-e-r-n/quikstop/limiter"
)

func TestLimiter_NaNAndInfClamped(t *testing.T) {
	cases := []struct {
		name  string
		rate  float64
		burst float64
	}{
		{name: "NaN burst", rate: 10, burst: math.NaN()},
		{name: "Inf burst", rate: 10, burst: math.Inf(1)},
		{name: "NaN rate", rate: math.NaN(), burst: 1},
		{name: "Inf rate", rate: math.Inf(1), burst: 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lim := limiter.New(tc.rate, tc.burst)
			defer lim.Close()
			if math.IsNaN(tc.burst) || math.IsInf(tc.burst, 0) {
				if lim.Allow("1.2.3.4") {
					t.Fatalf("expected NaN/Inf burst to clamp to 0 and deny")
				}
			} else {
				// Burst=1 allows 1st request and denies 2nd (rate clamped to 0, no NaN poison)
				if !lim.Allow("1.2.3.4") {
					t.Fatalf("expected 1st request allowed with burst=1")
				}
				if lim.Allow("1.2.3.4") {
					t.Fatalf("expected 2nd request denied when NaN/Inf rate clamped to 0")
				}
			}
		})
	}
}
