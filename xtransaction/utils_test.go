package xtransaction

import (
	"math"
	"testing"
)

func TestRound2(t *testing.T) {
	cases := map[float64]float64{
		1.234:  1.23,
		1.235:  1.24,
		-1.005: -1.0,
		0:      0,
	}
	for in, want := range cases {
		if got := round2(in); got != want {
			t.Errorf("round2(%v) = %v, want %v", in, got, want)
		}
	}
}

func TestIsOdd(t *testing.T) {
	for in, want := range map[float64]float64{0: 0, 1: -1, 2: 0, 3: -1} {
		if got := isOdd(in); got != want {
			t.Errorf("isOdd(%v) = %v, want %v", in, got, want)
		}
	}
}

func TestInterpolate(t *testing.T) {
	got := interpolate([]float64{0, 10}, []float64{10, 20}, 0.5)
	want := []float64{5, 15}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("interpolate[%d] = %v, want %v", i, got[i], want[i])
		}
	}
}

func TestConvertRotationToMatrix(t *testing.T) {
	got := convertRotationToMatrix(90)
	want := []float64{0, -1, 1, 0}
	for i := range want {
		if math.Abs(got[i]-want[i]) > 1e-9 {
			t.Errorf("convertRotationToMatrix(90)[%d] = %v, want %v", i, got[i], want[i])
		}
	}
}

func TestFloatToHex(t *testing.T) {
	cases := map[float64]string{
		255: "FF",
		16:  "10",
		10:  "A",
		0:   "",
	}
	for in, want := range cases {
		if got := floatToHex(in); got != want {
			t.Errorf("floatToHex(%v) = %q, want %q", in, got, want)
		}
	}
}

func TestCubicEdges(t *testing.T) {
	c := newCubic([]float64{0, 0, 1, 1})
	if got := c.getValue(0); got != 0 {
		t.Errorf("getValue(0) = %v, want 0", got)
	}
	if got := c.getValue(1); got != 1 {
		t.Errorf("getValue(1) = %v, want 1", got)
	}
	// Linear curve: midpoint should be ~0.5.
	if got := c.getValue(0.5); math.Abs(got-0.5) > 1e-3 {
		t.Errorf("getValue(0.5) = %v, want ~0.5", got)
	}
}
