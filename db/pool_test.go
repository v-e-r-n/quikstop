package db

import "testing"

func TestResolvePGPoolLimits(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		t.Setenv("DB_MAX_OPEN_CONNS", "")
		t.Setenv("DB_MAX_IDLE_CONNS", "")
		open, idle := resolvePGPoolLimits()
		if open != 15 || idle != 15 {
			t.Errorf("got (%d, %d), want (15, 15)", open, idle)
		}
	})

	t.Run("custom overrides", func(t *testing.T) {
		t.Setenv("DB_MAX_OPEN_CONNS", "30")
		t.Setenv("DB_MAX_IDLE_CONNS", "10")
		open, idle := resolvePGPoolLimits()
		if open != 30 || idle != 10 {
			t.Errorf("got (%d, %d), want (30, 10)", open, idle)
		}
	})

	t.Run("clamps idle to max open", func(t *testing.T) {
		t.Setenv("DB_MAX_OPEN_CONNS", "8")
		t.Setenv("DB_MAX_IDLE_CONNS", "")
		open, idle := resolvePGPoolLimits()
		if open != 8 || idle != 8 {
			t.Errorf("got (%d, %d), want (8, 8)", open, idle)
		}
	})

	t.Run("invalid values fall back to defaults", func(t *testing.T) {
		t.Setenv("DB_MAX_OPEN_CONNS", "abc")
		t.Setenv("DB_MAX_IDLE_CONNS", "-5")
		open, idle := resolvePGPoolLimits()
		if open != 15 || idle != 15 {
			t.Errorf("got (%d, %d), want (15, 15)", open, idle)
		}
	})
}
