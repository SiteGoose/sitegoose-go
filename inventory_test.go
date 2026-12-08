package sitegoose

import (
	"context"
	"testing"
	"time"
)

// The dashboard's Check now: the switches carry {id, at}, the next report
// answers it with refresh_id, once, and only while it is under two minutes old.

const refreshID = "cccccccccccccccccccccccc"

func refreshAt(ago time.Duration) string {
	return time.Now().Add(-ago).UTC().Format("2006-01-02T15:04:05.000Z")
}

type checkNow struct {
	col   *collector
	core  *core
	inv   *inventory
	woken int
}

func newCheckNow(t *testing.T) *checkNow {
	col := newCollector(t)
	c := testCore(col)
	inv := newInventory(c, InventoryOptions{Host: "web-1"})
	inv.job.halt(context.Background())
	h := &checkNow{col: col, core: c, inv: inv}
	inv.wake = func() { h.woken++ }
	col.json("/events/inventory", 200, map[string]any{"ok": true, "every": 86400})
	return h
}

func (h *checkNow) sync(modules map[string]any, refresh any) {
	h.col.json("/events/platform/config", 200, map[string]any{"v": 1, "modules": modules, "sync": 60, "inventory_refresh": refresh})
	h.core.syncSwitches()
}

func (h *checkNow) lastReport() map[string]any {
	got := h.col.requests("/events/inventory")
	return got[len(got)-1].body
}

func TestCheckNowWakesTheReportAndIsAnsweredOnce(t *testing.T) {
	h := newCheckNow(t)
	h.sync(map[string]any{}, map[string]any{"id": refreshID, "at": refreshAt(0)})
	if h.woken != 1 {
		t.Fatalf("woken %d times, want 1", h.woken)
	}
	h.inv.report()
	if got := h.lastReport()["refresh_id"]; got != refreshID {
		t.Fatalf("refresh_id = %v", got)
	}
	h.sync(map[string]any{}, map[string]any{"id": refreshID, "at": refreshAt(0)})
	if h.woken != 1 {
		t.Fatalf("answered request woke the report again")
	}
}

func TestCheckNowFailedSendIsTriedOnTheNextFetch(t *testing.T) {
	h := newCheckNow(t)
	h.col.json("/events/inventory", 200, map[string]any{"enabled": false})
	h.sync(map[string]any{}, map[string]any{"id": refreshID, "at": refreshAt(0)})
	h.inv.report()
	h.sync(map[string]any{}, map[string]any{"id": refreshID, "at": refreshAt(0)})
	if h.woken != 2 {
		t.Fatalf("woken %d times, want 2", h.woken)
	}
}

func TestCheckNowIgnoresOldMissingBadOrSwitchedOffRequests(t *testing.T) {
	h := newCheckNow(t)
	h.sync(map[string]any{}, map[string]any{"id": refreshID, "at": refreshAt(130 * time.Second)})
	h.sync(map[string]any{}, nil)
	h.sync(map[string]any{}, map[string]any{"id": "not-an-id", "at": refreshAt(0)})
	h.sync(map[string]any{}, map[string]any{"id": refreshID, "at": "yesterday"})
	h.sync(map[string]any{"inventory": false}, map[string]any{"id": refreshID, "at": refreshAt(0)})
	if h.woken != 0 {
		t.Fatalf("woken %d times, want 0", h.woken)
	}
}

func TestCheckNowAllowsAClockALittleBehindOurs(t *testing.T) {
	h := newCheckNow(t)
	h.sync(map[string]any{}, map[string]any{"id": refreshID, "at": refreshAt(-30 * time.Second)})
	h.sync(map[string]any{}, map[string]any{"id": "dddddddddddddddddddddddd", "at": refreshAt(-90 * time.Second)})
	if h.woken != 1 {
		t.Fatalf("woken %d times, want 1", h.woken)
	}
}

func TestDailyReportCarriesNoRefreshID(t *testing.T) {
	h := newCheckNow(t)
	h.inv.report()
	if _, has := h.lastReport()["refresh_id"]; has {
		t.Fatal("daily report sent a refresh_id")
	}
}
