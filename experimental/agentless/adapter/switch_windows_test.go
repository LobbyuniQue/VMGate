//go:build windows

package main

import (
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestSwitchClaimIsExclusiveAndReleased(t *testing.T) {
	// No network device is opened by this test.
	h, err := claimSwitch(17)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := claimSwitch(17); err == nil {
		windows.CloseHandle(other)
		windows.CloseHandle(h)
		t.Fatal("duplicate claim succeeded")
	}
	windows.CloseHandle(h)
	h, err = claimSwitch(17)
	if err != nil {
		t.Fatal("release did not remove the switch claim")
	}
	windows.CloseHandle(h)
}

func TestBothLeasesAreNecessary(t *testing.T) {
	r := &relay{started: time.Now()}
	if r.open() {
		t.Fatal("no permit")
	}
	r.expires.Store(int64(time.Second))
	if r.open() {
		t.Fatal("no dhcp")
	}
	r.leased.Store(int64(time.Second))
	if !r.open() {
		t.Fatal("valid leases")
	}
	r.expires.Store(-1)
	if r.open() {
		t.Fatal("stale controller")
	}
	r.expires.Store(int64(time.Second))
	r.leased.Store(-1)
	if r.open() {
		t.Fatal("stale dhcp")
	}
}
