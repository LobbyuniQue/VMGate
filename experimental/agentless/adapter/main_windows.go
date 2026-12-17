//go:build windows

package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// Object lifetime follows the last handle, including abrupt process exit.
// Fail on access denied as well as an existing object in another session.
func claimSwitch(n int) (windows.Handle, error) {
	if !allowedNet(n) {
		return 0, errors.New("invalid VMnet")
	}
	name, err := windows.UTF16PtrFromString(fmt.Sprintf("Global\\VMGate.PrivateSwitch.VMnet%d", n))
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateMutex(nil, false, name)
	if err != nil {
		if h != 0 {
			windows.CloseHandle(h)
		}
		return 0, fmt.Errorf("exclusive switch reservation: %w", err)
	}
	return h, nil
}

func run() error {
	number := flag.Int("vmnet", 0, "dedicated custom VMnet number")
	client := flag.String("mac", "", "test guest MAC")
	probe := flag.Bool("probe", false, "only attach and close, no traffic")
	flag.Parse()
	if flag.NArg() != 0 || !allowedNet(*number) {
		return errors.New("dedicated VMnet required")
	}
	claim, err := claimSwitch(*number)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(claim)
	if *probe {
		p, e := attach(*number)
		if e != nil {
			return e
		}
		p.close()
		fmt.Printf("VMnet%d attach/close OK\n", *number)
		return nil
	}
	lan, e := newLAN(*number, *client)
	if e != nil {
		return e
	}
	p, e := attach(*number)
	if e != nil {
		return e
	}
	// ReadFile can wait indefinitely. Windows closes the handle at process
	// exit, including if either controller pipe fails during a blocked read.
	return serve(p, lan)
}

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
