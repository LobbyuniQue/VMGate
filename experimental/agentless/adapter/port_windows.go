//go:build windows

// An existing Workstation VMnet switch port, not a Windows TUN device.
// ABI reference: threatexpert/GuestGate v1.0.8 internal/vmnet/driver_windows.go.
// Copyright (c) 2026 threatexpert.cn. MIT, see THIRD-PARTY.txt.
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/sys/windows"
)

type switchPort struct{ h windows.Handle }

// Never try Npcap, an alternate VMnet, or a physical interface on failure.
func attach(index int) (*switchPort, error) {
	if !allowedNet(index) {
		return nil, errors.New("invalid dedicated switch")
	}
	name, err := windows.UTF16PtrFromString("\\\\.\\Global\\vmnetuserif")
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, fmt.Errorf("VMnetUserif: %w", err)
	}
	control := func(id uint32, req []byte) error {
		var n uint32
		return windows.DeviceIoControl(h, id, &req[0], uint32(len(req)), nil, 0, &n, nil)
	}
	var request [44]byte
	request[0], request[4] = 1, 1
	binary.LittleEndian.PutUint32(request[8:], uint32(index))
	if err = control(0x81022044, request[:]); err == nil {
		err = control(0x81022010, []byte{9, 0, 0, 0})
	}
	if err != nil {
		windows.CloseHandle(h)
		return nil, fmt.Errorf("attach VMnet%d: %w", index, err)
	}
	return &switchPort{h}, nil
}

func (p *switchPort) read(buf []byte) (int, error) {
	var n uint32
	err := windows.ReadFile(p.h, buf, &n, nil)
	if err == nil && n == 0 {
		time.Sleep(4 * time.Millisecond)
	}
	return int(n), err
}

func (p *switchPort) write(b []byte) error {
	var size uint32
	err := windows.WriteFile(p.h, b, &size, nil)
	if err == nil && int(size) != len(b) {
		return io.ErrShortWrite
	}
	return err
}

func (p *switchPort) close() { windows.CloseHandle(p.h) }
