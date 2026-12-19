// Only serve one peer in an unused, adapterless custom VMnet.
// No LAN forwarding, OS socket listener, arbitrary routes, or upstream dialer.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
)

const leaseSeconds = 60
const (
	dhcpOffer byte = 2
	dhcpAck   byte = 5
	dhcpNak   byte = 6
)

var be = binary.BigEndian
var allHosts = []byte{255, 255, 255, 255, 255, 255}
var allIPv4 = []byte{255, 255, 255, 255}
var unset = []byte{0, 0, 0, 0}

type lan struct {
	client, local     []byte
	clientIP, service []byte
}

func allowedNet(n int) bool { return n >= 3 && n <= 19 && n != 8 }

func newLAN(n int, mac string) (lan, error) {
	m, err := net.ParseMAC(mac)
	if !allowedNet(n) || err != nil || len(m) != 6 || m[0]&1 != 0 || bytes.Equal(m, make([]byte, 6)) {
		return lan{}, errors.New("invalid VMnet or peer MAC")
	}
	host := []byte{2, 0x56, 0x4d, 0x47, byte(n), 1}
	if bytes.Equal(host, m) {
		return lan{}, errors.New("duplicate MAC")
	}
	return lan{m, host, []byte{172, 28, byte(n), 100}, []byte{172, 28, byte(n), 1}}, nil
}

func (l lan) frame(dest []byte, kind uint16, packet []byte) []byte {
	// VMnet does not add Ethernet padding for us. Short ARP/TCP frames can
	// otherwise be discarded by the emulated NIC as runts.
	r := make([]byte, max(60, 14+len(packet)))
	copy(r, dest)
	copy(r[6:], l.local)
	be.PutUint16(r[12:], kind)
	copy(r[14:], packet)
	return r
}

func (l lan) arp(p []byte) []byte {
	if len(p) < 28 || !bytes.Equal(p[:8], []byte{0, 1, 8, 0, 6, 4, 0, 1}) ||
		!bytes.Equal(p[8:14], l.client) || !bytes.Equal(p[24:28], l.service) ||
		!bytes.Equal(p[14:18], l.clientIP) {
		return nil
	}
	a := make([]byte, 28)
	copy(a, p[:8])
	a[7] = 2
	copy(a[8:], l.local)
	copy(a[14:], l.service)
	copy(a[18:], l.client)
	copy(a[24:], l.clientIP)
	return l.frame(l.client, 0x806, a)
}

// RFC 2131/2132. Discard ambiguous requests and never provide routers,
// routes, search domains, proxy settings, or any other DNS server.
func (l lan) offer(p []byte) (reply []byte, message byte) {
	if len(p) < 244 || p[0] != 1 || p[1] != 1 || p[2] != 6 || p[3] != 0 ||
		!bytes.Equal(p[24:28], unset) || !bytes.Equal(p[28:34], l.client) ||
		!bytes.Equal(p[236:240], []byte{99, 130, 83, 99}) {
		return nil, 0
	}
	options := p[240:]
	var typ byte
	var requested, server []byte
	ended := false
	for len(options) > 0 {
		k := options[0]
		options = options[1:]
		if k == 255 {
			ended = true
			break
		}
		if k == 0 {
			continue
		}
		if len(options) == 0 || len(options) < int(options[0])+1 {
			return nil, 0
		}
		value := options[1 : 1+int(options[0])]
		options = options[len(value)+1:]
		switch k {
		case 53:
			if typ != 0 || len(value) != 1 || (value[0] != 1 && value[0] != 3) {
				return nil, 0
			}
			typ = value[0]
		case 50:
			if requested != nil || len(value) != 4 {
				return nil, 0
			}
			requested = value
		case 54:
			if server != nil || len(value) != 4 {
				return nil, 0
			}
			server = value
		case 52:
			return nil, 0
		}
	}
	if !ended || typ == 0 || (server != nil && !bytes.Equal(server, l.service)) {
		return nil, 0
	}
	kind := dhcpOffer
	if typ == 3 {
		addr := p[12:16]
		if requested != nil {
			if !bytes.Equal(addr, unset) {
				return nil, 0
			}
			addr = requested
		}
		if bytes.Equal(addr, unset) {
			return nil, 0
		}
		if bytes.Equal(addr, l.clientIP) {
			kind = dhcpAck
		} else {
			kind = dhcpNak
		}
	}
	out := make([]byte, 240, 300)
	out[0], out[1], out[2] = 2, 1, 6
	copy(out[4:8], p[4:8])
	copy(out[10:12], p[10:12])
	copy(out[28:], l.client)
	copy(out[236:], p[236:240])
	out = append(out, 53, 1, kind, 54, 4)
	out = append(out, l.service...)
	if kind != dhcpNak {
		copy(out[16:20], l.clientIP)
		out = append(out, 51, 4, 0, 0, 0, leaseSeconds, 1, 4, 255, 255, 255, 0, 6, 4)
		out = append(out, l.service...)
	}
	out = append(out, 255)
	out = append(out, make([]byte, 300-len(out))...)
	return l.datagram(allHosts, allIPv4, 67, 68, out), kind
}

func checksum(b []byte) uint16 {
	var sum uint32
	for ; len(b) > 1; b = b[2:] {
		sum += uint32(be.Uint16(b))
	}
	if len(b) != 0 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum>>16 + sum&65535
	}
	return ^uint16(sum)
}

func (l lan) datagram(mac, addr []byte, from, to uint16, payload []byte) []byte {
	out := make([]byte, 28+len(payload))
	out[0] = 0x45
	out[8] = 64
	out[9] = 17
	be.PutUint16(out[2:], uint16(len(out)))
	copy(out[12:], l.service)
	copy(out[16:], addr)
	be.PutUint16(out[10:], checksum(out[:20]))
	be.PutUint16(out[20:], from)
	be.PutUint16(out[22:], to)
	be.PutUint16(out[24:], uint16(len(payload)+8))
	copy(out[28:], payload)
	// IPv4 allows UDP checksum 0, but include it for peers requiring validation.
	pseudo := make([]byte, 12, 12+len(out)-20)
	copy(pseudo, out[12:20])
	pseudo[9] = 17
	copy(pseudo[10:], out[24:26])
	c := checksum(append(pseudo, out[20:]...))
	if c == 0 {
		c = 65535
	}
	be.PutUint16(out[26:], c)
	return l.frame(mac, 0x800, out)
}

type incoming struct {
	reply []byte
	dhcp  byte
	tcp   []byte
	dns   []byte
	src   uint16
}

// Check the complete frame *before* admitting IP into the user-mode stack.
// A manually configured route cannot turn this endpoint into a router.
func (l lan) parse(b []byte, online bool) (in incoming) {
	if len(b) < 14 || !bytes.Equal(b[6:12], l.client) {
		return
	}
	ours := bytes.Equal(b[:6], l.local)
	if !ours && !bytes.Equal(b[:6], allHosts) {
		return
	}
	switch be.Uint16(b[12:14]) {
	case 0x806:
		in.reply = l.arp(b[14:])
		return
	case 0x800:
	default:
		return
	}
	ip := b[14:]
	if len(ip) < 28 || ip[0] != 0x45 || be.Uint16(ip[6:8])&0xbfff != 0 {
		return
	}
	end := int(be.Uint16(ip[2:4]))
	if end < 28 || end > len(ip) || end > 1500 {
		return
	}
	ip = ip[:end]
	toService := bytes.Equal(ip[16:20], l.service)
	fromClient := bytes.Equal(ip[12:16], l.clientIP)
	src, dst := be.Uint16(ip[20:]), be.Uint16(ip[22:])
	if ip[9] == 17 {
		if int(be.Uint16(ip[24:])) != len(ip)-20 {
			return
		}
		if src == 68 && dst == 67 && (fromClient || bytes.Equal(ip[12:16], unset)) &&
			(toService || bytes.Equal(ip[16:20], allIPv4)) {
			in.reply, in.dhcp = l.offer(ip[28:])
			return
		}
	}
	if !online || !ours || !fromClient || !toService || src == 0 {
		return
	}
	if ip[9] == 17 && dst == 53 && len(ip) >= 40 && len(ip) <= 1260 {
		in.dns, in.src = ip[28:], src
	} else if ip[9] == 6 && len(ip) >= 40 && (dst == 53 || dst == 80 || dst == 443) {
		in.tcp = ip
	}
	return
}
