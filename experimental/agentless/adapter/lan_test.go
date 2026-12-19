package main

import (
	"bytes"
	"testing"
)

func fixture(t *testing.T) lan {
	l, err := newLAN(19, "00:50:56:11:22:33")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func request(l lan, typ byte) []byte {
	p := make([]byte, 240)
	p[0] = 1
	p[1] = 1
	p[2] = 6
	p[4] = 11
	copy(p[28:], l.client)
	copy(p[236:], []byte{99, 130, 83, 99})
	return append(p, 53, 1, typ, 50, 4, 172, 28, 19, 100, 255)
}

func TestOnlyPrivateVMnet(t *testing.T) {
	for _, n := range []int{-1, 0, 1, 2, 8, 20, 255} {
		if allowedNet(n) {
			t.Fatal(n)
		}
	}
	for _, m := range []string{"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:22:33:44:55:66", "02:56:4d:47:13:01", "incomplete"} {
		if _, err := newLAN(19, m); err == nil {
			t.Fatal(m)
		}
	}
}
func TestLeaseIsScopedAndRouterless(t *testing.T) {
	l := fixture(t)
	for _, typ := range []byte{1, 3} {
		req := request(l, typ)
		response, kind := l.offer(req)
		if kind != map[byte]byte{1: dhcpOffer, 3: dhcpAck}[typ] || len(response) != 342 {
			t.Fatal("missing reply")
		}
		if checksum(response[14:34]) != 0 || !bytes.Equal(response[42+16:42+20], l.clientIP) {
			t.Fatal("wrong address or checksum")
		}
		options := response[42+240:]
		expected := []byte{53, 1, typ + 1, 54, 4, 172, 28, 19, 1, 51, 4, 0, 0, 0, 60, 1, 4, 255, 255, 255, 0, 6, 4, 172, 28, 19, 1, 255}
		if typ == 3 {
			expected[2] = 5
		}
		if !bytes.HasPrefix(options, expected) {
			t.Fatalf("unexpected DHCP options %x", options)
		}
		for i := 0; i < len(req); i++ {
			if x, _ := l.offer(req[:i]); x != nil {
				t.Fatal("truncated DHCP accepted")
			}
		}
		req[28] ^= 1
		if r, _ := l.offer(req); r != nil {
			t.Fatal("other NIC obtained lease")
		}
	}
	req := request(l, 3)
	req[len(req)-2] = 222
	r, kind := l.offer(req)
	if len(r) == 0 || r[284] != 6 || kind != dhcpNak {
		t.Fatal("old subnet was not NAKed")
	}
	req = append(req[:len(req)-1], 54, 4, 1, 1, 1, 1, 255)
	if r, _ := l.offer(req); r != nil {
		t.Fatal("wrong server")
	}
}
func TestOnlyLocalServices(t *testing.T) {
	l := fixture(t)
	p := make([]byte, 54)
	copy(p, l.local)
	copy(p[6:], l.client)
	be.PutUint16(p[12:], 0x800)
	p[14] = 0x45
	p[23] = 6
	be.PutUint16(p[16:], 40)
	copy(p[26:], l.clientIP)
	copy(p[30:], l.service)
	be.PutUint16(p[34:], 12551)
	be.PutUint16(p[36:], 443)
	if l.parse(p, true).tcp == nil || l.parse(p, false).tcp != nil {
		t.Fatal("admission")
	}
	for _, i := range []int{0, 6, 12, 14, 20, 23, 26, 30, 36} {
		p[i] ^= 1
		in := l.parse(p, true)
		if in.tcp != nil || in.dns != nil || in.reply != nil {
			t.Fatalf("invalid frame at %d", i)
		}
		p[i] ^= 1
	}
	p[23] = 17
	be.PutUint16(p[38:], 20)
	if l.parse(p, true).dns != nil {
		t.Fatal("QUIC")
	}
	be.PutUint16(p[36:], 53)
	if l.parse(p, true).dns == nil || l.parse(p, false).dns != nil {
		t.Fatal("dns")
	}
	for i := 0; i < len(p); i++ {
		l.parse(p[:i], true)
	}
}

func TestMinimumFrameAndReply(t *testing.T) {
	l := fixture(t)
	arp := make([]byte, 28)
	copy(arp, []byte{0, 1, 8, 0, 6, 4, 0, 1})
	copy(arp[8:], l.client)
	copy(arp[14:], l.clientIP)
	copy(arp[24:], l.service)
	reply := l.arp(arp)
	if len(reply) != 60 || !bytes.Equal(reply[:6], l.client) || !bytes.Equal(reply[28:32], l.service) {
		t.Fatal("unusable ARP reply")
	}
	pkt := l.datagram(l.client, l.clientIP, 53, 12492, []byte{1, 2, 3, 4, 5})
	if len(pkt) != 60 || be.Uint16(pkt[16:]) != 33 || checksum(pkt[14:34]) != 0 {
		t.Fatal("invalid IPv4 padding")
	}
	pseudo := append(append(bytes.Clone(pkt[26:34]), 0, 17, 0, 13), pkt[34:47]...)
	if checksum(pseudo) != 0 {
		t.Fatal("bad UDP checksum")
	}
}

func TestRenewalAndAmbiguousRequests(t *testing.T) {
	l := fixture(t)
	req := request(l, 3)
	copy(req[12:16], l.clientIP)
	if reply, _ := l.offer(req); reply != nil {
		t.Fatal("both ciaddr and requested IP were accepted")
	}
	renew := append(req[:243:243], 255)
	if _, kind := l.offer(renew); kind != dhcpAck {
		t.Fatal("valid renewal rejected")
	}
	req = request(l, 3)
	for _, invalid := range [][]byte{{53, 1, 3}, {52, 1, 1}, {50, 4, 172, 28, 19, 100}} {
		malformed := append(bytes.Clone(req[:len(req)-1]), invalid...)
		if r, _ := l.offer(append(malformed, 255)); r != nil {
			t.Fatal("ambiguous request", invalid)
		}
	}
}

func TestNoForwardingWithForgedDefaultRoute(t *testing.T) {
	l := fixture(t)
	// Even a guest sending the frame directly to this MAC cannot use the
	// service as a router or reach an off-switch resolver.
	for _, dest := range [][]byte{{1, 1, 1, 1}, {192, 168, 1, 1}, {172, 28, 19, 2}} {
		packet := l.datagram(l.local, dest, 24000, 53, make([]byte, 12))
		copy(packet[6:12], l.client)
		copy(packet[26:30], l.clientIP)
		if l.parse(packet, true).dns != nil {
			t.Fatal("remote UDP destination accepted")
		}
		packet[23] = 6
		be.PutUint16(packet[36:38], 443)
		if l.parse(packet, true).tcp != nil {
			t.Fatal("non-local TCP destination accepted")
		}
	}
}
