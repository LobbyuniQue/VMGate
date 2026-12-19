//go:build windows

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// stdin/stdout are inherited anonymous pipes. No externally accessible socket.
// R=ready, H=controller permit, K=echo, B=DHCP progress only, L=DHCP ACK, O=open, D=data, F=FIN,
// X=close, Q=DNS (id=guest source port), S=shutdown. IDs are per child process.
const limit = 32768
const permitLife = 1500 * time.Millisecond
const flowLimit = 96

type relay struct {
	lan
	port                                   *switchPort
	link                                   *channel.Endpoint
	started                                time.Time
	expires, leased                        atomic.Int64
	arpReplies, queries, replies, segments atomic.Uint32
	err                                    chan error
	writes, frames, mu                     sync.Mutex
	flows                                  map[uint32]*stream
	next                                   uint32
}
type stream struct {
	conn  net.Conn
	queue chan []byte
	done  chan struct{}
}

func (r *relay) alive() bool { return time.Since(r.started).Nanoseconds() < r.expires.Load() }
func (r *relay) open() bool {
	return r.alive() && time.Since(r.started).Nanoseconds() < r.leased.Load()
}

func (r *relay) emit(op byte, id uint32, b []byte) error {
	if len(b) > limit {
		return errors.New("frame too big")
	}
	var h [9]byte
	h[0] = op
	be.PutUint32(h[1:], id)
	be.PutUint32(h[5:], uint32(len(b)))
	r.writes.Lock()
	defer r.writes.Unlock()
	if _, err := os.Stdout.Write(h[:]); err != nil {
		return err
	}
	if len(b) > 0 {
		_, err := os.Stdout.Write(b)
		return err
	}
	return nil
}

func (r *relay) wire(b []byte) error {
	r.frames.Lock()
	defer r.frames.Unlock()
	return r.port.write(b)
}

func (r *relay) receive() error {
	b := make([]byte, 2048)
	var progress byte
	for {
		n, e := r.port.read(b)
		if e != nil {
			return e
		}
		if n < 14 {
			continue
		}
		if !bytes.Equal(b[6:12], r.client) && !bytes.Equal(b[6:12], r.local) {
			return errors.New("unexpected peer on dedicated VMnet")
		}
		if !r.alive() {
			continue
		}
		if expiry := r.leased.Load(); expiry > 0 && time.Since(r.started).Nanoseconds() >= expiry {
			return errors.New("expired DHCP lease")
		}
		in := r.lan.parse(b[:n], r.open())
		switch {
		case in.reply != nil:
			if be.Uint16(in.reply[12:14]) == 0x806 {
				r.arpReplies.Add(1)
			}
			if e = r.wire(in.reply); e != nil {
				return e
			}
			if in.dhcp == dhcpAck {
				r.leased.Store((time.Since(r.started) + leaseSeconds*time.Second).Nanoseconds())
				if e = r.emit('L', 0, nil); e != nil {
					return e
				}
			} else if in.dhcp != 0 && in.dhcp != progress && r.leased.Load() == 0 {
				progress = in.dhcp
				if e = r.emit('B', uint32(progress), nil); e != nil {
					return e
				}
			}
		case in.tcp != nil:
			r.segments.Add(1)
			p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(bytes.Clone(in.tcp))})
			r.link.InjectInbound(header.IPv4ProtocolNumber, p)
			p.DecRef()
		case in.dns != nil:
			r.queries.Add(1)
			if e = r.emit('Q', uint32(in.src), in.dns); e != nil {
				return e
			}
		}
	}
}

func (r *relay) transmit() error {
	for {
		pkt := r.link.ReadContext(context.Background())
		if pkt == nil {
			return errors.New("endpoint closed")
		}
		b := pkt.ToBuffer()
		pkt.DecRef()
		ip := b.Flatten()
		var err error
		if r.open() && len(ip) >= 40 && ip[9] == 6 && bytes.Equal(ip[12:16], r.service) && bytes.Equal(ip[16:20], r.clientIP) {
			err = r.wire(r.frame(r.client, 0x800, ip))
		}
		b.Release()
		if err != nil {
			return err
		}
	}
}

func (r *relay) closeFlow(id uint32) {
	r.mu.Lock()
	s := r.flows[id]
	delete(r.flows, id)
	r.mu.Unlock()
	if s != nil {
		close(s.done)
		s.conn.Close()
	}
}

func (r *relay) reader(id uint32, s *stream) {
	buf := make([]byte, limit)
	for {
		n, err := s.conn.Read(buf)
		if n > 0 {
			if !r.open() {
				return
			}
			if e := r.emit('D', id, buf[:n]); e != nil {
				r.err <- e
				return
			}
		}
		if err != nil {
			select {
			case <-s.done:
				return
			default:
			}
			if errors.Is(err, io.EOF) {
				if e := r.emit('F', id, nil); e != nil {
					r.err <- e
				}
			} else {
				r.closeFlow(id)
				if e := r.emit('X', id, nil); e != nil {
					r.err <- e
				}
			}
			return
		}
	}
}

func (r *relay) writer(id uint32, s *stream) {
	defer r.closeFlow(id)
	for {
		select {
		case <-s.done:
			return
		case b := <-s.queue:
			if len(b) == 0 || !r.open() {
				return
			}
			if e := s.conn.SetWriteDeadline(time.Now().Add(20 * time.Second)); e != nil {
				r.err <- e
				return
			}
			if _, e := s.conn.Write(b); e != nil {
				if e := r.emit('X', id, nil); e != nil {
					r.err <- e
				}
				return
			}
		}
	}
}

func (r *relay) listen(server net.Listener, port uint16) error {
	for {
		conn, e := server.Accept()
		if e != nil {
			return e
		}
		a, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok || !a.IP.Equal(net.IP(r.clientIP)) || !r.open() {
			conn.Close()
			continue
		}
		r.mu.Lock()
		if len(r.flows) >= flowLimit {
			r.mu.Unlock()
			conn.Close()
			continue
		}
		r.next++
		id := r.next
		if id == 0 {
			r.mu.Unlock()
			conn.Close()
			return errors.New("stream IDs exhausted")
		}
		s := &stream{conn, make(chan []byte, 16), make(chan struct{})}
		r.flows[id] = s
		r.mu.Unlock()
		var pair [4]byte
		be.PutUint16(pair[:], uint16(a.Port))
		be.PutUint16(pair[2:], port)
		if e = r.emit('O', id, pair[:]); e != nil {
			return e
		}
		go r.reader(id, s)
		go r.writer(id, s)
	}
}

func (r *relay) control() error {
	var h [9]byte
	var lastPermit uint32
	for {
		if _, e := io.ReadFull(os.Stdin, h[:]); e != nil {
			return e
		}
		op, id, n := h[0], be.Uint32(h[1:]), be.Uint32(h[5:])
		if n > limit {
			return errors.New("bad payload")
		}
		b := make([]byte, n)
		if _, e := io.ReadFull(os.Stdin, b); e != nil {
			return e
		}
		switch op {
		case 'S':
			return nil
		case 'H':
			if n != 0 || id <= lastPermit || (r.expires.Load() != 0 && !r.alive()) {
				return errors.New("invalid or stale permit")
			}
			lastPermit = id
			r.expires.Store((time.Since(r.started) + permitLife).Nanoseconds())
			var counters [16]byte
			be.PutUint32(counters[:], r.arpReplies.Load())
			be.PutUint32(counters[4:], r.queries.Load())
			be.PutUint32(counters[8:], r.replies.Load())
			be.PutUint32(counters[12:], r.segments.Load())
			if e := r.emit('K', id, counters[:]); e != nil {
				return e
			}
		case 'Q':
			if id == 0 || id > 65535 || n < 12 || n > 1232 || !r.open() {
				return errors.New("invalid DNS response")
			}
			r.replies.Add(1)
			if e := r.wire(r.datagram(r.client, r.clientIP, 53, uint16(id), b)); e != nil {
				return e
			}
		case 'D', 'X':
			if id == 0 || (op == 'D') != (n > 0) {
				return errors.New("bad stream ID or payload")
			}
			r.mu.Lock()
			s := r.flows[id]
			r.mu.Unlock()
			if s != nil {
				select {
				case s.queue <- b:
				case <-s.done:
				default:
					r.closeFlow(id)
					if e := r.emit('X', id, nil); e != nil {
						return e
					}
				}
			}
		default:
			return errors.New("unrecognized control message")
		}
	}
}

// The only TCP listeners belong to this gVisor endpoint. No host routing
// table or IP adapter is installed. There is intentionally no default route.
func serve(p *switchPort, l lan) error {
	ep := channel.New(256, 1500, "")
	ns := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	if e := ns.CreateNIC(1, ep); e != nil {
		return errors.New(e.String())
	}
	ip := tcpip.AddrFrom4([4]byte(l.service))
	addr := tcpip.AddressWithPrefix{Address: ip, PrefixLen: 24}
	if e := ns.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: addr}, stack.AddressProperties{}); e != nil {
		return errors.New(e.String())
	}
	ns.SetRouteTable([]tcpip.Route{{Destination: addr.Subnet(), NIC: 1}})
	r := &relay{port: p, link: ep, lan: l, started: time.Now(), err: make(chan error, 8), flows: make(map[uint32]*stream)}
	for _, port := range []uint16{53, 80, 443} {
		listener, err := gonet.ListenTCP(ns, tcpip.FullAddress{NIC: 1, Addr: ip, Port: port}, ipv4.ProtocolNumber)
		if err != nil {
			return fmt.Errorf("local service: %w", err)
		}
		go func() { r.err <- r.listen(listener, port) }()
	}
	if err := r.emit('R', 0, nil); err != nil {
		return err
	}
	go func() { r.err <- r.receive() }()
	go func() { r.err <- r.transmit() }()
	go func() { r.err <- r.control() }()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err := <-r.err:
			return err
		case <-tick.C:
			if (r.expires.Load() == 0 && time.Since(r.started) > 10*time.Second) ||
				(r.expires.Load() != 0 && !r.alive()) ||
				(r.leased.Load() != 0 && time.Since(r.started).Nanoseconds() >= r.leased.Load()) {
				return errors.New("expired control or DHCP lease")
			}
		}
	}
}
