package proxy

import (
	"net"

	"radiusguard/internal/radius"
)

// UDPUpstream is a connected UDP socket toward the RADIUS auth/accounting
// server. A connected socket gives a stable scope for upstream IDs.
type UDPUpstream struct {
	conn  *net.UDPConn
	scope string
}

func DialUDPUpstream(address string) (*UDPUpstream, error) {
	addr, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		return nil, err
	}
	return &UDPUpstream{conn: conn, scope: "udp:" + conn.LocalAddr().String()}, nil
}

func (u *UDPUpstream) Scope() string { return u.scope }
func (u *UDPUpstream) Send(raw []byte) error {
	_, err := u.conn.Write(raw)
	return err
}
func (u *UDPUpstream) Close() error { return u.conn.Close() }

// ServeResponses reads upstream UDP responses until the socket is closed.
func (u *UDPUpstream) ServeResponses(p *Proxy) {
	buf := make([]byte, 65535)
	for {
		n, err := u.conn.Read(buf)
		if err != nil {
			return
		}
		raw := append([]byte(nil), buf[:n]...)
		p.HandleUpstreamPacket(raw, u.scope)
	}
}

// UDPServer is the downstream RADIUS/UDP listener for legacy switches.
type UDPServer struct {
	conn  *net.UDPConn
	proxy *Proxy
}

func ListenUDP(address string, p *Proxy) (*UDPServer, error) {
	addr, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, err
	}
	s := &UDPServer{conn: conn, proxy: p}
	go s.serve()
	return s, nil
}

func (s *UDPServer) serve() {
	buf := make([]byte, 65535)
	for {
		n, remote, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		raw := append([]byte(nil), buf[:n]...)
		// A small goroutine per datagram prevents a slow policy/log sink from
		// head-of-line blocking independent devices. Session state remains
		// serialized by the session table.
		go func(raw []byte, remote *net.UDPAddr) {
			s.proxy.HandleRequest(raw, remote.String(), "udp", func(out []byte) error {
				_, werr := s.conn.WriteToUDP(out, remote)
				return werr
			})
		}(raw, remote)
	}
}

func (s *UDPServer) Close() error { return s.conn.Close() }

var _ Upstream = (*UDPUpstream)(nil)
var _ = radius.MaxPacketSize
