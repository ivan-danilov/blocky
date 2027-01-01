package resolver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/0xERR0R/blocky/model"

	"github.com/pires/go-proxyproto"
)

// PROXY protocol v2 on the upstream (client) side: an upstream configured with
// the `?proxyProtocol=v2` parameter gets, on every connection Blocky opens
// toward it, a header naming the client the query came from. A split-horizon
// authoritative server (e.g. BIND9 views) then answers for the real client
// instead of for Blocky's address.
//
// Such an upstream is queried over TCP only, using the v2 stream form: the
// header is framing a server parses at the start of a connection, and a server
// that processes it does not parse it on UDP datagrams — measured against
// BIND 9.20, a UDP query carrying a v2 header, in the stream form or in the
// "MPD" datagram form, is silently dropped — so there is no datagram form and
// a UDP attempt toward such an upstream could only ever time out (see
// callExternal in upstream_resolver.go). Encrypted and multiplexed upstreams
// (DoT, DoH, DoQ) are refused at config parse time: one connection there
// carries many clients, which no single header can describe.

// proxyV2FixedTail is the size of the v2 fixed part behind the 12-byte signature:
// version|command, family|protocol, and the 16-bit address-block length.
const proxyV2FixedTail = 4

// upstreamProxyHeader writes the v2 stream headers for one proxy-enabled
// upstream. It carries no state: each header names the client of the query
// that caused the connection.
type upstreamProxyHeader struct{}

// streamHeader builds the v2 stream header for a just-dialed conn. src is the
// client the query came from: the header's address family follows the client
// address, not the family of the dialed socket, so a client that arrived over
// an IPv6 path (a DoH server on ::1, say) keeps its identity toward an IPv4
// upstream and vice versa. A v4-mapped IPv6 client (::ffff:a.b.c.d) is
// unwrapped to plain IPv4: BIND matches a mapped source against its IPv4
// view entries only with match-mapped-addresses enabled. The destination must
// share the source's family — BIND rejects a mixed-family header — so it is
// Blocky's local address when the families match and a same-family
// placeholder (127.0.0.1 for an IPv4 client, ::1 for an IPv6 client)
// otherwise; the destination is a placeholder, the client half is what
// split-horizon views key on. Only a query with no client socket (Blocky's own
// bootstrap or upstream-test queries) falls back to the real connection. The
// client port may be 0 — unknown — and is written through as-is; 0 means
// unknown in the v2 header.
func streamHeader(conn net.Conn, clientIP net.IP, clientPort uint16) (*proxyproto.Header, error) {
	local, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		return nil, fmt.Errorf("can't build a PROXY v2 header for a %s connection", conn.LocalAddr().Network())
	}

	src, dst := local, local

	if clientIP != nil {
		client := clientIP
		if v4 := client.To4(); v4 != nil {
			client = v4 // an IPv4 client, mapped or not, rides as plain IPv4
		}

		src = &net.TCPAddr{IP: client, Port: int(clientPort)}
		dst = destinationFor(client, local)
	}

	family := proxyproto.TCPv4
	if src.IP.To4() == nil {
		family = proxyproto.TCPv6
	}

	return &proxyproto.Header{
		Version:           2,
		Command:           proxyproto.PROXY,
		TransportProtocol: family,
		SourceAddr:        src,
		DestinationAddr:   dst,
	}, nil
}

// writeStreamHeader writes h as the first bytes of conn, bounded by the
// context deadline when it has one: a black-holed upstream must fail the
// exchange, not hang it.
func writeStreamHeader(ctx context.Context, conn net.Conn, h *proxyproto.Header) error {
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetWriteDeadline(deadline); err != nil {
			return err
		}

		defer func() { _ = conn.SetWriteDeadline(time.Time{}) }()
	}

	_, err := h.WriteTo(conn)

	return err
}

// destinationFor returns the destination half of the header for a client named
// by src: Blocky's own side of the connection, or, when the client is of another
// family than the carrier is — BIND accepts a header only when its source and
// destination share a family — the loopback placeholder of the client's family.
// The placeholder carries the connection's own local port, not 0:
// BIND's isc__nm_valid_proxy_addresses refuses a port-0 destination, and the
// connection would be dropped before any query.
func destinationFor(client net.IP, local *net.TCPAddr) *net.TCPAddr {
	if sameFamily(client, local.IP) {
		return local
	}

	if client.To4() != nil {
		placeholder := net.IPv4(127, 0, 0, 1).To4() //nolint:mnd // loopback is that number by definition

		return &net.TCPAddr{IP: placeholder, Port: local.Port}
	}

	return &net.TCPAddr{IP: net.IPv6loopback, Port: local.Port}
}

func sameFamily(a, b net.IP) bool {
	return (a.To4() != nil) == (b.To4() != nil)
}

// postDial returns the hook the shared TCP exchange seam runs on a
// just-dialed connection before its first query byte: write the v2 stream
// header naming this request's client. One query per connection keeps each
// header honest — every connection carries only the query its header names.
func (p upstreamProxyHeader) postDial(request *model.Request) func(context.Context, net.Conn) error {
	return func(ctx context.Context, conn net.Conn) error {
		header, err := streamHeader(conn, request.ClientIP, request.ClientPort)
		if err != nil {
			return err
		}

		if err := writeStreamHeader(ctx, conn, header); err != nil {
			return fmt.Errorf("can't write PROXY v2 header: %w", err)
		}

		return nil
	}
}

// echoStripper wraps a connection whose query carried a v2 header: a server
// that acts on the header may or may not echo it back on the reply; when the
// reply starts with the v2 signature the header is discarded once and the DNS
// frame behind it reads as if it had been alone (detection mirrors what
// streamHeader writes: whatever the upstream saw from us is what an echoing
// upstream puts back). The seam hands the wrapped conn to dns.Client, whose
// length framing, ID matching and timeout watching then see a plain stream.
func echoStripper(conn net.Conn) net.Conn {
	return &proxyEchoConn{Conn: conn, r: bufio.NewReader(conn)}
}

type proxyEchoConn struct {
	net.Conn

	r       *bufio.Reader
	checked bool
}

func (c *proxyEchoConn) Read(p []byte) (int, error) {
	if !c.checked {
		c.checked = true

		// A bare DNS frame is at least 14 bytes and a v2 header at least 16,
		// so the 12 signature bytes of any well-formed reply arrive together;
		// Peek takes them without consuming, and the conn deadline bounds the
		// read.
		head, err := c.r.Peek(len(proxyproto.SIGV2))
		if err != nil {
			return 0, err
		}

		if bytes.Equal(head, proxyproto.SIGV2) {
			if err := discardProxyV2Header(c.r); err != nil {
				return 0, err
			}
		}
	}

	return c.r.Read(p)
}

// discardProxyV2Header consumes an echoed v2 header from r: the 12 signature
// bytes already peeked, then the 4 bytes carrying ver|cmd, fam|proto and the
// 16-bit address-block length, then that many address bytes.
func discardProxyV2Header(r *bufio.Reader) error {
	if _, err := r.Discard(len(proxyproto.SIGV2)); err != nil {
		return err
	}

	// tail of the v2 fixed part behind the signature: ver|cmd, fam|proto, length
	fixed := make([]byte, proxyV2FixedTail)
	if _, err := io.ReadFull(r, fixed); err != nil {
		return err
	}

	_, err := r.Discard(int(binary.BigEndian.Uint16(fixed[2:])))

	return err
}
