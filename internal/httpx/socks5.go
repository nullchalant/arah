// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

package httpx

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// socks5Dialer is a minimal RFC 1928/1929 SOCKS5 client (no external deps).
// It resolves hostnames at the proxy (socks5h semantics) which is better for anonymity.
type socks5Dialer struct {
	addr string
	user string
	pass string
}

func (d *socks5Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	nd := net.Dialer{Timeout: 15 * time.Second}
	conn, err := nd.DialContext(ctx, "tcp", d.addr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	}
	if err := d.handshake(conn, addr); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (d *socks5Dialer) handshake(conn net.Conn, target string) error {
	// Greeting
	methods := []byte{0x00}
	if d.user != "" {
		methods = []byte{0x00, 0x02}
	}
	greet := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greet); err != nil {
		return err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return err
	}
	if resp[0] != 0x05 {
		return errors.New("socks5: bad version")
	}
	switch resp[1] {
	case 0x00: // no auth
	case 0x02: // username/password
		if d.user == "" {
			return errors.New("socks5: proxy requires auth but none provided")
		}
		ab := []byte{0x01, byte(len(d.user))}
		ab = append(ab, []byte(d.user)...)
		ab = append(ab, byte(len(d.pass)))
		ab = append(ab, []byte(d.pass)...)
		if _, err := conn.Write(ab); err != nil {
			return err
		}
		ar := make([]byte, 2)
		if _, err := io.ReadFull(conn, ar); err != nil {
			return err
		}
		if ar[1] != 0x00 {
			return errors.New("socks5: authentication failed")
		}
	default:
		return fmt.Errorf("socks5: no acceptable auth method (0x%02x)", resp[1])
	}

	// CONNECT request
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return err
	}
	buf := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip == nil {
		if len(host) > 255 {
			return errors.New("socks5: hostname too long")
		}
		buf = append(buf, 0x03, byte(len(host)))
		buf = append(buf, []byte(host)...)
	} else if ip4 := ip.To4(); ip4 != nil {
		buf = append(buf, 0x01)
		buf = append(buf, ip4...)
	} else {
		buf = append(buf, 0x04)
		buf = append(buf, ip.To16()...)
	}
	pb := make([]byte, 2)
	binary.BigEndian.PutUint16(pb, uint16(port))
	buf = append(buf, pb...)
	if _, err := conn.Write(buf); err != nil {
		return err
	}

	// Reply: VER REP RSV ATYP ADDR PORT
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return err
	}
	if head[0] != 0x05 {
		return errors.New("socks5: bad reply version")
	}
	if head[1] != 0x00 {
		return fmt.Errorf("socks5: connect failed (rep 0x%02x)", head[1])
	}
	var addrLen int
	switch head[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return err
		}
		addrLen = int(l[0])
	default:
		return errors.New("socks5: bad address type")
	}
	rest := make([]byte, addrLen+2)
	if _, err := io.ReadFull(conn, rest); err != nil {
		return err
	}
	return nil
}
