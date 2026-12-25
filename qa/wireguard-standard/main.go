//go:build linux

// SPDX-License-Identifier: MIT
// This local-only QA helper uses the independent wireguard-go implementation.
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	serverIP = "10.20.0.2"
	clientIP = "10.20.0.1"
)

func main() {
	if len(os.Args) != 3 {
		fatal("usage: wg-go-local <client-public-key-hex> <bitcoin-port>")
	}
	clientKey, err := hex.DecodeString(os.Args[1])
	if err != nil || len(clientKey) != 32 {
		fatal("client public key must be 32-byte hex")
	}
	parsedPort, err := strconv.ParseUint(os.Args[2], 10, 16)
	if err != nil || parsedPort == 0 {
		fatal("Bitcoin port is outside the valid range")
	}
	bitcoinPort := uint16(parsedPort)

	private := make([]byte, 32)
	if _, err := rand.Read(private); err != nil {
		fatal("generate static key: %v", err)
	}
	privateKey, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		fatal("parse static key: %v", err)
	}
	serverPublic := privateKey.PublicKey().Bytes()

	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(serverIP)}, nil, 1280)
	if err != nil {
		fatal("create userspace IP stack: %v", err)
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "wg-go-local"))
	defer dev.Close()

	config := fmt.Sprintf("private_key=%s\nlisten_port=0\nreplace_peers=true\npublic_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s/32\n\n",
		hex.EncodeToString(private), hex.EncodeToString(clientKey), clientIP)
	if err := dev.IpcSetOperation(strings.NewReader(config)); err != nil {
		fatal("configure independent WireGuard peer: %v", err)
	}
	if err := dev.Up(); err != nil {
		fatal("start independent WireGuard peer: %v", err)
	}

	var status bytes.Buffer
	if err := dev.IpcGetOperation(&status); err != nil {
		fatal("read WireGuard listen port: %v", err)
	}
	listenPort := ""
	for _, line := range strings.Split(status.String(), "\n") {
		if strings.HasPrefix(line, "listen_port=") {
			listenPort = strings.TrimPrefix(line, "listen_port=")
			break
		}
	}
	if listenPort == "" {
		fatal("WireGuard userspace device did not report a UDP port")
	}

	listener, err := stack.ListenTCPAddrPort(netip.AddrPortFrom(netip.MustParseAddr(serverIP), bitcoinPort))
	if err != nil {
		fatal("listen on the local Testnet4 P2P socket: %v", err)
	}
	defer listener.Close()
	switch os.Getenv("HARBOR_QA_OFFLINE_TESTNET4") {
	case "":
		go echo(listener)
	case "1":
		if bitcoinPort != 48333 {
			fatal("Testnet4 only")
		}
		go offlineCore(listener)
	default:
		fatal("unexpected QA mode")
	}

	if _, err := fmt.Printf("READY %s %s\n", listenPort, hex.EncodeToString(serverPublic)); err != nil {
		fatal("write ready line: %v", err)
	}
	if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
		fatal("wait for local QA client: %v", err)
	}
}

// Fixed loopback Bitcoin P2P destination for the isolated test fixture.
// This helper has no RPC access, wallet, shell or configurable destination.
func offlineCore(listener net.Listener) {
	for {
		stream, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer stream.Close()
			dest, err := net.DialTimeout("tcp4", "127.0.0.1:55333", 3*time.Second)
			if err != nil {
				return
			}
			defer dest.Close()
			_ = stream.SetDeadline(time.Now().Add(3 * time.Minute))
			_ = dest.SetDeadline(time.Now().Add(3 * time.Minute))
			go func() { _, _ = io.Copy(dest, stream); _ = dest.Close() }()
			_, _ = io.Copy(stream, dest)
		}()
	}
}

func echo(listener net.Listener) {
	for {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer connection.Close()
			buffer := make([]byte, 4096)
			for {
				n, err := connection.Read(buffer)
				if n > 0 {
					if _, writeErr := connection.Write(append([]byte("wg-go:"), buffer[:n]...)); writeErr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}()
	}
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
