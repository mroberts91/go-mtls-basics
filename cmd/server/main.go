package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/mroberts91/go-tls/internal/config"
	"github.com/mroberts91/go-tls/internal/files"
	"github.com/mroberts91/go-tls/internal/mtls"
	"github.com/mroberts91/go-tls/internal/tcp"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	cfg, err := config.Load()
	if err != nil {
		log.Panicf("load config: %s", err.Error())
	}

	if err := cfg.Server.Validate(); err != nil {
		log.Panicf("server config: %s", err.Error())
	}

	tls, err := buildTLS(cfg.Server)
	if err != nil {
		log.Panicf("build tls: %s", err.Error())
	}

	err = runServer(ctx, cfg.Server.Addr(), tls)
	if err != nil {
		log.Panic(err)
	}
}

func runServer(ctx context.Context, addr string, tlsConfig *tls.Config) error {
	var lc net.ListenConfig
	tcpListener, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	tlsListenser := tls.NewListener(tcpListener, tlsConfig)
	log.Printf("listening on %s", tlsListenser.Addr())

	go func() { <-ctx.Done(); tlsListenser.Close() }() // unblock Accept on shutdown

	for {
		conn, err := tlsListenser.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			log.Printf("accept: %v", err)
			continue
		}
		go handle(ctx, conn)
	}
}

func handle(ctx context.Context, baseConn net.Conn) {
	defer baseConn.Close()
	remote := baseConn.RemoteAddr()

	// Handshake with a deadline; Policy.VerifyConnection runs inside it.
	conn, err := mtls.Handshake(ctx, baseConn, 10*time.Second)
	if err != nil {
		log.Printf("%s handshake: %s", remote, mtls.ExplainHandshakeError(err))
		return
	}

	cs := conn.ConnectionState()
	log.Printf("%s connected:\n%s", remote, mtls.DescribeConn(cs))
	log.Println("----")
	// Identity for the rest of this connection (logging, per-client rules, downstream calls).
	ctx, err = mtls.WithPeer(ctx, cs)
	if err != nil {
		log.Printf("%s identity: %v", remote, err) // shouldn't happen with RequireAndVerifyClientCert
		return
	}
	peer, _ := mtls.PeerFromContext(ctx)
	who := fmt.Sprintf("%s(%s)", peer.Subject, remote)

	for {
		conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		msg, err := tcp.ReadFrame(conn)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				log.Printf("%s read: %v", who, err)
			}
			return
		}
		log.Printf("%s -> %q", who, msg)

		conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if err := tcp.WriteFrame(conn, []byte(strings.ToUpper(string(msg)))); err != nil {
			log.Printf("%s write: %v", remote, err)
			return
		}
	}
}

func buildTLS(cfg config.ServerConfig) (*tls.Config, error) {
	if err := files.Ensure(cfg.CertPath); err != nil {
		return nil, fmt.Errorf("tls crt path: %w", err)
	}

	crt, err := files.New(cfg.CertPath)
	if err != nil {
		return nil, err
	}

	if err := files.Ensure(cfg.KeyPath); err != nil {
		return nil, fmt.Errorf("tls key path: %w", err)
	}

	key, err := files.New(cfg.KeyPath)
	if err != nil {
		return nil, err
	}

	severCert, err := tls.LoadX509KeyPair(crt.FullName(), key.FullName())
	if err != nil {
		return nil, err
	}

	if err := files.Ensure(cfg.CAPath); err != nil {
		return nil, fmt.Errorf("tls ca path: %w", err)
	}

	ca, err := files.New(cfg.CAPath)
	if err != nil {
		return nil, err
	}

	caCert, err := os.ReadFile(ca.FullName())
	if err != nil {
		return nil, err
	}

	caCertPool := x509.NewCertPool()
	if !caCertPool.AppendCertsFromPEM(caCert) {
		return nil, fmt.Errorf("no certificates found in %s", ca.FullName())
	}

	policy := mtls.Policy{
		AllowedCNs:   make([]string, 0), // e.g. []string{"client-01"}; empty = any cert from the CA
		MinRemaining: 24 * time.Hour,
	}

	return &tls.Config{
		Certificates:     []tls.Certificate{severCert},
		ClientCAs:        caCertPool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		VerifyConnection: policy.VerifyConnection,
		MinVersion:       tls.VersionTLS13,
	}, nil
}
