package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"time"

	"github.com/mroberts91/go-tls/internal/config"
	"github.com/mroberts91/go-tls/internal/files"
	"github.com/mroberts91/go-tls/internal/tcp"
)

type Args struct {
	msg     string
	crtPath string
	keyPath string
}

type ClientConfig struct {
	msg    string
	crt    files.Info
	key    files.Info
	ca     files.Info
	server string
}

func main() {
	var args Args
	flag.StringVar(&args.msg, "msg", "", "client message to the server")
	flag.StringVar(&args.crtPath, "crtPath", "", "client x509 certificate path")
	flag.StringVar(&args.keyPath, "keyPath", "", "client x509 key path")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	cfg, err := config.Load()
	if err != nil {
		log.Panicf("load config: %s", err.Error())
	}

	if err := cfg.Server.Validate(); err != nil {
		log.Panicf("server config: %s", err.Error())
	}

	clientConf, err := buildClientConfig(args, cfg.Server)
	if err != nil {
		log.Panicf("client config: %s", err.Error())
	}
	tls, err := buildTLS(cfg.Server, clientConf)
	if err != nil {
		log.Panicf("build tls: %s", err.Error())
	}

	err = runClient(ctx, clientConf, tls)
	if err != nil {
		log.Panic(err)
	}
}

func runClient(ctx context.Context, config *ClientConfig, tlsConfig *tls.Config) error {
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second},
		Config:    tlsConfig,
	}

	var conn net.Conn
	conn, err := d.DialContext(ctx, "tcp", config.server)
	if err != nil {
		return err
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(10 * time.Second)) // whole round trip
	if err := tcp.WriteFrame(conn, []byte(config.msg)); err != nil {
		return err
	}
	reply, err := tcp.ReadFrame(conn)
	if err != nil {
		return err
	}
	fmt.Printf("reply: %s\n", reply)
	return nil
}

func buildTLS(cfg config.ServerConfig, client *ClientConfig) (*tls.Config, error) {
	clientCert, err := tls.LoadX509KeyPair(client.crt.FullName(), client.key.FullName())
	if err != nil {
		return nil, err
	}

	caCert, err := os.ReadFile(client.ca.FullName())
	if err != nil {
		return nil, err
	}

	caCertPool := x509.NewCertPool()
	caCertPool.AppendCertsFromPEM(caCert)

	return &tls.Config{
		Certificates: []tls.Certificate{clientCert},
		RootCAs:      caCertPool,
		ServerName:   cfg.SAN,
		MinVersion:   tls.VersionTLS13,
	}, nil
}

func buildClientConfig(args Args, cfg config.ServerConfig) (*ClientConfig, error) {
	if args.msg == "" {
		return nil, errors.New("client message must be supplied")
	}

	if err := files.Ensure(args.crtPath); err != nil {
		return nil, fmt.Errorf("tls crt path: %w", err)
	}

	crt, err := files.New(args.crtPath)
	if err != nil {
		return nil, err
	}

	if err := files.Ensure(args.keyPath); err != nil {
		return nil, fmt.Errorf("tls key path: %w", err)
	}

	key, err := files.New(args.keyPath)
	if err != nil {
		return nil, err
	}

	if err := files.Ensure(cfg.CAPath); err != nil {
		return nil, fmt.Errorf("tls ca crt path: %w", err)
	}

	ca, err := files.New(cfg.CAPath)
	if err != nil {
		return nil, err
	}

	return &ClientConfig{
		msg:    args.msg,
		crt:    crt,
		key:    key,
		ca:     ca,
		server: cfg.Addr(),
	}, nil
}
