package main

import (
	"flag"
	"fmt"
	"log"
	"log/slog"
	"os"
	"strings"

	"github.com/mroberts91/go-tls/internal/config"
	"github.com/mroberts91/go-tls/internal/logging"
	"github.com/mroberts91/go-tls/internal/mtls"
)

var (
	version   = "dev"
	branch    = "unknown"
	commit    = "unknown"
	buildTime = "unknown"
	app       = "cert-gen"
)

func main() {
	out := flag.String("out", "certs", "output directory")
	hosts := flag.String("hosts", "localhost,127.0.0.1", "server SANs, comma-separated DNS names or IPs")
	numClients := flag.Int("clients", 1, "number of client certs to generate")
	flag.Parse()

	if *numClients <= 0 || *numClients > 10 {
		log.Fatalf("client config: must be between 1 and 10")
	}

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("load config: %s", err.Error())
	}

	if err := cfg.Gen.Validate(); err != nil {
		log.Fatalf("gen config: %s", err.Error())
	}

	logger := logging.New(cfg.LogLevel, cfg.LogFormat, app, os.Stdout)
	slog.SetDefault(logger)

	printHeader()
	printCAConfig(cfg.Gen)

	fmt.Println()

	// CA Cert
	fmt.Println("Generating CA")
	ca := genCA(cfg.Gen)
	fmt.Println("Generated CA")

	fmt.Println()

	// Server Cert
	hostList := strings.Split(*hosts, ",")
	fmt.Printf("Generating Server Certificate for %s\n", *hosts)
	server := genServer(cfg.Gen, ca, hostList)
	fmt.Println("Generated Server Certificate")

	fmt.Println()

	// Client Certs
	clientIDs := make([]string, 0, *numClients)
	for i := 1; i <= *numClients; i++ {
		clientIDs = append(clientIDs, fmt.Sprintf("client-%02d", i))
	}
	fmt.Printf("Generating %d Client Certificats\n", *numClients)
	clients := genClients(cfg.Gen, ca, clientIDs)
	fmt.Println("Generated Client Certificates")

	writeCerts(*out, ca, server, clients)

	fmt.Println()
	fmt.Printf("Done 🎉\n\n")
}

func genCA(cfg config.CertGenConfig) *mtls.Issued {
	ca, err := mtls.NewCA(cfg)
	if err != nil {
		log.Fatal(err)
	}

	return ca
}

func genServer(cfg config.CertGenConfig, ca *mtls.Issued, hosts []string) *mtls.Issued {
	srv, err := mtls.NewServer(cfg, ca, hosts)
	if err != nil {
		log.Fatal(err)
	}
	return srv
}

func genClients(cfg config.CertGenConfig, ca *mtls.Issued, clientIDs []string) []*mtls.Issued {
	clients := make([]*mtls.Issued, 0, len(clientIDs))
	for _, id := range clientIDs {
		c, err := mtls.NewClient(cfg, ca, id)
		if err != nil {
			log.Fatal(err)
		}

		clients = append(clients, c)
	}

	return clients
}

func writeCerts(out string, ca *mtls.Issued, srv *mtls.Issued, clients []*mtls.Issued) {
	if err := os.MkdirAll(out, 0o755); err != nil {
		log.Fatal(err)
	}

	if err := mtls.WritePair(out, "ca", ca); err != nil {
		log.Fatal(err)
	}

	if err := mtls.WritePair(out, "server", srv); err != nil {
		log.Fatal(err)
	}

	for _, client := range clients {
		if err := mtls.WritePair(out, client.CN(), client); err != nil {
			log.Fatal(err)
		}
	}
}

// func usage() {
// 	printHeader()
// 	fmt.Fprintln(os.Stderr, `

// Usage:
//   cert-gen help                    show this message`)
// }

func printHeader() {
	fmt.Printf(header(), branch, version, commit, buildTime)
}
func header() string {
	return `
 ██████╗  ██████╗     ████████╗██╗     ███████╗
██╔════╝ ██╔═══██╗    ╚══██╔══╝██║     ██╔════╝
██║  ███╗██║   ██║       ██║   ██║     ███████╗
██║   ██║██║   ██║       ██║   ██║     ╚════██║
╚██████╔╝╚██████╔╝       ██║   ███████╗███████║
 ╚═════╝  ╚═════╝        ╚═╝   ╚══════╝╚══════╝
------------------------------------------------------------------
Go TLS Cert Gen

Git: %s (%s)(%s)
Build Time: %s
---
`
}

func printCAConfig(c config.CertGenConfig) {
	fmt.Printf(`

CA Config
---------
Organization:  %s
Country:       %s
Province:      %s
Locality:      %s
StreetAddress: %s
PostalCode:    %s
`, c.Organization, c.Country, c.Province, c.Locality, c.StreetAddress, c.PostalCode)
}
