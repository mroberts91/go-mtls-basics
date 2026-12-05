// Package config define the env supplied app configuration
package config

import (
	"fmt"
	"maps"
	"net"
	"os"
	"strings"

	"github.com/mroberts91/go-tls/internal/env"
)

type requiredField struct {
	Name  string
	Value string
}

// validateRequiredStrings checks a slice of fields in order.
// It returns the names of any fields with empty values, preserving the original order.
func validateRequiredStrings(fields []requiredField) []string {
	var missingFields []string
	for _, field := range fields {
		if field.Value == "" {
			missingFields = append(missingFields, field.Name)
		}
	}
	return missingFields
}

type Config struct {
	LogLevel  string `env:"LOG_LEVEL"  envDefault:"info"`
	LogFormat string `env:"LOG_FORMAT" envDefault:"text"`

	Server ServerConfig  `envPrefix:"SRV_"`
	Gen    CertGenConfig `envPrefix:"GEN_"`
}

type ServerConfig struct {
	CAPath   string `env:"CA_PATH"`
	CertPath string `env:"CERT_PATH"`
	KeyPath  string `env:"KEY_PATH"`
	SAN      string `env:"SAN" envDefault:"localhost"`
	Host     string `env:"HOST" envDefault:"0.0.0.0"`
	Port     string `env:"PORT" envDefault:"19544"`
}

func (c *ServerConfig) Validate() error {
	fieldsToCheck := []requiredField{
		{Name: "SRV_CA_PATH", Value: c.CAPath},
		{Name: "SRV_CERT_PATH", Value: c.CertPath},
		{Name: "SRV_KEY_PATH", Value: c.KeyPath},
		{Name: "SRV_SAN", Value: c.SAN},
		{Name: "SRV_HOST", Value: c.Host},
		{Name: "SRV_PORT", Value: c.Port},
	}

	missingFields := validateRequiredStrings(fieldsToCheck)
	if len(missingFields) > 0 {
		return fmt.Errorf("invalid server config. missing required fields: %s", strings.Join(missingFields, ", "))
	}

	return nil
}

func (c *ServerConfig) Addr() string { return net.JoinHostPort(c.Host, c.Port) }

type CertGenConfig struct {
	CommonName    string `env:"CA_CN"`
	Organization  string `env:"CA_ORG"`
	Country       string `env:"CA_COUNTRY"`
	Province      string `env:"CA_PROVINCE"`
	Locality      string `env:"CA_LOCALITY"`
	StreetAddress string `env:"CA_ADDR"`
	PostalCode    string `env:"CA_POSTAL_CODE"`
}

// Validate rejects invalid Cert Generation Config
func (c CertGenConfig) Validate() error {
	fieldsToCheck := []requiredField{
		{Name: "CommonName", Value: c.CommonName},
		{Name: "Organization", Value: c.Organization},
		{Name: "Country", Value: c.Country},
		{Name: "Province", Value: c.Province},
		{Name: "Locality", Value: c.Locality},
		{Name: "StreetAddress", Value: c.StreetAddress},
		{Name: "PostalCode", Value: c.PostalCode},
	}

	missingFields := validateRequiredStrings(fieldsToCheck)
	if len(missingFields) > 0 {
		return fmt.Errorf("invalid cert gen config. missing required fields: %s", strings.Join(missingFields, ", "))
	}

	return nil
}

// Load reads and validates the configuration from the process environment.
func Load() (Config, error) {
	environ := maps.Clone(env.ToMap(os.Environ()))
	var c Config
	if err := env.ParseWithOptions(&c, env.Options{Environment: environ}); err != nil {
		return Config{}, fmt.Errorf("parse environment: %w", err)
	}

	return c, nil
}
