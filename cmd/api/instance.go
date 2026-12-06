// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
)

// instanceConfig drives /.well-known/keybase-instance.json: the description
// a client (the custom-instances Android build) fetches to point itself at
// this server. Every field the client needs that the api can't see in the
// request comes from a flag.
type instanceConfig struct {
	caPath      string
	name        string
	host        string
	apiURL      string
	pushPort    int
	pushTLS     bool
	bserverPort int
	mdPort      int
	httpAddr    string
}

func (c *instanceConfig) register() {
	flag.StringVar(&c.caPath, "instance-ca", "",
		"root CA PEM the gregor/kbfs (and https api) certificates chain to, e.g. tls/ca.crt. "+
			"Setting it serves /.well-known/keybase-instance.json.")
	flag.StringVar(&c.name, "instance-name", "", "display name in the instance description")
	flag.StringVar(&c.host, "instance-host", "",
		"public hostname/IP clients use; empty = the Host the request came in on")
	flag.StringVar(&c.apiURL, "instance-api-url", "",
		"public api URL; empty = scheme and host of the request (set it behind a reverse proxy)")
	flag.IntVar(&c.pushPort, "instance-push-port", 9911, "public gregor port")
	flag.BoolVar(&c.pushTLS, "instance-push-tls", true, "gregor speaks TLS (fmprpc+tls)")
	flag.IntVar(&c.bserverPort, "instance-bserver-port", 7443, "public kbfs block server port")
	flag.IntVar(&c.mdPort, "instance-mdserver-port", 7444, "public kbfs metadata server port")
	flag.StringVar(&c.httpAddr, "instance-http-addr", "",
		"also serve only the instance description over plain HTTP here (e.g. :3001), for an "+
			"https api whose private CA clients can't verify until they have the description")
}

// instanceHandler returns nil when -instance-ca is unset. The CA is read
// and checked at startup so a bad path fails loudly instead of per request.
//
// tlsAPIAddr is the api's listen address when it serves https, "" otherwise.
func (c *instanceConfig) instanceHandler(tlsAPIAddr string) (http.Handler, error) {
	if c.caPath == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(c.caPath)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("%s: no PEM certificate", c.caPath)
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return nil, fmt.Errorf("%s: %w", c.caPath, err)
	}
	caPEM := string(pem.EncodeToMemory(block))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := c.host
		if host == "" {
			host = r.Host
			if h, _, err := net.SplitHostPort(r.Host); err == nil {
				host = h
			}
		}
		apiURL := c.apiURL
		if apiURL == "" {
			apiURL = "http://" + r.Host
			if r.TLS != nil {
				apiURL = "https://" + r.Host
			} else if tlsAPIAddr != "" {
				// Fetched from the plain description listener: point at the
				// https api, on the api's own port.
				_, port, _ := net.SplitHostPort(tlsAPIAddr)
				apiURL = "https://" + net.JoinHostPort(host, port)
			}
		}
		pushScheme := "fmprpc"
		if c.pushTLS {
			pushScheme = "fmprpc+tls"
		}
		hp := func(port int) string { return net.JoinHostPort(host, strconv.Itoa(port)) }
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":        c.name,
			"api":         apiURL,
			"push":        pushScheme + "://" + hp(c.pushPort),
			"bserver":     hp(c.bserverPort),
			"mdserver":    hp(c.mdPort),
			"merkle_kids": []string{MerkleKIDHex()},
			"ca_pem":      caPEM,
		})
	}), nil
}
