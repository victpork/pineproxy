package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/pem"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"strings"
	"time"

	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509/pkix"

	"equa.link/pineproxy/proxy/certstore"
	"equa.link/pineproxy/proxy/logger"
	"github.com/elazarl/goproxy"
	"github.com/enetx/surf"
)

//go:embed cert/rootCA.pem
var rootCACert []byte

//go:embed cert/rootCA-key.pem
var rootCAKey []byte

func main() {
	port, isPortSet := os.LookupEnv("PORT")
	if !isPortSet {
		port = "8080"
	}
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))

	rootCert, certKey, err := generateCA()
	if err != nil {
		return
	}

	proxy := goproxy.NewProxyHttpServer()
	proxy.Verbose = false
	proxy.CertStore = certstore.NewCertStorage()
	proxy.Logger = &logger.ProxyLogger{Logger: log}

	cert, err := parseCA(rootCert, certKey)
	if err != nil {
		log.Error("Cannot load CA cert", "err", err)
	}

	surfClient := surf.NewClient().
		Builder().
		Impersonate().Chrome().
		Session().
		Build()
	stdClient := surfClient.Std()

	customCaMitm := &goproxy.ConnectAction{
		Action:    goproxy.ConnectMitm,
		TLSConfig: goproxy.TLSConfigFromCA(cert),
	}

	var customAlwaysMitm goproxy.FuncHttpsHandler = func(host string, ctx *goproxy.ProxyCtx) (*goproxy.ConnectAction, string) {
		return customCaMitm, host
	}

	proxy.OnRequest().HandleConnect(customAlwaysMitm)
	proxy.OnRequest().DoFunc(func(req *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		log.Info("New URL request received", "url", req.URL.String())
		req.RequestURI = ""
		rsp, err := stdClient.Do(req)
		if err != nil {
			log.Error("Client error", "err", err)
			statusCode := http.StatusBadRequest
			bodyText := err.Error()
			if strings.Contains(err.Error(), "dial tcp: lookup") {
				statusCode = http.StatusNotFound
				bodyText = "Host not found"
			}
			rsp = &http.Response{
				Request:    req,
				Header:     make(map[string][]string),
				StatusCode: statusCode,
				ProtoMajor: 1,
				ProtoMinor: 1,
				Body:       io.NopCloser(bytes.NewBufferString(bodyText)),
			}
		}

		return nil, rsp
	})
	slog.Info("Listening", "port", port)
	slog.Error("HTTP server error", "err", http.ListenAndServe(":"+port, proxy))
}

func parseCA(caCert, caKey []byte) (*tls.Certificate, error) {
	parsedCert, err := tls.X509KeyPair(caCert, caKey)
	if err != nil {
		return nil, err
	}
	if parsedCert.Leaf, err = x509.ParseCertificate(parsedCert.Certificate[0]); err != nil {
		return nil, err
	}
	return &parsedCert, nil
}

func generateCA() (certDER []byte, privateKey []byte, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		slog.Error("failed to generate key", "err", err)
		return nil, nil, err
	}

	// 2. Create certificate template
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		slog.Error("failed to generate serial number", "err", err)
		return nil, nil, err
	}

	tmpl := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization:  []string{"Pineproxy"},
			Country:       []string{"NZ"},
			Province:      []string{"Auckland"},
			Locality:      []string{"Auckland"},
			StreetAddress: []string{"Off Street"},
			PostalCode:    []string{"0666"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(5 * 24 * time.Hour), // Valid 5 days
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}

	// 3. Self-sign the certificate
	certDER, err = x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		slog.Error("failed to create certificate", "err", err)
		return nil, nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDER,
	})

	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		log.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "EC PRIVATE KEY",
		Bytes: keyBytes,
	})

	return certPEM, keyPEM, nil
}
