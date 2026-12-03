// Package egress performs one bounded, owner-triggered observation of the
// public address seen by a fixed compiled-in reflector. The raw address is
// never returned: only its address family and SHA-256 digest leave this package.
//
// Paths:
//   - engine-http-loopback / engine-socks-loopback: the probe dials out through
//     the running engine's own authenticated loopback inbound, so the exit
//     observed is the exit of a real Cloudy client session.
//   - controller-direct: the controller's own sockets. This proves phone-direct
//     egress only and says nothing about the engine data path.
package egress

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// reflector is deliberately a constant: no runtime input can change it.
const reflector = "https://1.1.1.1/cdn-cgi/trace"

const (
	Timeout      = 10 * time.Second
	MaxBodyBytes = 4096

	SourceEngineHTTP  = "engine-http-loopback"
	SourceEngineSOCKS = "engine-socks-loopback"
	SourceDirect      = "controller-direct"
	ReasonTimeout     = "timeout"
	ReasonTLS         = "tls-verification-failed"
	ReasonUnreachable = "path-unavailable"
	ReasonProxyDenied = "proxy-authentication-rejected"
	ReasonStatus      = "unexpected-status"
	ReasonUnparseable = "response-unparseable"
	ReasonTooLarge    = "response-too-large"
	ReasonBadPath     = "invalid-probe-path"
	ReasonCanceled    = "canceled"
	ReasonInternal    = "probe-failed"
)

const (
	familyIPv4 = "ipv4"
	familyIPv6 = "ipv6"
)

// Path selects how the probe leaves the process. Credentials are held only in
// memory for the duration of one probe and are never part of any result.
type Path struct {
	Source   string // one of the Source* constants
	Port     uint16 // loopback inbound port for engine paths
	Username string
	Password string
	// DigestKey keys the retained address digest (see DeriveKey). Required.
	DigestKey []byte
}

// Result carries the only facts retained from an observation. DigestHMAC is
// hex(HMAC-SHA256(key, canonical address text)): it is comparable between
// checks made with the same key but cannot be brute-forced from the 32-bit
// IPv4 space without the key.
type Result struct {
	AddressFamily string
	DigestHMAC    string
}

const digestLabel = "cloudy-egress-digest-v1"

// DeriveKey derives the digest key from an existing controller secret, so no
// additional secret is stored: HMAC-SHA256(secret, "cloudy-egress-digest-v1").
// It returns nil for an empty secret.
func DeriveKey(secret string) []byte {
	if secret == "" {
		return nil
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(digestLabel))
	return m.Sum(nil)
}

// Error is a stable reason code. Its text never contains transport output.
type Error struct{ Code string }

func (e *Error) Error() string { return e.Code }

// Code extracts the stable reason code from any probe error.
func Code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ReasonInternal
}

type target struct {
	url   string
	roots *x509.CertPool // nil means the system trust store
}

// Probe observes the fixed reflector through the selected path.
func Probe(ctx context.Context, path Path) (Result, error) {
	return probeWith(ctx, path, target{url: reflector})
}

func probeWith(ctx context.Context, path Path, t target) (Result, error) {
	if len(path.DigestKey) < 16 {
		return Result{}, &Error{ReasonBadPath}
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	transport := &http.Transport{
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: t.roots},
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 8 * time.Second,
		DisableKeepAlives:     true,
		Proxy:                 nil,
	}
	switch path.Source {
	case SourceDirect:
	case SourceEngineHTTP, SourceEngineSOCKS:
		if path.Port < 1024 || path.Username == "" {
			return Result{}, &Error{ReasonBadPath}
		}
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(path.Port)))
		if path.Source == SourceEngineHTTP {
			transport.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: addr, User: url.UserPassword(path.Username, path.Password)})
		} else {
			dialer, err := proxy.SOCKS5("tcp", addr, &proxy.Auth{User: path.Username, Password: path.Password}, &net.Dialer{Timeout: 5 * time.Second})
			cd, ok := dialer.(proxy.ContextDialer)
			if err != nil || !ok {
				return Result{}, &Error{ReasonBadPath}
			}
			transport.DialContext = cd.DialContext
		}
	default:
		return Result{}, &Error{ReasonBadPath}
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.url, nil)
	if err != nil {
		return Result{}, &Error{ReasonInternal}
	}
	response, err := client.Do(req)
	if err != nil {
		return Result{}, &Error{classify(ctx, err)}
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return Result{}, &Error{ReasonStatus}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, MaxBodyBytes+1))
	if err != nil {
		return Result{}, &Error{classify(ctx, err)}
	}
	if len(body) > MaxBodyBytes {
		return Result{}, &Error{ReasonTooLarge}
	}
	return parse(string(body), path.DigestKey)
}

// parse extracts the "ip=" line of a cdn-cgi/trace body and reduces it to
// the retained facts. The canonical address text is the input to a keyed HMAC;
// the unkeyed SHA-256 used by the offline qualification tools is deliberately
// not exposed through the owner API.
func parse(body string, key []byte) (Result, error) {
	value := ""
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "ip=") {
			value = strings.TrimSpace(strings.TrimPrefix(line, "ip="))
			break
		}
	}
	ip := net.ParseIP(value)
	if ip == nil || ip.IsUnspecified() {
		return Result{}, &Error{ReasonUnparseable}
	}
	family := familyIPv6
	if ip.To4() != nil {
		family = familyIPv4
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(ip.String()))
	return Result{AddressFamily: family, DigestHMAC: hex.EncodeToString(m.Sum(nil))}, nil
}

func classify(ctx context.Context, err error) string {
	var authority x509.UnknownAuthorityError
	var name x509.HostnameError
	var invalid x509.CertificateInvalidError
	var verify *tls.CertificateVerificationError
	if errors.As(err, &authority) || errors.As(err, &name) || errors.As(err, &invalid) || errors.As(err, &verify) {
		return ReasonTLS
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return ReasonTimeout
	}
	if errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
		return ReasonCanceled
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return ReasonTimeout
	}
	text := err.Error()
	if strings.Contains(text, "Proxy Authentication Required") || strings.Contains(text, "authentication failed") || strings.Contains(text, "username/password") {
		return ReasonProxyDenied
	}
	return ReasonUnreachable
}

// CheckUser is the reserved username of the controller's own engine check
// credential. Render rejects a configured client with this name, and routes its
// traffic to an uncounted outbound so owner checks never appear in service
// statistics.
const CheckUser = "cloudy-egress-check"

const checkLabel = "cloudy-egress-check-credential-v1"

// CheckPassword derives the egress-check proxy password from the engine API
// secret, so no additional secret is stored: hex(HMAC-SHA256(secret, label)).
// It returns "" for an empty secret. Only the controller and the engine
// configuration it renders can know it.
func CheckPassword(secret string) string {
	if secret == "" {
		return ""
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(checkLabel))
	return hex.EncodeToString(m.Sum(nil))
}
