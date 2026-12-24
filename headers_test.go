package mimic_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/parcelona/mimic/v2"
	"github.com/parcelona/mimic/v2/chromium"
	tlsx "github.com/saucesteals/tlsx"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const testChromeAccept = "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"

func TestChromiumNavigationHeaderDefaults(t *testing.T) {
	profile, err := chromium.New(chromium.Config{
		Brand: chromium.Chrome, Platform: chromium.Windows, Version: "159.0.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	defaults := map[string]string{
		"Accept":                    testChromeAccept,
		"Accept-Language":           "en-US,en;q=0.9",
		"Sec-Fetch-Dest":            "document",
		"Sec-Fetch-Mode":            "navigate",
		"Sec-Fetch-Site":            "none",
		"Sec-Fetch-User":            "?1",
		"Upgrade-Insecure-Requests": "1",
	}
	overrides := map[string]string{
		"accept":                    "application/json",
		"accept-language":           "fr-FR,fr;q=0.9",
		"priority":                  "u=2, i",
		"sec-fetch-dest":            "empty",
		"sec-fetch-mode":            "no-cors",
		"sec-fetch-site":            "same-origin",
		"sec-fetch-user":            "?0",
		"upgrade-insecure-requests": "0",
	}
	for _, major := range []int{1, 2} {
		t.Run(fmt.Sprintf("HTTP%d", major), func(t *testing.T) {
			captured := captureRequest(t, profile, major, nil)
			if ua := captured.headers.Get("User-Agent"); !strings.Contains(ua, "Windows NT 10.0") {
				t.Fatalf("User-Agent = %q, want Windows Chrome", ua)
			}
			for name, want := range defaults {
				if got := captured.headers.Get(name); got != want {
					t.Errorf("default %s = %q, want %q", name, got, want)
				}
			}
			wantPriority := ""
			if major == 2 {
				wantPriority = "u=0, i"
			}
			if got := captured.headers.Get("Priority"); got != wantPriority {
				t.Errorf("default Priority = %q, want %q", got, wantPriority)
			}

			captured = captureRequest(t, profile, major, func(req *http.Request) {
				for name, value := range overrides {
					req.Header[name] = []string{value}
				}
			})
			for name, want := range overrides {
				if got := captured.headers.Get(name); got != want {
					t.Errorf("overridden %s = %q, want %q", name, got, want)
				}
			}
			// Defaults that the caller did not override remain in place.
			if got := captured.headers.Get("Accept-Encoding"); !strings.Contains(got, "zstd") {
				t.Errorf("Accept-Encoding = %q, want Chrome encoding defaults", got)
			}
			if got := captured.headers.Get("Sec-Ch-Ua-Platform"); got != `"Windows"` {
				t.Errorf("Sec-CH-UA-Platform = %q, want Windows", got)
			}
		})
	}
}

func TestChromiumNavigationHeaderOrder(t *testing.T) {
	profile, err := chromium.New(chromium.Config{
		Brand: chromium.Chrome, Platform: chromium.Windows, Version: "159.0.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	regular := []string{
		"sec-ch-ua",
		"sec-ch-ua-mobile",
		"sec-ch-ua-platform",
		"upgrade-insecure-requests",
		"user-agent",
		"accept",
		"sec-fetch-site",
		"sec-fetch-mode",
		"sec-fetch-user",
		"sec-fetch-dest",
		"accept-encoding",
		"accept-language",
	}
	t.Run("HTTP1", func(t *testing.T) {
		captured := captureRequest(t, profile, 1, nil)
		want := append([]string{"host", "connection"}, regular...)
		if got := rawHTTP1HeaderNames(t, captured.raw); !slices.Equal(got, want) {
			t.Fatalf("HTTP/1 header order = %v, want %v", got, want)
		}
	})
	t.Run("HTTP2", func(t *testing.T) {
		captured := captureRequest(t, profile, 2, nil)
		want := append([]string{":method", ":authority", ":scheme", ":path"}, append(regular, "priority")...)
		if got := rawHTTP2HeaderNames(t, captured.raw); !slices.Equal(got, want) {
			t.Fatalf("HTTP/2 header order = %v, want %v", got, want)
		}
	})
}

type capturedRequest struct {
	raw     []byte
	headers http.Header
	err     error
}

func captureRequest(t *testing.T, profile *mimic.Profile, major int, customize func(*http.Request)) capturedRequest {
	t.Helper()
	cert, leaf := testServerCertificate(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	nextProto := "http/1.1"
	if major == 2 {
		nextProto = "h2"
	}
	result := make(chan capturedRequest, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			result <- capturedRequest{err: err}
			return
		}
		tlsConn := tls.Server(conn, &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{nextProto},
		})
		if err := tlsConn.Handshake(); err != nil {
			conn.Close()
			result <- capturedRequest{err: err}
			return
		}
		if major == 2 {
			serveHTTP2(tlsConn, result)
		} else {
			serveHTTP1(tlsConn, result)
		}
	}()

	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	tr, err := mimic.NewTransport(mimic.Config{
		Profile: profile,
		TLS:     &tlsx.Config{RootCAs: roots},
		HTTP: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	req, err := http.NewRequest(http.MethodGet, "https://example.test/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if customize != nil {
		customize(req)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(body) != "ok" {
		t.Fatalf("response body = %q, err = %v", body, err)
	}
	select {
	case got := <-result:
		if got.err != nil {
			t.Fatal(got.err)
		}
		return got
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for captured request")
		return capturedRequest{}
	}
}

func serveHTTP1(conn net.Conn, result chan<- capturedRequest) {
	defer conn.Close()
	var raw []byte
	buf := make([]byte, 64<<10)
	for !bytes.Contains(raw, []byte("\r\n\r\n")) {
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := conn.Read(buf)
		if n > 0 {
			raw = append(raw, buf[:n]...)
		}
		if err != nil {
			result <- capturedRequest{err: fmt.Errorf("read request: %w", err)}
			return
		}
	}
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		result <- capturedRequest{err: err}
		return
	}
	result <- capturedRequest{raw: raw, headers: req.Header}
	io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
}

func serveHTTP2(conn net.Conn, result chan<- capturedRequest) {
	defer conn.Close()
	recorder := &recordingConn{Conn: conn}
	server := &http2.Server{}
	server.ServeConn(recorder, &http2.ServeConnOpts{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("ok"))
			result <- capturedRequest{raw: recorder.snapshot(), headers: r.Header.Clone()}
		}),
	})
}

func testServerCertificate(t *testing.T) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, leaf
}

func rawHTTP1HeaderNames(t *testing.T, raw []byte) []string {
	t.Helper()
	head, _, ok := bytes.Cut(raw, []byte("\r\n\r\n"))
	if !ok {
		t.Fatalf("incomplete HTTP/1 request: %q", raw)
	}
	lines := bytes.Split(head, []byte("\r\n"))
	var names []string
	for _, line := range lines[1:] {
		name, _, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			t.Fatalf("malformed HTTP/1 header line: %q", line)
		}
		names = append(names, strings.ToLower(string(name)))
	}
	return names
}

func rawHTTP2HeaderNames(t *testing.T, raw []byte) []string {
	t.Helper()
	const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	if !bytes.HasPrefix(raw, []byte(preface)) {
		t.Fatalf("missing HTTP/2 preface: %q", raw)
	}
	frames := raw[len(preface):]
	var block []byte
	for len(frames) >= 9 {
		n := int(frames[0])<<16 | int(frames[1])<<8 | int(frames[2])
		if len(frames) < 9+n {
			t.Fatalf("truncated HTTP/2 frame")
		}
		kind, flags := frames[3], frames[4]
		stream := binary.BigEndian.Uint32(frames[5:9]) & 0x7fffffff
		payload := frames[9 : 9+n]
		frames = frames[9+n:]
		if stream == 0 || kind != 1 && kind != 9 {
			continue
		}
		if kind == 1 && flags&32 != 0 {
			if len(payload) < 5 {
				t.Fatal("truncated HTTP/2 priority tuple")
			}
			payload = payload[5:]
		}
		if flags&8 != 0 {
			if len(payload) < 1 {
				t.Fatal("truncated HTTP/2 padding")
			}
			pad := int(payload[0])
			payload = payload[1:]
			if pad > len(payload) {
				t.Fatal("invalid HTTP/2 padding")
			}
			payload = payload[:len(payload)-pad]
		}
		block = append(block, payload...)
		if flags&4 == 0 {
			continue
		}
		var names []string
		decoder := hpack.NewDecoder(4096, func(field hpack.HeaderField) {
			names = append(names, field.Name)
		})
		if _, err := decoder.Write(block); err != nil {
			t.Fatal(err)
		}
		if err := decoder.Close(); err != nil {
			t.Fatal(err)
		}
		return names
	}
	t.Fatal("no complete HTTP/2 request headers")
	return nil
}
