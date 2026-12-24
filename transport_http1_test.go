package mimic_test

import (
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/parcelona/mimic/v2"
	"github.com/parcelona/mimic/v2/chromium"
	"github.com/parcelona/mimic/v2/wire"
)

func TestHTTP1OmitsALPS(t *testing.T) {
	profile, err := chromium.New(chromium.Config{
		Brand: chromium.Chrome, Platform: chromium.Linux, Version: "159.0.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, http1 := range []bool{false, true} {
		name := "http2"
		if http1 {
			name = "http1"
		}
		t.Run(name, func(t *testing.T) {
			raw := captureClientHello(t, profile, http1)
			exts := parseClientHello(t, raw)
			_, oldALPS := exts[17513]
			_, newALPS := exts[17613]
			hasALPS := oldALPS || newALPS
			if hasALPS == http1 {
				t.Fatalf("ALPS extension present = %v with HTTP1 = %v", hasALPS, http1)
			}
			alpn := exts[16]
			if len(alpn) < 3 || int(alpn[2]) > len(alpn)-3 {
				t.Fatalf("malformed ALPN extension: %x", alpn)
			}
			want := "h2"
			if http1 {
				want = "http/1.1"
			}
			if got := string(alpn[3 : 3+int(alpn[2])]); got != want {
				t.Fatalf("first ALPN protocol = %q, want %q", got, want)
			}
		})
	}
	hello, err := profile.ClientHello()
	if err != nil {
		t.Fatal(err)
	}
	if !slicesContainsALPS(hello.Extensions) {
		t.Fatal("transport mutated the profile's ClientHello factory")
	}
}

func slicesContainsALPS(exts []wire.ClientHelloExtension) bool {
	for _, ext := range exts {
		if ext.ID == 17513 || ext.ID == 17613 {
			return true
		}
	}
	return false
}

func captureClientHello(t *testing.T, profile *mimic.Profile, http1 bool) []byte {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		hdr := make([]byte, 5)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint16(hdr[3:]))
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		ch <- append(hdr, body...)
	}()
	tr, err := mimic.NewTransport(mimic.Config{
		Profile: profile,
		HTTP:    &http.Transport{Protocols: protocols(http1)},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}
	go func() {
		if resp, err := client.Get("https://" + ln.Addr().String() + "/"); err == nil {
			resp.Body.Close()
		}
	}()
	select {
	case raw := <-ch:
		return raw
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for ClientHello")
		return nil
	}
}

func protocols(http1 bool) *http.Protocols {
	p := new(http.Protocols)
	p.SetHTTP1(true)
	if !http1 {
		p.SetHTTP2(true)
	}
	return p
}

func parseClientHello(t *testing.T, raw []byte) map[uint16][]byte {
	t.Helper()
	if len(raw) < 9 || raw[0] != 0x16 || raw[5] != 1 {
		t.Fatalf("not a TLS ClientHello")
	}
	b := raw[9:]
	if len(b) < 35 {
		t.Fatalf("short ClientHello")
	}
	b = b[34:]
	if len(b) < 1 || len(b) < 1+int(b[0]) {
		t.Fatalf("malformed session id")
	}
	b = b[1+int(b[0]):]
	if len(b) < 2 || len(b) < 2+int(binary.BigEndian.Uint16(b)) {
		t.Fatalf("malformed cipher suites")
	}
	b = b[2+int(binary.BigEndian.Uint16(b)):]
	if len(b) < 1 || len(b) < 1+int(b[0]) {
		t.Fatalf("malformed compression methods")
	}
	b = b[1+int(b[0]):]
	if len(b) < 2 || len(b) != 2+int(binary.BigEndian.Uint16(b)) {
		t.Fatalf("malformed extensions")
	}
	exts := map[uint16][]byte{}
	for b = b[2:]; len(b) >= 4; {
		id := binary.BigEndian.Uint16(b)
		n := int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+n {
			t.Fatalf("malformed extension %x", id)
		}
		exts[id] = b[4 : 4+n]
		b = b[4+n:]
	}
	if len(b) != 0 {
		t.Fatalf("trailing extension bytes")
	}
	return exts
}
