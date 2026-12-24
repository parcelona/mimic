package mimic_test

import (
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/parcelona/mimic/v2"
	"github.com/parcelona/mimic/v2/chromium"
	"github.com/parcelona/mimic/v2/wire"
	tlsx "github.com/saucesteals/tlsx"
)

func TestTransportSessionResumption(t *testing.T) {
	profile, err := chromium.New(chromium.Config{
		Brand: chromium.Chrome, Platform: chromium.Windows, Version: "159.0.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("default cache", func(t *testing.T) {
		snapshots, resumed := runSessionResumption(t, profile, func(roots *x509.CertPool) *tlsx.Config {
			return &tlsx.Config{RootCAs: roots}
		})
		assertResumed(t, snapshots, resumed, true)
	})

	t.Run("caller cache", func(t *testing.T) {
		cache := &countingCache{ClientSessionCache: tlsx.NewLRUClientSessionCache(8)}
		snapshots, resumed := runSessionResumption(t, profile, func(roots *x509.CertPool) *tlsx.Config {
			return &tlsx.Config{RootCAs: roots, ClientSessionCache: cache}
		})
		assertResumed(t, snapshots, resumed, true)
		if cache.gets.Load() == 0 || cache.puts.Load() == 0 {
			t.Fatalf("caller cache used: gets=%d puts=%d", cache.gets.Load(), cache.puts.Load())
		}
	})

	t.Run("tickets disabled", func(t *testing.T) {
		snapshots, resumed := runSessionResumption(t, profile, func(roots *x509.CertPool) *tlsx.Config {
			return &tlsx.Config{RootCAs: roots, SessionTicketsDisabled: true}
		})
		assertResumed(t, snapshots, resumed, false)
	})

	t.Run("profile without psk modes", func(t *testing.T) {
		noTickets := *profile
		hello := profile.ClientHello
		noTickets.ClientHello = func() (*wire.ClientHelloProfile, error) {
			profile, err := hello()
			if err != nil {
				return nil, err
			}
			profile.Extensions = slices.DeleteFunc(profile.Extensions, func(ext wire.ClientHelloExtension) bool {
				return ext.ID == 45
			})
			return profile, nil
		}
		snapshots, resumed := runSessionResumption(t, &noTickets, func(roots *x509.CertPool) *tlsx.Config {
			return &tlsx.Config{RootCAs: roots}
		})
		assertResumed(t, snapshots, resumed, false)
	})
}

type countingCache struct {
	tlsx.ClientSessionCache
	gets atomic.Int32
	puts atomic.Int32
}

func (c *countingCache) Get(key string) (*tlsx.ClientSessionState, bool) {
	c.gets.Add(1)
	return c.ClientSessionCache.Get(key)
}

func (c *countingCache) Put(key string, state *tlsx.ClientSessionState) {
	c.puts.Add(1)
	c.ClientSessionCache.Put(key, state)
}

func runSessionResumption(t *testing.T, profile *mimic.Profile, tlsConfig func(*x509.CertPool) *tlsx.Config) ([][]byte, []bool) {
	t.Helper()
	resumed := make(chan bool, 2)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resumed <- r.TLS != nil && r.TLS.DidResume
		w.Header().Set("Connection", "close")
		io.WriteString(w, "ok")
	}))
	recorder := &recordingListener{Listener: srv.Listener}
	srv.Listener = recorder
	srv.Config.SetKeepAlivesEnabled(false)
	srv.StartTLS()
	defer srv.Close()

	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	tr, err := mimic.NewTransport(mimic.Config{Profile: profile, TLS: tlsConfig(roots)})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}

	states := make([]bool, 0, 2)
	for range 2 {
		resp, err := client.Get(srv.URL + "/")
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(body) != "ok" {
			t.Fatalf("response body = %q, err = %v", body, err)
		}
		select {
		case state := <-resumed:
			states = append(states, state)
		case <-time.After(5 * time.Second):
			t.Fatal("timeout waiting for server handler")
		}
	}

	snapshots := recorder.snapshots()
	if len(snapshots) != 2 {
		t.Fatalf("captured %d connections, want 2", len(snapshots))
	}
	for i, raw := range snapshots {
		if len(raw) < 5 {
			t.Fatalf("connection %d captured %d bytes", i, len(raw))
		}
		n := 5 + int(binary.BigEndian.Uint16(raw[3:5]))
		if len(raw) < n {
			t.Fatalf("connection %d ClientHello truncated: have %d bytes, need %d", i, len(raw), n)
		}
		snapshots[i] = raw[:n]
	}
	return snapshots, states
}

func assertResumed(t *testing.T, snapshots [][]byte, resumed []bool, want bool) {
	t.Helper()
	first := parseClientHello(t, snapshots[0])
	second := parseClientHello(t, snapshots[1])
	if _, ok := first[41]; ok {
		t.Fatal("first ClientHello unexpectedly included PSK extension")
	}
	_, hasPSK := second[41]
	if hasPSK != want {
		t.Fatalf("second ClientHello PSK extension present = %v, want %v", hasPSK, want)
	}
	if resumed[0] || resumed[1] != want {
		t.Fatalf("server DidResume = %v, want [false %v]", resumed, want)
	}
}

type recordingListener struct {
	net.Listener
	mu    sync.Mutex
	conns []*recordingConn
}

func (l *recordingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	rc := &recordingConn{Conn: c}
	l.mu.Lock()
	l.conns = append(l.conns, rc)
	l.mu.Unlock()
	return rc, nil
}

func (l *recordingListener) snapshots() [][]byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([][]byte, len(l.conns))
	for i, c := range l.conns {
		out[i] = c.snapshot()
	}
	return out
}

type recordingConn struct {
	net.Conn
	mu  sync.Mutex
	buf []byte
}

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		if len(c.buf) < 64<<10 {
			c.buf = append(c.buf, p[:n]...)
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *recordingConn) snapshot() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf...)
}
