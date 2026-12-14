package mimic_test

import (
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"github.com/parcelona/mimic/v2"
	"github.com/parcelona/mimic/v2/chromium"
	"github.com/parcelona/mimic/v2/firefox"
	"github.com/parcelona/mimic/v2/safari"
	tlsx "github.com/saucesteals/tlsx"
)

func TestBrowserTransports(t *testing.T) {
	chrome, err := chromium.New(chromium.Config{
		Brand: chromium.Chrome, Platform: chromium.Linux, Version: "159.0.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	fox, err := firefox.New(firefox.Config{Platform: firefox.Windows, Version: "157.0"})
	if err != nil {
		t.Fatal(err)
	}
	mac, err := safari.New(safari.Config{Platform: safari.Mac, Version: "26.3"})
	if err != nil {
		t.Fatal(err)
	}

	for name, profile := range map[string]*mimic.Profile{"Chrome": chrome, "Firefox": fox, "Safari": mac} {
		for _, major := range []int{1, 2} {
			t.Run(fmt.Sprintf("%s/HTTP%d", name, major), func(t *testing.T) {
				testRoundTrips(t, profile, major)
			})
		}
	}
}

func testRoundTrips(t *testing.T, profile *mimic.Profile, major int) {
	const message = "compressed response"
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != major || r.UserAgent() != profile.Headers.Get("User-Agent") {
			t.Errorf("unexpected %s request from %q", r.Proto, r.UserAgent())
		}
		encoding := strings.TrimPrefix(r.URL.Path, "/")
		if !strings.Contains(r.Header.Get("Accept-Encoding"), encoding) {
			t.Errorf("missing %s in Accept-Encoding", encoding)
		}
		w.Header().Set("Content-Encoding", encoding)
		var writer io.WriteCloser
		switch encoding {
		case "br":
			writer = brotli.NewWriter(w)
		case "zstd":
			enc, err := zstd.NewWriter(w, zstd.WithEncoderConcurrency(1))
			if err != nil {
				t.Error(err)
				return
			}
			writer = enc
		default:
			t.Errorf("unexpected encoding %q", encoding)
			return
		}
		if _, err := io.WriteString(writer, message); err != nil {
			t.Error(err)
		}
		if err := writer.Close(); err != nil {
			t.Error(err)
		}
	}))
	srv.EnableHTTP2 = major == 2
	srv.StartTLS()
	defer srv.Close()

	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	tr, err := mimic.NewTransport(mimic.Config{Profile: profile, TLS: &tlsx.Config{RootCAs: roots}})
	if err != nil {
		t.Fatal(err)
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	for _, encoding := range []string{"br", "zstd"} {
		resp, err := client.Get(srv.URL + "/" + encoding)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(data) != message || !resp.Uncompressed {
			t.Errorf("%s response %q, decoded=%v, err=%v", encoding, data, resp.Uncompressed, err)
		}
	}
}
