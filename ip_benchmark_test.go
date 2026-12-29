package ip_test

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/skarm/ip"
)

var (
	benchDefaultExtractor    = ip.Must(ip.New())
	benchAllowListExtractor  = ip.Must(ip.New(ip.WithTrustedProxies("10.0.0.2", "10.0.0.1")))
	benchAllowAllExtractor   = ip.Must(ip.New(ip.WithUnsafeTrustAllProxies()))
	benchStrictListExtractor = ip.Must(ip.New(ip.WithStrict(), ip.WithTrustedProxies("10.0.0.2", "10.0.0.1")))
	benchWantDefaultIP       = netip.MustParseAddr("203.0.113.20")
	benchWantClientIP        = netip.MustParseAddr("198.51.100.24")
	benchWantForwardedClient = netip.MustParseAddr("2001:db8::10")
	benchForwardedHeader     = `for="[2001:db8::10]:1234";proto=https;by=10.0.0.2`
	benchXForwardedForHeader = "198.51.100.24, 10.0.0.1"
)

func BenchmarkParseProxyHeader(b *testing.B) {
	b.Run("forwarded_ipv6", func(b *testing.B) {
		b.ReportAllocs()

		for b.Loop() {
			got, err := ip.ParseForwarded(benchForwardedHeader)
			if err != nil {
				b.Fatalf("ParseForwarded() error = %v", err)
			}
			if len(got) != 1 || got[0] != benchWantForwardedClient {
				b.Fatalf("ParseForwarded() = %v", got)
			}
		}
	})

	b.Run("x_forwarded_for_chain", func(b *testing.B) {
		b.ReportAllocs()

		for b.Loop() {
			got, err := ip.ParseXForwardedFor(benchXForwardedForHeader)
			if err != nil {
				b.Fatalf("ParseXForwardedFor() error = %v", err)
			}
			if len(got) != 2 || got[0] != benchWantClientIP {
				b.Fatalf("ParseXForwardedFor() = %v", got)
			}
		}
	})
}

func BenchmarkParseRemoteAddr(b *testing.B) {
	b.ReportAllocs()

	for b.Loop() {
		got, err := ip.ParseRemoteAddr("203.0.113.20:443")
		if err != nil {
			b.Fatalf("ParseRemoteAddr() error = %v", err)
		}
		if got != benchWantDefaultIP {
			b.Fatalf("ParseRemoteAddr() = %v", got)
		}
	}
}

func BenchmarkExtractorExtract(b *testing.B) {
	b.Run("http/default_no_proxy_headers", func(b *testing.B) {
		req := &http.Request{
			Header: http.Header{
				"User-Agent":      {"benchmark-client/1.0"},
				"Accept":          {"application/json"},
				"Accept-Encoding": {"gzip, br"},
				"Authorization":   {"Bearer test-token"},
				"Cookie":          {"session=abc123; pref=light"},
				"Traceparent":     {"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"},
				"X-Request-Id":    {"8dbdfc5c-f0b2-4337-a6b2-58442ba6f2a5"},
			},
			RemoteAddr: "203.0.113.20:443",
		}

		benchmarkExtractRequest(b, benchDefaultExtractor, req, benchWantDefaultIP)
	})

	b.Run("http/allow_list_x_forwarded_for_chain", func(b *testing.B) {
		req := &http.Request{
			Header: http.Header{
				"X-Forwarded-For":   {"198.51.100.24, 10.0.0.1"},
				"X-Forwarded-Proto": {"https"},
				"X-Forwarded-Host":  {"api.example.com"},
				"User-Agent":        {"benchmark-client/1.0"},
				"Accept":            {"application/json"},
				"Accept-Encoding":   {"gzip, br"},
				"Traceparent":       {"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"},
				"X-Request-Id":      {"7b4181d2-c9ab-4b60-98d9-8ca2a7a3d85f"},
			},
			RemoteAddr: "10.0.0.2:443",
		}

		benchmarkExtractRequest(b, benchAllowListExtractor, req, benchWantClientIP)
	})

	b.Run("http/allow_all_forwarded_ipv6", func(b *testing.B) {
		req := &http.Request{
			Header: http.Header{
				"Forwarded":             {`for="[2001:db8::10]:1234";proto=https;by=10.0.0.2`},
				"X-Forwarded-Proto":     {"https"},
				"X-Forwarded-Host":      {"api.example.com"},
				"User-Agent":            {"benchmark-client/1.0"},
				"Accept":                {"application/json"},
				"Accept-Language":       {"en-US,en;q=0.9"},
				"Cache-Control":         {"no-cache"},
				"X-Cloud-Trace-Context": {"105445aa7843bc8bf206b120001000/1;o=1"},
			},
			RemoteAddr: "203.0.113.20:443",
		}

		benchmarkExtractRequest(b, benchAllowAllExtractor, req, benchWantForwardedClient)
	})
}

func BenchmarkExtractorExtractFrom(b *testing.B) {
	b.Run("grpc/default_no_proxy_headers", func(b *testing.B) {
		headers := map[string][]string{
			"content-type": {"application/grpc"},
			"user-agent":   {"grpc-go/1.72.0"},
			"grpc-timeout": {"150m"},
			"x-request-id": {"c80e878e-81dd-48b0-80b9-63585cd24f7a"},
			"traceparent":  {"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"},
		}

		benchmarkExtractHeaders(b, benchDefaultExtractor, headers, "203.0.113.20:8443", benchWantDefaultIP)
	})

	b.Run("grpc/allow_list_x_forwarded_for_chain", func(b *testing.B) {
		headers := map[string][]string{
			"x-forwarded-for":   {"198.51.100.24, 10.0.0.1"},
			"x-forwarded-proto": {"https"},
			"x-forwarded-host":  {"grpc.example.internal"},
			"content-type":      {"application/grpc"},
			"user-agent":        {"grpc-go/1.72.0"},
			"grpc-timeout":      {"150m"},
			"x-request-id":      {"6ceef326-f8df-4a22-bff2-73dbefc4e4ab"},
			"traceparent":       {"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"},
		}

		benchmarkExtractHeaders(b, benchAllowListExtractor, headers, "10.0.0.2:8443", benchWantClientIP)
	})

	b.Run("grpc/allow_all_forwarded_ipv6", func(b *testing.B) {
		headers := map[string][]string{
			"forwarded":         {`for="[2001:db8::10]:1234";proto=https;by=10.0.0.2`},
			"x-forwarded-proto": {"https"},
			"x-forwarded-host":  {"grpc.example.internal"},
			"content-type":      {"application/grpc"},
			"user-agent":        {"grpc-go/1.72.0"},
			"grpc-timeout":      {"150m"},
			"x-request-id":      {"ddb9122c-01af-447d-b77a-9b41d159af5d"},
			"traceparent":       {"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"},
		}

		benchmarkExtractHeaders(b, benchAllowAllExtractor, headers, "203.0.113.20:8443", benchWantForwardedClient)
	})

	b.Run("grpc/strict_ambiguous_duplicate_proxy_header", func(b *testing.B) {
		headers := map[string][]string{
			"X-Forwarded-For":   {"198.51.100.24"},
			"x-forwarded-for":   {"203.0.113.55"},
			"x-forwarded-proto": {"https"},
			"content-type":      {"application/grpc"},
			"user-agent":        {"grpc-go/1.72.0"},
			"grpc-timeout":      {"150m"},
		}

		b.ReportAllocs()
		for b.Loop() {
			_, err := benchStrictListExtractor.ExtractFrom(headers, "10.0.0.2:8443")
			if err == nil {
				b.Fatal("expected error")
			}
		}
	})
}

func benchmarkExtractRequest(b *testing.B, ex *ip.Extractor, req *http.Request, want netip.Addr) {
	b.ReportAllocs()
	for b.Loop() {
		got, err := ex.Extract(req)
		if err != nil {
			b.Fatalf("Extract() error = %v", err)
		}
		if got != want {
			b.Fatalf("Extract() = %v, want %v", got, want)
		}
	}
}

func benchmarkExtractHeaders(b *testing.B, ex *ip.Extractor, headers map[string][]string, remoteAddr string, want netip.Addr) {
	b.ReportAllocs()
	for b.Loop() {
		got, err := ex.ExtractFrom(headers, remoteAddr)
		if err != nil {
			b.Fatalf("ExtractFrom() error = %v", err)
		}
		if got != want {
			b.Fatalf("ExtractFrom() = %v, want %v", got, want)
		}
	}
}

func BenchmarkExtractorChains(b *testing.B) {
	for _, kind := range []string{"xff", "forwarded"} {
		for _, hops := range []int{1, 8, 32, 64} {
			for _, ports := range []bool{false, true} {
				b.Run(fmt.Sprintf("%s/hops=%d/ports=%t", kind, hops, ports), func(b *testing.B) {
					header := ip.XForwardedFor
					if kind == "forwarded" {
						header = ip.Forwarded
					}
					headers := map[string][]string{header: {benchmarkChain(kind, hops, ports)}}
					ex := ip.Must(ip.New(ip.WithStrict(), ip.WithTrustedProxies("10.0.0.0/8")))
					benchmarkExtractHeaders(b, ex, headers, "10.255.255.254:443", benchWantClientIP)
				})
			}
		}
	}
}

func benchmarkChain(kind string, hops int, ports bool) string {
	values := make([]string, hops)
	for i := range values {
		value := benchWantClientIP.String()
		if i > 0 {
			value = fmt.Sprintf("10.0.1.%d", i)
		}
		if ports {
			value += ":1234"
		}
		if kind == "forwarded" {
			if ports {
				value = `"` + value + `"`
			}
			value = "for=" + value
		}
		values[i] = value
	}
	return strings.Join(values, ", ")
}

func BenchmarkTrustedPrefixes(b *testing.B) {
	for _, count := range []int{1, 8, 32, 128, 1024} {
		for _, match := range []string{"first", "last", "miss"} {
			b.Run(fmt.Sprintf("prefixes=%d/%s", count, match), func(b *testing.B) {
				proxies := benchmarkPrefixes(count)
				remote := "10.0.0.1"
				switch match {
				case "last":
					remote = fmt.Sprintf("10.%d.%d.1", (count-1)/256, (count-1)%256)
				case "miss":
					remote = "11.0.0.1"
				}
				want := benchWantClientIP
				if match == "miss" {
					want = netip.MustParseAddr(remote)
				}
				ex := ip.Must(ip.New(ip.WithTrustedProxies(proxies...)))
				headers := map[string][]string{ip.XForwardedFor: {benchWantClientIP.String()}}
				benchmarkExtractHeaders(b, ex, headers, remote+":443", want)
			})
		}
	}
}

func benchmarkPrefixes(count int) []string {
	proxies := make([]string, count)
	for i := range proxies {
		proxies[i] = fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)
	}
	return proxies
}

func BenchmarkNewTrustedPrefixes(b *testing.B) {
	for _, count := range []int{1, 32, 1024} {
		b.Run(fmt.Sprintf("prefixes=%d", count), func(b *testing.B) {
			proxies := benchmarkPrefixes(count)
			b.ReportAllocs()
			for b.Loop() {
				if _, err := ip.New(ip.WithTrustedProxies(proxies...)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkParallelExtractor(b *testing.B) {
	ex := ip.Must(ip.New(ip.WithStrict(), ip.WithTrustedProxies("10.0.0.0/8")))
	headers := map[string][]string{ip.XForwardedFor: {benchmarkChain("xff", 8, false)}}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			addr, err := ex.ExtractFrom(headers, "10.255.255.254:443")
			if err != nil || addr != benchWantClientIP {
				b.Errorf("ExtractFrom() = (%v, %v)", addr, err)
				return
			}
		}
	})
}

func BenchmarkForwardedQuotedExtension(b *testing.B) {
	for _, commas := range []int{8, 64, 1024} {
		b.Run(fmt.Sprintf("commas=%d", commas), func(b *testing.B) {
			value := `for=198.51.100.24;extension="` + strings.Repeat(",", commas) + `"`
			headers := map[string][]string{ip.Forwarded: {value}}
			ex := ip.Must(ip.New(ip.WithStrict(), ip.WithTrustedProxies("10.0.0.2")))
			benchmarkExtractHeaders(b, ex, headers, "10.0.0.2:443", benchWantClientIP)
		})
	}
}

func BenchmarkNewShuffledTrustedPrefixes(b *testing.B) {
	ordered := benchmarkPrefixes(1024)
	proxies := make([]string, len(ordered))
	for i := range proxies {
		proxies[i] = ordered[i*389%len(ordered)]
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ip.New(ip.WithTrustedProxies(proxies...)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEscapedParameters(b *testing.B) {
	for _, count := range []int{1, 32, 256} {
		b.Run(fmt.Sprintf("params=%d", count), func(b *testing.B) {
			var value strings.Builder
			value.WriteString("for=198.51.100.24")
			for i := range count {
				if _, err := fmt.Fprintf(&value, `;p%d="a\"b"`, i); err != nil {
					b.Fatal(err)
				}
			}
			headers := map[string][]string{ip.Forwarded: {value.String()}}
			benchmarkExtractHeaders(b, benchStrictListExtractor, headers, "10.0.0.2:443", benchWantClientIP)
		})
	}
}

func BenchmarkParseLongChain(b *testing.B) {
	value := benchmarkChain("xff", ip.DefaultMaxHops, false)
	last := netip.MustParseAddr("10.0.1.63")
	b.ReportAllocs()
	for b.Loop() {
		got, err := ip.ParseXForwardedFor(value)
		if err != nil || len(got) != ip.DefaultMaxHops || got[0] != benchWantClientIP || got[len(got)-1] != last {
			b.Fatalf("ParseXForwardedFor() = (%v, %v)", got, err)
		}
	}
}
