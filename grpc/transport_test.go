package grpcip_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/skarm/ip"
	grpcip "github.com/skarm/ip/grpc"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	health "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type addressService struct {
	health.UnimplementedHealthServer
}

func (addressService) Check(ctx context.Context, _ *health.HealthCheckRequest) (*health.HealthCheckResponse, error) {
	addr, ok := ip.Ctx(ctx)
	if !ok || addr.String() != "2001:db8::7" {
		return nil, status.Errorf(codes.Internal, "unexpected IP %v", addr)
	}
	if _, ok := ctx.Deadline(); !ok {
		return nil, status.Error(codes.Internal, "missing deadline")
	}
	return &health.HealthCheckResponse{Status: health.HealthCheckResponse_SERVING}, nil
}

func (s addressService) Watch(req *health.HealthCheckRequest, stream health.Health_WatchServer) error {
	resp, err := s.Check(stream.Context(), req)
	if err != nil {
		return err
	}
	return stream.Send(resp)
}

func TestHTTPToGRPC(t *testing.T) {
	var config net.ListenConfig
	listener, err := config.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ex := mustExtractor(t, ip.WithStrict(), ip.WithTrustedProxies("127.0.0.1"),
		ip.WithHeaders(grpcip.OriginalClientIP, ip.Forwarded))
	reject := func(context.Context, error) error {
		return status.Error(codes.InvalidArgument, "invalid metadata")
	}
	server := grpc.NewServer(
		grpc.UnaryInterceptor(grpcip.UnaryServerInterceptorWithErrorHandler(ex, reject)),
		grpc.StreamInterceptor(grpcip.StreamServerInterceptorWithErrorHandler(ex, reject)),
	)
	health.RegisterHealthServer(server, addressService{})
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		if err := <-done; err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			t.Error(err)
		}
	})

	conn, err := grpc.NewClient("passthrough:///"+listener.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithUnaryInterceptor(grpcip.UnaryClientOriginalIPInterceptor()),
		grpc.WithStreamInterceptor(grpcip.StreamClientPropagationInterceptor()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := health.NewHealthClient(conn)

	edge := mustExtractor(t, ip.WithStrict(), ip.WithTrustedProxies("127.0.0.1"))
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		req := &health.HealthCheckRequest{}
		unary := metadata.AppendToOutgoingContext(ctx, grpcip.OriginalClientIP, "old")
		resp, err := client.Check(unary, req)
		if err != nil || resp.GetStatus() != health.HealthCheckResponse_SERVING {
			t.Errorf("Check: %v, %v", resp, err)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		stream, err := client.Watch(metadata.AppendToOutgoingContext(ctx, ip.Forwarded, "old"), req)
		if err != nil {
			t.Errorf("Watch: %v", err)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		resp, err = stream.Recv()
		if err != nil || resp.GetStatus() != health.HealthCheckResponse_SERVING {
			t.Errorf("Recv: %v, %v", resp, err)
		}
		if _, err := stream.Recv(); !errors.Is(err, io.EOF) {
			t.Errorf("stream end: %v", err)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	httpServer := httptest.NewServer(edge.MiddlewareWithErrorHandler(handler, func(w http.ResponseWriter, _ *http.Request, _ error) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer httpServer.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for value, want := range map[string]int{"2001:db8::7": http.StatusNoContent, "invalid": http.StatusBadRequest} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, httpServer.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(ip.XForwardedFor, value)
		resp, err := httpServer.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("HTTP status = %d, want %d", resp.StatusCode, want)
		}
	}
	_, err = client.Check(metadata.AppendToOutgoingContext(ctx, ip.Forwarded, "broken"), &health.HealthCheckRequest{})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("unexpected RPC error: %v", err)
	}
}
