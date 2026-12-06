package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"
)

func TestTCPPunchLoopbackBidirectionalAndAuth(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	pClient, err := NewTCPPuncher(0)
	if err != nil {
		t.Fatalf("NewTCPPuncher client: %v", err)
	}
	defer pClient.Close()

	pHost, err := NewTCPPuncher(0)
	if err != nil {
		t.Fatalf("NewTCPPuncher host: %v", err)
	}
	defer pHost.Close()

	pClient.AddRemoteCandidate(net.JoinHostPort("127.0.0.1", strconv.Itoa(int(pHost.LocalPort()))))
	pHost.AddRemoteCandidate(net.JoinHostPort("127.0.0.1", strconv.Itoa(int(pClient.LocalPort()))))

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	var (
		cConn, hConn FrameConn
		cErr, hErr   error
		wg           sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		cConn, cErr = pClient.Punch(ctx, true, key)
	}()
	go func() {
		defer wg.Done()
		hConn, hErr = pHost.Punch(ctx, false, key)
	}()
	wg.Wait()

	if cErr != nil {
		t.Fatalf("client tcp punch failed: %v", cErr)
	}
	if hErr != nil {
		t.Fatalf("host tcp punch failed: %v", hErr)
	}
	defer cConn.Close()
	defer hConn.Close()

	if cConn.TransportName() != "tcp-punch" || hConn.TransportName() != "tcp-punch" {
		t.Fatalf("unexpected transport names: client=%q host=%q", cConn.TransportName(), hConn.TransportName())
	}

	// Verify bidirectional encrypted frame exchange.
	msg1 := []byte("hello-real-tcp-short-ttl-punch")
	msg2 := []byte("ack-from-host-over-encrypted-tcp")

	if err := cConn.WriteFrame(msg1); err != nil {
		t.Fatalf("client WriteFrame: %v", err)
	}
	got1, err := hConn.ReadFrame()
	if err != nil || !bytes.Equal(got1, msg1) {
		t.Fatalf("host ReadFrame = (%q, %v), want %q", got1, err, msg1)
	}
	if err := hConn.WriteFrame(msg2); err != nil {
		t.Fatalf("host WriteFrame: %v", err)
	}
	got2, err := cConn.ReadFrame()
	if err != nil || !bytes.Equal(got2, msg2) {
		t.Fatalf("client ReadFrame = (%q, %v), want %q", got2, err, msg2)
	}
}

func TestTCPPunchRejectsWrongKeyIntruder(t *testing.T) {
	goodKey := make([]byte, 32)
	badKey := make([]byte, 32)
	_, _ = rand.Read(goodKey)
	_, _ = rand.Read(badKey)

	pHost, err := NewTCPPuncher(0)
	if err != nil {
		t.Fatal(err)
	}
	defer pHost.Close()

	pClient, err := NewTCPPuncher(0)
	if err != nil {
		t.Fatal(err)
	}
	defer pClient.Close()

	hostAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(pHost.LocalPort())))
	pClient.AddRemoteCandidate(hostAddr)
	pHost.AddRemoteCandidate(net.JoinHostPort("127.0.0.1", strconv.Itoa(int(pClient.LocalPort()))))

	// Intruder connects first with bogus bytes; host must reject it and still complete with real client.
	go func() {
		if raw, derr := net.DialTimeout("tcp4", hostAddr, time.Second); derr == nil {
			_, _ = raw.Write([]byte{0, 0, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8})
			time.Sleep(50 * time.Millisecond)
			_ = raw.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	var (
		cConn, hConn FrameConn
		cErr, hErr   error
		wg           sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		time.Sleep(80 * time.Millisecond)
		cConn, cErr = pClient.Punch(ctx, true, goodKey)
	}()
	go func() {
		defer wg.Done()
		hConn, hErr = pHost.Punch(ctx, false, goodKey)
	}()
	wg.Wait()

	if cErr != nil || hErr != nil {
		t.Fatalf("punch failed despite valid peer: client=%v host=%v", cErr, hErr)
	}
	_ = cConn.Close()
	_ = hConn.Close()
}
