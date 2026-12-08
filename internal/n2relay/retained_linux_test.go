package n2relay

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func retainedFixture(t *testing.T) socketHandoff {
	t.Helper()
	front, _ := retainedDial(t)
	back, _ := retainedDial(t)
	return socketHandoff{front: front, back: back, setup: fixture(t, setupHex).data, response: fixture(t, responseHex).data}
}

func TestRelayOwnershipRefusesBusyDirtyAndStaleSockets(t *testing.T) {
	h := retainedFixture(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	owner, err := acquireRelayOwner(dir, h)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { owner.file.Close() })
	if other, err := acquireRelayOwner(dir, h); !errors.Is(err, unix.EWOULDBLOCK) {
		if other != nil {
			other.file.Close()
		}
		t.Fatalf("second owner accepted: %v", err)
	}
	if err = owner.mark(true); err != nil {
		t.Fatal(err)
	}
	owner.file.Close()
	if other, err := acquireRelayOwner(dir, h); err == nil {
		other.file.Close()
		t.Fatal("dirty owner accepted")
	}
	// Only the test resets the marker; production never clears another owner's dirty state.
	if err = os.WriteFile(filepath.Join(dir, "relay-owner.lock"), []byte("0"+owner.identity), 0600); err != nil {
		t.Fatal(err)
	}
	otherH := retainedFixture(t)
	if other, err := acquireRelayOwner(dir, otherH); err == nil {
		other.file.Close()
		t.Fatal("stale socket registry accepted")
	}
	owner2, err := acquireRelayOwner(dir, h)
	if err != nil {
		t.Fatal(err)
	}
	owner2.file.Close()
}

func TestRetainedForwardingPreservesStreamsAndCleanStop(t *testing.T) {
	front, gnb := retainedDial(t)
	back, amf := retainedDial(t)
	h := socketHandoff{front: front, back: back, setup: fixture(t, setupHex).data, response: fixture(t, responseHex).data}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	owner, err := acquireRelayOwner(dir, h)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { owner.file.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- forwardRetained(ctx, h, owner) }()
	request, response := fixture(t, setupHex), fixture(t, responseHex)
	request.stream = 2
	response.stream = 3
	send(t, gnb, request)
	expect(t, ctx, amf, request)
	send(t, amf, response)
	expect(t, ctx, gnb, response)
	if err = forwardRetained(ctx, h, owner); err == nil {
		t.Fatal("second reader accepted")
	}
	cancel()
	if err = <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("stop: %v", err)
	}
	owner.file.Close()
	next, err := acquireRelayOwner(dir, h)
	if err != nil {
		t.Fatal(err)
	}
	next.file.Close()
}

func TestRetainedMalformedMessageLeavesDirtyState(t *testing.T) {
	front, gnb := retainedDial(t)
	back, _ := retainedDial(t)
	h := socketHandoff{front: front, back: back, setup: fixture(t, setupHex).data, response: fixture(t, responseHex).data}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	owner, err := acquireRelayOwner(dir, h)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.file.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- forwardRetained(ctx, h, owner) }()
	send(t, gnb, frame{data: []byte{0xff}, stream: 1})
	if err = <-done; err == nil {
		t.Fatal("malformed message forwarded")
	}
	if err = forwardRetained(ctx, h, owner); err == nil {
		t.Fatal("same owner resumed dirty forwarding")
	}
	owner.file.Close()
	if next, err := acquireRelayOwner(dir, h); err == nil {
		next.file.Close()
		t.Fatal("ambiguous state accepted")
	}
}

func TestRelayOwnerRejectsUnsafeAndMalformedState(t *testing.T) {
	h := retainedFixture(t)
	for _, kind := range []string{"public-directory", "symlink-lock", "malformed"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "relay-owner.lock")
			switch kind {
			case "public-directory":
				if err := os.Chmod(dir, 0755); err != nil {
					t.Fatal(err)
				}
			case "symlink-lock":
				if err := os.Symlink(filepath.Join(dir, "target"), path); err != nil {
					t.Fatal(err)
				}
			case "malformed":
				if err := os.WriteFile(path, []byte("0"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if owner, err := acquireRelayOwner(dir, h); err == nil {
				owner.file.Close()
				t.Fatal("unsafe state accepted")
			}
		})
	}
}
