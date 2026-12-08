package n2relay

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/free5gc/sctp"
	"golang.org/x/sys/unix"
)

func newRetainedListener(t *testing.T) *retainedListener {
	t.Helper()
	l, err := listenRetained(&sctp.SCTPAddr{IPAddrs: []net.IPAddr{{IP: net.IPv4(127, 0, 0, 1)}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.close() })
	return l
}

func TestRetainedInitialSetupRejectsWrongFirstMessage(t *testing.T) {
	for _, mode := range []string{"wrong-stream", "wrong-type"} {
		t.Run(mode, func(t *testing.T) {
			l := newRetainedListener(t)
			_, gnb := retainedConnection(t, l.listener.Addr().(*sctp.SCTPAddr))
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			front, err := l.accept(ctx)
			if err != nil {
				t.Fatal(err)
			}
			packet := fixture(t, setupHex)
			packet.stream = 1
			if mode == "wrong-type" {
				packet = fixture(t, responseHex)
			}
			send(t, gnb, packet)
			backend := listen(t)
			h, err := prepareRetained(ctx, front, backend.Addr().(*sctp.SCTPAddr), time.Second)
			if err == nil {
				h.close()
				t.Fatal("invalid first message accepted")
			}
			if _, err = front.Stat(); !errors.Is(err, os.ErrClosed) {
				t.Fatal("failed setup retained its front FD")
			}
		})
	}
}

func TestRetainedActivationWithoutACKRemainsDirty(t *testing.T) {
	front, gnb := retainedDial(t)
	back, _ := retainedDial(t)
	h := socketHandoff{front: front, back: back, setup: fixture(t, setupHex).data, response: fixture(t, responseHex).data}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	sender, receiver := handoffPair(t)
	done := make(chan error, 1)
	go func() {
		owner, err := activateRetained(context.Background(), dir, h, sender, 100*time.Millisecond)
		if owner != nil {
			owner.file.Close()
		}
		done <- err
	}()
	copy, err := receiveHandoff(receiver)
	if err != nil {
		t.Fatal(err)
	}
	defer copy.close()
	if err = <-done; err == nil {
		t.Fatal("activation succeeded without ACK")
	}
	state, err := os.ReadFile(filepath.Join(dir, "relay-owner.lock"))
	if err != nil {
		t.Fatal(err)
	}
	if len(state) != 65 || state[0] != '1' {
		t.Fatal("failed activation not dirty")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if packet := read(ctx, gnb); !errors.Is(packet.err, context.DeadlineExceeded) {
		t.Fatalf("unexpected NG Setup response before ACK: %v", packet.err)
	}
}

func TestRetainedListenerRebindPreservesAcceptedAssociation(t *testing.T) {
	l := newRetainedListener(t)
	address := l.listener.Addr().(*sctp.SCTPAddr)
	_, gnb := retainedConnection(t, address)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	front, err := l.accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer front.Close()
	flags, err := unix.FcntlInt(front.Fd(), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatal("accepted socket lacks CLOEXEC")
	}
	conn := sctp.NewSCTPConn(int(front.Fd()), nil)
	if err = configure(conn); err != nil {
		t.Fatal(err)
	}
	if err = l.close(); err != nil {
		t.Fatal(err)
	}
	replacement, err := listenRetained(address)
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.close()
	packet := fixture(t, setupHex)
	packet.stream = 2
	send(t, gnb, packet)
	expect(t, ctx, conn, packet)
	send(t, conn, packet)
	expect(t, ctx, gnb, packet)
	_, second := retainedConnection(t, address)
	newFront, err := replacement.accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer newFront.Close()
	newConn := sctp.NewSCTPConn(int(newFront.Fd()), nil)
	if err = configure(newConn); err != nil {
		t.Fatal(err)
	}
	send(t, second, packet)
	expect(t, ctx, newConn, packet)
}

func TestRetainedListenerCancellationAndClose(t *testing.T) {
	l := newRetainedListener(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if f, err := l.accept(ctx); !errors.Is(err, context.Canceled) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("cancel: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		f, err := l.accept(context.Background())
		if f != nil {
			f.Close()
		}
		done <- err
	}()
	if err := l.close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("accept blocked after close")
	}
}

func TestInitialRetainedSetupActivationAndTakeover(t *testing.T) {
	l := newRetainedListener(t)
	_, gnb := retainedConnection(t, l.listener.Addr().(*sctp.SCTPAddr))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	front, err := l.accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	backend := listen(t)
	type prepared struct {
		h   socketHandoff
		err error
	}
	preparation := make(chan prepared, 1)
	go func() {
		h, err := prepareRetained(ctx, front, backend.Addr().(*sctp.SCTPAddr), 2*time.Second)
		preparation <- prepared{h, err}
	}()
	send(t, gnb, fixture(t, setupHex))
	amf := accept(t, backend)
	expect(t, ctx, amf, fixture(t, setupHex))
	send(t, amf, fixture(t, responseHex))
	result := <-preparation
	if result.err != nil {
		t.Fatal(result.err)
	}
	h := result.h
	defer h.close()
	dir := t.TempDir()
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	sender, receiver := handoffPair(t)
	type activated struct {
		owner *relayOwner
		err   error
	}
	activation := make(chan activated, 1)
	go func() {
		owner, err := activateRetained(ctx, dir, h, sender, time.Second)
		activation <- activated{owner, err}
	}()
	standby, err := acceptHandoff(receiver, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer standby.close()
	active := <-activation
	if active.err != nil {
		t.Fatal(active.err)
	}
	defer active.owner.file.Close()
	expect(t, ctx, gnb, fixture(t, responseHex))
	ownerCtx, stopOwner := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- forwardRetained(ownerCtx, h, active.owner) }()
	packet := fixture(t, setupHex)
	packet.stream = 2
	send(t, gnb, packet)
	expect(t, ctx, amf, packet)
	stopOwner()
	if err = <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	active.owner.file.Close()
	next, err := acquireRelayOwner(dir, standby)
	if err != nil {
		t.Fatal(err)
	}
	defer next.file.Close()
	nextCtx, stopNext := context.WithCancel(ctx)
	go func() { done <- forwardRetained(nextCtx, standby, next) }()
	packet = fixture(t, responseHex)
	packet.stream = 3
	send(t, amf, packet)
	expect(t, ctx, gnb, packet)
	stopNext()
	if err = <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
