package n2relay

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/free5gc/sctp"
	"golang.org/x/sys/unix"
)

func TestRetainedServiceProcessLifecycle(t *testing.T) {
	if os.Getenv("N2_SERVICE_CHILD") == "1" {
		front, err := Address(os.Getenv("N2_SERVICE_FRONT"))
		if err != nil {
			t.Fatal(err)
		}
		back, err := Address(os.Getenv("N2_SERVICE_BACK"))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		if err = ServeRetained(ctx, front, back, os.Getenv("N2_SERVICE_DIR"), os.Getenv("N2_SERVICE_SLOT"), 2*time.Second); err != nil {
			t.Fatal(err)
		}
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	reserved := newRetainedListener(t)
	frontAddress := reserved.listener.Addr().(*sctp.SCTPAddr)
	if err := reserved.close(); err != nil {
		t.Fatal(err)
	}
	backend := newRetainedListener(t)
	type process struct {
		cmd    *exec.Cmd
		path   string
		file   *os.File
		waited bool
	}
	start := func(slot string, iteration int) *process {
		p := &process{path: filepath.Join(dir, fmt.Sprintf("%s-%d.log", slot, iteration))}
		var err error
		p.file, err = os.Create(p.path)
		if err != nil {
			t.Fatal(err)
		}
		p.cmd = exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRetainedServiceProcessLifecycle$")
		p.cmd.Env = append(os.Environ(), "N2_SERVICE_CHILD=1", "N2_SERVICE_FRONT="+frontAddress.String(), "N2_SERVICE_BACK="+backend.listener.Addr().String(), "N2_SERVICE_DIR="+dir, "N2_SERVICE_SLOT="+slot)
		p.cmd.Stdout = p.file
		p.cmd.Stderr = p.file
		if err = p.cmd.Start(); err != nil {
			p.file.Close()
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if !p.waited {
				p.cmd.Process.Kill()
				p.cmd.Wait()
			}
			p.file.Close()
		})
		return p
	}
	waitLog := func(p *process, text string) {
		for {
			data, err := os.ReadFile(p.path)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), text) {
				return
			}
			if ctx.Err() != nil {
				t.Fatalf("waiting for %q: %s", text, data)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	kill := func(p *process) {
		if err := p.cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		err := p.cmd.Wait()
		p.waited = true
		status, ok := p.cmd.ProcessState.Sys().(syscall.WaitStatus)
		if err == nil || !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
			t.Fatalf("expected SIGKILL: %v", err)
		}
	}
	a := start("a", 1)
	waitLog(a, "N2 HA listening")
	b := start("b", 1)
	waitLog(b, "slot b waiting")
	_, gnb := retainedConnection(t, frontAddress)
	send(t, gnb, fixture(t, setupHex))
	backFile, err := backend.accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer backFile.Close()
	amf := sctp.NewSCTPConn(int(backFile.Fd()), nil)
	if err = configure(amf); err != nil {
		t.Fatal(err)
	}
	expect(t, ctx, amf, fixture(t, setupHex))
	send(t, amf, fixture(t, responseHex))
	expect(t, ctx, gnb, fixture(t, responseHex))
	waitLog(a, "owner ready")
	waitLog(b, "retained socket pair")
	roundtrip := func() {
		request, response := fixture(t, setupHex), fixture(t, responseHex)
		request.stream = 2
		response.stream = 3
		send(t, gnb, request)
		expect(t, ctx, amf, request)
		send(t, amf, response)
		expect(t, ctx, gnb, response)
	}
	// Let the per-message clean marker settle before each intentional idle fault.
	settle := func() {
		for {
			data, e := os.ReadFile(filepath.Join(dir, "relay-owner.lock"))
			if e != nil {
				t.Fatal(e)
			}
			if len(data) == 65 && data[0] == '0' {
				return
			}
			if ctx.Err() != nil {
				t.Fatal("owner never settled")
			}
			time.Sleep(time.Millisecond)
		}
	}
	roundtrip()
	settle()
	kill(b)
	waitLog(a, "standby lost")
	roundtrip()
	settle()
	b = start("b", 2)
	waitLog(a, "standby rebuilt")
	waitLog(b, "retained socket pair")
	kill(a)
	waitLog(b, "owner ready")
	roundtrip()
	settle()
	a = start("a", 2)
	waitLog(b, "standby rebuilt")
	waitLog(a, "retained socket pair")
	kill(b)
	waitLog(a, "owner ready")
	roundtrip()
	settle()
	b = start("b", 3)
	waitLog(a, "standby rebuilt")
	waitLog(b, "retained socket pair")
	if err = unix.Shutdown(int(backFile.Fd()), unix.SHUT_RDWR); err != nil {
		t.Fatal(err)
	}
	backFile.Close()
	newBack, err := backend.accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer newBack.Close()
	amf = sctp.NewSCTPConn(int(newBack.Fd()), nil)
	if err = configure(amf); err != nil {
		t.Fatal(err)
	}
	expect(t, ctx, amf, fixture(t, setupHex))
	send(t, amf, fixture(t, responseHex))
	roundtrip()
	settle()
}

func TestStandbyRejectsDifferentEndpointBeforeACK(t *testing.T) {
	h := retainedFixture(t)
	front := sctp.NewSCTPConn(int(h.front.Fd()), nil).LocalAddr().(*sctp.SCTPAddr)
	backend := sctp.NewSCTPConn(int(h.back.Fd()), nil).RemoteAddr().(*sctp.SCTPAddr)
	if err := configuredHandoff(h, front, backend); err != nil {
		t.Fatal(err)
	}
	wrong := *backend
	wrong.Port = 1
	sender, receiver := handoffPair(t)
	done := make(chan error, 1)
	go func() { done <- replicateHandoff(sender, h, time.Second) }()
	copy, err := acceptHandoffChecked(receiver, time.Second, func(h socketHandoff) error { return configuredHandoff(h, front, &wrong) })
	copy.close()
	receiver.Close()
	if err == nil {
		t.Fatal("wrong backend configuration accepted")
	}
	if err = <-done; err == nil {
		t.Fatal("owner accepted incompatible standby ACK")
	}
}

func TestControlPollSignalIsNotPeerLoss(t *testing.T) {
	if controlPollLost(0, unix.EINTR) || controlPollLost(unix.POLLIN, nil) || controlPollLost(unix.POLLOUT, nil) {
		t.Fatal("interruption or readable channel classified as lost peer")
	}
	for _, event := range []int16{unix.POLLHUP, unix.POLLRDHUP, unix.POLLERR, unix.POLLNVAL} {
		if !controlPollLost(event, nil) {
			t.Fatal("lost peer not detected")
		}
	}
	if !controlPollLost(0, unix.EBADF) {
		t.Fatal("invalid descriptor not detected")
	}
}
