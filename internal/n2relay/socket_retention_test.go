//go:build linux

package n2relay

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/free5gc/sctp"
)

// This is a kernel capability test, not acceptance of the deployed relay.
// The child is the active reader; the parent retains the same socket for takeover.
func TestSCTPSocketSurvivesWorkerSIGKILL(t *testing.T) {
	if os.Getenv("N2_SOCKET_TEST_CHILD") == "1" {
		conn := sctp.NewSCTPConn(3, nil)
		if err := configure(conn); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		packet := read(ctx, conn)
		if packet.err != nil {
			t.Fatal(packet.err)
		}
		if err := write(conn, packet); err != nil {
			t.Fatal(err)
		}
		var stat syscall.Stat_t
		if err := syscall.Fstat(3, &stat); err != nil {
			t.Fatal(err)
		}
		fmt.Printf("retained-socket=%d\n", stat.Ino)
		<-ctx.Done()
		t.Fatal("worker was not killed before deadline")
		return
	}
	listener := listen(t)
	var retained *os.File
	cfg := SocketConfig()
	cfg.Control = func(_, _ string, raw syscall.RawConn) error {
		var duplicateErr error
		err := raw.Control(func(fd uintptr) {
			// F_DUPFD_CLOEXEC is atomic; do not leak the descriptor to unrelated children.
			duplicate, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_DUPFD_CLOEXEC, 0)
			if errno != 0 {
				duplicateErr = errno
				return
			}
			retained = os.NewFile(duplicate, "retained-sctp")
		})
		if err != nil {
			return err
		}
		return duplicateErr
	}
	conn, err := cfg.Dial("sctp", nil, listener.Addr().(*sctp.SCTPAddr))
	if retained != nil {
		t.Cleanup(func() { retained.Close() })
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err = configure(conn); err != nil {
		t.Fatal(err)
	}
	peer := accept(t, listener)
	beforeLocal, beforeRemote := conn.LocalAddr().String(), conn.RemoteAddr().String()
	var stat syscall.Stat_t
	if err = syscall.Fstat(int(retained.Fd()), &stat); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSCTPSocketSurvivesWorkerSIGKILL$")
	child.Env = append(os.Environ(), "N2_SOCKET_TEST_CHILD=1")
	child.ExtraFiles = []*os.File{retained}
	child.Stderr = os.Stderr
	output, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	t.Cleanup(func() {
		if !waited {
			child.Process.Kill()
			child.Wait()
		}
	})
	packet := fixture(t, setupHex)
	packet.stream = 2
	send(t, peer, packet)
	expect(t, ctx, peer, packet)
	line, err := bufio.NewReader(output).ReadString('\n')
	if err != nil || line != "retained-socket="+strconv.FormatUint(stat.Ino, 10)+"\n" {
		t.Fatalf("worker did not use retained socket: %q, %v", line, err)
	}
	if err = child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	err = child.Wait()
	waited = true
	status, ok := child.ProcessState.Sys().(syscall.WaitStatus)
	if err == nil || !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("worker did not die by SIGKILL: %v", err)
	}
	// No second Dial or Accept: both directions must work on the original association.
	send(t, peer, packet)
	expect(t, ctx, conn, packet)
	response := fixture(t, responseHex)
	response.stream = 3
	send(t, conn, response)
	expect(t, ctx, peer, response)
	if conn.LocalAddr().String() != beforeLocal || conn.RemoteAddr().String() != beforeRemote {
		t.Fatal("association endpoints changed")
	}
}
