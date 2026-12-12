package n2relay

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/free5gc/sctp"
	"golang.org/x/sys/unix"
)

func handoffPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	var pair [2]*net.UnixConn
	for i, fd := range fds {
		file := os.NewFile(uintptr(fd), "handoff-test")
		conn, err := net.FileConn(file)
		file.Close()
		if err != nil {
			t.Fatal(err)
		}
		pair[i] = conn.(*net.UnixConn)
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		t.Cleanup(func() { conn.Close() })
	}
	return pair[0], pair[1]
}

func retainedDial(t *testing.T) (*os.File, *sctp.SCTPConn) {
	t.Helper()
	listener := listen(t)
	file, _ := retainedConnection(t, listener.Addr().(*sctp.SCTPAddr))
	return file, accept(t, listener)
}

func retainedConnection(t *testing.T, address *sctp.SCTPAddr) (*os.File, *sctp.SCTPConn) {
	t.Helper()
	cfg := SocketConfig()
	var file *os.File
	cfg.Control = func(_, _ string, raw syscall.RawConn) error {
		var duplicateErr error
		err := raw.Control(func(fd uintptr) {
			unix.CloseOnExec(int(fd))
			duplicate, e := unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0)
			duplicateErr = e
			if e == nil {
				file = os.NewFile(uintptr(duplicate), "retained-test")
			}
		})
		if err != nil {
			return err
		}
		return duplicateErr
	}
	conn, err := cfg.Dial("sctp", nil, address)
	if file != nil {
		t.Cleanup(func() { file.Close() })
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err = configure(conn); err != nil {
		t.Fatal(err)
	}
	return file, conn
}

func TestHandoffTransfersBothSocketsAndSetup(t *testing.T) {
	sender, receiver := handoffPair(t)
	front, gnb := retainedDial(t)
	back, amf := retainedDial(t)
	h := socketHandoff{front: front, back: back, setup: fixture(t, setupHex).data, response: fixture(t, responseHex).data}
	if err := sendHandoff(sender, h); err != nil {
		t.Fatal(err)
	}
	got, err := receiveHandoff(receiver)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(got.close)
	if !bytes.Equal(got.setup, h.setup) || !bytes.Equal(got.response, h.response) {
		t.Fatal("setup state changed")
	}
	for i, file := range []*os.File{got.front, got.back} {
		var original, received unix.Stat_t
		if err := unix.Fstat(int([]*os.File{front, back}[i].Fd()), &original); err != nil {
			t.Fatal(err)
		}
		if err := unix.Fstat(int(file.Fd()), &received); err != nil {
			t.Fatal(err)
		}
		if original.Ino != received.Ino {
			t.Fatal("not the original socket")
		}
		flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC == 0 {
			t.Fatal("received FD can leak through exec")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	packet := fixture(t, setupHex)
	packet.stream = 2
	send(t, gnb, packet)
	frontConn, backConn := sctp.NewSCTPConn(int(got.front.Fd()), nil), sctp.NewSCTPConn(int(got.back.Fd()), nil)
	expect(t, ctx, frontConn, packet)
	send(t, backConn, packet)
	expect(t, ctx, amf, packet)
	packet = fixture(t, responseHex)
	packet.stream = 3
	send(t, amf, packet)
	expect(t, ctx, backConn, packet)
	send(t, frontConn, packet)
	expect(t, ctx, gnb, packet)
	// Do not call SCTPConn.Close on borrowed descriptors: it shuts down all holders.
	got.close()
	send(t, gnb, packet)
	expect(t, ctx, sctp.NewSCTPConn(int(front.Fd()), nil), packet)
}

func TestHandoffRejectsAliasedSocketsAndWrongSetup(t *testing.T) {
	sender, receiver := handoffPair(t)
	front, _ := retainedDial(t)
	h := socketHandoff{front: front, back: front, setup: fixture(t, setupHex).data, response: fixture(t, responseHex).data}
	if err := sendHandoff(sender, h); err != nil {
		t.Fatal(err)
	}
	got, err := receiveHandoff(receiver)
	got.close()
	if err == nil {
		t.Fatal("same socket accepted for both relay legs")
	}
	if err := setupState(h.response, h.setup); err == nil {
		t.Fatal("reversed setup messages accepted")
	}
	if err := setupState(nil, h.response); err == nil {
		t.Fatal("missing setup accepted")
	}
	if err := setupState(make([]byte, maxHandoffState), h.response); err == nil {
		t.Fatal("oversized setup accepted")
	}
}

func TestHandoffRejectsPacketsWithoutLeakingRights(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	defer write.Close()
	target, err := os.Readlink("/proc/self/fd/" + strconv.FormatUint(uint64(read.Fd()), 10))
	if err != nil {
		t.Fatal(err)
	}
	count := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, e := range entries {
			link, _ := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
			if link == target {
				n++
			}
		}
		return n
	}
	valid := make([]byte, handoffHeader)
	valid[0] = 2
	setup, response := fixture(t, setupHex).data, fixture(t, responseHex).data
	binary.BigEndian.PutUint32(valid[1:5], uint32(len(setup)))
	binary.BigEndian.PutUint32(valid[5:9], uint32(len(response)))
	valid = append(append(valid, setup...), response...)
	for _, test := range []struct {
		name   string
		data   []byte
		rights int
	}{
		{"non-SCTP", valid, 2}, {"missing-rights", valid, 0}, {"excess-rights", valid, 10},
		{"short-header", []byte{1}, 2}, {"wrong-version", append([]byte{1}, valid[1:]...), 2},
		{"length-mismatch", append(append([]byte{}, valid...), 0), 2},
		{"truncated-state", make([]byte, maxHandoffState+1), 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			sender, receiver := handoffPair(t)
			before := count()
			fds := make([]int, test.rights)
			for i := range fds {
				fds[i] = int(read.Fd())
			}
			var rights []byte
			if len(fds) > 0 {
				rights = unix.UnixRights(fds...)
			}
			if _, _, err := sender.WriteMsgUnix(test.data, rights, nil); err != nil {
				t.Fatal(err)
			}
			got, err := receiveHandoff(receiver)
			got.close()
			if err == nil {
				t.Fatal("invalid packet accepted")
			}
			if after := count(); after != before {
				t.Fatalf("leaked rights: before=%d after=%d", before, after)
			}
		})
	}
}

// The child creates the SCTP sockets after exec. Only the Unix control channel is
// inherited; the replacement obtains both SCTP descriptors through SCM_RIGHTS.
func TestHandoffAfterIndependentOwnerDeath(t *testing.T) {
	if os.Getenv("N2_HANDOFF_CHILD") == "1" {
		file := os.NewFile(3, "control")
		channel, err := net.FileConn(file)
		file.Close()
		if err != nil {
			t.Fatal(err)
		}
		defer channel.Close()
		frontAddr, err := Address(os.Getenv("N2_HANDOFF_FRONT"))
		if err != nil {
			t.Fatal(err)
		}
		backAddr, err := Address(os.Getenv("N2_HANDOFF_BACK"))
		if err != nil {
			t.Fatal(err)
		}
		front, _ := retainedConnection(t, frontAddr)
		back, _ := retainedConnection(t, backAddr)
		h := socketHandoff{front: front, back: back, setup: fixture(t, setupHex).data, response: fixture(t, responseHex).data}
		if err = replicateHandoff(channel.(*net.UnixConn), h, time.Second); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		owner, err := acquireRelayOwner(os.Getenv("N2_HANDOFF_STATE"), h)
		if err != nil {
			t.Fatal(err)
		}
		defer owner.file.Close()
		fmt.Println("owner-running")
		if err = forwardRetained(ctx, h, owner); err != nil {
			t.Fatal(err)
		}

		return
	}
	frontListener, backListener := listen(t), listen(t)
	sender, receiver := handoffPair(t)
	control, err := sender.File()
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHandoffAfterIndependentOwnerDeath$")
	child.Env = append(os.Environ(), "N2_HANDOFF_CHILD=1", "N2_HANDOFF_STATE="+dir, "N2_HANDOFF_FRONT="+frontListener.Addr().String(), "N2_HANDOFF_BACK="+backListener.Addr().String())
	child.ExtraFiles = []*os.File{control}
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
	gnb, amf := accept(t, frontListener), accept(t, backListener)
	h, err := acceptHandoff(receiver, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.close)
	request, response := fixture(t, setupHex), fixture(t, responseHex)
	request.stream = 2
	response.stream = 3
	send(t, gnb, request)
	expect(t, ctx, amf, request)
	send(t, amf, response)
	expect(t, ctx, gnb, response)
	line, err := bufio.NewReader(output).ReadString('\n')
	if err != nil || line != "owner-running\n" {
		t.Fatalf("owner boundary: %q %v", line, err)
	}
	for {
		data, err := os.ReadFile(filepath.Join(dir, "relay-owner.lock"))
		if err != nil {
			t.Fatal(err)
		}
		if len(data) == 65 && data[0] == '0' {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("owner did not settle")
		}
		time.Sleep(time.Millisecond)
	}
	if err = child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	err = child.Wait()
	waited = true
	status, ok := child.ProcessState.Sys().(syscall.WaitStatus)
	if err == nil || !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("owner not killed: %v", err)
	}
	owner, err := acquireRelayOwner(dir, h)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.file.Close()
	nextCtx, nextCancel := context.WithCancel(ctx)
	defer nextCancel()
	done := make(chan error, 1)
	go func() { done <- forwardRetained(nextCtx, h, owner) }()
	// No reconnect or new NG Setup; production forwarding uses the transferred pair.
	send(t, gnb, request)
	expect(t, ctx, amf, request)
	send(t, amf, response)
	expect(t, ctx, gnb, response)
	nextCancel()
	if err = <-done; err != context.Canceled {
		t.Fatalf("replacement stopped: %v", err)
	}
}
