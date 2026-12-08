package n2relay

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"time"

	"github.com/free5gc/sctp"
	"golang.org/x/sys/unix"
)

func connectRetained(ctx context.Context, local, backend *sctp.SCTPAddr, setup frame, expected []byte) (*os.File, frame, error) {
	cfg := SocketConfig()
	fd := -1
	cfg.Control = func(_, _ string, raw syscall.RawConn) error {
		var controlErr error
		err := raw.Control(func(value uintptr) {
			_, controlErr = unix.FcntlInt(value, unix.F_SETFD, unix.FD_CLOEXEC)
			if controlErr == nil {
				fd = int(value)
			}
		})
		if err != nil {
			return err
		}
		return controlErr
	}
	_, response, err := connectConfigured(ctx, local, backend, setup, expected, cfg)
	if err != nil {
		return nil, frame{}, err
	}
	// connectConfigured has finished all I/O. SCTPConn has no finalizer; transfer
	// the original descriptor to File so release never calls socket shutdown.
	return os.NewFile(uintptr(fd), "retained-backend"), response, nil
}

// Only a definite backend read disconnect reaches this recovery path. A failed
// write or malformed data is ambiguous and must remain dirty without replay.
func runRetained(ctx context.Context, h *socketHandoff, owner *relayOwner, backend *sctp.SCTPAddr, standby *net.UnixConn, timeout time.Duration) error {
	if h == nil || owner == nil || backend == nil || timeout <= 0 || standby == nil {
		return errors.New("retained reconnect requires sockets, owner, backend, standby and positive timeout")
	}
	for {
		err := forwardRetained(ctx, *h, owner)
		var disconnected *retainedReadError
		if !errors.As(err, &disconnected) || disconnected.leg != 1 ||
			(!errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET)) || ctx.Err() != nil {
			return err
		}
		if err = replaceBackend(ctx, h, owner, backend, standby, timeout); err != nil {
			return err
		}
	}
}

func replaceBackend(ctx context.Context, h *socketHandoff, owner *relayOwner, backend *sctp.SCTPAddr, standby *net.UnixConn, timeout time.Duration) error {
	if !owner.reader.TryLock() {
		return errors.New("cannot replace backend while another reader is active")
	}
	defer owner.reader.Unlock()
	state := make([]byte, 65)
	if _, err := owner.file.ReadAt(state, 0); err != nil {
		return err
	}
	if string(state) != "1"+owner.identity {
		return errors.New("backend replacement requires current dirty owner")
	}
	front := sctp.NewSCTPConn(int(h.front.Fd()), nil)
	address, ok := front.LocalAddr().(*sctp.SCTPAddr)
	if !ok || address == nil {
		return errors.New("front association disappeared during backend recovery")
	}
	local := *address
	local.Port = 0
	recovery, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	back, _, err := connectRetained(recovery, &local, backend, frame{data: h.setup}, h.response)
	if err != nil {
		return err
	}
	next := *h
	next.back = back
	identity, err := handoffIdentity(next)
	if err != nil {
		back.Close()
		return err
	}
	deadline, _ := recovery.Deadline()
	remaining := time.Until(deadline)
	if err = replicateHandoff(standby, next, remaining); err != nil {
		back.Close()
		return err
	}
	// Keep the first byte dirty while publishing the new descriptor identity.
	n, err := owner.file.WriteAt([]byte("1"+identity), 0)
	if err == nil && n != 65 {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = owner.file.Sync()
	}
	if err != nil {
		back.Close()
		return err
	}
	old := h.back
	h.back = back
	owner.identity = identity
	old.Close()
	return owner.mark(false)
}
