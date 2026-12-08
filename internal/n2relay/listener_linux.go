package n2relay

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	ngap "github.com/free5gc/ngap/message"
	"github.com/free5gc/sctp"
	"golang.org/x/sys/unix"
)

type retainedListener struct {
	listener *sctp.SCTPListener
	fd       int
	mu       sync.Mutex
	closed   bool
}

func listenRetained(address *sctp.SCTPAddr) (*retainedListener, error) {
	if address == nil || len(address.IPAddrs) != 1 || address.IPAddrs[0].IP.To4() == nil {
		return nil, errors.New("retained listener requires one IPv4 address")
	}
	cfg := SocketConfig()
	fd := -1
	cfg.Control = func(_, _ string, raw syscall.RawConn) error {
		return raw.Control(func(value uintptr) { fd = int(value) })
	}
	listener, err := cfg.Listen("sctp", address)
	if err != nil {
		return nil, err
	}
	return &retainedListener{listener: listener, fd: fd}, nil
}

func (l *retainedListener) close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return net.ErrClosed
	}
	l.closed = true
	err := l.listener.Close()
	// Linux may reject shutdown on a listening SCTP socket. The library still
	// closes both descriptors; preserve any actual close errors in its join.
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		var failures []error
		for _, failure := range joined.Unwrap() {
			if !errors.Is(failure, unix.EOPNOTSUPP) {
				failures = append(failures, failure)
			}
		}
		return errors.Join(failures...)
	}
	return err
}

// Accept4 exposes an owned FD without reading private SCTPConn fields. The
// listener is nonblocking; the mutex prevents Close/reused-FD races.
func (l *retainedListener) accept(ctx context.Context) (*os.File, error) {
	for ctx.Err() == nil {
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			return nil, net.ErrClosed
		}
		poll := []unix.PollFd{{Fd: int32(l.fd), Events: unix.POLLIN}}
		n, err := unix.Poll(poll, 100)
		fd := -1
		if err == nil && n > 0 && ctx.Err() == nil {
			fd, _, err = unix.Accept4(l.fd, unix.SOCK_CLOEXEC)
		}
		l.mu.Unlock()
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if fd >= 0 {
			return os.NewFile(uintptr(fd), "retained-front"), nil
		}
	}
	return nil, ctx.Err()
}

// prepareRetained owns front. On success, the caller must replicate the pair
// and establish ownership before sending the response or declaring HA ready.
func prepareRetained(ctx context.Context, front *os.File, backend *sctp.SCTPAddr, timeout time.Duration) (h socketHandoff, err error) {
	if front == nil {
		return h, errors.New("missing front socket")
	}
	h.front = front
	defer func() {
		if err != nil {
			h.close()
			h = socketHandoff{}
		}
	}()
	if timeout <= 0 || backend == nil {
		return h, errors.New("initial setup requires backend and positive timeout")
	}
	conn := sctp.NewSCTPConn(int(front.Fd()), nil)
	if err = configure(conn); err != nil {
		return
	}
	setupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	setup := read(setupCtx, conn)
	if setup.err != nil {
		return h, setup.err
	}
	decoded, _ := ngap.Parse(setup.data)
	if _, ok := decoded.(*ngap.NGSetupRequest); !ok || setup.stream != 0 {
		return h, errors.New("first message must be NG Setup Request on stream 0")
	}
	address, ok := conn.LocalAddr().(*sctp.SCTPAddr)
	if !ok || address == nil {
		return h, errors.New("front socket disappeared during setup")
	}
	local := *address
	local.Port = 0
	var response frame
	h.back, response, err = connectRetained(setupCtx, &local, backend, setup, nil)
	if err != nil {
		return
	}
	h.setup, h.response = setup.data, response.data
	if err = setupState(h.setup, h.response); err != nil {
		return
	}
	return
}

func activateRetained(ctx context.Context, dir string, h socketHandoff, standby *net.UnixConn, timeout time.Duration) (*relayOwner, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if standby == nil || timeout <= 0 {
		return nil, errors.New("activation requires standby and positive timeout")
	}
	owner, err := acquireRelayOwner(dir, h)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*relayOwner, error) { owner.file.Close(); return nil, err }
	if err = owner.mark(true); err != nil {
		return fail(err)
	}
	if err = replicateHandoff(standby, h, timeout); err != nil {
		return fail(err)
	}
	if err = ctx.Err(); err != nil {
		return fail(err)
	}
	front := sctp.NewSCTPConn(int(h.front.Fd()), nil)
	if err = write(front, frame{data: h.response}); err != nil {
		return fail(err)
	}
	if err = owner.mark(false); err != nil {
		return fail(err)
	}
	return owner, nil
}
