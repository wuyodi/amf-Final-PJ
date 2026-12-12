package n2relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/free5gc/sctp"
	"golang.org/x/sys/unix"
)

func processLock(dir, name string) (*os.File, error) {
	fd, err := unix.Open(filepath.Join(dir, name), unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	stat, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !stat.Mode().IsRegular() || stat.Mode().Perm()&0077 != 0 {
		f.Close()
		return nil, errors.New("invalid process lock file")
	}
	return f, nil
}

func lockProcess(f *os.File) error { return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) }

func controlPollLost(events int16, err error) bool {
	return (err != nil && !errors.Is(err, unix.EINTR)) || events&(unix.POLLHUP|unix.POLLRDHUP|unix.POLLERR|unix.POLLNVAL) != 0
}

func controlDisconnected(c *net.UnixConn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return true
	}
	disconnected := false
	err = raw.Control(func(fd uintptr) {
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLRDHUP}}
		_, e := unix.Poll(poll, 0)
		disconnected = controlPollLost(poll[0].Revents, e)
	})
	return err != nil || disconnected
}

func dialStandby(path string) (*net.UnixConn, error) {
	c, err := net.DialTimeout("unixpacket", path, 100*time.Millisecond)
	if err != nil {
		return nil, err
	}
	return c.(*net.UnixConn), nil
}

func configuredHandoff(h socketHandoff, front, backend *sctp.SCTPAddr) error {
	local := sctp.NewSCTPConn(int(h.front.Fd()), nil).LocalAddr()
	remote := sctp.NewSCTPConn(int(h.back.Fd()), nil).RemoteAddr()
	if local == nil || remote == nil || local.String() != front.String() || remote.String() != backend.String() {
		return errors.New("standby endpoint configuration does not match retained sockets")
	}
	return nil
}

// ServeRetained supports the single-gNB lab. Each slot is a process identity,
// not a fixed role. Both slots need the same private local directory/netns.
func ServeRetained(ctx context.Context, front, backend *sctp.SCTPAddr, dir, slot string, timeout time.Duration) error {
	if (slot != "a" && slot != "b") || dir == "" || timeout <= 0 || front == nil || backend == nil {
		return errors.New("HA requires slot a/b, state directory, endpoints and positive timeout")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("HA state directory must be private and not a symlink")
	}
	slotLock, err := processLock(dir, "slot-"+slot+".lock")
	if err != nil {
		return err
	}
	defer slotLock.Close()
	if err = lockProcess(slotLock); err != nil {
		return fmt.Errorf("slot already running: %w", err)
	}
	global, err := processLock(dir, "service.lock")
	if err != nil {
		return err
	}
	defer global.Close()
	path := filepath.Join(dir, "slot-"+slot+".sock")
	if old, e := os.Lstat(path); e == nil {
		if old.Mode()&os.ModeSocket == 0 {
			return errors.New("control path is not a socket")
		}
		if err = os.Remove(path); err != nil {
			return err
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	control, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		return err
	}
	defer control.Close()
	peer := "a"
	if slot == "a" {
		peer = "b"
	}
	peerPath := filepath.Join(dir, "slot-"+peer+".sock")
	var held socketHandoff
	defer func() { held.close() }()
	log.Printf("N2 HA slot %s waiting", slot)
	for ctx.Err() == nil {
		_, stateErr := os.Lstat(filepath.Join(dir, "relay-owner.lock"))
		if stateErr != nil && !os.IsNotExist(stateErr) {
			return stateErr
		}
		if held.front != nil || os.IsNotExist(stateErr) {
			err = lockProcess(global)
			if err == nil {
				return serveRetainedOwner(ctx, front, backend, dir, peerPath, &held, timeout)
			}
			if !errors.Is(err, unix.EWOULDBLOCK) {
				return err
			}
		}
		control.SetDeadline(time.Now().Add(100 * time.Millisecond))
		c, e := control.AcceptUnix()
		if timeoutErr, ok := e.(net.Error); ok && timeoutErr.Timeout() {
			continue
		}
		if e != nil {
			return e
		}
		for ctx.Err() == nil {
			copy, e := acceptHandoffChecked(c, 200*time.Millisecond, func(h socketHandoff) error { return configuredHandoff(h, front, backend) })
			if timeoutErr, ok := e.(net.Error); ok && timeoutErr.Timeout() {
				continue
			}
			if e != nil {
				c.Close()
				if errors.Is(e, io.EOF) {
					break
				}
				return e
			}
			held.close()
			held = copy
			log.Printf("N2 HA slot %s retained socket pair", slot)
		}
		c.Close()
	}
	return ctx.Err()
}

func serveRetainedOwner(ctx context.Context, front, backend *sctp.SCTPAddr, dir, peerPath string, h *socketHandoff, timeout time.Duration) error {
	listener, err := listenRetained(front)
	if err != nil {
		return err
	}
	defer listener.close()
	var owner *relayOwner
	var standby *net.UnixConn
	defer func() {
		if standby != nil {
			standby.Close()
		}
		if owner != nil {
			owner.file.Close()
		}
	}()
	if h.front == nil {
		log.Printf("N2 HA listening at %s", listener.listener.Addr())
		file, err := listener.accept(ctx)
		if err != nil {
			return err
		}
		*h, err = prepareRetained(ctx, file, backend, timeout)
		if err != nil {
			return err
		}
		for ctx.Err() == nil {
			standby, err = dialStandby(peerPath)
			if err == nil {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
		}
		owner, err = activateRetained(ctx, dir, *h, standby, timeout)
	} else {
		owner, err = acquireRelayOwner(dir, *h)
	}
	if err != nil {
		return err
	}
	log.Printf("N2 HA owner ready; standby retained=%t", standby != nil)
	for ctx.Err() == nil {
		forwardCtx, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		current := standby
		go func() {
			if current == nil {
				done <- forwardRetained(forwardCtx, *h, owner)
			} else {
				done <- runRetained(forwardCtx, h, owner, backend, current, timeout)
			}
		}()
		ticker := time.NewTicker(100 * time.Millisecond)
		var next *net.UnixConn
		resync := false
		for !resync {
			select {
			case err = <-done:
				stop()
				ticker.Stop()
				return err
			case <-ticker.C:
				if current == nil {
					next, _ = dialStandby(peerPath)
					resync = next != nil
				} else {
					resync = controlDisconnected(current)
				}
			}
		}
		stop()
		ticker.Stop()
		err = <-done
		if current != nil {
			current.Close()
			standby = nil
		}
		if !errors.Is(err, context.Canceled) {
			if next != nil {
				next.Close()
			}
			return err
		}
		if next != nil {
			if err = replicateHandoff(next, *h, timeout); err != nil {
				next.Close()
				return err
			}
			standby = next
			log.Printf("N2 HA standby rebuilt")
		} else {
			log.Printf("N2 HA standby lost; retaining sole socket copies")
		}
	}
	return ctx.Err()
}
