// Package n2relay keeps the gNB-facing SCTP association while reconnecting to
// one logical AMF endpoint.
// shortcut: no UE replication or owner election; integrate both before HA acceptance.
package n2relay

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"syscall"
	"time"

	ngap "github.com/free5gc/ngap/message"
	"github.com/free5gc/sctp"
)

const maxMessage = 262144

type frame struct {
	data   []byte
	stream uint16
	err    error
}

func SocketConfig() *sctp.SocketConfig {
	return &sctp.SocketConfig{
		// Match the lab AMF's receive limit so every advertised stream is forwardable.
		InitMsg:   sctp.InitMsg{NumOstreams: 5, MaxInstreams: 5, MaxAttempts: 2, MaxInitTimeout: 500},
		RtoInfo:   &sctp.RtoInfo{SrtoInitial: 500, SrtoMax: 1500, StroMin: 100},
		AssocInfo: &sctp.AssocInfo{AsocMaxRxt: 7},
	}
}

func Address(value string) (*sctp.SCTPAddr, error) {
	host, portText, err := net.SplitHostPort(value)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid SCTP port %q", portText)
	}
	ip, err := net.ResolveIPAddr("ip4", host)
	if err != nil {
		return nil, err
	}
	return &sctp.SCTPAddr{IPAddrs: []net.IPAddr{*ip}, Port: port}, nil
}

func configure(conn *sctp.SCTPConn) error {
	if err := conn.SubscribeEvents(sctp.SCTP_EVENT_DATA_IO | sctp.SCTP_EVENT_ASSOCIATION | sctp.SCTP_EVENT_SHUTDOWN); err != nil {
		return err
	}
	if err := conn.SetReadBuffer(maxMessage * 2); err != nil {
		return err
	}
	if err := conn.SetReadTimeout(syscall.Timeval{Usec: 200000}); err != nil {
		return err
	}
	return conn.SetWriteTimeout(syscall.Timeval{Sec: 1})
}

// readOne consumes at most one kernel message. An empty frame is a benign
// notification or retry, so retained forwarding can close its dirty boundary.
func readOne(conn *sctp.SCTPConn) frame {
	buf := make([]byte, maxMessage)
	n, info, notification, err := conn.SCTPRead(buf)
	if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
		return frame{}
	}
	if err != nil {
		return frame{err: err}
	}
	if notification != nil {
		switch event := notification.(type) {
		case *sctp.SCTPShutdownEvent:
			return frame{err: io.EOF}
		case *sctp.SCTPAssocChangeEvent:
			if event.State() != sctp.SCTP_COMM_UP {
				return frame{err: io.EOF}
			}
		}
		return frame{}
	}
	if info == nil || info.PPID != ngap.PPID || n <= 0 || n >= maxMessage {
		return frame{err: errors.New("invalid or oversized NGAP SCTP message")}
	}
	if _, err = ngap.Parse(buf[:n]); err != nil {
		return frame{err: fmt.Errorf("invalid NGAP: %w", err)}
	}
	return frame{data: buf[:n], stream: info.Stream}
}

func read(ctx context.Context, conn *sctp.SCTPConn) frame {
	for ctx.Err() == nil {
		packet := readOne(conn)
		if packet.err != nil || len(packet.data) > 0 {
			return packet
		}
	}
	return frame{err: ctx.Err()}
}

func write(conn *sctp.SCTPConn, packet frame) error {
	n, err := conn.SCTPWrite(packet.data, &sctp.SndRcvInfo{PPID: ngap.PPID, Stream: packet.stream})
	if err == nil && n != len(packet.data) {
		return io.ErrShortWrite
	}
	return err
}

func receive(ctx context.Context, conn *sctp.SCTPConn) <-chan frame {
	// Bound queued signalling while the backend is unavailable.
	ch := make(chan frame, 16)
	go func() {
		for {
			packet := read(ctx, conn)
			select {
			case ch <- packet:
			case <-ctx.Done():
				return
			}
			if packet.err != nil {
				return
			}
		}
	}()
	return ch
}

func connect(ctx context.Context, local, address *sctp.SCTPAddr, setup frame, expected []byte) (*sctp.SCTPConn, frame, error) {
	return connectConfigured(ctx, local, address, setup, expected, SocketConfig())
}

func connectConfigured(ctx context.Context, local, address *sctp.SCTPAddr, setup frame, expected []byte, cfg *sctp.SocketConfig) (*sctp.SCTPConn, frame, error) {
	var lastErr error
	for ctx.Err() == nil {
		conn, err := cfg.Dial("sctp", local, address)
		if err == nil {
			err = configure(conn)
			if err == nil {
				err = write(conn, setup)
			}
			if err == nil {
				response := read(ctx, conn)
				err = response.err
				if err == nil {
					decoded, _ := ngap.Parse(response.data)
					if _, ok := decoded.(*ngap.NGSetupResponse); !ok {
						conn.Close()
						return nil, frame{}, errors.New("backend did not accept NG Setup")
					}
					// A replacement must represent the same logical AMF. Do not
					// hide changed GUAMIs/capabilities from the existing gNB.
					if expected != nil && !bytes.Equal(expected, response.data) {
						conn.Close()
						return nil, frame{}, errors.New("replacement AMF NG Setup response changed")
					}
					return conn, response, nil
				}
			}
			conn.Close()
		}
		lastErr = err
		select {
		case <-ctx.Done():
		case <-time.After(100 * time.Millisecond):
		}
	}
	return nil, frame{}, fmt.Errorf("AMF reconnect failed: %v: %w", lastErr, ctx.Err())
}

// Relay owns front and closes it on return. The backend must restore UE/NAS
// state before accepting NG Setup. In-flight UE messages are never replayed.
func Relay(parent context.Context, front *sctp.SCTPConn, backend *sctp.SCTPAddr, timeout time.Duration) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	defer front.Close()
	if timeout <= 0 {
		return errors.New("recovery timeout must be positive")
	}
	if err := configure(front); err != nil {
		return err
	}
	setupCtx, setupCancel := context.WithTimeout(ctx, timeout)
	setup := read(setupCtx, front)
	setupCancel()
	if setup.err != nil {
		return setup.err
	}
	decoded, _ := ngap.Parse(setup.data)
	if _, ok := decoded.(*ngap.NGSetupRequest); !ok || setup.stream != 0 {
		return errors.New("first message must be NG Setup Request on stream 0")
	}
	connectCtx, connectCancel := context.WithTimeout(ctx, timeout)
	// An unbound SCTP socket advertises every Pod interface, defeating the
	// AMF's fixed relay identity check on a secondary network.
	localAddr, ok := front.LocalAddr().(*sctp.SCTPAddr)
	if !ok || localAddr == nil {
		connectCancel()
		return errors.New("gNB SCTP association closed before backend connection")
	}
	local := *localAddr
	local.Port = 0
	back, response, err := connect(connectCtx, &local, backend, setup, nil)
	connectCancel()
	if err != nil {
		return err
	}
	defer func() {
		if back != nil {
			back.Close()
		}
	}()
	if err = write(front, response); err != nil {
		return err
	}
	frontCh := receive(ctx, front)
	backCtx, backCancel := context.WithCancel(ctx)
	defer func() { backCancel() }()
	backCh := receive(backCtx, back)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case packet := <-frontCh:
			if packet.err != nil {
				return packet.err
			}
			if err = write(back, packet); err != nil {
				// Delivery is ambiguous: never resend protected NAS blindly.
				return fmt.Errorf("backend write failed: %w", err)
			}
		case packet := <-backCh:
			if packet.err == nil {
				if err = write(front, packet); err != nil {
					return err
				}
				continue
			}
			log.Printf("N2 backend disconnected; retaining gNB association")
			backCancel()
			back.Close()
			back = nil
			connectCtx, connectCancel = context.WithTimeout(ctx, timeout)
			back, _, err = connect(connectCtx, &local, backend, setup, response.data)
			connectCancel()
			if err != nil {
				return err
			}
			backCtx, backCancel = context.WithCancel(ctx)
			backCh = receive(backCtx, back)
			log.Printf("N2 backend reconnected; NG Setup replay complete")
		}
	}
}
