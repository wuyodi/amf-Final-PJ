package n2relay

import (
	"bytes"
	"context"
	"encoding/hex"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/free5gc/ngap/aper"
	"github.com/free5gc/ngap/ie"
	ngap "github.com/free5gc/ngap/message"
	"github.com/free5gc/sctp"
)

// NG Setup wire fixtures from github.com/free5gc/ngap/message's codec tests.
const setupHex = "00150043000004001b0009001330015000000000005240110700676e622e73706972656e742e636f6d006600150000000001001330010001100801020310081122330015400100"
const responseHex = "20150031000004000100050100414d46006000080000133001cafe0000564001ff0050001000133001000110080102031008112233"

func fixture(t *testing.T, value string) frame {
	t.Helper()
	data, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ngap.Parse(data); err != nil {
		t.Fatal(err)
	}
	return frame{data: data}
}

func listen(t *testing.T) *sctp.SCTPListener {
	t.Helper()
	l, err := SocketConfig().Listen("sctp", &sctp.SCTPAddr{IPAddrs: []net.IPAddr{{IP: net.IPv4(127, 0, 0, 1)}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func accept(t *testing.T, listener *sctp.SCTPListener) *sctp.SCTPConn {
	t.Helper()
	conn, err := listener.AcceptSCTP(3000)
	if err != nil || conn == nil {
		t.Fatalf("accept: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	if err = configure(conn); err != nil {
		t.Fatal(err)
	}
	return conn
}

func send(t *testing.T, conn *sctp.SCTPConn, packet frame) {
	t.Helper()
	if err := write(conn, packet); err != nil {
		t.Fatal(err)
	}
}

func expect(t *testing.T, ctx context.Context, conn *sctp.SCTPConn, want frame) {
	t.Helper()
	got := read(ctx, conn)
	if got.err != nil || got.stream != want.stream || !bytes.Equal(got.data, want.data) {
		t.Fatalf("unexpected frame: stream=%d err=%v data=%x", got.stream, got.err, got.data)
	}
}

func startRelay(t *testing.T) (context.Context, *sctp.SCTPConn, *sctp.SCTPListener, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	t.Cleanup(cancel)
	backListener, frontListener := listen(t), listen(t)
	gnb, err := SocketConfig().Dial("sctp", nil, frontListener.Addr().(*sctp.SCTPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { gnb.Close() })
	if err = configure(gnb); err != nil {
		t.Fatal(err)
	}
	front := accept(t, frontListener)
	done := make(chan error, 1)
	go func() { done <- Relay(ctx, front, backListener.Addr().(*sctp.SCTPAddr), 2*time.Second) }()
	return ctx, gnb, backListener, done
}

func TestReconnectPreservesFrontAssociationAndStream(t *testing.T) {
	ctx, gnb, listener, _ := startRelay(t)
	setup, response := fixture(t, setupHex), fixture(t, responseHex)
	send(t, gnb, setup)
	first := accept(t, listener)
	if got := first.RemoteAddr().(*sctp.SCTPAddr).IPAddrs; len(got) != 1 || !got[0].IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("backend advertised unrelated interfaces: %v", got)
	}
	expect(t, ctx, first, setup)
	send(t, first, response)
	expect(t, ctx, gnb, response)
	first.Close()
	second := accept(t, listener)
	if got := second.RemoteAddr().(*sctp.SCTPAddr).IPAddrs; len(got) != 1 || !got[0].IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("reconnected backend advertised unrelated interfaces: %v", got)
	}
	expect(t, ctx, second, setup)
	send(t, second, response)
	data, err := (&ngap.DownlinkNASTransport{
		AMFUENGAPID: &ie.AMFUENGAPID{Value: 1},
		RANUENGAPID: &ie.RANUENGAPID{Value: 7},
		NASPDU:      &ie.NASPDU{Value: aper.OctetString{0x7e, 0, 0x42}},
	}).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	packet := frame{data: data, stream: 4}
	send(t, second, packet)
	// The replayed setup response must be consumed by the relay. The next
	// packet on this SAME gNB socket is the NAS message on its original stream.
	expect(t, ctx, gnb, packet)
}

func TestChangedAMFIdentityClosesRelay(t *testing.T) {
	ctx, gnb, listener, done := startRelay(t)
	setup, response := fixture(t, setupHex), fixture(t, responseHex)
	send(t, gnb, setup)
	first := accept(t, listener)
	expect(t, ctx, first, setup)
	send(t, first, response)
	expect(t, ctx, gnb, response)
	first.Close()
	second := accept(t, listener)
	expect(t, ctx, second, setup)
	changed := frame{data: bytes.Replace(response.data, []byte("AMF"), []byte("BMF"), 1)}
	send(t, second, changed)
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "response changed") {
			t.Fatalf("got %v", err)
		}
	case <-ctx.Done():
		t.Fatal("relay did not reject replacement identity")
	}
}

func TestRejectsNonSetupFirstMessage(t *testing.T) {
	ctx, gnb, _, done := startRelay(t)
	send(t, gnb, fixture(t, responseHex))
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "first message") {
			t.Fatalf("got %v", err)
		}
	case <-ctx.Done():
		t.Fatal("relay did not reject invalid first message")
	}
}
