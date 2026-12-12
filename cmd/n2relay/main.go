package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/free5gc/amf/internal/n2relay"
)

func main() {
	listen := flag.String("listen", "127.0.0.19:38412", "gNB-facing IPv4 SCTP endpoint")
	backend := flag.String("backend", "127.0.0.18:38412", "single logical active AMF endpoint")
	timeout := flag.Duration("recovery-timeout", 10*time.Second, "maximum wait for backend NG Setup")
	haDir := flag.String("ha-dir", "", "private shared state directory for single-gNB local relay HA")
	haSlot := flag.String("ha-slot", "", "local HA process slot: a or b")
	flag.Parse()
	if *timeout <= 0 {
		log.Fatal("recovery-timeout must be positive")
	}
	frontAddr, err := n2relay.Address(*listen)
	if err != nil {
		log.Fatal(err)
	}
	backAddr, err := n2relay.Address(*backend)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *haDir != "" || *haSlot != "" {
		if err = n2relay.ServeRetained(ctx, frontAddr, backAddr, *haDir, *haSlot, *timeout); err != nil && !errors.Is(err, context.Canceled) {
			log.Fatal(err)
		}
		return
	}
	listener, err := n2relay.SocketConfig().Listen("sctp", frontAddr)
	if err != nil {
		log.Fatal(err)
	}
	go func() { <-ctx.Done(); listener.Close() }()
	log.Printf("N2 relay listening at %s; backend %s", *listen, *backend)
	var wg sync.WaitGroup
	slots := make(chan struct{}, 32)
	for ctx.Err() == nil {
		conn, err := listener.AcceptSCTP(-1)
		if err != nil || conn == nil {
			if ctx.Err() != nil {
				break
			}
			log.Printf("accept: %v", err)
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			if err := n2relay.Relay(ctx, conn, backAddr, *timeout); err != nil {
				log.Printf("N2 association ended: %v", err)
			}
		}()
	}
	wg.Wait()
}
