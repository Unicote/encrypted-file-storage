package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	fileserver "crypto-project/internal/server"
)

func main() {
	address := flag.String("addr", "127.0.0.1:8080", "HTTP server address")
	dataDir := flag.String("data", "data", "data directory")
	certificate := flag.String("tls-cert", "", "TLS certificate in PEM format")
	privateKey := flag.String("tls-key", "", "TLS private key in PEM format")
	flag.Parse()

	host, _, err := net.SplitHostPort(*address)
	if err != nil {
		log.Fatal(err)
	}
	if (*certificate == "") != (*privateKey == "") {
		log.Fatal("TLS requires both -tls-cert and -tls-key")
	}
	if *certificate == "" && !net.ParseIP(host).IsLoopback() && host != "localhost" {
		log.Fatal("TLS is required for non-loopback addresses")
	}

	store, err := fileserver.New(*dataDir)
	if err != nil {
		log.Fatal(err)
	}
	defer store.Close()

	server := &http.Server{
		Addr:              *address,
		Handler:           store.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       time.Minute,
	}
	listener, err := net.Listen("tcp", *address)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	result := make(chan error, 1)
	go func() {
		if *certificate != "" {
			result <- server.ServeTLS(listener, *certificate, *privateKey)
			return
		}
		result <- server.Serve(listener)
	}()
	log.Printf("Server listening on %s", listener.Addr())
	select {
	case err := <-result:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			log.Print(err)
			_ = server.Close()
		}
	}
}
