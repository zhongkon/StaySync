package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/visioncyberport/staysync/internal/gateway"
	"github.com/visioncyberport/staysync/internal/ibsg"
	"github.com/visioncyberport/staysync/internal/poller"
	"github.com/visioncyberport/staysync/internal/rezlynx"
	"github.com/visioncyberport/staysync/internal/state"
)

func main() {
	logger := log.New(os.Stdout, "", log.LstdFlags|log.LUTC)

	endpoint := env("REZLYNX_ENDPOINT", "https://pmsws.eu.guestline.net/RLXSoapRouter/rlxsoap.asmx")
	creds := rezlynx.Credentials{
		SiteID:       must("REZLYNX_SITE_ID"),
		InterfaceID:  must("REZLYNX_INTERFACE_ID"),
		OperatorCode: must("REZLYNX_OPERATOR_CODE"),
		Password:     must("REZLYNX_PASSWORD"),
	}
	interval := durEnv("POLL_INTERVAL", 10*time.Second)
	cursorFile := env("CURSOR_FILE", "cursor.txt")

	client := rezlynx.NewClient(endpoint, creds)
	store := state.NewStore()

	// Use the real iBSG adapter when IBSG_BASE_URL is set; otherwise dry-run.
	var adapter gateway.Adapter
	if base := os.Getenv("IBSG_BASE_URL"); base != "" {
		policy := env("IBSG_POLICY", "guest")
		ib := ibsg.New(ibsg.Config{
			BaseURL:    base,
			Policy:     policy,
			Concurrent: intEnv("IBSG_CONCURRENT", 4),
			Logger:     logger,
		})
		if err := ib.Ping(context.Background()); err != nil {
			logger.Printf("WARNING: iBSG not reachable yet (continuing): %v", err)
		} else {
			logger.Printf("iBSG reachable | base=%s policy=%s", base, policy)
		}
		adapter = ib
	} else {
		logger.Printf("IBSG_BASE_URL not set — dry run with LogAdapter")
		adapter = gateway.LogAdapter{Logger: logger}
	}

	p := &poller.Poller{
		Client:     client,
		Adapter:    adapter,
		Store:      store,
		Interval:   interval,
		CursorFile: cursorFile,
		Logger:     logger,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	logger.Printf("starting StaySync | endpoint=%s interval=%s", endpoint, interval)
	if err := p.Run(ctx); err != nil && err != context.Canceled {
		logger.Fatalf("poller stopped: %v", err)
	}
	logger.Printf("shutdown complete")
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func must(key string) string {
	v := os.Getenv(key)
	if v == "" {
		log.Fatalf("missing required env %s", key)
	}
	return v
}

func durEnv(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

func intEnv(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}
