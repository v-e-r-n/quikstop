package quikstop

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/v-e-r-n/quikstop/core"
)

// ListenAndServeGracefully boots the server in the background and intercepts
// SIGINT/SIGTERM to safely flush connections before shutting down.
// Returns any listen or graceful-shutdown error so callers can run deferred cleanups.
func ListenAndServeGracefully(srv *http.Server, shutdownTimeout time.Duration) error {
	if srv == nil {
		return errors.New("quikstop: http.Server must not be nil")
	}
	if shutdownTimeout <= 0 {
		shutdownTimeout = 5 * time.Second
	}
	errCh := make(chan error, 1)
	go func() {
		core.Logger().Info("Server listening", "addr", srv.Addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			core.Logger().Error("Server failed to listen", "error", err)
			errCh <- err
			return
		}
		errCh <- nil
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stop)

	select {
	case err := <-errCh:
		return err
	case <-stop:
	}

	core.Logger().Info("Shutting down server gracefully...")
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()

	if err := srv.Shutdown(ctx); err != nil {
		core.Logger().Error("Server graceful shutdown failed", "error", err)
		return err
	}
	core.Logger().Info("Server stopped successfully")
	return nil
}
