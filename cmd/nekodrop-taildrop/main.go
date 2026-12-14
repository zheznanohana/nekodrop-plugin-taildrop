package main

import (
	"context"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/zheznanohana/nekodrop-plugin-taildrop/internal/npp"
	"github.com/zheznanohana/nekodrop-plugin-taildrop/internal/taildrop"
)

func parseArgs(args []string) taildrop.Options {
	var opts taildrop.Options
	for i := 0; i < len(args); i++ {
		arg := args[i]
		key, val, hasEq := strings.Cut(arg, "=")
		nextVal := func() string {
			if hasEq {
				return val
			}
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}

		switch key {
		case "--address":
			opts.Address = nextVal()
		case "--name":
			opts.DeviceName = nextVal()
		case "--folder":
			opts.SaveFolder = nextVal()
		case "--prefix":
			if n, err := strconv.Atoi(nextVal()); err == nil {
				opts.Prefix = n
			}
		case "--data":
			opts.DataFolder = nextVal()
		default:
			// Ignore unknown flags safely per NPP-User v3 contract.
			if !hasEq && strings.HasPrefix(key, "--") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") {
				i++
			}
		}
	}
	return opts
}

func main() {
	opts := parseArgs(os.Args[1:])
	redactor := npp.NewSecretRedactor()
	logger := npp.NewLogger(os.Stderr, redactor)
	bridge := npp.NewBridge(os.Stdin, os.Stdout, logger)

	if opts.DataFolder != "" {
		if err := taildrop.PrepareAppContainerEnv(opts.DataFolder); err != nil {
			logger.Printf("prepare environment failed: %v", err)
		}
	} else {
		taildrop.ClearAuthKeyEnv()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	svc := taildrop.NewService(opts, bridge, logger, redactor, nil)
	if err := svc.Run(ctx); err != nil {
		logger.Printf("taildrop service exited with error: %v", err)
		os.Exit(1)
	}
}
