//go:build !linux

package main

import (
	"errors"
	"net/netip"
	"time"
)

func arpScan(subnet, int, time.Duration) ([]netip.Addr, error) {
	return nil, errors.New("only supported on Linux")
}
