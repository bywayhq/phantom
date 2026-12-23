//go:build !windows

package main

import "time"

func now() time.Time                  { return time.Now() }
func elapsedNS(start time.Time) int64 { return time.Since(start).Nanoseconds() }
