package main

import (
	"log"
	"syscall"

	"github.com/ebitengine/purego"
)

// time.Since can round short requests to zero on Windows.
var (
	counter   = performanceQuery("QueryPerformanceCounter")
	frequency = performanceQuery("QueryPerformanceFrequency")()
)

func performanceQuery(name string) func() int64 {
	proc := syscall.NewLazyDLL("kernel32.dll").NewProc(name)
	var query func(*int64) int32
	purego.RegisterFunc(&query, proc.Addr())
	return func() int64 {
		var value int64
		if query(&value) == 0 {
			log.Fatal(name, " failed")
		}
		return value
	}
}

func now() int64                  { return counter() }
func elapsedNS(start int64) int64 { return (counter() - start) * 1_000_000_000 / frequency }
