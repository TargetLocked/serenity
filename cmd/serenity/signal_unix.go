//go:build unix

package main

import (
	"os"
	"syscall"
)

// updateSignals make a running server fetch every subscription now.
var updateSignals = []os.Signal{syscall.SIGUSR1}
