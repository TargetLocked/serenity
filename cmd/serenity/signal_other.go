//go:build !unix

package main

import "os"

// updateSignals make a running server fetch every subscription now.
var updateSignals []os.Signal
