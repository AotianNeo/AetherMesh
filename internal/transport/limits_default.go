//go:build !router

package transport

const (
	arqInitCwnd   = 128  // >= 64 packets
	arqMinCwnd    = 32
	arqMaxCwnd    = 4096 // ~5.16 MiB window for high BDP links
	arqTxWinSize  = 8192 // ring size (power of 2, > arqMaxCwnd)
	arqTxWinMask  = arqTxWinSize - 1
	arqRxWinSize  = 8192 // receive window in packets (~10.3 MiB)
	arqRxWinMask  = arqRxWinSize - 1
	arqMaxPending = 4096 // queued chunks waiting to enter flight
)
