//go:build router

package transport

const (
	arqInitCwnd       = 32
	arqMinCwnd        = 16
	arqMaxCwnd        = 256 // ~322 KiB window (plenty for router relay, prevents OOM)
	arqTxWinSize      = 512 // ring size (power of 2, > arqMaxCwnd)
	arqTxWinMask      = arqTxWinSize - 1
	arqRxWinSize      = 512 // ~645 KiB receive window
	arqRxWinMask      = arqRxWinSize - 1
	arqMaxPending     = 256
	tcpSocketBufBytes = 256 << 10 // 256 KiB socket buffer cap for low-RAM routers
	tcpReaderBufBytes = 32 << 10
)
