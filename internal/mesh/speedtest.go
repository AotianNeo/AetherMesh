package mesh

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"aethermesh/internal/protocol"
)

const (
	speedtestAddrPrefix      = "__aether_speedtest__:"
	speedtestMaxBytesPerConn = 512 << 20 // 512 MiB cap per stream to bound resource use
	speedtestChunkBytes      = 64 * 1024
)

var (
	speedtestPatternOnce sync.Once
	speedtestPatternBuf  []byte
	speedtestUploadMagic = [4]byte{'A', 'S', 'T', 'U'}
)

func getSpeedtestPattern() []byte {
	speedtestPatternOnce.Do(func() {
		// Deterministic incompressible-looking PRNG pattern (xorshift64*) reused zero-copy across all streams.
		buf := make([]byte, speedtestChunkBytes)
		var x uint64 = 0x9e3779b97f4a7c15
		for i := 0; i < len(buf); i += 8 {
			x ^= x >> 12
			x ^= x << 25
			x ^= x >> 27
			binary.LittleEndian.PutUint64(buf[i:], x*2685821657736338717)
		}
		speedtestPatternBuf = buf
	})
	return speedtestPatternBuf
}

type speedtestDummyAddr string

func (a speedtestDummyAddr) Network() string { return "aether-speedtest" }
func (a speedtestDummyAddr) String() string  { return string(a) }

// isSpeedtestAddress reports whether addr targets AetherMesh's built-in in-memory speedtest endpoint.
func isSpeedtestAddress(addr string) bool {
	return strings.HasPrefix(addr, speedtestAddrPrefix)
}

// newSpeedtestVirtualConn constructs an in-memory net.Conn for zero-disk, zero-port
// Mesh speed testing. Supported formats:
//   - __aether_speedtest__:dl:<bytes>  (emits up to <bytes> pseudorandom data then EOF)
//   - __aether_speedtest__:ul:<bytes>  (discards incoming bytes and emits 16-byte server rx progress frames)
func newSpeedtestVirtualConn(addr string) (net.Conn, error) {
	rest := strings.TrimPrefix(addr, speedtestAddrPrefix)
	parts := strings.Split(rest, ":")
	if len(parts) < 2 {
		return nil, fmt.Errorf("invalid speedtest address %q", addr)
	}
	mode := parts[0]
	n, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || n <= 0 {
		return nil, fmt.Errorf("invalid speedtest byte budget in %q", addr)
	}
	if n > speedtestMaxBytesPerConn {
		n = speedtestMaxBytesPerConn
	}
	switch mode {
	case "dl":
		dl := &speedtestDLConn{
			addr:    speedtestDummyAddr(addr),
			pattern: getSpeedtestPattern(),
		}
		dl.remaining.Store(n)
		return dl, nil
	case "ul":
		return &speedtestULConn{
			addr:   speedtestDummyAddr(addr),
			target: n,
			doneCh: make(chan struct{}),
		}, nil
	default:
		return nil, fmt.Errorf("unknown speedtest mode %q", mode)
	}
}

type speedtestDLConn struct {
	addr      speedtestDummyAddr
	remaining atomic.Int64
	pattern   []byte
	closed    atomic.Bool
}

func (c *speedtestDLConn) Read(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	for {
		rem := c.remaining.Load()
		if rem <= 0 {
			return 0, io.EOF
		}
		n := len(p)
		if int64(n) > rem {
			n = int(rem)
		}
		if n > len(c.pattern) {
			n = len(c.pattern)
		}
		if c.remaining.CompareAndSwap(rem, rem-int64(n)) {
			copy(p[:n], c.pattern[:n])
			return n, nil
		}
	}
}

func (c *speedtestDLConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	return len(p), nil
}

func (c *speedtestDLConn) Close() error {
	c.closed.Store(true)
	return nil
}
func (c *speedtestDLConn) LocalAddr() net.Addr                { return c.addr }
func (c *speedtestDLConn) RemoteAddr() net.Addr               { return c.addr }
func (c *speedtestDLConn) SetDeadline(t time.Time) error      { return nil }
func (c *speedtestDLConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *speedtestDLConn) SetWriteDeadline(t time.Time) error { return nil }

type speedtestULConn struct {
	addr     speedtestDummyAddr
	target   int64
	received atomic.Int64
	closed   atomic.Bool
	doneOnce sync.Once
	doneCh   chan struct{}
	readMu   sync.Mutex
	pending  []byte
	finalOut bool
	lastSent atomic.Int64
}

func (c *speedtestULConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	tot := c.received.Add(int64(len(p)))
	if tot >= c.target {
		c.doneOnce.Do(func() { close(c.doneCh) })
	}
	return len(p), nil
}

func (c *speedtestULConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	if c.finalOut {
		return 0, io.EOF
	}
	emit := func(final bool) (int, error) {
		var frame [16]byte
		copy(frame[0:4], speedtestUploadMagic[:])
		if final {
			frame[4] = 1
		}
		rx := c.received.Load()
		binary.BigEndian.PutUint64(frame[8:16], uint64(rx))
		c.lastSent.Store(rx)
		if final {
			c.finalOut = true
		}
		n := copy(p, frame[:])
		if n < len(frame) {
			c.pending = append(c.pending[:0], frame[n:]...)
		}
		return n, nil
	}

	if c.closed.Load() {
		return emit(true)
	}
	select {
	case <-c.doneCh:
		return emit(true)
	default:
	}

	timer := time.NewTimer(180 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-c.doneCh:
		return emit(true)
	case <-timer.C:
		if c.closed.Load() {
			return emit(true)
		}
		return emit(false)
	}
}

func (c *speedtestULConn) Close() error {
	c.closed.Store(true)
	c.doneOnce.Do(func() { close(c.doneCh) })
	return nil
}
func (c *speedtestULConn) LocalAddr() net.Addr                { return c.addr }
func (c *speedtestULConn) RemoteAddr() net.Addr               { return c.addr }
func (c *speedtestULConn) SetDeadline(t time.Time) error      { return nil }
func (c *speedtestULConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *speedtestULConn) SetWriteDeadline(t time.Time) error { return nil }

// SpeedTestOptions configures an end-to-end Mesh speed test against a peer.
type SpeedTestOptions struct {
	Streams        int           `json:"streams,omitempty"`           // concurrent streams for multi-DL & UL (default 4, max 8)
	Duration       time.Duration `json:"-"`                           // per-phase time cap (default 5s)
	DurationSec    int           `json:"duration_sec,omitempty"`      // JSON-friendly seconds override
	MaxMBPerStream int           `json:"max_mb_per_stream,omitempty"` // per-stream byte budget in MiB (default 64)
	PingCount      int           `json:"ping_count,omitempty"`        // RTT probe iterations (default 4)
	SkipUpload     bool          `json:"skip_upload,omitempty"`
}

// SpeedTestPhaseResult holds measured throughput for one transfer phase.
type SpeedTestPhaseResult struct {
	Streams    int     `json:"streams"`
	Bytes      int64   `json:"bytes"`
	DurationMs int64   `json:"duration_ms"`
	Mbps       float64 `json:"mbps"`
	MBps       float64 `json:"mb_per_sec"`
	Error      string  `json:"error,omitempty"`
}

// SpeedTestProgress is emitted during RunSpeedTest so GUIs/CLIs can stream live stats.
type SpeedTestProgress struct {
	Phase      string  `json:"phase"` // ping | dl_single | dl_multi | ul_multi | done
	Step       int     `json:"step"`  // 1..4
	Percent    int     `json:"percent"`
	Message    string  `json:"message"`
	LiveMbps   float64 `json:"live_mbps"`
	LiveMBps   float64 `json:"live_mb_per_sec"`
	BytesSoFar int64   `json:"bytes_so_far"`
	Partial    *SpeedTestResult
}

// SpeedTestResult captures the full end-to-end benchmark between this node and a remote peer.
type SpeedTestResult struct {
	Target      string               `json:"target"`
	RemoteOS    string               `json:"remote_os,omitempty"`
	RemoteArch  string               `json:"remote_arch,omitempty"`
	Direct      bool                 `json:"direct"`
	Transport   string               `json:"transport,omitempty"`
	PoolSize    int                  `json:"pool_size"`
	Hops        int                  `json:"hops"`
	Via         []string             `json:"via,omitempty"`
	PingMinMs   float64              `json:"ping_min_ms"`
	PingAvgMs   float64              `json:"ping_avg_ms"`
	PingMaxMs   float64              `json:"ping_max_ms"`
	JitterMs    float64              `json:"jitter_ms"`
	SingleDL    SpeedTestPhaseResult `json:"single_dl"`
	MultiDL     SpeedTestPhaseResult `json:"multi_dl"`
	MultiUL     SpeedTestPhaseResult `json:"multi_ul"`
	TotalDurMs  int64                `json:"total_duration_ms"`
	StartedAtMs int64                `json:"started_at_ms"`
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func calcRates(bytes int64, dur time.Duration) (mbps float64, mbpsBytes float64) {
	sec := dur.Seconds()
	if sec <= 0.001 || bytes <= 0 {
		return 0, 0
	}
	mbpsBytes = float64(bytes) / (1024.0 * 1024.0) / sec
	mbps = float64(bytes) * 8.0 / 1_000_000.0 / sec
	return round2(mbps), round2(mbpsBytes)
}

// RunSpeedTest executes a 4-stage zero-disk speed benchmark (RTT -> 1-Stream DL -> N-Stream DL -> N-Stream UL)
// directly over AetherMesh's encrypted tunnel to targetNode.
func (n *Node) RunSpeedTest(ctx context.Context, targetNode string, opts SpeedTestOptions, onProgress func(SpeedTestProgress)) (*SpeedTestResult, error) {
	if strings.TrimSpace(targetNode) == "" {
		return nil, errors.New("target node is required")
	}
	streams := opts.Streams
	if streams <= 0 {
		streams = 4
	}
	if streams > 8 {
		streams = 8
	}
	dur := opts.Duration
	if dur <= 0 && opts.DurationSec > 0 {
		dur = time.Duration(opts.DurationSec) * time.Second
	}
	if dur <= 0 {
		dur = 5 * time.Second
	}
	if dur > 30*time.Second {
		dur = 30 * time.Second
	}
	maxMB := opts.MaxMBPerStream
	if maxMB <= 0 {
		maxMB = 64
	}
	if maxMB > 256 {
		maxMB = 256
	}
	pingCount := opts.PingCount
	if pingCount <= 0 {
		pingCount = 4
	}
	if pingCount > 10 {
		pingCount = 10
	}

	startAll := time.Now()
	res := &SpeedTestResult{
		Target:      targetNode,
		StartedAtMs: startAll.UnixMilli(),
	}

	// Capture live peer link metadata (direct/transport/pool_size/hops).
	for _, p := range n.Peers() {
		if p.NodeID == targetNode {
			res.RemoteOS = p.OS
			res.RemoteArch = p.Arch
			res.Direct = p.Direct
			res.Transport = p.Transport
			res.PoolSize = p.PoolSize
			res.Hops = p.Hops
			break
		}
	}

	emit := func(phase string, step, pct int, msg string, liveMbps, liveMBps float64, bytesSoFar int64) {
		if onProgress == nil {
			return
		}
		snap := *res
		onProgress(SpeedTestProgress{
			Phase:      phase,
			Step:       step,
			Percent:    pct,
			Message:    msg,
			LiveMbps:   liveMbps,
			LiveMBps:   liveMBps,
			BytesSoFar: bytesSoFar,
			Partial:    &snap,
		})
	}

	// Stage 1: RTT & Jitter probes via lightweight SysInfo RPC.
	emit("ping", 1, 5, fmt.Sprintf("正在探测到 %s 的延迟与链路状态...", targetNode), 0, 0, 0)
	var rtts []float64
	for i := 0; i < pingCount; i++ {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		pCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		t0 := time.Now()
		var sys protocol.SysInfoResponse
		via, err := n.Call(pCtx, targetNode, protocol.MethodSysInfo, map[string]any{}, &sys)
		cancel()
		if err != nil {
			if i == 0 {
				return res, fmt.Errorf("无法连通目标节点 %s: %w", targetNode, err)
			}
			continue
		}
		rttMs := float64(time.Since(t0).Microseconds()) / 1000.0
		rtts = append(rtts, rttMs)
		if len(via) > 0 {
			res.Via = via
		}
		if res.RemoteOS == "" && sys.OS != "" {
			res.RemoteOS = sys.OS
			res.RemoteArch = sys.Arch
		}
		emit("ping", 1, 5+((i+1)*10)/pingCount, fmt.Sprintf("延迟探测 %d/%d：%.1f ms", i+1, pingCount, rttMs), 0, 0, 0)
	}
	if len(rtts) > 0 {
		minR, maxR, sumR := rtts[0], rtts[0], 0.0
		for _, r := range rtts {
			if r < minR {
				minR = r
			}
			if r > maxR {
				maxR = r
			}
			sumR += r
		}
		avgR := sumR / float64(len(rtts))
		jitterSum := 0.0
		for i := 1; i < len(rtts); i++ {
			jitterSum += math.Abs(rtts[i] - rtts[i-1])
		}
		res.PingMinMs = round2(minR)
		res.PingAvgMs = round2(avgR)
		res.PingMaxMs = round2(maxR)
		if len(rtts) > 1 {
			res.JitterMs = round2(jitterSum / float64(len(rtts)-1))
		}
	}

	// Refresh PoolSize in case dialing/SysInfo triggered TCP pool top-up.
	for _, p := range n.Peers() {
		if p.NodeID == targetNode {
			res.Direct = p.Direct
			res.Transport = p.Transport
			res.PoolSize = p.PoolSize
			res.Hops = p.Hops
			break
		}
	}

	perStreamBytes := int64(maxMB) << 20

	// Stage 2: 1-Stream Download
	emit("dl_single", 2, 18, "正在测试单流下载吞吐...", 0, 0, 0)
	singleDL, err := n.runSpeedTestDownload(ctx, targetNode, 1, perStreamBytes, dur, func(bytes int64, elapsed time.Duration) {
		mbps, mbpsB := calcRates(bytes, elapsed)
		frac := math.Min(1.0, elapsed.Seconds()/dur.Seconds())
		emit("dl_single", 2, 18+int(frac*26), fmt.Sprintf("单流下载测速中：%.1f Mbps (%.2f MB/s)", mbps, mbpsB), mbps, mbpsB, bytes)
	})
	res.SingleDL = singleDL
	if err != nil {
		res.SingleDL.Error = err.Error()
		if strings.Contains(err.Error(), "no such host") || strings.Contains(err.Error(), "missing port") || strings.Contains(err.Error(), "remote dial __aether_speedtest__") {
			return res, fmt.Errorf("对端节点 %s 尚未升级到支持内置测速的版本（请先更新对端 AetherMesh）", targetNode)
		}
		return res, err
	}

	// Stage 3: Multi-Stream Download
	if streams > 1 {
		// Brief drain window so previous single-stream close frame settles before multi-stream starts.
		select {
		case <-time.After(350 * time.Millisecond):
		case <-ctx.Done():
			return res, ctx.Err()
		}
		emit("dl_multi", 3, 46, fmt.Sprintf("正在测试 %d 路并发下载吞吐...", streams), 0, 0, 0)
		multiDL, merr := n.runSpeedTestDownload(ctx, targetNode, streams, perStreamBytes, dur, func(bytes int64, elapsed time.Duration) {
			mbps, mbpsB := calcRates(bytes, elapsed)
			frac := math.Min(1.0, elapsed.Seconds()/dur.Seconds())
			emit("dl_multi", 3, 46+int(frac*26), fmt.Sprintf("%d 路并发下载中：%.1f Mbps (%.2f MB/s)", streams, mbps, mbpsB), mbps, mbpsB, bytes)
		})
		res.MultiDL = multiDL
		if merr != nil {
			res.MultiDL.Error = merr.Error()
			if ctx.Err() != nil {
				return res, ctx.Err()
			}
		}
	} else {
		res.MultiDL = res.SingleDL
	}

	// Stage 4: Multi-Stream Upload (server-confirmed received bytes)
	if !opts.SkipUpload {
		select {
		case <-time.After(350 * time.Millisecond):
		case <-ctx.Done():
			return res, ctx.Err()
		}
		ulStreams := streams
		emit("ul_multi", 4, 74, fmt.Sprintf("正在测试 %d 路并发上传吞吐...", ulStreams), 0, 0, 0)
		multiUL, uerr := n.runSpeedTestUpload(ctx, targetNode, ulStreams, perStreamBytes, dur, func(bytes int64, elapsed time.Duration) {
			mbps, mbpsB := calcRates(bytes, elapsed)
			frac := math.Min(1.0, elapsed.Seconds()/dur.Seconds())
			emit("ul_multi", 4, 74+int(frac*24), fmt.Sprintf("%d 路并发上传中：%.1f Mbps (%.2f MB/s)", ulStreams, mbps, mbpsB), mbps, mbpsB, bytes)
		})
		res.MultiUL = multiUL
		if uerr != nil {
			res.MultiUL.Error = uerr.Error()
			if ctx.Err() != nil {
				return res, ctx.Err()
			}
		}
	}
	if ctx.Err() != nil {
		return res, ctx.Err()
	}

	res.TotalDurMs = time.Since(startAll).Milliseconds()
	// Refresh final PoolSize after full load.
	for _, p := range n.Peers() {
		if p.NodeID == targetNode {
			res.PoolSize = p.PoolSize
			res.Transport = p.Transport
			res.Direct = p.Direct
			break
		}
	}
	emit("done", 4, 100, fmt.Sprintf("测速完成：并发下载 %.1f Mbps · 单流 %.1f Mbps · 上传 %.1f Mbps · RTT %.1f ms",
		res.MultiDL.Mbps, res.SingleDL.Mbps, res.MultiUL.Mbps, res.PingAvgMs), res.MultiDL.Mbps, res.MultiDL.MBps, res.MultiDL.Bytes)
	return res, nil
}

func (n *Node) runSpeedTestDownload(
	ctx context.Context,
	targetNode string,
	streams int,
	perStreamBytes int64,
	dur time.Duration,
	onTick func(bytes int64, elapsed time.Duration),
) (SpeedTestPhaseResult, error) {
	phaseCtx, cancel := context.WithTimeout(ctx, dur+12*time.Second)
	defer cancel()

	addr := fmt.Sprintf("%sdl:%d", speedtestAddrPrefix, perStreamBytes)
	conns := make([]io.ReadWriteCloser, 0, streams)
	var firstErr error
	var openMu sync.Mutex
	var openWG sync.WaitGroup
	for i := 0; i < streams; i++ {
		openWG.Add(1)
		go func() {
			defer openWG.Done()
			dCtx, dCancel := context.WithTimeout(phaseCtx, 10*time.Second)
			defer dCancel()
			s, err := n.DialTCP(dCtx, targetNode, addr)
			openMu.Lock()
			defer openMu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			conns = append(conns, s)
		}()
	}
	openWG.Wait()
	if len(conns) == 0 {
		if firstErr == nil {
			firstErr = errors.New("no download stream opened")
		}
		return SpeedTestPhaseResult{Streams: streams}, firstErr
	}

	var totalBytes atomic.Int64
	start := time.Now()
	stopTimer := time.AfterFunc(dur, func() {
		for _, c := range conns {
			_ = c.Close()
		}
	})
	defer stopTimer.Stop()

	tickStop := make(chan struct{})
	var tickWG sync.WaitGroup
	if onTick != nil {
		tickWG.Add(1)
		go func() {
			defer tickWG.Done()
			tk := time.NewTicker(250 * time.Millisecond)
			defer tk.Stop()
			for {
				select {
				case <-tickStop:
					return
				case <-tk.C:
					onTick(totalBytes.Load(), time.Since(start))
				}
			}
		}()
	}

	var wg sync.WaitGroup
	for _, c := range conns {
		conn := c
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer conn.Close()
			buf := make([]byte, speedtestChunkBytes)
			for {
				nr, rerr := conn.Read(buf)
				if nr > 0 {
					totalBytes.Add(int64(nr))
				}
				if rerr != nil {
					return
				}
			}
		}()
	}

	doneWait := make(chan struct{})
	go func() {
		wg.Wait()
		close(doneWait)
	}()

	select {
	case <-doneWait:
	case <-phaseCtx.Done():
		for _, c := range conns {
			_ = c.Close()
		}
		<-doneWait
	}
	close(tickStop)
	tickWG.Wait()

	elapsed := time.Since(start)
	got := totalBytes.Load()
	mbps, mbpsB := calcRates(got, elapsed)
	out := SpeedTestPhaseResult{
		Streams:    len(conns),
		Bytes:      got,
		DurationMs: elapsed.Milliseconds(),
		Mbps:       mbps,
		MBps:       mbpsB,
	}
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	return out, nil
}

func (n *Node) runSpeedTestUpload(
	ctx context.Context,
	targetNode string,
	streams int,
	perStreamBytes int64,
	dur time.Duration,
	onTick func(bytes int64, elapsed time.Duration),
) (SpeedTestPhaseResult, error) {
	phaseCtx, cancel := context.WithTimeout(ctx, dur+12*time.Second)
	defer cancel()

	addr := fmt.Sprintf("%sul:%d", speedtestAddrPrefix, perStreamBytes)
	conns := make([]io.ReadWriteCloser, 0, streams)
	var firstErr error
	var openMu sync.Mutex
	var openWG sync.WaitGroup
	for i := 0; i < streams; i++ {
		openWG.Add(1)
		go func() {
			defer openWG.Done()
			dCtx, dCancel := context.WithTimeout(phaseCtx, 10*time.Second)
			defer dCancel()
			s, err := n.DialTCP(dCtx, targetNode, addr)
			openMu.Lock()
			defer openMu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			conns = append(conns, s)
		}()
	}
	openWG.Wait()
	if len(conns) == 0 {
		if firstErr == nil {
			firstErr = errors.New("no upload stream opened")
		}
		return SpeedTestPhaseResult{Streams: streams}, firstErr
	}

	confirmedPerConn := make([]atomic.Int64, len(conns))
	sumConfirmed := func() int64 {
		var s int64
		for i := range confirmedPerConn {
			s += confirmedPerConn[i].Load()
		}
		return s
	}

	pattern := getSpeedtestPattern()
	start := time.Now()
	deadline := start.Add(dur)
	stopWrite := make(chan struct{})
	stopTimer := time.AfterFunc(dur, func() {
		close(stopWrite)
	})
	defer stopTimer.Stop()

	// Hard close safety after dur + 3s so confirmation readers never linger.
	hardTimer := time.AfterFunc(dur+3*time.Second, func() {
		for _, c := range conns {
			_ = c.Close()
		}
	})
	defer hardTimer.Stop()

	tickStop := make(chan struct{})
	var tickWG sync.WaitGroup
	if onTick != nil {
		tickWG.Add(1)
		go func() {
			defer tickWG.Done()
			tk := time.NewTicker(250 * time.Millisecond)
			defer tk.Stop()
			for {
				select {
				case <-tickStop:
					return
				case <-tk.C:
					onTick(sumConfirmed(), time.Since(start))
				}
			}
		}()
	}

	var wg sync.WaitGroup
	for idx, c := range conns {
		i := idx
		conn := c
		// Reader collects 16-byte server-confirmed byte frames.
		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			var frame [16]byte
			for {
				if _, err := io.ReadFull(conn, frame[:]); err != nil {
					return
				}
				if frame[0] == speedtestUploadMagic[0] && frame[1] == speedtestUploadMagic[1] &&
					frame[2] == speedtestUploadMagic[2] && frame[3] == speedtestUploadMagic[3] {
					rx := int64(binary.BigEndian.Uint64(frame[8:16]))
					if rx > confirmedPerConn[i].Load() {
						confirmedPerConn[i].Store(rx)
					}
					if frame[4] == 1 {
						return
					}
				}
			}
		}()

		wg.Add(1)
		go func() {
			defer wg.Done()
			defer conn.Close()
			const maxUnconfirmedLead = 4 << 20 // 4 MiB per stream (~128 Mbps/stream @ 250ms, prevents Send-Q bloat on slow uplinks)
			var sent int64
			for sent < perStreamBytes && time.Now().Before(deadline) {
				select {
				case <-stopWrite:
					goto finish
				case <-phaseCtx.Done():
					goto finish
				default:
				}
				// Pace write lead against server-confirmed rxBytes so asymmetric slow uplinks never clog TCP Send-Q for minutes.
				for sent-confirmedPerConn[i].Load() >= maxUnconfirmedLead && time.Now().Before(deadline) {
					select {
					case <-stopWrite:
						goto finish
					case <-phaseCtx.Done():
						goto finish
					case <-time.After(20 * time.Millisecond):
					}
				}
				if !time.Now().Before(deadline) {
					break
				}
				rem := perStreamBytes - sent
				chunk := pattern
				if rem < int64(len(chunk)) {
					chunk = pattern[:rem]
				}
				nw, werr := conn.Write(chunk)
				if nw > 0 {
					sent += int64(nw)
				}
				if werr != nil {
					break
				}
			}
		finish:
			// Brief grace period to receive the latest server rx progress frame (~1 RTT + 180ms tick),
			// unless the caller already cancelled the benchmark context.
			select {
			case <-readDone:
			case <-phaseCtx.Done():
			case <-time.After(650 * time.Millisecond):
			}
			_ = conn.Close()
			<-readDone
		}()
	}

	wg.Wait()
	close(tickStop)
	tickWG.Wait()

	elapsed := time.Since(start)
	if elapsed > dur+700*time.Millisecond {
		// Measure against the active pumping window so the grace drain doesn't artificially dilute rate.
		elapsed = dur + 200*time.Millisecond
	}
	got := sumConfirmed()
	mbps, mbpsB := calcRates(got, elapsed)
	out := SpeedTestPhaseResult{
		Streams:    len(conns),
		Bytes:      got,
		DurationMs: elapsed.Milliseconds(),
		Mbps:       mbps,
		MBps:       mbpsB,
	}
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	return out, nil
}
