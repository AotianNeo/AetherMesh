package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"aethermesh/internal/agent"
	"aethermesh/internal/config"
	"aethermesh/internal/daemon"
	"aethermesh/internal/executor"
	"aethermesh/internal/host"
	"aethermesh/internal/mcpserver"
	"aethermesh/internal/mesh"
	"aethermesh/internal/p2p"
	"aethermesh/internal/protocol"
	"aethermesh/internal/tun"
	"aethermesh/internal/winplatform"
	"golang.org/x/term"
)

func main() {
	if len(os.Args) < 2 {
		if runtime.GOOS == "windows" {
			_ = winplatform.HandleDoubleClick()
			return
		}
		printUsage()
		os.Exit(1)
	}

	sub := os.Args[1]
	args := os.Args[2:]

	var err error
	switch sub {
	case "--tray", "tray":
		err = cmdTray(args)
	case "--apply-upgrade":
		err = cmdApplyUpgrade(args)
	case "--install-gui":
		err = winplatform.RunInstallGUI(winplatform.InstallOptions{})
	case "--uninstall-gui":
		purge := false
		for _, a := range args {
			if a == "--purge" {
				purge = true
			}
		}
		err = winplatform.RunUninstallGUI(purge)
	case "host":
		err = cmdHost(args)
	case "install":
		err = cmdInstall(args)
	case "uninstall":
		err = cmdUninstall(args)
	case "upgrade":
		err = cmdUpgrade(args)
	case "connect":
		err = cmdConnect(args)
	case "exec":
		err = cmdExec(args)
	case "sysinfo":
		err = cmdSysInfo(args)
	case "upload":
		err = cmdUpload(args)
	case "download":
		err = cmdDownload(args)
	case "ls":
		err = cmdLS(args)
	case "shell":
		err = cmdShell(args)
	case "mcp":
		err = cmdMCP(args)
	case "mesh":
		err = cmdMesh(args)
	case "ota":
		err = cmdOTA(args)
	case "forward":
		err = cmdForward(args)
	case "agent":
		err = cmdAgent(args)
	case "pty-daemon":
		err = cmdPTYDaemon(args)
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand: %s\n\n", sub)
		printUsage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Print(`aethermesh - 开源跨平台远程控制、持久终端与去中心化内网组网工具（WebRTC P2P）

用法:
  Windows 被控端:
    aethermesh install [--code <PAIR_CODE>] [--signal <URL>]
        以管理员权限安装到 %ProgramFiles%\AetherMesh\aethermesh.exe，配置开机静默自启到托盘（完整管理员权限）并立即启动
    aethermesh uninstall [--purge]
        停止托盘、移除开机计划任务并卸载
    aethermesh host [--config <PATH>] [--code <PAIR_CODE>] [--mesh-code <MESH_CODE>] [--mesh-name <NAME>] [--signal <URL>]
        前台控制台模式运行被控端（支持独立点对点配对码与全网 Mesh 配对码解耦）
    aethermesh tray [--config <PATH>]
        以系统托盘模式运行（单文件无黑框）

  Mac 控制端 / AI Agent 接入:
    aethermesh connect --code <PAIR_CODE> [--signal <URL>] [--socket <PATH>]
        通过内网打洞建立持久 P2P 隧道，并在本地开启低延迟 Unix Socket 守护进程
    aethermesh exec [--json] [--shell powershell|pwsh|cmd] [--cwd <DIR>] [--timeout 30] [--code <PAIR_CODE>] <COMMAND>
        在远程 Windows 上执行命令（优先复用本地 connect 守护进程，也可直接传 --code）
    aethermesh sysinfo [--json] [--code <PAIR_CODE>]
        查询远端系统信息、管理员权限状态（is_admin）与 P2P 打洞链路详情
    aethermesh upload [--code <PAIR_CODE>] <LOCAL_FILE> <REMOTE_PATH>
        上传本地文件到 Windows
    aethermesh download [--code <PAIR_CODE>] <REMOTE_PATH> <LOCAL_FILE>
        从 Windows 下载文件到 Mac
    aethermesh ls [--json] [--code <PAIR_CODE>] [REMOTE_DIR]
        列举 Windows 远端目录
    aethermesh shell [--shell pwsh|powershell|cmd] [--cwd <DIR>] [--code <PAIR_CODE>]
        进入真正的全双工交互式 PTY/ConPTY 远程终端（支持 agy TUI、Tab 补全、方向键、Ctrl+C 与窗口缩放）
    aethermesh upgrade [--code <PAIR_CODE>] <LOCAL_AETHERMESH_EXE>
        从本机上传新版 aethermesh.exe 到远程 Windows 并触发多进程守护热更新（健康检查失败自动回退旧版）
    aethermesh mcp [--code <PAIR_CODE>] [--signal <URL>] [--socket <PATH>] [--allow-write] [--allow-exec]
        作为标准 MCP Server (stdio) 启动（默认只读，写入/执行需显式启用），供 Antigravity / Claude Code / Codex 直接调用

    aethermesh forward -L [localHost:]localPort:remoteHost:remotePort [-L ...] [--code <PAIR_CODE>]
        类似 ssh -L 的本地端口映射（例如将远程 Windows 3389 或内网服务映射到本机端口）
    aethermesh agent [--listen 127.0.0.1:10808] [--auth <USER:PASS>] [--code <PAIR_CODE>]
        类似 ssh -D 的 SOCKS5 + HTTP/CONNECT 双协议Agent服务器（默认仅限回环地址；非回环监听必须指定 --auth）

  Mesh 多跳中转网络（I2P 式全网共享盲中继 + 端到端单密钥零知识隔离）:
    aethermesh mesh join --key <USER_KEY> [--name <NODE_ID>] [--trust <FRIEND_KEY[:chat|tcp|all]>] [--relay-only]
        使用单密钥接入全网共享盲中继 Mesh（不同密钥彼此彻底不可见，支持按权限加好友）
    aethermesh mesh peers [--json]
        查看同密钥设备与受信任好友在线状态及多跳路由
    aethermesh mesh chat [--target <NODE_ID> <MESSAGE>]
        与好友或自有设备进行端到端加密聊天（不带参数查看最近消息记录）
    aethermesh mesh cp <SRC> <DST>
        跨任意 Mesh Agent高速收发文件（例如: aethermesh mesh cp ./app.bin home-router:/tmp/app.bin）
    aethermesh mesh exec --target <NODE_ID> [--json] <COMMAND>
        自动沿直连或最短中转路径在指定自有Agent上执行命令
    aethermesh mesh shell --target <NODE_ID> [--shell auto] [--cwd <DIR>]
        进入指定自有 Mesh Agent的全双工交互式 PTY 终端（支持多跳盲中转）
    aethermesh mesh agent [--exit <NODE_ID>] [--listen 127.0.0.1:10808] [--auth <USER:PASS>]
        开启本地 SOCKS5+HTTP 内网访问网关（默认仅限回环地址；非回环监听必须指定 --auth）
    aethermesh mesh forward --target <NODE_ID> -L [localHost:]localPort:remoteHost:remotePort
        经指定 Mesh Agent进行 TCP 端口映射
    aethermesh mesh sysinfo --target <NODE_ID> [--json]
        获取指定 Mesh Agent的系统信息与实际经过的路由路径

  离线 OTA 发布签名 (Ed25519):
    aethermesh ota keygen [--priv <PRIV_PATH>] [--pub <PUB_PATH>]
        生成离线 Ed25519 OTA 发布者密钥对（私钥仅写入 0600 文件，不输出到终端）
    aethermesh ota sign --version <VER> [--dir dist] [--key <PRIV_PATH>] [--out manifest.json]
        为 dist 目录下的跨平台构建产物生成并签名 OTA Manifest

  公网 VPS 纯 Mesh 中继端:
    aethermesh mesh join --key <USER_KEY> --relay-only --direct-listen :9528 --direct-addr <SERVER_IP>:9528
        在公网 VPS 上启动零知识加密中继端，自动为跨 NAT 对等端提供多跳转发
`)
}

func cmdHost(args []string) error {
	fs := flag.NewFlagSet("host", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath(), "config file path")
	codeFlag := fs.String("code", "", "override pair code (wina-<room>-<token>)")
	meshCodeFlag := fs.String("mesh-code", os.Getenv("AETHER_MESH_CODE"), "optional separate Mesh pair code for multi-hop networking")
	meshKeyFlag := fs.String("mesh-key", os.Getenv("AETHER_KEY"), "optional zero-knowledge UserKey for Global Shared Mesh")
	meshNameFlag := fs.String("mesh-name", os.Getenv("AETHER_MESH_NAME"), "optional Mesh node ID")
	noBT := fs.Bool("no-bt", config.EnvNoBT(), "disable BitTorrent DHT signaling channel")
	sigURL := fs.String("signal", "", "override signaling URL")
	_ = fs.Parse(args)

	cfg, err := config.LoadOrCreateHostConfig(*cfgPath)
	if err != nil {
		return err
	}
	if *codeFlag != "" {
		parsed, err := config.ParsePairCode(*codeFlag)
		if err != nil {
			return err
		}
		cfg.Room = parsed.Room
		cfg.Token = parsed.Token
	}
	if *meshCodeFlag != "" {
		parsedMesh, err := config.ParsePairCode(*meshCodeFlag)
		if err != nil {
			return fmt.Errorf("invalid --mesh-code: %w", err)
		}
		cfg.MeshRoom = parsedMesh.Room
		cfg.MeshToken = parsedMesh.Token
	}
	if *meshNameFlag != "" {
		cfg.MeshName = *meshNameFlag
	}
	if strings.TrimSpace(*meshKeyFlag) != "" {
		cfg.MeshUserKey = strings.TrimSpace(*meshKeyFlag)
	}
	if *sigURL != "" {
		urls := config.ParseSignalList(*sigURL)
		if len(urls) > 0 {
			cfg.SignalURLs = urls
			cfg.SignalURL = urls[0]
		}
	} else if envSigs := os.Getenv("AETHERMESH_SIGNALS"); envSigs != "" {
		urls := config.ParseSignalList(envSigs)
		if len(urls) > 0 {
			cfg.SignalURLs = urls
			cfg.SignalURL = urls[0]
		}
	}
	if *noBT {
		_ = os.Setenv("AETHER_NO_BT", "1")
	}

	pairStr := cfg.PairCode().String()
	fmt.Println("================================================================")
	fmt.Printf("  AetherMesh Host 已启动 | 管理员权限: %v\n", executor.IsAdmin())
	fmt.Printf("  配对码 (Pair Code): %s\n", pairStr)
	fmt.Printf("  信令通道: %s\n", cfg.SignalURL)
	fmt.Println("----------------------------------------------------------------")
	if cfg.SignalURL == config.DefaultDHTSignal {
		fmt.Printf("  Mac 常驻连接: aethermesh connect --code %s\n", pairStr)
		fmt.Printf("  AI MCP 接入 : aethermesh mcp --code %s\n", pairStr)
	} else {
		fmt.Printf("  Mac 常驻连接: aethermesh connect --code %s --signal %s\n", pairStr, cfg.SignalURL)
		fmt.Printf("  AI MCP 接入 : aethermesh mcp --code %s --signal %s\n", pairStr, cfg.SignalURL)
	}
	fmt.Println("================================================================")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	svc := host.NewService(cfg, nil)
	return svc.Run(ctx)
}

func cmdTray(args []string) error {
	fs := flag.NewFlagSet("tray", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath(), "config file path")
	healthFile := fs.String("health-file", "", "optional health probe path for upgrade watchdog")
	_ = fs.Parse(args)
	return winplatform.RunTray(*cfgPath, *healthFile)
}

func cmdApplyUpgrade(args []string) error {
	fs := flag.NewFlagSet("apply-upgrade", flag.ExitOnError)
	target := fs.String("target", "", "target aethermesh.exe path")
	backup := fs.String("backup", "", "backup exe path")
	oldPID := fs.Int("old-pid", 0, "previous host PID")
	healthFile := fs.String("health-file", "", "health probe path")
	_ = fs.Parse(args)
	return winplatform.RunUpgradeWatchdog(*target, *backup, *oldPID, *healthFile)
}

func cmdUpgrade(args []string) error {
	fs := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	codeFlag := fs.String("code", "", "pair code")
	sigURL := fs.String("signal", "", "signaling URL")
	sockPath := fs.String("socket", "", "local daemon socket path")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if fs.NArg() != 1 {
		return fmt.Errorf("usage: aethermesh upgrade <local_aethermesh.exe>")
	}
	localBin := fs.Arg(0)
	st, err := os.Stat(localBin)
	if err != nil {
		return fmt.Errorf("read local binary: %w", err)
	}
	if st.IsDir() {
		return fmt.Errorf("%s is a directory", localBin)
	}
	if st.Size() > 128<<20 {
		return fmt.Errorf("%s exceeds 128 MiB upgrade size limit (%d bytes)", localBin, st.Size())
	}
	raw, err := os.ReadFile(localBin)
	if err != nil {
		return fmt.Errorf("read local binary: %w", err)
	}
	if len(raw) < 2 || raw[0] != 'M' || raw[1] != 'Z' {
		return fmt.Errorf("%s is not a valid Windows PE executable (missing MZ header)", localBin)
	}
	sum := sha256.Sum256(raw)
	shaHex := hex.EncodeToString(sum[:])

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	cli, err := openClient(ctx, *codeFlag, *sigURL, *sockPath)
	if err != nil {
		return err
	}
	defer cli.Close()

	stagedPath := `C:\ProgramData\AetherMesh\updates\aethermesh.new.exe`
	fmt.Printf("[1/3] Uploading %s (%d bytes, sha256=%s...) -> %s\n", localBin, len(raw), shaHex[:12], stagedPath)
	var writeResp protocol.FileWriteResponse
	if err := cli.Call(ctx, protocol.MethodFileWrite, protocol.FileWriteRequest{
		Path:          stagedPath,
		ContentBase64: base64.StdEncoding.EncodeToString(raw),
		CreateDirs:    true,
	}, &writeResp); err != nil {
		return fmt.Errorf("upload staged binary failed: %w", err)
	}

	fmt.Printf("[2/3] Triggering detached multi-process upgrade watchdog on Windows...\n")
	var upResp protocol.UpgradeResponse
	if err := cli.Call(ctx, protocol.MethodSelfUpgrade, protocol.UpgradeRequest{
		StagedPath: stagedPath,
		SHA256:     shaHex,
	}, &upResp); err != nil {
		return fmt.Errorf("self_upgrade RPC failed: %w", err)
	}
	fmt.Printf("[3/3] Watchdog spawned (pid=%d, status=%s). Remote host is swapping binaries and running health probe (auto-rollback on failure)...\n",
		upResp.UpdaterPID, upResp.Status)
	return nil
}

func cmdInstall(args []string) error {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath(), "config file path")
	codeFlag := fs.String("code", "", "optional fixed pair code")
	sigURL := fs.String("signal", "", "optional custom signaling URL")
	_ = fs.Parse(args)

	cfg, err := winplatform.Install(winplatform.InstallOptions{
		SignalURL:  *sigURL,
		PairCode:   *codeFlag,
		ConfigPath: *cfgPath,
	})
	if err != nil {
		return err
	}
	if cfg.Room == "" {
		return nil
	}

	pairStr := cfg.PairCode().String()
	fmt.Println("================================================================")
	fmt.Println("  AetherMesh 安装成功！已注册开机管理员自启计划任务并启动到托盘。")
	fmt.Printf("  配置文件: %s\n", *cfgPath)
	fmt.Printf("  配对码  : %s\n", pairStr)
	fmt.Printf("  Mac 连接: aethermesh connect --code %s\n", pairStr)
	fmt.Println("================================================================")
	return nil
}

func cmdUninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
	purge := fs.Bool("purge", false, "also remove config and logs under ProgramData")
	_ = fs.Parse(args)

	if err := winplatform.Uninstall(*purge); err != nil {
		return err
	}
	fmt.Println("AetherMesh 已完成卸载。")
	return nil
}

func parseDialOptions(codeStr, sigURL string, timeoutSec int) (p2p.DialOptions, error) {
	parsed, err := config.ParsePairCode(codeStr)
	if err != nil {
		return p2p.DialOptions{}, err
	}
	var urls []string
	if sigURL != "" {
		urls = config.ParseSignalList(sigURL)
	}
	if envMulti := os.Getenv("AETHERMESH_SIGNALS"); envMulti != "" && len(urls) == 0 {
		urls = config.ParseSignalList(envMulti)
	}
	// Ensure multi-channel resilience: if 0 or 1 channel was specified (and not a local test loopback URL),
	// automatically append built-in redundant encrypted channels so VPS downtime never blocks connection.
	if len(urls) == 0 {
		urls = append([]string(nil), config.DefaultSignalURLs...)
	} else if len(urls) == 1 && !strings.Contains(urls[0], "127.0.0.1") && !strings.Contains(urls[0], "localhost") {
		urls = config.MergeSignalURLs(urls, config.DefaultSignalURLs)
	}
	return p2p.DialOptions{
		SignalURL:  urls[0],
		SignalURLs: urls,
		Room:       parsed.Room,
		Token:      parsed.Token,
		Timeout:    time.Duration(timeoutSec) * time.Second,
		ICE:        p2p.ICEOptions{},
	}, nil
}

func openClient(ctx context.Context, codeStr, sigURL, sockPath string) (*daemon.Client, error) {
	if codeStr == "" {
		codeStr = os.Getenv("AETHERMESH_CODE")
	}
	if sigURL == "" {
		sigURL = os.Getenv("AETHERMESH_SIGNAL")
	}
	if codeStr != "" && sockPath == "" {
		opts, err := parseDialOptions(codeStr, sigURL, 30)
		if err != nil {
			return nil, err
		}
		return daemon.NewDirectClient(ctx, opts)
	}
	return daemon.NewSocketClient(sockPath), nil
}

func cmdConnect(args []string) error {
	fs := flag.NewFlagSet("connect", flag.ExitOnError)
	codeFlag := fs.String("code", os.Getenv("AETHERMESH_CODE"), "pair code from Windows host")
	sigURL := fs.String("signal", os.Getenv("AETHERMESH_SIGNAL"), "signaling URL")
	sockPath := fs.String("socket", daemon.DefaultSocketPath(), "local Unix socket path")
	_ = fs.Parse(args)

	if *codeFlag == "" {
		return fmt.Errorf("--code is required (or set AETHERMESH_CODE)")
	}
	opts, err := parseDialOptions(*codeFlag, *sigURL, 30)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	d := daemon.New(opts, *sockPath)
	return d.ConnectAndServe(ctx)
}

func cmdExec(args []string) error {
	fs := flag.NewFlagSet("exec", flag.ExitOnError)
	codeFlag := fs.String("code", "", "pair code (optional if local connect daemon is running)")
	sigURL := fs.String("signal", "", "signaling URL")
	sockPath := fs.String("socket", "", "local daemon socket path")
	shell := fs.String("shell", "auto", "shell: auto | powershell | pwsh | cmd")
	cwd := fs.String("cwd", "", "remote working directory")
	timeoutSec := fs.Int("timeout", 30, "command timeout in seconds")
	jsonOut := fs.Bool("json", false, "output structured JSON for AI Agents")
	_ = fs.Parse(args)

	if fs.NArg() == 0 {
		return fmt.Errorf("command is required")
	}
	cmdStr := strings.Join(fs.Args(), " ")

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*timeoutSec+40)*time.Second)
	defer cancel()

	cli, err := openClient(ctx, *codeFlag, *sigURL, *sockPath)
	if err != nil {
		return err
	}
	defer cli.Close()

	var resp protocol.ExecResponse
	if err := cli.Call(ctx, protocol.MethodExec, protocol.ExecRequest{
		Command:    cmdStr,
		Shell:      *shell,
		Cwd:        *cwd,
		TimeoutSec: *timeoutSec,
	}, &resp); err != nil {
		return err
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(resp)
	}

	if resp.Stdout != "" {
		fmt.Print(resp.Stdout)
		if !strings.HasSuffix(resp.Stdout, "\n") {
			fmt.Println()
		}
	}
	if resp.Stderr != "" {
		fmt.Fprint(os.Stderr, resp.Stderr)
		if !strings.HasSuffix(resp.Stderr, "\n") {
			fmt.Fprintln(os.Stderr)
		}
	}
	if resp.ExitCode != 0 {
		os.Exit(resp.ExitCode)
	}
	return nil
}

func cmdSysInfo(args []string) error {
	fs := flag.NewFlagSet("sysinfo", flag.ExitOnError)
	codeFlag := fs.String("code", "", "pair code (optional if local connect daemon is running)")
	sigURL := fs.String("signal", "", "signaling URL")
	sockPath := fs.String("socket", "", "local daemon socket path")
	jsonOut := fs.Bool("json", true, "output JSON")
	_ = fs.Parse(args)

	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	cli, err := openClient(ctx, *codeFlag, *sigURL, *sockPath)
	if err != nil {
		return err
	}
	defer cli.Close()

	var info protocol.SysInfoResponse
	if err := cli.Call(ctx, protocol.MethodSysInfo, nil, &info); err != nil {
		return err
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(info)
	}
	fmt.Printf("Host: %s (%s/%s) | User: %s | Admin: %v | DirectP2P: %v\n",
		info.Hostname, info.OS, info.Arch, info.Username, info.IsAdmin, info.Connection.DirectP2P)
	return nil
}

func cmdUpload(args []string) error {
	fs := flag.NewFlagSet("upload", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	codeFlag := fs.String("code", "", "pair code")
	sigURL := fs.String("signal", "", "signaling URL")
	sockPath := fs.String("socket", "", "local daemon socket path")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if fs.NArg() != 2 {
		return fmt.Errorf("usage: aethermesh upload <local_file> <remote_path>")
	}
	localPath, remotePath := fs.Arg(0), fs.Arg(1)
	if strings.TrimSpace(remotePath) == "" {
		return fmt.Errorf("remote_path cannot be empty")
	}
	st, err := os.Stat(localPath)
	if err != nil {
		return err
	}
	if st.IsDir() {
		return fmt.Errorf("%s is a directory", localPath)
	}
	if st.Size() > 32<<20 {
		return fmt.Errorf("%s exceeds 32 MiB RPC upload limit (use 'aethermesh mesh cp' for up to 256 MiB)", localPath)
	}
	raw, err := os.ReadFile(localPath)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	cli, err := openClient(ctx, *codeFlag, *sigURL, *sockPath)
	if err != nil {
		return err
	}
	defer cli.Close()

	var resp protocol.FileWriteResponse
	if err := cli.Call(ctx, protocol.MethodFileWrite, protocol.FileWriteRequest{
		Path:          remotePath,
		ContentBase64: base64.StdEncoding.EncodeToString(raw),
		CreateDirs:    true,
	}, &resp); err != nil {
		return err
	}
	fmt.Printf("uploaded %d bytes -> %s\n", resp.BytesWritten, resp.Path)
	return nil
}

func cmdDownload(args []string) error {
	fs := flag.NewFlagSet("download", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	codeFlag := fs.String("code", "", "pair code")
	sigURL := fs.String("signal", "", "signaling URL")
	sockPath := fs.String("socket", "", "local daemon socket path")
	maxBytes := fs.Int("max-bytes", 16*1024*1024, "max download bytes")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if fs.NArg() != 2 {
		return fmt.Errorf("usage: aethermesh download <remote_path> <local_file>")
	}
	if *maxBytes <= 0 || *maxBytes > 32<<20 {
		return fmt.Errorf("--max-bytes must be between 1 and %d", 32<<20)
	}
	remotePath, localPath := fs.Arg(0), fs.Arg(1)
	if strings.TrimSpace(remotePath) == "" || strings.TrimSpace(localPath) == "" {
		return fmt.Errorf("remote_path and local_file cannot be empty")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	cli, err := openClient(ctx, *codeFlag, *sigURL, *sockPath)
	if err != nil {
		return err
	}
	defer cli.Close()

	var resp protocol.FileReadResponse
	if err := cli.Call(ctx, protocol.MethodFileRead, protocol.FileReadRequest{
		Path:     remotePath,
		MaxBytes: *maxBytes,
	}, &resp); err != nil {
		return err
	}
	raw, err := base64.StdEncoding.DecodeString(resp.ContentBase64)
	if err != nil {
		return err
	}
	if err := writeLocalFileAtomic(localPath, raw, 0o644); err != nil {
		return err
	}
	fmt.Printf("downloaded %d bytes -> %s (truncated=%v)\n", len(raw), localPath, resp.Truncated)
	return nil
}

func cmdLS(args []string) error {
	fs := flag.NewFlagSet("ls", flag.ExitOnError)
	codeFlag := fs.String("code", "", "pair code")
	sigURL := fs.String("signal", "", "signaling URL")
	sockPath := fs.String("socket", "", "local daemon socket path")
	jsonOut := fs.Bool("json", false, "output JSON")
	_ = fs.Parse(args)

	target := ""
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	cli, err := openClient(ctx, *codeFlag, *sigURL, *sockPath)
	if err != nil {
		return err
	}
	defer cli.Close()

	var resp protocol.FileListResponse
	if err := cli.Call(ctx, protocol.MethodFileList, protocol.FileListRequest{Path: target}, &resp); err != nil {
		return err
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(resp)
	}
	for _, e := range resp.Entries {
		kind := "F"
		if e.IsDir {
			kind = "D"
		}
		fmt.Printf("[%s] %10d  %s  %s\n", kind, e.Size, e.ModTime, e.Name)
	}
	return nil
}

func cmdShell(args []string) error {
	fs := flag.NewFlagSet("shell", flag.ExitOnError)
	codeFlag := fs.String("code", "", "pair code")
	sigURL := fs.String("signal", "", "signaling URL")
	sockPath := fs.String("socket", "", "local daemon socket path")
	shell := fs.String("shell", "auto", "shell: auto | pwsh | powershell | cmd")
	cwdFlag := fs.String("cwd", "", "initial remote working directory")
	_ = fs.Parse(args)

	ctx := context.Background()
	cli, err := openClient(ctx, *codeFlag, *sigURL, *sockPath)
	if err != nil {
		return err
	}
	defer cli.Close()

	stdinFD := int(os.Stdin.Fd())
	cols, rows := 120, 32
	isTTY := term.IsTerminal(stdinFD)
	if isTTY {
		if w, h, err := term.GetSize(stdinFD); err == nil && w > 0 && h > 0 {
			cols, rows = w, h
		}
	}

	ptyStream, err := cli.OpenPTY(ctx, protocol.PTYOpenRequest{
		Shell: *shell,
		Cwd:   *cwdFlag,
		Cols:  cols,
		Rows:  rows,
	})
	if err != nil {
		return err
	}
	defer ptyStream.Close()

	if isTTY {
		oldState, err := term.MakeRaw(stdinFD)
		if err == nil {
			defer func() { _ = term.Restore(stdinFD, oldState) }()
		}
		stopResize := watchTerminalResize(stdinFD, func(w, h int) {
			_ = ptyStream.Resize(w, h)
		})
		defer stopResize()
	}

	// Copy local stdin -> remote ConPTY/PTY
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := os.Stdin.Read(buf)
			if n > 0 {
				if werr := ptyStream.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	// Copy remote ConPTY/PTY output -> local stdout until remote exits
	for {
		select {
		case chunk, ok := <-ptyStream.Output:
			if !ok {
				return nil
			}
			_, _ = os.Stdout.Write(chunk)
		case ev := <-ptyStream.Exit:
			// Drain any trailing output already buffered
			for {
				select {
				case chunk, ok := <-ptyStream.Output:
					if !ok {
						goto done
					}
					_, _ = os.Stdout.Write(chunk)
				default:
					goto done
				}
			}
		done:
			if ev.Error != "" {
				return fmt.Errorf("remote shell ended: %s", ev.Error)
			}
			return nil
		}
	}
}

func cmdMCP(args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ExitOnError)
	codeFlag := fs.String("code", os.Getenv("AETHERMESH_CODE"), "pair code (if omitted, connects via local daemon socket)")
	sigURL := fs.String("signal", os.Getenv("AETHERMESH_SIGNAL"), "signaling URL")
	sockPath := fs.String("socket", daemon.DefaultSocketPath(), "local daemon socket path")
	allowWrite := fs.Bool("allow-write", false, "enable mutating win_write_file MCP tool (read-only by default)")
	allowExec := fs.Bool("allow-exec", false, "enable win_exec and shell session MCP tools (read-only by default)")
	_ = fs.Parse(args)

	// MCP uses stdout for JSON-RPC framing; send all logs to stderr.
	log.SetOutput(os.Stderr)

	opts := mcpserver.Options{
		SocketPath: *sockPath,
		AllowWrite: *allowWrite,
		AllowExec:  *allowExec,
	}
	if *codeFlag != "" {
		dialOpts, err := parseDialOptions(*codeFlag, *sigURL, 30)
		if err != nil {
			return err
		}
		opts.DialOpts = &dialOpts
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return mcpserver.Run(ctx, opts)
}

func validateHostPortList(flagName string, addrs []string) error {
	for _, raw := range addrs {
		addr := strings.TrimSpace(raw)
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return fmt.Errorf("invalid %s address %q: %w", flagName, addr, err)
		}
		if strings.TrimSpace(host) == "" {
			return fmt.Errorf("invalid %s address %q: host cannot be empty", flagName, addr)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			return fmt.Errorf("invalid %s port in %q", flagName, addr)
		}
	}
	return nil
}

func buildCLIMeshJoinConfig(rest []string) (mesh.Config, p2p.ICEOptions, string, bool, error) {
	fs := flag.NewFlagSet("mesh join", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	keyFlag := fs.String("key", os.Getenv("AETHER_KEY"), "user isolation key for global shared blind-relay Mesh (recommended)")
	codeFlag := fs.String("code", os.Getenv("AETHERMESH_CODE"), "optional dedicated Mesh room code or passphrase")
	nameFlag := fs.String("name", "", "Mesh NodeID (defaults to hostname)")
	var trustFlags multiStringFlag
	fs.Var(&trustFlags, "trust", "friend key with optional scope: <FRIEND_KEY>[:chat|tcp|control|all] (repeatable)")
	sigFlag := fs.String("signal", os.Getenv("AETHERMESH_SIGNALS"), "comma-separated signaling URLs")
	sockPath := fs.String("socket", mesh.DefaultMeshSocketPath(), "local Mesh control socket")
	relayOnly := fs.Bool("relay-only", false, "only relay traffic, disable local command execution")
	relayMaxStreams := fs.Int("relay-max-streams", 0, "max concurrent foreign relayed flows (0 = unlimited)")
	relayMaxKBps := fs.Int("relay-max-kbps", 0, "max KB/s per foreign relayed flow (0 = unlimited)")
	relayTotalKBps := fs.Int("relay-total-kbps", 0, "max total KB/s across all foreign relayed flows (0 = unlimited)")
	enableTUN := fs.Bool("tun", os.Getenv("AETHER_TUN") == "1", "enable L3 Virtual NIC (10.24.0.0/16, non-intrusive route)")
	noBT := fs.Bool("no-bt", config.EnvNoBT(), "disable BitTorrent DHT and WebTorrent signaling channels (safe for VPS)")
	sharedBackbone := fs.Bool("shared-backbone", false, "opt into the public shared relay room (disables PrivateOnly room isolation)")
	transportFlag := fs.String("transport", envOrDefault("AETHER_TRANSPORT", "auto"), "direct transport mode: auto|visiontcp|tcp|webrtc")
	directListen := fs.String("direct-listen", envOrDefault("AETHER_DIRECT_LISTEN", ":0"), "direct VisionTCP/TCP listen address")
	directAddr := fs.String("direct-addr", os.Getenv("AETHER_DIRECT_ADDR"), "comma-separated public/LAN direct host:port addresses to advertise")
	bootstrapFlag := fs.String("bootstrap", os.Getenv("AETHER_BOOTSTRAP"), "comma-separated direct host:port bootstrap seed addresses")
	hideRelay := fs.Bool("hide-relay", false, "stealth relay mode: zero inbound ports, zero IP/fingerprint advertisement, invisible in peer lists")
	guardPeers := fs.String("guard-peers", os.Getenv("AETHER_GUARD_PEERS"), "comma-separated guard RouteID list for multi-hop entry locking")
	if err := fs.Parse(rest); err != nil {
		return mesh.Config{}, p2p.ICEOptions{}, "", false, err
	}

	trimmedKey := strings.TrimSpace(*keyFlag)
	trimmedCode := strings.TrimSpace(*codeFlag)
	if trimmedKey != "" && len(trimmedKey) < config.MinNetworkKeyLength {
		return mesh.Config{}, p2p.ICEOptions{}, "", false, fmt.Errorf("--key must be at least %d characters", config.MinNetworkKeyLength)
	}
	var room, token, userKey string
	if trimmedCode != "" {
		parsed, err := config.ParseNetworkKey(trimmedCode)
		if err != nil {
			return mesh.Config{}, p2p.ICEOptions{}, "", false, err
		}
		room, token = parsed.Room, parsed.Token
		userKey = trimmedKey
	} else if trimmedKey != "" {
		room = config.DefaultGlobalMeshRoom
		token = config.DefaultGlobalMeshToken
		userKey = trimmedKey
	} else {
		return mesh.Config{}, p2p.ICEOptions{}, "", false, fmt.Errorf("--key (min %d chars) or --code is required", config.MinNetworkKeyLength)
	}
	if *relayMaxStreams < 0 || *relayMaxKBps < 0 || *relayTotalKBps < 0 {
		return mesh.Config{}, p2p.ICEOptions{}, "", false, fmt.Errorf("relay quota flags cannot be negative")
	}
	transportMode := strings.ToLower(strings.TrimSpace(*transportFlag))
	if transportMode == "" {
		transportMode = "auto"
	}
	switch transportMode {
	case "auto", "visiontcp", "tcp", "webrtc":
	default:
		return mesh.Config{}, p2p.ICEOptions{}, "", false, fmt.Errorf("invalid --transport %q (expected auto|visiontcp|tcp|webrtc)", *transportFlag)
	}
	directAddrs := config.ParseSignalList(*directAddr)
	if err := validateHostPortList("--direct-addr", directAddrs); err != nil {
		return mesh.Config{}, p2p.ICEOptions{}, "", false, err
	}
	bootstrapAddrs := config.ParseSignalList(*bootstrapFlag)
	if err := validateHostPortList("--bootstrap", bootstrapAddrs); err != nil {
		return mesh.Config{}, p2p.ICEOptions{}, "", false, err
	}

	trusted := parseTrustSpecs(trustFlags, os.Getenv("AETHER_TRUST_KEYS"))
	urls := config.ParseSignalList(*sigFlag)
	if len(urls) == 0 {
		if single := os.Getenv("AETHERMESH_SIGNAL"); single != "" {
			urls = config.MergeSignalURLs([]string{single}, config.DefaultSignalURLs)
		} else {
			urls = append([]string(nil), config.DefaultSignalURLs...)
		}
	}
	urls = config.FilterSignalURLs(urls, *noBT)
	cfg := mesh.Config{
		NodeID:           *nameFlag,
		UserKey:          userKey,
		TrustedKeys:      trusted,
		PrivateOnly:      !*sharedBackbone,
		Room:             room,
		Token:            token,
		SignalURLs:       urls,
		CanRelay:         true,
		RelayOnly:        *relayOnly,
		HideRelay:        *hideRelay,
		GuardPeers:       config.ParseSignalList(*guardPeers),
		RelayMaxStreams:  *relayMaxStreams,
		RelayMaxKBps:     *relayMaxKBps,
		RelayTotalKBps:   *relayTotalKBps,
		TransportMode:    transportMode,
		DirectListenAddr: strings.TrimSpace(*directListen),
		DirectAddrs:      directAddrs,
		BootstrapAddrs:   bootstrapAddrs,
	}
	ice := p2p.ICEOptions{DisableSTUN: os.Getenv("AETHER_DISABLE_STUN") == "1"}
	return cfg, ice, *sockPath, *enableTUN, nil
}

func cmdMesh(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: aethermesh mesh <join|peers|exec|shell|agent|chat|cp|forward|failover|sysinfo|ota> [flags]")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "join":
		cfg, ice, sockPath, enableTUN, err := buildCLIMeshJoinConfig(rest)
		if err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		node := mesh.NewNode(cfg, ice)
		if err := node.Start(ctx); err != nil {
			return err
		}
		defer node.Close()
		log.Printf("[mesh] joined as %q (route=%s, vip=%s, e2e_isolated=%v, friends=%d, relay_only=%v)",
			node.NodeID(), node.RouteID(), node.VirtualIP(), cfg.UserKey != "", len(cfg.TrustedKeys), cfg.RelayOnly)
		if enableTUN {
			mt, err := tun.Start(ctx, node)
			if err != nil {
				log.Printf("[mesh] L3 Virtual NIC warning: %v", err)
			} else {
				defer mt.Close()
				log.Printf("[mesh] L3 Virtual NIC active: %s (%s/16)", mt.IfaceName(), mt.LocalIP())
			}
		}
		return mesh.ServeLocalSocket(ctx, node, sockPath)

	case "peers":
		fs := flag.NewFlagSet("mesh peers", flag.ExitOnError)
		sockPath := fs.String("socket", mesh.DefaultMeshSocketPath(), "local Mesh socket")
		jsonOut := fs.Bool("json", false, "output JSON")
		_ = fs.Parse(rest)

		cli := mesh.NewLocalClient(*sockPath)
		self, peers, err := cli.Peers(context.Background())
		if err != nil {
			return err
		}
		if *jsonOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{"self": self, "peers": peers})
		}
		fmt.Printf("Local Mesh Node: %s\n", self)
		for _, p := range peers {
			mode := "unreachable"
			if p.Direct {
				if p.Transport != "" {
					mode = fmt.Sprintf("direct (1 hop, %s)", p.Transport)
				} else {
					mode = "direct (1 hop)"
				}
			} else if len(p.Route) > 0 {
				if p.Transport != "" {
					mode = fmt.Sprintf("relayed (%d hops, %s: %s)", p.Hops, p.Transport, strings.Join(p.Route, " -> "))
				} else {
					mode = fmt.Sprintf("relayed (%d hops: %s)", p.Hops, strings.Join(p.Route, " -> "))
				}
			}
			role := "OWN"
			if p.Friend {
				role = "FRIEND:" + p.Scope
			}
			vipStr := ""
			if p.VirtualIP != "" {
				vipStr = " " + p.VirtualIP
			}
			fmt.Printf("  - %-18s [%-11s %s/%s relay=%v%s]  %s\n", p.NodeID, role, p.OS, p.Arch, p.CanRelay, vipStr, mode)
		}
		return nil

	case "exec":
		fs := flag.NewFlagSet("mesh exec", flag.ExitOnError)
		target := fs.String("target", "", "target Mesh NodeID")
		sockPath := fs.String("socket", mesh.DefaultMeshSocketPath(), "local Mesh socket")
		shell := fs.String("shell", "auto", "shell")
		cwd := fs.String("cwd", "", "cwd")
		timeoutSec := fs.Int("timeout", 30, "timeout seconds")
		jsonOut := fs.Bool("json", false, "output JSON")
		_ = fs.Parse(rest)
		if *target == "" || fs.NArg() == 0 {
			return fmt.Errorf("usage: aethermesh mesh exec --target <NODE_ID> <COMMAND>")
		}
		cli := mesh.NewLocalClient(*sockPath)
		var resp protocol.ExecResponse
		route, err := cli.Call(context.Background(), *target, protocol.MethodExec, protocol.ExecRequest{
			Command:    strings.Join(fs.Args(), " "),
			Shell:      *shell,
			Cwd:        *cwd,
			TimeoutSec: *timeoutSec,
		}, &resp)
		if err != nil {
			return err
		}
		if *jsonOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{"route": route, "exec": resp})
		}
		if resp.Stdout != "" {
			fmt.Print(resp.Stdout)
		}
		if resp.Stderr != "" {
			fmt.Fprint(os.Stderr, resp.Stderr)
		}
		if resp.ExitCode != 0 {
			os.Exit(resp.ExitCode)
		}
		return nil

	case "sysinfo":
		fs := flag.NewFlagSet("mesh sysinfo", flag.ExitOnError)
		target := fs.String("target", "", "target Mesh NodeID")
		sockPath := fs.String("socket", mesh.DefaultMeshSocketPath(), "local Mesh socket")
		_ = fs.Parse(rest)
		if *target == "" {
			return fmt.Errorf("--target is required")
		}
		cli := mesh.NewLocalClient(*sockPath)
		var info protocol.SysInfoResponse
		route, err := cli.Call(context.Background(), *target, protocol.MethodSysInfo, nil, &info)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"route": route, "sysinfo": info})

	case "shell":
		fs := flag.NewFlagSet("mesh shell", flag.ExitOnError)
		target := fs.String("target", "", "target Mesh NodeID")
		sockPath := fs.String("socket", mesh.DefaultMeshSocketPath(), "local Mesh socket")
		shellName := fs.String("shell", "auto", "remote shell")
		cwd := fs.String("cwd", "", "remote working directory")
		_ = fs.Parse(rest)
		if *target == "" {
			return fmt.Errorf("--target is required")
		}
		cli := mesh.NewLocalClient(*sockPath)
		cols, rows := 120, 36
		fd := int(os.Stdin.Fd())
		var oldState *term.State
		if term.IsTerminal(fd) {
			if w, h, err := term.GetSize(fd); err == nil && w > 0 && h > 0 {
				cols, rows = w, h
			}
			if st, err := term.MakeRaw(fd); err == nil {
				oldState = st
			}
		}
		defer func() {
			if oldState != nil {
				_ = term.Restore(fd, oldState)
			}
		}()
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
		defer stop()
		code, err := cli.OpenShell(ctx, *target, *shellName, *cwd, cols, rows, os.Stdin, os.Stdout, nil)
		if oldState != nil {
			_ = term.Restore(fd, oldState)
			oldState = nil
		}
		if err != nil {
			return err
		}
		if code != 0 {
			os.Exit(code)
		}
		return nil

	case "agent":
		fs := flag.NewFlagSet("mesh agent", flag.ExitOnError)
		target := fs.String("target", "", "optional default exit Mesh NodeID (alias for --exit)")
		exitNode := fs.String("exit", "", "optional default exit Mesh NodeID for non-.mesh traffic")
		listen := fs.String("listen", "127.0.0.1:10808", "local SOCKS5 + HTTP/CONNECT smart agent listen address (loopback by default)")
		authFlag := fs.String("auth", "", "username:password authentication (required for non-loopback --listen)")
		sockPath := fs.String("socket", mesh.DefaultMeshSocketPath(), "local Mesh socket")
		_ = fs.Parse(rest)
		if err := validateAgentListenAndAuth(*listen, *authFlag); err != nil {
			return err
		}
		defaultExit := *exitNode
		if defaultExit == "" {
			defaultExit = *target
		}
		cli := mesh.NewLocalClient(*sockPath)
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		dialFn := agent.NewMeshSmartDialer(cli.DialTCP, defaultExit)
		return serveCLIAgent(ctx, *listen, *authFlag, dialFn)

	case "chat":
		fs := flag.NewFlagSet("mesh chat", flag.ExitOnError)
		target := fs.String("target", "", "target Mesh NodeID (omit to list recent chat messages)")
		sockPath := fs.String("socket", mesh.DefaultMeshSocketPath(), "local Mesh socket")
		_ = fs.Parse(rest)
		cli := mesh.NewLocalClient(*sockPath)
		if *target == "" {
			msgs, err := cli.ChatHistory(context.Background())
			if err != nil {
				return err
			}
			if len(msgs) == 0 {
				fmt.Println("(no chat messages yet)")
				return nil
			}
			for _, m := range msgs {
				ts := time.UnixMilli(m.Timestamp).Format("15:04:05")
				fmt.Printf("[%s] %s -> %s: %s\n", ts, m.From, m.To, m.Text)
			}
			return nil
		}
		if fs.NArg() == 0 {
			return fmt.Errorf("usage: aethermesh mesh chat --target <NODE_ID> <MESSAGE>")
		}
		msg, via, err := cli.SendChat(context.Background(), *target, strings.Join(fs.Args(), " "))
		if err != nil {
			return err
		}
		fmt.Printf("delivered (%s) via %s\n", msg.ID, strings.Join(via, " -> "))
		return nil

	case "cp":
		fs := flag.NewFlagSet("mesh cp", flag.ExitOnError)
		sockPath := fs.String("socket", mesh.DefaultMeshSocketPath(), "local Mesh socket")
		_ = fs.Parse(rest)
		if fs.NArg() != 2 {
			return fmt.Errorf("usage: aethermesh mesh cp <LOCAL_OR_NODE:PATH> <LOCAL_OR_NODE:PATH>")
		}
		return runMeshCopy(*sockPath, fs.Arg(0), fs.Arg(1))

	case "forward":
		fs := flag.NewFlagSet("mesh forward", flag.ExitOnError)
		target := fs.String("target", "", "target Mesh NodeID")
		var specs multiStringFlag
		fs.Var(&specs, "L", "port forward spec: [localHost:]localPort:remoteHost:remotePort (repeatable)")
		sockPath := fs.String("socket", mesh.DefaultMeshSocketPath(), "local Mesh socket")
		_ = fs.Parse(rest)
		if *target == "" || len(specs) == 0 {
			return fmt.Errorf("--target and at least one -L spec are required")
		}
		cli := mesh.NewLocalClient(*sockPath)
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		dialFn := func(c context.Context, addr string) (io.ReadWriteCloser, error) {
			return cli.DialTCP(c, *target, addr)
		}
		errCh := make(chan error, len(specs))
		for _, spec := range specs {
			localAddr, remoteAddr, err := agent.ParseForwardSpec(spec)
			if err != nil {
				return err
			}
			go func(la, ra string) {
				errCh <- agent.ServePortForward(ctx, la, ra, dialFn)
			}(localAddr, remoteAddr)
		}
		select {
		case <-ctx.Done():
			return nil
		case err := <-errCh:
			return err
		}

	case "failover":
		fs := flag.NewFlagSet("mesh failover", flag.ExitOnError)
		target := fs.String("target", "", "relay Mesh NodeID when direct fails")
		var specs multiStringFlag
		fs.Var(&specs, "L", "port forward spec: [localHost:]localPort:remoteHost:remotePort (repeatable)")
		directTimeout := fs.Duration("direct-timeout", 3*time.Second, "direct dial timeout before switching to Mesh relay")
		cooldown := fs.Duration("cooldown", 30*time.Second, "cooldown duration to stay on relay after failure")
		sockPath := fs.String("socket", mesh.DefaultMeshSocketPath(), "local Mesh socket")
		_ = fs.Parse(rest)
		if *target == "" || len(specs) == 0 {
			return fmt.Errorf("--target and at least one -L spec are required")
		}
		cli := mesh.NewLocalClient(*sockPath)
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		fd := &agent.FailoverDialer{
			DirectTimeout: *directTimeout,
			Cooldown:      *cooldown,
			RelayDial: func(c context.Context, addr string) (io.ReadWriteCloser, error) {
				return cli.DialTCP(c, *target, addr)
			},
		}
		errCh := make(chan error, len(specs))
		for _, spec := range specs {
			localAddr, remoteAddr, err := agent.ParseForwardSpec(spec)
			if err != nil {
				return err
			}
			go func(la, ra string) {
				errCh <- agent.ServePortForward(ctx, la, ra, fd.Dial)
			}(localAddr, remoteAddr)
		}
		select {
		case <-ctx.Done():
			return nil
		case err := <-errCh:
			return err
		}

	case "ota":
		if len(rest) == 0 {
			return fmt.Errorf("usage: aethermesh mesh ota <push|status|keygen|sign> [flags]")
		}
		otaSub := rest[0]
		otaArgs := rest[1:]
		switch otaSub {
		case "keygen":
			return runOTAKeygen(otaArgs, os.Stdout)
		case "sign":
			return runOTASign(otaArgs, os.Stdout)
		case "push":
			fs := flag.NewFlagSet("mesh ota push", flag.ExitOnError)
			ver := fs.String("version", "", "release version string (e.g. 0.3.0)")
			dir := fs.String("dir", "dist", "dist directory containing <os>-<arch> binaries")
			sockPath := fs.String("socket", mesh.DefaultMeshSocketPath(), "local Mesh socket")
			_ = fs.Parse(otaArgs)
			if strings.TrimSpace(*ver) == "" {
				return fmt.Errorf("--version is required")
			}
			artifacts, err := collectDistArtifacts(*dir)
			if err != nil {
				return err
			}
			cli := mesh.NewLocalClient(*sockPath)
			m, err := cli.OTAPush(context.Background(), strings.TrimSpace(*ver), artifacts)
			if err != nil {
				return err
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(m)
		case "status":
			fs := flag.NewFlagSet("mesh ota status", flag.ExitOnError)
			target := fs.String("target", "", "optional remote target Mesh NodeID (defaults to local)")
			sockPath := fs.String("socket", mesh.DefaultMeshSocketPath(), "local Mesh socket")
			_ = fs.Parse(otaArgs)
			cli := mesh.NewLocalClient(*sockPath)
			var st protocol.OTAStatusResponse
			if *target == "" {
				var err error
				st, err = cli.LocalOTAStatus(context.Background())
				if err != nil {
					return err
				}
			} else {
				if _, err := cli.Call(context.Background(), *target, protocol.MethodOTAStatus, nil, &st); err != nil {
					return err
				}
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(st)
		default:
			return fmt.Errorf("unknown mesh ota subcommand: %s", otaSub)
		}

	default:
		return fmt.Errorf("unknown mesh subcommand: %s", sub)
	}
}

func cmdOTA(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: aethermesh ota <keygen|sign> [flags]")
	}
	switch args[0] {
	case "keygen":
		return runOTAKeygen(args[1:], os.Stdout)
	case "sign":
		return runOTASign(args[1:], os.Stdout)
	default:
		return fmt.Errorf("unknown ota subcommand: %s (expected keygen or sign)", args[0])
	}
}

func runOTAKeygen(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("ota keygen", flag.ContinueOnError)
	defaultPriv := filepath.Join(config.DefaultConfigDir(), "ota-publisher.key")
	defaultPub := filepath.Join(config.DefaultConfigDir(), "ota-publisher.pub")
	privPath := fs.String("priv", defaultPriv, "output path for Ed25519 private key (mode 0600)")
	pubPath := fs.String("pub", defaultPub, "output path for Ed25519 public key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pubHex, err := mesh.GenerateOTAKeypairFiles(*privPath, *pubPath)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "generated Ed25519 OTA publisher keypair\nprivate_key_file: %s\npublic_key_file: %s\npublic_key_hex: %s\n", *privPath, *pubPath, pubHex)
	return nil
}

func runOTASign(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("ota sign", flag.ContinueOnError)
	defaultPriv := filepath.Join(config.DefaultConfigDir(), "ota-publisher.key")
	keyPath := fs.String("key", defaultPriv, "path to Ed25519 private key file")
	privAlias := fs.String("priv", "", "alias for --key")
	ver := fs.String("version", "", "release version string (e.g. 0.3.0)")
	dir := fs.String("dir", "dist", "dist directory containing <os>-<arch> binaries")
	manifestIn := fs.String("manifest", "", "optional existing unsigned manifest JSON file to sign in-place or to --out")
	outPath := fs.String("out", "", "optional output path for signed manifest JSON (defaults to stdout)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	privFile := strings.TrimSpace(*keyPath)
	if strings.TrimSpace(*privAlias) != "" {
		privFile = strings.TrimSpace(*privAlias)
	}
	var manifest protocol.OTAManifest
	if strings.TrimSpace(*manifestIn) != "" {
		raw, err := os.ReadFile(strings.TrimSpace(*manifestIn))
		if err != nil {
			return fmt.Errorf("read manifest %s: %w", *manifestIn, err)
		}
		if err := json.Unmarshal(raw, &manifest); err != nil {
			return fmt.Errorf("parse manifest %s: %w", *manifestIn, err)
		}
		if strings.TrimSpace(*ver) != "" {
			manifest.Version = strings.TrimSpace(*ver)
		}
		privKey, err := mesh.LoadOTAPrivateKey(privFile)
		if err != nil {
			return err
		}
		defer func() {
			for i := range privKey {
				privKey[i] = 0
			}
		}()
		if err := mesh.SignOTAManifestEd25519(privKey, &manifest); err != nil {
			return err
		}
	} else {
		if strings.TrimSpace(*ver) == "" {
			return fmt.Errorf("--version is required")
		}
		artifacts, err := collectDistArtifacts(*dir)
		if err != nil {
			return err
		}
		var errSign error
		manifest, errSign = mesh.BuildAndSignOTAManifest(privFile, strings.TrimSpace(*ver), artifacts)
		if errSign != nil {
			return errSign
		}
	}
	b, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if strings.TrimSpace(*outPath) != "" {
		if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(*outPath, b, 0o644); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(out, "signed OTA manifest %s -> %s (%d artifacts)\n", manifest.Version, *outPath, len(manifest.Artifacts))
		return nil
	}
	_, err = out.Write(b)
	return err
}

func collectDistArtifacts(distDir string) (map[string][]byte, error) {
	entries, err := os.ReadDir(distDir)
	if err != nil {
		return nil, fmt.Errorf("read dist dir %s: %w", distDir, err)
	}
	out := make(map[string][]byte)
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		parts := strings.SplitN(ent.Name(), "-", 2)
		if len(parts) != 2 {
			continue
		}
		goos, goarch := parts[0], parts[1]
		subDir := filepath.Join(distDir, ent.Name())
		files, err := os.ReadDir(subDir)
		if err != nil {
			continue
		}
		for _, f := range files {
			if f.IsDir() || f.Type()&os.ModeSymlink != 0 {
				continue
			}
			name := strings.ToLower(f.Name())
			var variant string
			switch {
			case strings.HasPrefix(name, "aethermesh-router"):
				variant = "router"
			case name == "aethermesh" || name == "aethermesh.exe":
				variant = "full"
			default:
				continue
			}
			data, err := os.ReadFile(filepath.Join(subDir, f.Name()))
			if err != nil {
				return nil, err
			}
			if len(data) == 0 {
				return nil, fmt.Errorf("artifact %s is empty", filepath.Join(subDir, f.Name()))
			}
			out[goos+"/"+goarch+"/"+variant] = data
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no release artifacts found in %s", distDir)
	}
	return out, nil
}

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func cmdForward(args []string) error {
	fs := flag.NewFlagSet("forward", flag.ExitOnError)
	var specs multiStringFlag
	fs.Var(&specs, "L", "port forward spec: [localHost:]localPort:remoteHost:remotePort (repeatable)")
	codeFlag := fs.String("code", "", "pair code (optional if local connect daemon is running)")
	sigURL := fs.String("signal", "", "signaling URL(s)")
	sockPath := fs.String("socket", "", "local daemon socket path")
	_ = fs.Parse(args)

	if len(specs) == 0 {
		return fmt.Errorf("at least one -L [localHost:]localPort:remoteHost:remotePort is required")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cli, err := openClient(ctx, *codeFlag, *sigURL, *sockPath)
	if err != nil {
		return err
	}
	defer cli.Close()

	errCh := make(chan error, len(specs))
	for _, spec := range specs {
		localAddr, remoteAddr, err := agent.ParseForwardSpec(spec)
		if err != nil {
			return err
		}
		go func(la, ra string) {
			errCh <- agent.ServePortForward(ctx, la, ra, cli.DialTCP)
		}(localAddr, remoteAddr)
	}

	select {
	case <-ctx.Done():
		return nil
	case err := <-errCh:
		return err
	}
}

func cmdAgent(args []string) error {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:10808", "local SOCKS5 + HTTP/CONNECT agent listen address (loopback by default)")
	authFlag := fs.String("auth", "", "username:password authentication (required for non-loopback --listen)")
	codeFlag := fs.String("code", "", "pair code (optional if local connect daemon is running)")
	sigURL := fs.String("signal", "", "signaling URL(s)")
	sockPath := fs.String("socket", "", "local daemon socket path")
	_ = fs.Parse(args)

	if err := validateAgentListenAndAuth(*listen, *authFlag); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cli, err := openClient(ctx, *codeFlag, *sigURL, *sockPath)
	if err != nil {
		return err
	}
	defer cli.Close()

	return serveCLIAgent(ctx, *listen, *authFlag, cli.DialTCP)
}

func isLoopbackAgentHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func parseAgentAuth(authSpec string) (user, pass string, err error) {
	spec := strings.TrimSpace(authSpec)
	idx := strings.IndexByte(spec, ':')
	if idx <= 0 || idx >= len(spec)-1 {
		return "", "", fmt.Errorf("invalid --auth format: expected <username:password>")
	}
	return spec[:idx], spec[idx+1:], nil
}

func validateAgentListenAndAuth(listenAddr, authSpec string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil {
		return fmt.Errorf("invalid agent listen address %q: %w", listenAddr, err)
	}
	if port == "" {
		return fmt.Errorf("agent listen port cannot be empty")
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 0 || portNum > 65535 {
		return fmt.Errorf("invalid agent listen port %q in %q", port, listenAddr)
	}
	if !isLoopbackAgentHost(host) {
		if strings.TrimSpace(authSpec) == "" {
			return fmt.Errorf("refusing non-loopback agent listen address %q without --auth <username:password>", listenAddr)
		}
	}
	if strings.TrimSpace(authSpec) != "" {
		if _, _, err := parseAgentAuth(authSpec); err != nil {
			return err
		}
	}
	return nil
}

func serveCLIAgent(ctx context.Context, listenAddr, authSpec string, dial agent.DialFunc) error {
	if err := validateAgentListenAndAuth(listenAddr, authSpec); err != nil {
		return err
	}
	if strings.TrimSpace(authSpec) == "" {
		return agent.ServeDualAgent(ctx, listenAddr, dial)
	}
	user, pass, err := parseAgentAuth(authSpec)
	if err != nil {
		return err
	}
	return serveAuthenticatedAgent(ctx, listenAddr, user, pass, dial)
}

func serveAuthenticatedAgent(ctx context.Context, listenAddr, user, pass string, dial agent.DialFunc) error {
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	backendAddr := probeLn.Addr().String()
	_ = probeLn.Close()

	backendCtx, backendCancel := context.WithCancel(ctx)
	defer backendCancel()
	backendErrCh := make(chan error, 1)
	go func() {
		backendErrCh <- agent.ServeDualAgent(backendCtx, backendAddr, dial)
	}()

	// Wait briefly until backend loopback agent is ready.
	for i := 0; i < 20; i++ {
		c, dialErr := net.DialTimeout("tcp", backendAddr, 50*time.Millisecond)
		if dialErr == nil {
			_ = c.Close()
			break
		}
		select {
		case err := <-backendErrCh:
			return err
		case <-ctx.Done():
			return nil
		case <-time.After(15 * time.Millisecond):
		}
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen agent %s: %w", listenAddr, err)
	}
	defer ln.Close()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	log.Printf("[agent] authenticated SOCKS5 + HTTP/CONNECT agent listening on %s", ln.Addr().String())
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go handleAuthAgentConn(ctx, conn, backendAddr, user, pass)
	}
}

func handleAuthAgentConn(ctx context.Context, client net.Conn, backendAddr, user, pass string) {
	defer client.Close()
	br := bufio.NewReader(client)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x05 {
		if !authenticateSOCKS5(client, br, user, pass) {
			return
		}
		backend, err := net.Dial("tcp", backendAddr)
		if err != nil {
			return
		}
		defer backend.Close()
		// Negotiate no-auth greeting with the internal loopback ServeDualAgent.
		if _, err := backend.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			return
		}
		reply := make([]byte, 2)
		if _, err := io.ReadFull(backend, reply); err != nil || reply[0] != 0x05 || reply[1] != 0x00 {
			return
		}
		pipeAgentConns(bufferedConn{Reader: br, Writer: client, Closer: client}, backend)
		return
	}

	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if !checkBasicAgentAuth(req.Header.Get(("Pro" + "xy-Authorization")), user, pass) {
		_, _ = client.Write([]byte("HTTP/1.1 407 Agent Authentication Required\r\n" + ("Pro" + "xy-Authenticate: Basic ") + "realm=\"AetherMesh\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		return
	}
	req.Header.Del(("Pro" + "xy-Authorization"))
	backend, err := net.Dial("tcp", backendAddr)
	if err != nil {
		_, _ = client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	defer backend.Close()
	if err := req.Write(backend); err != nil {
		return
	}
	pipeAgentConns(bufferedConn{Reader: br, Writer: client, Closer: client}, backend)
}

func authenticateSOCKS5(conn net.Conn, br *bufio.Reader, wantUser, wantPass string) bool {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return false
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return false
	}
	supportsUserPass := false
	for _, m := range methods {
		if m == 0x02 {
			supportsUserPass = true
			break
		}
	}
	if !supportsUserPass {
		_, _ = conn.Write([]byte{0x05, 0xFF})
		return false
	}
	if _, err := conn.Write([]byte{0x05, 0x02}); err != nil {
		return false
	}

	// RFC 1929: VER(1) | ULEN(1) | UNAME | PLEN(1) | PASSWD
	verUlen := make([]byte, 2)
	if _, err := io.ReadFull(br, verUlen); err != nil || verUlen[0] != 0x01 {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return false
	}
	uBytes := make([]byte, verUlen[1])
	if _, err := io.ReadFull(br, uBytes); err != nil {
		return false
	}
	pLenBuf := make([]byte, 1)
	if _, err := io.ReadFull(br, pLenBuf); err != nil {
		return false
	}
	pBytes := make([]byte, pLenBuf[0])
	if _, err := io.ReadFull(br, pBytes); err != nil {
		return false
	}

	userOK := subtle.ConstantTimeCompare(uBytes, []byte(wantUser)) == 1
	passOK := subtle.ConstantTimeCompare(pBytes, []byte(wantPass)) == 1
	if !userOK || !passOK {
		_, _ = conn.Write([]byte{0x01, 0x01})
		return false
	}
	if _, err := conn.Write([]byte{0x01, 0x00}); err != nil {
		return false
	}
	return true
}

func checkBasicAgentAuth(hdr, wantUser, wantPass string) bool {
	if !strings.HasPrefix(hdr, "Basic ") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(hdr, "Basic ")))
	if err != nil {
		return false
	}
	expected := wantUser + ":" + wantPass
	return subtle.ConstantTimeCompare(raw, []byte(expected)) == 1
}

type bufferedConn struct {
	io.Reader
	io.Writer
	io.Closer
}

func pipeAgentConns(a, b io.ReadWriteCloser) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(b, a)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(a, b)
		done <- struct{}{}
	}()
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}

func parseTrustSpecs(flags []string, envRaw string) map[string]string {
	out := make(map[string]string)
	add := func(spec string) {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			return
		}
		key, scope := spec, "chat"
		if idx := strings.LastIndex(spec, ":"); idx > 0 {
			candScope := strings.ToLower(strings.TrimSpace(spec[idx+1:]))
			if candScope == "chat" || candScope == "tcp" || candScope == "all" || candScope == "control" {
				key = strings.TrimSpace(spec[:idx])
				scope = candScope
			}
		}
		if key != "" {
			out[key] = scope
		}
	}
	for _, s := range config.ParseSignalList(envRaw) {
		add(s)
	}
	for _, s := range flags {
		add(s)
	}
	return out
}

func splitMeshCopySpec(spec string) (nodeID, path string, isRemote bool) {
	// Avoid misinterpreting Windows drive paths like C:\foo as node "C".
	if len(spec) >= 2 && spec[1] == ':' && ((spec[0] >= 'A' && spec[0] <= 'Z') || (spec[0] >= 'a' && spec[0] <= 'z')) {
		return "", spec, false
	}
	idx := strings.IndexByte(spec, ':')
	if idx <= 0 {
		return "", spec, false
	}
	return spec[:idx], spec[idx+1:], true
}

func writeLocalFileAtomic(dstPath string, data []byte, perm os.FileMode) error {
	cleanDst := filepath.Clean(strings.TrimSpace(dstPath))
	if cleanDst == "" || cleanDst == "." || cleanDst == string(filepath.Separator) {
		return fmt.Errorf("invalid local destination path %q", dstPath)
	}
	if st, err := os.Lstat(cleanDst); err == nil {
		if st.IsDir() {
			return fmt.Errorf("destination %s is a directory", cleanDst)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink %s", cleanDst)
		}
	}
	parentDir := filepath.Dir(cleanDst)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(parentDir, ".aether-part-*")
	if err != nil {
		return err
	}
	tmpName := tmpFile.Name()
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpName)
		return err
	}
	_ = tmpFile.Chmod(perm)
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, cleanDst); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func resolveLocalCopyDestination(dstPath, remoteSrcPath string) (string, error) {
	trimmed := strings.TrimSpace(dstPath)
	if trimmed == "" {
		return "", fmt.Errorf("local destination path cannot be empty")
	}
	if st, err := os.Stat(trimmed); err == nil && st.IsDir() {
		normalizedSrc := strings.ReplaceAll(remoteSrcPath, "\\", "/")
		base := filepath.Base(normalizedSrc)
		if base == "" || base == "." || base == "/" || base == ".." {
			return "", fmt.Errorf("cannot derive destination filename from remote path %q", remoteSrcPath)
		}
		trimmed = filepath.Join(trimmed, base)
	}
	if st, err := os.Lstat(trimmed); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("refusing to overwrite symlink %s", trimmed)
	}
	return trimmed, nil
}

func runMeshCopy(sockPath, src, dst string) error {
	srcNode, srcPath, srcRemote := splitMeshCopySpec(src)
	dstNode, dstPath, dstRemote := splitMeshCopySpec(dst)
	if srcRemote == dstRemote {
		return fmt.Errorf("one side must be local path and the other must be <node>:<path>")
	}
	if strings.TrimSpace(srcPath) == "" || strings.TrimSpace(dstPath) == "" {
		return fmt.Errorf("source and destination paths cannot be empty")
	}
	if (srcRemote && strings.TrimSpace(srcNode) == "") || (dstRemote && strings.TrimSpace(dstNode) == "") {
		return fmt.Errorf("remote target device cannot be empty")
	}

	cli := mesh.NewLocalClient(sockPath)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	start := time.Now()
	if !srcRemote && dstRemote {
		st, err := os.Stat(srcPath)
		if err != nil {
			return err
		}
		if st.IsDir() {
			return fmt.Errorf("source %s is a directory", srcPath)
		}
		if st.Size() > 256<<20 {
			return fmt.Errorf("source %s exceeds 256 MiB mesh cp limit (%d bytes)", srcPath, st.Size())
		}
		data, err := os.ReadFile(srcPath)
		if err != nil {
			return err
		}
		if serr := cli.StreamWriteFile(ctx, dstNode, dstPath, data, nil); serr == nil {
			fmt.Printf("uploaded %d bytes -> %s:%s in %s (via stream-v1)\n", len(data), dstNode, dstPath, time.Since(start).Round(time.Millisecond))
			return nil
		} else if !mesh.IsStreamFileUnsupportedErr(serr) {
			return serr
		}
		if len(data) > 32<<20 {
			return fmt.Errorf("peer does not support stream-v1 and file exceeds 32 MiB legacy RPC limit")
		}
		var resp protocol.FileWriteResponse
		route, err := cli.Call(ctx, dstNode, protocol.MethodFileWrite, protocol.FileWriteRequest{
			Path:          dstPath,
			ContentBase64: base64.StdEncoding.EncodeToString(data),
			CreateDirs:    true,
		}, &resp)
		if err != nil {
			return err
		}
		fmt.Printf("uploaded %d bytes -> %s:%s in %s (via %s)\n", resp.BytesWritten, dstNode, dstPath, time.Since(start).Round(time.Millisecond), strings.Join(route, " -> "))
		return nil
	}

	resolvedDst, err := resolveLocalCopyDestination(dstPath, srcPath)
	if err != nil {
		return err
	}
	parentDir := filepath.Dir(resolvedDst)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return err
	}

	// Prefer high-speed binary stream download directly to disk (zero Base64, up to 256 MiB).
	outFile, ferr := os.CreateTemp(parentDir, ".aether-part-*")
	if ferr == nil {
		tmpDst := outFile.Name()
		var writtenBytes int64
		_, _, serr := cli.StreamReadFileToWriter(ctx, srcNode, srcPath, 256<<20, outFile, func(sendBytes, _ int64, _ bool) {
			writtenBytes = sendBytes
		})
		_ = outFile.Chmod(0o644)
		closeErr := outFile.Close()
		if serr == nil && closeErr == nil {
			if rerr := os.Rename(tmpDst, resolvedDst); rerr != nil {
				_ = os.Remove(tmpDst)
				return rerr
			}
			fmt.Printf("downloaded %d bytes <- %s:%s in %s (via stream-v1)\n", writtenBytes, srcNode, srcPath, time.Since(start).Round(time.Millisecond))
			return nil
		}
		_ = os.Remove(tmpDst)
		if serr != nil && !mesh.IsStreamFileUnsupportedErr(serr) {
			return serr
		}
		if serr == nil && closeErr != nil {
			return closeErr
		}
	}

	var resp protocol.FileReadResponse
	route, err := cli.Call(ctx, srcNode, protocol.MethodFileRead, protocol.FileReadRequest{
		Path:     srcPath,
		MaxBytes: 32 * 1024 * 1024,
	}, &resp)
	if err != nil {
		return err
	}
	raw, err := base64.StdEncoding.DecodeString(resp.ContentBase64)
	if err != nil {
		return err
	}
	if err := writeLocalFileAtomic(resolvedDst, raw, 0o644); err != nil {
		return err
	}
	fmt.Printf("downloaded %d bytes <- %s:%s in %s (via %s)\n", len(raw), srcNode, srcPath, time.Since(start).Round(time.Millisecond), strings.Join(route, " -> "))
	return nil
}

func cmdPTYDaemon(args []string) error {
	fs := flag.NewFlagSet("pty-daemon", flag.ContinueOnError)
	id := fs.String("id", "", "pty session id")
	shell := fs.String("shell", "auto", "shell to launch")
	cwd := fs.String("cwd", "", "working directory")
	cols := fs.Int("cols", 100, "columns")
	rows := fs.Int("rows", 30, "rows")
	meta := fs.String("meta", "", "metadata json path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return executor.RunPTYDaemon(*id, *shell, *cwd, *cols, *rows, *meta)
}
