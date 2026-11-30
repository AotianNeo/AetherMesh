package relay

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"

	"github.com/pion/turn/v5"
	wsignal "aethermesh/internal/signal"
)

// Config configures the all-in-one AetherMesh private relay (WebSocket signaling + UDP/TCP TURN).
type Config struct {
	PublicIP     string
	TurnPort     int
	SignalListen string
	Username     string
	Password     string
	Realm        string
	MinPort      uint16
	MaxPort      uint16
}

// Run starts both the pion/turn v5 UDP+TCP TURN server and the encrypted WebSocket signaling relay.
func Run(ctx context.Context, cfg Config) error {
	if cfg.PublicIP == "" {
		return errors.New("--public-ip is required for TURN relay")
	}
	pubIP := net.ParseIP(cfg.PublicIP)
	if pubIP == nil {
		return fmt.Errorf("invalid --public-ip: %s", cfg.PublicIP)
	}
	if cfg.Username == "" || cfg.Password == "" {
		return errors.New("--user and --pass are required for TURN authentication")
	}
	if cfg.TurnPort <= 0 {
		cfg.TurnPort = 3478
	}
	if cfg.Realm == "" {
		cfg.Realm = "aethermesh"
	}
	if cfg.MinPort == 0 {
		cfg.MinPort = 49152
	}
	if cfg.MaxPort == 0 {
		cfg.MaxPort = 65535
	}

	udpAddr := fmt.Sprintf("0.0.0.0:%d", cfg.TurnPort)
	udpConn, err := net.ListenPacket("udp4", udpAddr)
	if err != nil {
		return fmt.Errorf("listen TURN UDP %s: %w", udpAddr, err)
	}
	defer udpConn.Close()

	tcpListener, err := net.Listen("tcp4", udpAddr)
	if err != nil {
		return fmt.Errorf("listen TURN TCP %s: %w", udpAddr, err)
	}
	defer tcpListener.Close()

	expectedKey := turn.GenerateAuthKey(cfg.Username, cfg.Realm, cfg.Password)

	relayGen := &turn.RelayAddressGeneratorPortRange{
		RelayAddress: pubIP,
		Address:      "0.0.0.0",
		MinPort:      cfg.MinPort,
		MaxPort:      cfg.MaxPort,
	}

	srv, err := turn.NewServer(turn.ServerConfig{
		Realm: cfg.Realm,
		AuthHandler: func(ra *turn.RequestAttributes) (string, []byte, bool) {
			if ra.Username == cfg.Username {
				return cfg.Username, expectedKey, true
			}
			return "", nil, false
		},
		PacketConnConfigs: []turn.PacketConnConfig{
			{
				PacketConn:            udpConn,
				RelayAddressGenerator: relayGen,
			},
		},
		ListenerConfigs: []turn.ListenerConfig{
			{
				Listener:              tcpListener,
				RelayAddressGenerator: relayGen,
			},
		},
	})
	if err != nil {
		return fmt.Errorf("start pion TURN server: %w", err)
	}
	defer srv.Close()

	log.Printf("[relay] TURN UDP+TCP listening on 0.0.0.0:%d (public_ip=%s, relay_ports=%d-%d, realm=%s)",
		cfg.TurnPort, cfg.PublicIP, cfg.MinPort, cfg.MaxPort, cfg.Realm)

	if cfg.SignalListen != "" {
		return wsignal.RunServer(ctx, cfg.SignalListen)
	}

	<-ctx.Done()
	return nil
}
