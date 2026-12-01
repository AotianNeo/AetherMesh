import Foundation
import NetworkExtension

public final class PacketTunnelProvider: NEPacketTunnelProvider {
    private static let appGroupID = "group.net.aethermesh.mobile"

    private let ioQueue = DispatchQueue(label: "net.aethermesh.mobile.packet-tunnel.io", qos: .userInitiated)
    private var running = false

    public override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let proto = protocolConfiguration as? NETunnelProviderProtocol
        let cfg = proto?.providerConfiguration ?? [:]
        let mode = (cfg["mode"] as? String) ?? "global"
        let exitPeer = (cfg["exit_peer"] as? String) ?? "auto"
        let dataDir = (cfg["data_dir"] as? String) ?? resolveSharedDataDir()

        let startJSON = dataDir.withCString { dirCStr in
            mode.withCString { modeCStr in
                exitPeer.withCString { peerCStr in
                    "".withCString { dnsCStr in
                        AetherStartStandaloneTunnel(
                            UnsafeMutablePointer(mutating: dirCStr),
                            UnsafeMutablePointer(mutating: modeCStr),
                            UnsafeMutablePointer(mutating: peerCStr),
                            UnsafeMutablePointer(mutating: dnsCStr)
                        )
                    }
                }
            }
        }
        var payload = "{}"
        if let ptr = startJSON {
            payload = String(cString: ptr)
            AetherFreeString(ptr)
        }
        guard let data = payload.data(using: .utf8),
              let parsed = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              (parsed["ok"] as? Bool) == true else {
            let err = NSError(
                domain: "net.aethermesh.mobile.PacketTunnel",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "Go tunnel bootstrap failed: \(payload)"]
            )
            completionHandler(err)
            return
        }

        let virtualIP = (parsed["virtual_ip"] as? String) ?? "10.24.0.2"
        let dnsServer = (parsed["dns"] as? String) ?? "10.24.0.1"
        let mtu = (parsed["mtu"] as? Int) ?? 1360

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: dnsServer)
        settings.mtu = NSNumber(value: mtu)

        let ipv4 = NEIPv4Settings(addresses: [virtualIP], subnetMasks: ["255.255.0.0"])
        if mode == "split" {
            ipv4.includedRoutes = [NEIPv4Route(destinationAddress: "10.24.0.0", subnetMask: "255.255.0.0")]
        } else {
            ipv4.includedRoutes = [NEIPv4Route.default()]
        }
        settings.ipv4Settings = ipv4

        let dnsSettings = NEDNSSettings(servers: [dnsServer])
        dnsSettings.matchDomains = [""]
        settings.dnsSettings = dnsSettings

        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error = error {
                AetherStopStandaloneTunnel()
                completionHandler(error)
                return
            }
            guard let self = self else {
                completionHandler(nil)
                return
            }
            self.running = true
            self.startOutboundPump()
            self.startInboundPump()
            completionHandler(nil)
        }
    }

    public override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        running = false
        AetherStopStandaloneTunnel()
        completionHandler()
    }

    private func startOutboundPump() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self = self, self.running else { return }
            for (idx, pkt) in packets.enumerated() {
                if idx < protocols.count && protocols[idx].int32Value == AF_INET {
                    pkt.withUnsafeBytes { rawBuf in
                        if let base = rawBuf.baseAddress {
                            AetherPushTunPacket(UnsafeMutableRawPointer(mutating: base), Int32(pkt.count))
                        }
                    }
                }
            }
            self.startOutboundPump()
        }
    }

    private func startInboundPump() {
        ioQueue.async { [weak self] in
            var buf = [UInt8](repeating: 0, count: 4096)
            while let self = self, self.running {
                let n = buf.withUnsafeMutableBytes { rawBuf -> Int32 in
                    guard let base = rawBuf.baseAddress else { return -1 }
                    return AetherPopTunPacket(base, Int32(rawBuf.count), 250)
                }
                if n < 0 {
                    break
                }
                if n > 0 {
                    let pktData = Data(bytes: buf, count: Int(n))
                    self.packetFlow.writePackets([pktData], withProtocols: [NSNumber(value: AF_INET)])
                }
            }
        }
    }

    private func resolveSharedDataDir() -> String {
        let fm = FileManager.default
        if let groupURL = fm.containerURL(forSecurityApplicationGroupIdentifier: Self.appGroupID) {
            let dir = groupURL.appendingPathComponent("aethermesh", isDirectory: true)
            try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
            return dir.path
        }
        let tmp = fm.temporaryDirectory.appendingPathComponent("aethermesh", isDirectory: true)
        try? fm.createDirectory(at: tmp, withIntermediateDirectories: true)
        return tmp.path
    }
}
