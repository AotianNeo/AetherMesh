package mesh

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"net"
	"sort"
)

const (
	vipOctetRange = 254
	vipTotalSlots = vipOctetRange * vipOctetRange // 64,516 usable addresses in 10.24.1..254.1..254
)

func deriveVIPSlot(userKey, realNodeID string) int {
	mac := hmac.New(sha256.New, []byte(userKey))
	mac.Write([]byte("aethermesh-vip-v1:" + realNodeID))
	sum := mac.Sum(nil)
	octet3 := int(sum[0]) % vipOctetRange
	octet4 := int(sum[1]) % vipOctetRange
	return octet3*vipOctetRange + octet4
}

func slotToIPv4(slot int) net.IP {
	slot = ((slot % vipTotalSlots) + vipTotalSlots) % vipTotalSlots
	octet3 := byte(1 + (slot / vipOctetRange))
	octet4 := byte(1 + (slot % vipOctetRange))
	return net.IPv4(10, 24, octet3, octet4).To4()
}

// DeriveVirtualIP deterministically assigns a zero-server private IPv4 address
// in 10.24.x.y (10.24.0.0/16) for a node, avoiding RFC 2544 / third-party TUN (198.18.0.0/15),
// Tailscale (100.64.0.0/10), and typical home LAN subnets (192.168.x.x).
func DeriveVirtualIP(userKey, realNodeID string) net.IP {
	return slotToIPv4(deriveVIPSlot(userKey, realNodeID))
}

// VirtualIPString returns the dotted IPv4 virtual address string in 10.24.x.y.
func VirtualIPString(userKey, realNodeID string) string {
	if userKey == "" || realNodeID == "" {
		return ""
	}
	return DeriveVirtualIP(userKey, realNodeID).String()
}

// AllocateVirtualIPs deterministically assigns collision-free 10.24.0.0/16
// virtual IPv4 addresses for all non-empty node IDs by sorting node_id
// lexicographically and linearly probing on hash collisions.
func AllocateVirtualIPs(userKey string, nodeIDs []string) map[string]net.IP {
	out := make(map[string]net.IP)
	if userKey == "" || len(nodeIDs) == 0 {
		return out
	}

	seen := make(map[string]struct{}, len(nodeIDs))
	sorted := make([]string, 0, len(nodeIDs))
	for _, id := range nodeIDs {
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		sorted = append(sorted, id)
	}
	sort.Strings(sorted)

	used := make(map[int]bool, len(sorted))
	for _, id := range sorted {
		start := deriveVIPSlot(userKey, id)
		for probe := 0; probe < vipTotalSlots; probe++ {
			cand := (start + probe) % vipTotalSlots
			if !used[cand] {
				used[cand] = true
				out[id] = slotToIPv4(cand)
				break
			}
		}
	}
	return out
}

// AllocateVirtualIPStrings returns collision-free dotted IPv4 strings in 10.24.0.0/16
// for all non-empty node IDs using sorted node_id probing.
func AllocateVirtualIPStrings(userKey string, nodeIDs []string) map[string]string {
	ips := AllocateVirtualIPs(userKey, nodeIDs)
	out := make(map[string]string, len(ips))
	for id, ip := range ips {
		out[id] = ip.String()
	}
	return out
}

// DeriveVirtualIPWithPeers resolves a node's collision-free 10.24.0.0/16 virtual IP
// given the set of peer node IDs in the mesh.
func DeriveVirtualIPWithPeers(userKey, realNodeID string, peerNodeIDs []string) net.IP {
	if userKey == "" || realNodeID == "" {
		return nil
	}
	all := make([]string, 0, len(peerNodeIDs)+1)
	all = append(all, realNodeID)
	all = append(all, peerNodeIDs...)
	return AllocateVirtualIPs(userKey, all)[realNodeID]
}

// FormatMeshHostsEntry formats a managed hosts line for <node>.mesh -> 10.24.x.y.
func FormatMeshHostsEntry(vip, nodeID string) string {
	return fmt.Sprintf("%s %s.mesh", vip, nodeID)
}
