package mesh

import "sort"

type flowEdge struct {
	to   int
	rev  int
	cap  int
	flow int
	cost int
}

type flowGraph struct {
	adj [][]flowEdge
}

func newFlowGraph(n int) *flowGraph {
	return &flowGraph{adj: make([][]flowEdge, n)}
}

func (g *flowGraph) addEdge(from, to, cap, cost int) {
	fwdIdx := len(g.adj[from])
	revIdx := len(g.adj[to])
	g.adj[from] = append(g.adj[from], flowEdge{to: to, rev: revIdx, cap: cap, cost: cost})
	g.adj[to] = append(g.adj[to], flowEdge{to: from, rev: fwdIdx, cap: 0, cost: -cost})
}

// FindVertexDisjointPaths computes up to maxPaths mutually vertex-disjoint
// paths from src to dst (excluding all intermediate vertices) whose first hops
// are in nextHops, preferring minimum total hop count.
func FindVertexDisjointPaths(adj map[string][]string, nextHops []string, src, dst string, maxPaths int) [][]string {
	if src == "" || dst == "" || src == dst || len(nextHops) == 0 {
		return nil
	}
	if maxPaths <= 0 {
		maxPaths = 4
	}

	// Deduplicate and sort valid first hops.
	hopSet := make(map[string]struct{}, len(nextHops))
	sortedHops := make([]string, 0, len(nextHops))
	for _, h := range nextHops {
		if h == "" || h == src {
			continue
		}
		if _, ok := hopSet[h]; ok {
			continue
		}
		hopSet[h] = struct{}{}
		if h == dst {
			return [][]string{{src, dst}}
		}
		sortedHops = append(sortedHops, h)
	}
	sort.Strings(sortedHops)
	if len(sortedHops) == 0 {
		return nil
	}

	// Collect all intermediate vertices (excluding src and dst).
	vertSet := make(map[string]struct{})
	addVert := func(v string) {
		if v == "" || v == src || v == dst {
			return
		}
		vertSet[v] = struct{}{}
	}
	for _, h := range sortedHops {
		addVert(h)
	}
	for u, nbrs := range adj {
		addVert(u)
		for _, v := range nbrs {
			addVert(v)
		}
	}

	verts := make([]string, 0, len(vertSet))
	for v := range vertSet {
		verts = append(verts, v)
	}
	sort.Strings(verts)

	vertIdx := make(map[string]int, len(verts))
	for i, v := range verts {
		vertIdx[v] = i
	}

	const (
		sourceNode = 0
		sinkNode   = 1
	)
	inNode := func(i int) int { return 2 + 2*i }
	outNode := func(i int) int { return 2 + 2*i + 1 }
	totalNodes := 2 + 2*len(verts)

	fg := newFlowGraph(totalNodes)
	for i := range verts {
		fg.addEdge(inNode(i), outNode(i), 1, 0)
	}
	for _, h := range sortedHops {
		fg.addEdge(sourceNode, inNode(vertIdx[h]), 1, 1)
	}
	for _, u := range verts {
		ui := vertIdx[u]
		seenNbr := make(map[string]struct{})
		nbrs := append([]string(nil), adj[u]...)
		sort.Strings(nbrs)
		for _, v := range nbrs {
			if v == "" || v == src || v == u {
				continue
			}
			if _, dup := seenNbr[v]; dup {
				continue
			}
			seenNbr[v] = struct{}{}
			if v == dst {
				fg.addEdge(outNode(ui), sinkNode, 1, 1)
			} else if vi, ok := vertIdx[v]; ok {
				fg.addEdge(outNode(ui), inNode(vi), 1, 1)
			}
		}
	}

	// Successive shortest augmenting paths (SPFA) up to maxPaths.
	const inf = 1 << 30
	dist := make([]int, totalNodes)
	prevNode := make([]int, totalNodes)
	prevEdge := make([]int, totalNodes)
	inQueue := make([]bool, totalNodes)

	for flow := 0; flow < maxPaths; flow++ {
		for i := range dist {
			dist[i] = inf
			prevNode[i] = -1
			prevEdge[i] = -1
			inQueue[i] = false
		}
		dist[sourceNode] = 0
		queue := []int{sourceNode}
		inQueue[sourceNode] = true

		for len(queue) > 0 {
			u := queue[0]
			queue = queue[1:]
			inQueue[u] = false
			for ei, e := range fg.adj[u] {
				if e.cap-e.flow > 0 && dist[u]+e.cost < dist[e.to] {
					dist[e.to] = dist[u] + e.cost
					prevNode[e.to] = u
					prevEdge[e.to] = ei
					if !inQueue[e.to] {
						queue = append(queue, e.to)
						inQueue[e.to] = true
					}
				}
			}
		}
		if dist[sinkNode] >= inf {
			break
		}
		for cur := sinkNode; cur != sourceNode; cur = prevNode[cur] {
			p := prevNode[cur]
			ei := prevEdge[cur]
			fg.adj[p][ei].flow++
			rev := fg.adj[p][ei].rev
			fg.adj[cur][rev].flow--
		}
	}

	// Decompose unit flow into vertex-disjoint paths.
	var paths [][]string
	for ei := range fg.adj[sourceNode] {
		e := &fg.adj[sourceNode][ei]
		if e.cap != 1 || e.flow != 1 {
			continue
		}
		e.flow = 0
		path := []string{src}
		cur := e.to
		for steps := 0; cur != sinkNode && steps <= totalNodes; steps++ {
			if cur >= 2 && (cur-2)%2 == 0 {
				vi := (cur - 2) / 2
				path = append(path, verts[vi])
			}
			next := -1
			for nei := range fg.adj[cur] {
				ne := &fg.adj[cur][nei]
				if ne.cap == 1 && ne.flow == 1 {
					ne.flow = 0
					next = ne.to
					break
				}
			}
			if next < 0 {
				path = nil
				break
			}
			cur = next
		}
		if len(path) >= 2 && cur == sinkNode {
			path = append(path, dst)
			paths = append(paths, path)
		}
	}

	sort.Slice(paths, func(i, j int) bool {
		if len(paths[i]) != len(paths[j]) {
			return len(paths[i]) < len(paths[j])
		}
		return paths[i][1] < paths[j][1]
	})
	if len(paths) > maxPaths {
		paths = paths[:maxPaths]
	}
	return paths
}

// findDisjointNextHops returns up to maxPaths neighbor links whose paths to dst
// are mutually vertex-disjoint across all intermediate hops, ordered by shortest hop count.
func findDisjointNextHops(adj map[string][]string, neighbors map[string]*neighborLink, src, dst string, maxPaths int) []*neighborLink {
	if direct, ok := neighbors[dst]; ok && direct != nil && direct.tunnel != nil && direct.tunnel.RPC != nil {
		return []*neighborLink{direct}
	}
	if maxPaths <= 0 {
		maxPaths = 4
	}

	validHops := make([]string, 0, len(neighbors))
	for nbID, link := range neighbors {
		if link == nil || link.tunnel == nil || link.tunnel.RPC == nil {
			continue
		}
		validHops = append(validHops, nbID)
	}
	paths := FindVertexDisjointPaths(adj, validHops, src, dst, maxPaths)
	out := make([]*neighborLink, 0, len(paths))
	for _, p := range paths {
		if len(p) >= 2 {
			if link, ok := neighbors[p[1]]; ok {
				out = append(out, link)
			}
		}
	}
	return out
}
