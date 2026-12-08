package mesh

import (
	"container/heap"
	"sort"
)

const (
	// defaultUnknownEdgeRTTMS is used when an edge has no measured RTT yet
	// (e.g. legacy peer or brand-new link before first mesh_ping/pong completes).
	// Using a uniform positive constant guarantees that unmeasured graphs reduce
	// cleanly to exact minimum-hop routing.
	defaultUnknownEdgeRTTMS = 50

	// routeHopPenaltyMS is added to every traversed edge so 1-2ms jitter never
	// flaps routes and equal-RTT paths naturally prefer fewer hops.
	routeHopPenaltyMS = 5

	// relayVertexPenaltyMS is charged for each intermediate relaying node so a
	// multi-hop relay only overrides an active measured direct link when it saves
	// a meaningful amount of latency (at least ~15ms pure RTT improvement).
	relayVertexPenaltyMS = 10

	// maxEdgeRTTMS clamps extreme RTT spikes so path costs never overflow int.
	maxEdgeRTTMS = 10000
)

// WeightedRoute describes a computed Mesh route along with its total routing
// cost (including hop/relay penalties) and pure estimated end-to-end RTT.
type WeightedRoute struct {
	Path       []string
	CostMS     int
	EstRTTMS   int
	HasFullRTT bool
}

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

func clampEdgeRTTMS(ms int) int {
	if ms <= 0 {
		return 0
	}
	if ms > maxEdgeRTTMS {
		return maxEdgeRTTMS
	}
	return ms
}

// edgeRTTMS returns the best known RTT (in ms) for edge u -> v, falling back to
// the reverse measurement v -> u when only one side has reported link RTT.
func edgeRTTMS(weights map[string]map[string]int, u, v string) (int, bool) {
	if weights == nil {
		return 0, false
	}
	if m := weights[u]; m != nil {
		if r := clampEdgeRTTMS(m[v]); r > 0 {
			return r, true
		}
	}
	if m := weights[v]; m != nil {
		if r := clampEdgeRTTMS(m[u]); r > 0 {
			return r, true
		}
	}
	return 0, false
}

func edgeCostMS(weights map[string]map[string]int, u, v string) (cost int, rtt int, known bool) {
	rtt, known = edgeRTTMS(weights, u, v)
	if !known {
		return defaultUnknownEdgeRTTMS + routeHopPenaltyMS, 0, false
	}
	return rtt + routeHopPenaltyMS, rtt, true
}

func evalWeightedRoute(weights map[string]map[string]int, path []string) WeightedRoute {
	if len(path) < 2 {
		return WeightedRoute{Path: path}
	}
	totalCost := 0
	totalRTT := 0
	allKnown := true
	anyKnown := false
	for i := 0; i < len(path)-1; i++ {
		c, r, known := edgeCostMS(weights, path[i], path[i+1])
		totalCost += c
		if known {
			totalRTT += r
			anyKnown = true
		} else {
			allKnown = false
		}
		if i > 0 {
			totalCost += relayVertexPenaltyMS
		}
	}
	estRTT := 0
	if anyKnown {
		if allKnown {
			estRTT = totalRTT
		} else {
			// Include partial fallback only when reporting rough total if needed; keep
			// EstRTTMS strictly sum of measured hops unless all hops measured.
			estRTT = totalRTT
		}
	}
	return WeightedRoute{
		Path:       path,
		CostMS:     totalCost,
		EstRTTMS:   estRTT,
		HasFullRTT: allKnown,
	}
}

// routeBetter compares two routes to the same destination with mixed-version
// direct-link protection: an active direct 1-hop link only yields to a multi-hop
// relay when BOTH the direct link and every hop of the relay path have measured
// RTTs and the relay path achieves a strictly lower total cost.
func routeBetter(a, b WeightedRoute) bool {
	aDirect := len(a.Path) == 2
	bDirect := len(b.Path) == 2
	if aDirect != bDirect {
		if aDirect {
			if !a.HasFullRTT || !b.HasFullRTT {
				return true
			}
			if a.CostMS != b.CostMS {
				return a.CostMS < b.CostMS
			}
			return true
		}
		// b is direct, a is multi-hop relay
		if !b.HasFullRTT || !a.HasFullRTT {
			return false
		}
		if a.CostMS != b.CostMS {
			return a.CostMS < b.CostMS
		}
		return false
	}
	if a.CostMS != b.CostMS {
		return a.CostMS < b.CostMS
	}
	if len(a.Path) != len(b.Path) {
		return len(a.Path) < len(b.Path)
	}
	for i := 0; i < len(a.Path) && i < len(b.Path); i++ {
		if a.Path[i] != b.Path[i] {
			return a.Path[i] < b.Path[i]
		}
	}
	return false
}

type dijkstraItem struct {
	node string
	cost int
	hops int
	path []string
}

type dijkstraHeap []dijkstraItem

func (h dijkstraHeap) Len() int { return len(h) }
func (h dijkstraHeap) Less(i, j int) bool {
	if h[i].cost != h[j].cost {
		return h[i].cost < h[j].cost
	}
	if h[i].hops != h[j].hops {
		return h[i].hops < h[j].hops
	}
	return h[i].node < h[j].node
}
func (h dijkstraHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *dijkstraHeap) Push(x any)   { *h = append(*h, x.(dijkstraItem)) }
func (h *dijkstraHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}

// FindShortestRouteWeighted computes the lowest-latency route from src to dst
// using RTT-weighted Dijkstra (with per-hop and per-relay penalties). When edge
// weights are nil or unmeasured, it reduces to exact minimum-hop routing.
func FindShortestRouteWeighted(adj map[string][]string, weights map[string]map[string]int, src, dst string) WeightedRoute {
	if src == "" || dst == "" {
		return WeightedRoute{}
	}
	if src == dst {
		return WeightedRoute{Path: []string{src}, HasFullRTT: true}
	}

	hasDirect := false
	for _, nb := range adj[src] {
		if nb == dst {
			hasDirect = true
			break
		}
	}
	var directRoute WeightedRoute
	if hasDirect {
		directRoute = evalWeightedRoute(weights, []string{src, dst})
		if weights == nil || !directRoute.HasFullRTT {
			// Direct link with no measured RTT yet (or unweighted graph): always prefer direct.
			return directRoute
		}
	}

	type bestState struct {
		cost int
		hops int
	}
	best := map[string]bestState{src: {cost: 0, hops: 0}}
	pq := &dijkstraHeap{{node: src, cost: 0, hops: 0, path: []string{src}}}
	heap.Init(pq)

	var found WeightedRoute
	for pq.Len() > 0 {
		cur := heap.Pop(pq).(dijkstraItem)
		bs := best[cur.node]
		if cur.cost > bs.cost || (cur.cost == bs.cost && cur.hops > bs.hops) {
			continue
		}
		if cur.node == dst {
			found = evalWeightedRoute(weights, cur.path)
			break
		}
		nbrs := append([]string(nil), adj[cur.node]...)
		sort.Strings(nbrs)
		for _, next := range nbrs {
			if next == "" || next == src || next == cur.node {
				continue
			}
			ec, _, known := edgeCostMS(weights, cur.node, next)
			if hasDirect && directRoute.HasFullRTT && !known && !(cur.node == src && next == dst) {
				// An unmeasured relay hop can never beat a measured direct link in routeBetter;
				// skip it here so it cannot prematurely terminate Dijkstra ahead of a measured relay.
				continue
			}
			stepCost := ec
			if cur.node != src {
				stepCost += relayVertexPenaltyMS
			}
			nc := cur.cost + stepCost
			nh := cur.hops + 1
			prev, seen := best[next]
			if !seen || nc < prev.cost || (nc == prev.cost && nh < prev.hops) {
				best[next] = bestState{cost: nc, hops: nh}
				nextPath := make([]string, len(cur.path)+1)
				copy(nextPath, cur.path)
				nextPath[len(cur.path)] = next
				heap.Push(pq, dijkstraItem{
					node: next,
					cost: nc,
					hops: nh,
					path: nextPath,
				})
			}
		}
	}

	if len(found.Path) == 0 {
		if hasDirect {
			return directRoute
		}
		return WeightedRoute{}
	}
	if hasDirect && routeBetter(directRoute, found) {
		return directRoute
	}
	return found
}

// FindVertexDisjointPaths computes up to maxPaths mutually vertex-disjoint
// paths from src to dst (excluding all intermediate vertices) whose first hops
// are in nextHops, preferring minimum total hop count.
func FindVertexDisjointPaths(adj map[string][]string, nextHops []string, src, dst string, maxPaths int) [][]string {
	routes := FindVertexDisjointPathsWeighted(adj, nil, nextHops, src, dst, maxPaths)
	out := make([][]string, 0, len(routes))
	for _, r := range routes {
		out = append(out, r.Path)
	}
	return out
}

// FindVertexDisjointPathsWeighted computes up to maxPaths mutually vertex-disjoint
// paths from src to dst ordered by lowest RTT-weighted cost using successive
// shortest augmenting paths (SPFA). When weights is nil, behavior matches
// unweighted minimum-hop vertex-disjoint routing.
func FindVertexDisjointPathsWeighted(
	adj map[string][]string,
	weights map[string]map[string]int,
	nextHops []string,
	src, dst string,
	maxPaths int,
) []WeightedRoute {
	if src == "" || dst == "" || src == dst || len(nextHops) == 0 {
		return nil
	}
	if maxPaths <= 0 {
		maxPaths = 4
	}

	// Deduplicate and sort valid first hops.
	hopSet := make(map[string]struct{}, len(nextHops))
	sortedHops := make([]string, 0, len(nextHops))
	hasDirect := false
	for _, h := range nextHops {
		if h == "" || h == src {
			continue
		}
		if _, ok := hopSet[h]; ok {
			continue
		}
		hopSet[h] = struct{}{}
		if h == dst {
			hasDirect = true
			if weights == nil {
				return []WeightedRoute{evalWeightedRoute(nil, []string{src, dst})}
			}
			continue
		}
		sortedHops = append(sortedHops, h)
	}
	sort.Strings(sortedHops)
	if len(sortedHops) == 0 && !hasDirect {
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
	directMeasured := false
	if hasDirect {
		dc, _, known := edgeCostMS(weights, src, dst)
		if !known {
			// Ensure an unmeasured direct link is always augmented first and never
			// squeezed out by unmeasured multi-hop fallback paths.
			dc = 0
		} else {
			directMeasured = true
		}
		fg.addEdge(sourceNode, sinkNode, 1, dc)
	}
	relayEdgeCost := func(u, v string) int {
		ec, _, known := edgeCostMS(weights, u, v)
		if directMeasured && !known {
			// Prioritize fully measured relay paths during SPFA augmentation so an
			// unmeasured edge never steals a shared intermediate vertex from a faster
			// measured relay while still keeping unmeasured disjoint paths as backups.
			return ec + maxEdgeRTTMS
		}
		return ec
	}
	for i := range verts {
		fg.addEdge(inNode(i), outNode(i), 1, relayVertexPenaltyMS)
	}
	for _, h := range sortedHops {
		fg.addEdge(sourceNode, inNode(vertIdx[h]), 1, relayEdgeCost(src, h))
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
			ec := relayEdgeCost(u, v)
			if v == dst {
				fg.addEdge(outNode(ui), sinkNode, 1, ec)
			} else if vi, ok := vertIdx[v]; ok {
				fg.addEdge(outNode(ui), inNode(vi), 1, ec)
			}
		}
	}

	// Successive shortest augmenting paths (SPFA) up to maxPaths (+1 when direct exists
	// so the direct link can always compete alongside up to maxPaths relays).
	const inf = 1 << 30
	dist := make([]int, totalNodes)
	prevNode := make([]int, totalNodes)
	prevEdge := make([]int, totalNodes)
	inQueue := make([]bool, totalNodes)

	flowLimit := maxPaths
	if hasDirect {
		flowLimit++
	}
	for flow := 0; flow < flowLimit; flow++ {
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

	// Decompose unit flow into vertex-disjoint WeightedRoutes.
	var routes []WeightedRoute
	sawDirect := false
	for ei := range fg.adj[sourceNode] {
		e := &fg.adj[sourceNode][ei]
		if e.cap != 1 || e.flow != 1 {
			continue
		}
		e.flow = 0
		if e.to == sinkNode {
			sawDirect = true
			routes = append(routes, evalWeightedRoute(weights, []string{src, dst}))
			continue
		}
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
			routes = append(routes, evalWeightedRoute(weights, path))
		}
	}
	if hasDirect && !sawDirect {
		routes = append(routes, evalWeightedRoute(weights, []string{src, dst}))
	}

	sort.Slice(routes, func(i, j int) bool {
		return routeBetter(routes[i], routes[j])
	})
	if len(routes) > maxPaths {
		routes = routes[:maxPaths]
	}
	return routes
}

// selectStripingCount returns how many leading routes in a cost-sorted slice may
// participate in parallel packet striping without causing severe cross-path
// head-of-line reordering. Remaining slower routes stay strictly as failover backups.
func selectStripingCount(routes []WeightedRoute) int {
	if len(routes) <= 1 {
		return len(routes)
	}
	// When the primary path is a direct 1-hop link, rely on its underlay TCP pool
	// rather than mixing direct packets with slower multi-hop relays.
	if len(routes[0].Path) == 2 {
		return 1
	}
	bestCost := routes[0].CostMS
	maxAllowed := bestCost*2 + 40
	count := 1
	for i := 1; i < len(routes); i++ {
		if len(routes[i].Path) == 2 {
			// Direct link ranked behind a much faster relay: keep as failover only.
			break
		}
		if routes[i].CostMS <= maxAllowed {
			count++
		} else {
			break
		}
	}
	return count
}

type forwardPlan struct {
	links       []*neighborLink // All vertex-disjoint next hops ordered by RTT cost
	stripeCount int             // Leading links[:stripeCount] eligible for striping
	routes      []WeightedRoute
}

// findDisjointNextHopsWeighted computes RTT-ordered vertex-disjoint next hops and
// the fast-path striping count.
func findDisjointNextHopsWeighted(
	adj map[string][]string,
	weights map[string]map[string]int,
	neighbors map[string]*neighborLink,
	src, dst string,
	maxPaths int,
) forwardPlan {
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
	routes := FindVertexDisjointPathsWeighted(adj, weights, validHops, src, dst, maxPaths)
	if len(routes) == 0 {
		return forwardPlan{}
	}
	outLinks := make([]*neighborLink, 0, len(routes))
	keptRoutes := make([]WeightedRoute, 0, len(routes))
	for _, r := range routes {
		if len(r.Path) >= 2 {
			if link, ok := neighbors[r.Path[1]]; ok && link != nil {
				outLinks = append(outLinks, link)
				keptRoutes = append(keptRoutes, r)
			}
		}
	}
	return forwardPlan{
		links:       outLinks,
		stripeCount: selectStripingCount(keptRoutes),
		routes:      keptRoutes,
	}
}

// findDisjointNextHops retains backward compatibility for unweighted callers.
func findDisjointNextHops(adj map[string][]string, neighbors map[string]*neighborLink, src, dst string, maxPaths int) []*neighborLink {
	if direct, ok := neighbors[dst]; ok && direct != nil && direct.tunnel != nil && direct.tunnel.RPC != nil {
		return []*neighborLink{direct}
	}
	return findDisjointNextHopsWeighted(adj, nil, neighbors, src, dst, maxPaths).links
}
