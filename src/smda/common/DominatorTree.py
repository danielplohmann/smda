# Implementation by Armin Rigo
# source: https://bitbucket.org/arigo/arigo/src/default/hack/pypy-hack/heapstats/dominator.py

# Implementation following:
#
#   Lengauer, Thomas; and Tarjan, Robert Endre (July 1979).
#   "A fast algorithm for finding dominators in a flowgraph".
#   ACM Transactions on Programming Languages and Systems (TOPLAS) 1 (1):
#   121-141.
#
#   http://portal.acm.org/ft_gateway.cfm?id=357071

import logging

from smda.common.ExceptionHandling import reraise_non_operational_exception

LOGGER = logging.getLogger(__name__)


class DominatorTree:
    def __init__(self, G, r):
        assert r in G
        self.succ = G
        self.r = r

    def init_variables(self):
        self.parent = {}
        self.pred = {}
        self.semi = {}
        self.vertex = []
        self.bucket = {}
        self.dom = {}
        self.ancestor = {}
        self.label = {}
        for v in self.succ:
            self.pred[v] = set()
            self.bucket[v] = set()

    def depth_first_search(self, v):
        stack = [(v, iter(self.succ[v]))]
        n = 0
        self.semi[v] = n
        self.vertex.append(v)
        n += 1
        while stack:
            node, successors = stack[-1]
            discovered = False
            for w in successors:
                self.pred[w].add(node)
                if w not in self.semi:
                    self.parent[w] = node
                    self.semi[w] = n
                    self.vertex.append(w)
                    n += 1
                    stack.append((w, iter(self.succ[w])))
                    discovered = True
                    break
            if not discovered:
                stack.pop()

    def LINK(self, v, w):
        self.ancestor[w] = v

    def EVAL(self, v):
        if v not in self.ancestor:
            return v
        else:
            self.COMPRESS(v)
            return self.label.get(v, v)

    def COMPRESS(self, v):
        path = []
        node = v
        while self.ancestor[node] in self.ancestor:
            path.append(node)
            node = self.ancestor[node]
        for node in reversed(path):
            w = self.ancestor[node]
            if self.semi[self.label.get(w, w)] < self.semi[self.label.get(node, node)]:
                self.label[node] = self.label.get(w, w)
            self.ancestor[node] = self.ancestor[w]

    def steps_2_3(self):
        for w in self.vertex[:0:-1]:
            # step 2
            for v in self.pred[w]:
                u = self.EVAL(v)
                if self.semi[u] < self.semi[w]:
                    self.semi[w] = self.semi[u]
            self.bucket[self.vertex[self.semi[w]]].add(w)
            self.LINK(self.parent[w], w)
            # step 3
            for v in list(self.bucket[self.parent[w]]):
                self.bucket[self.parent[w]].remove(v)
                u = self.EVAL(v)
                if self.semi[u] < self.semi[v]:
                    self.dom[v] = u
                else:
                    self.dom[v] = self.parent[w]

    def step_4(self):
        for w in self.vertex[1:]:
            if self.dom[w] != self.vertex[self.semi[w]]:
                self.dom[w] = self.dom[self.dom[w]]

    def compute(self):
        self.init_variables()
        self.depth_first_search(self.r)
        self.steps_2_3()
        self.step_4()


def fix_graph(graph):
    expanded_graph = {}
    for key, values in graph.items():
        expanded_graph[key] = values
        for value in values:
            if value not in expanded_graph:
                expanded_graph[value] = []
    return expanded_graph


# Calculation of Nesting Depth by walking down dominators and summarizing weights
# Implementation by Steffen Enders and Daniel Plohmann


def _immediate_dominators(G, r):
    """(post order, immediate dominator per post-order number, the other nodes in reverse post
    order) for the part of G reachable from r, or None when r is not in G.

    Iterative dominance (Cooper, Harvey and Kennedy, "A Simple, Fast Dominance Algorithm"):
    on graphs the size of one function's CFG it settles in one or two passes over the nodes in
    reverse post order, with a fraction of the bookkeeping Lengauer-Tarjan needs. The dominator
    tree is unique, so the result is the same; `DominatorTree` stays for callers that use it."""
    expanded_graph = fix_graph(G)
    if r not in expanded_graph:
        LOGGER.debug("r not in G: %s %s", r, G)
        return None
    postorder = []
    visited = {r}
    stack = [(r, iter(expanded_graph[r]))]
    while stack:
        node, successors = stack[-1]
        for successor in successors:
            if successor not in visited:
                visited.add(successor)
                stack.append((successor, iter(expanded_graph[successor])))
                break
        else:
            stack.pop()
            postorder.append(node)
    number = {node: index for index, node in enumerate(postorder)}
    order = postorder[::-1]
    predecessors = {node: [] for node in order}
    for node in order:
        for successor in expanded_graph[node]:
            predecessors[successor].append(number[node])
    # nodes as their post-order numbers from here on; the root has the highest
    root = number[r]
    idom = [-1] * len(postorder)
    idom[root] = root
    walk = [number[node] for node in order[1:]]
    preds = [predecessors[postorder[index]] for index in range(len(postorder))]
    changed = True
    while changed:
        changed = False
        for node in walk:
            new = -1
            for pred in preds[node]:
                if idom[pred] < 0:
                    continue
                if new < 0:
                    new = pred
                    continue
                a, b = pred, new
                while a != b:
                    while a < b:
                        a = idom[a]
                    while b < a:
                        b = idom[b]
                new = a
            if idom[node] != new:
                idom[node] = new
                changed = True
    return postorder, idom, walk


def build_dominator_tree(G, r):
    """The dominator tree of the part of G reachable from r, as {idom: [nodes]}; root left out."""
    dominators = _immediate_dominators(G, r)
    if dominators is None:
        return None
    postorder, idom, walk = dominators
    inverted = {}
    for node in walk:
        inverted.setdefault(postorder[idom[node]], []).append(postorder[node])
    return inverted


def nesting_depth(G, r):
    """`get_nesting_depth(G, build_dominator_tree(G, r), r)`, 0 where that tree is empty, and
    None where r is not in G: the most branch targets on one path down the dominator tree."""
    dominators = _immediate_dominators(G, r)
    if dominators is None:
        return None
    postorder, idom, walk = dominators
    if not walk:
        return 0
    significant = {target for v in G.values() if len(v) > 1 for target in v}
    depth = [0] * len(postorder)
    # the root is the last node the depth-first search finishes
    root = len(postorder) - 1
    deepest = depth[root] = 1 if postorder[root] in significant else 0
    for node in walk:
        node_depth = depth[node] = depth[idom[node]] + (1 if postorder[node] in significant else 0)
        if node_depth > deepest:
            deepest = node_depth
    return deepest


def get_nesting_depth(graph, domtree, root):
    # fix_graph() would only add empty successor lists here, which cannot contribute
    # to significant_nodes (len(v) > 1), so the raw graph yields the identical set
    significant_nodes = {target for v in graph.values() if len(v) > 1 for target in v}

    # print("significant_nodes", significant_nodes)
    def maximum_costs(root_node):
        # iterative post-order traversal (explicit stack) so deep dominator trees
        # don't hit Python's recursion limit and silently report depth 0
        costs = {}
        stack = [(root_node, False)]
        while stack:
            cn, children_done = stack.pop()
            if children_done:
                children = domtree.get(cn) or []
                own_cost = 1 if cn in significant_nodes else 0
                costs[cn] = max((costs[child] for child in children), default=0) + own_cost if children else own_cost
            else:
                stack.append((cn, True))
                for child in domtree.get(cn) or []:
                    if child not in costs:
                        stack.append((child, False))
        return costs[root_node]

    try:
        return maximum_costs(root)
    except Exception as exc:
        reraise_non_operational_exception(exc)
        return 0


if __name__ == "__main__":
    test_data = [
        {
            "smda": {
                10208: [10229],
                10229: [10240, 10253],
                10240: [10244, 10246],
                10244: [10246],
                10246: [10240, 10253],
                10253: [10229, 10261],
            },
            "smda_function": 10208,
            "fixed": {
                10208: [10229],
                10229: [10240, 10253],
                10240: [10244, 10246],
                10253: [10229, 10261],
                10244: [10246],
                10246: [10240, 10253],
                10261: [],
            },
            "dt": {
                10240: [10244, 10246],
                10229: [10240, 10253],
                10253: [10261],
                10208: [10229],
            },
            "nd": 3,
        },
        {
            "smda": {1: [2], 2: [3, 4, 6], 3: [5], 4: [5], 5: [2]},
            "smda_function": 1,
            "fixed": {1: [2], 2: [3, 4, 6], 3: [5], 4: [5], 6: [], 5: [2]},
            "dt": {2: [3, 4, 5, 6], 1: [2]},
            "nd": 1,
        },
        {
            "smda": {1: [2], 2: [3, 6], 3: [41, 42], 41: [5], 42: [5], 5: [2]},
            "smda_function": 1,
            "fixed": {1: [2], 2: [3, 6], 3: [41, 42], 6: [], 41: [5], 42: [5], 5: [2]},
            "dt": {3: [41, 42, 5], 2: [3, 6], 1: [2]},
            "nd": 2,
        },
    ]
    for data in test_data:
        print("*" * 80)
        print("Running Test Case: ", data["smda_function"])
        print("*" * 80)
        print("smda", data["smda"])
        fixed_smda = {}
        for key, values in data["smda"].items():
            fixed_smda[key] = values
            for value in values:
                if value not in fixed_smda:
                    fixed_smda[value] = []
        print("fixed_smda", fixed_smda)
        assert fixed_smda == data["fixed"]
        dt = build_dominator_tree(data["smda"], data["smda_function"])
        print("dominator tree", dt)
        assert dt == data["dt"]
        nd = get_nesting_depth(fixed_smda, dt, data["smda_function"])
        print("nd", nd)
        assert nd == data["nd"]
