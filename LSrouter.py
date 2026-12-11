####################################################
# LSrouter.py
# Name: Nguyen Thanh Tung
# HUID: 24020681
#####################################################

import heapq
import json
from router import Router
from packet import Packet


class LSrouter(Router):
    """Link state routing protocol implementation."""

    def __init__(self, addr, heartbeat_time):
        Router.__init__(self, addr)  # Initialize base class - DO NOT REMOVE
        self.heartbeat_time = heartbeat_time
        self.last_time = 0

        self.seq_num = 0
        self.port_info = {}             # port -> (neighbor_addr, cost)
        self.local_links = {}           # neighbor_addr -> min_cost
        self.best_port_for_nbr = {}     # neighbor_addr -> best_port

        init_payload = self._make_lsa_payload(self.addr, 0, {})
        self.lsdb = {self.addr: (0, {})} # router_addr -> (seq_num, {nbr: cost})
        self.lsdb_raw = {self.addr: init_payload}
        self.active_raw = {init_payload}
        self.forwarding_table = {}      # dst_addr -> out_port

    def _rebuild_local_links(self):
        """Rebuild local neighbor min-cost and best-port maps in one pass."""
        links = {}
        best_ports = {}
        for port, (nbr, cost) in self.port_info.items():
            if nbr not in links or cost < links[nbr]:
                links[nbr] = cost
                best_ports[nbr] = port
        self.local_links = links
        self.best_port_for_nbr = best_ports

    def _make_lsa_payload(self, origin, seq, links):
        """Serialize a Link-State Advertisement to JSON string."""
        return json.dumps({
            "origin": origin,
            "seq": seq,
            "links": links,
        })

    def _update_lsdb_entry(self, origin, seq, links, payload=None):
        """Update LSDB along with raw JSON cache."""
        old_payload = self.lsdb_raw.get(origin)
        if old_payload is not None:
            self.active_raw.discard(old_payload)

        if payload is None:
            payload = self._make_lsa_payload(origin, seq, links)

        self.lsdb[origin] = (seq, links)
        self.lsdb_raw[origin] = payload
        self.active_raw.add(payload)
        return payload

    def _flood_payload(self, payload, exclude_port=None):
        """Send an LSA payload to all neighbors except exclude_port."""
        for port, (neighbor_addr, _) in self.port_info.items():
            if port == exclude_port:
                continue
            pkt = Packet(Packet.ROUTING, self.addr, neighbor_addr, content=payload)
            self.send(port, pkt)

    def _recompute_forwarding_table(self):
        """Run Dijkstra's algorithm on LSDB to rebuild the forwarding table."""
        dist = {self.addr: 0}
        first_hop = {}
        pq = [(0, self.addr)]

        lsdb = self.lsdb
        while pq:
            d, u = heapq.heappop(pq)
            if d > dist[u]:
                continue

            entry = lsdb.get(u)
            if entry is None:
                continue

            for v, cost in entry[1].items():
                # If v is also a router in LSDB, require bidirectional link agreement
                v_entry = lsdb.get(v)
                if v_entry is not None and u not in v_entry[1]:
                    continue

                nd = d + cost
                if v not in dist or nd < dist[v]:
                    dist[v] = nd
                    first_hop[v] = v if u == self.addr else first_hop[u]
                    heapq.heappush(pq, (nd, v))

        best_ports = self.best_port_for_nbr
        self.forwarding_table = {
            dst: best_ports[hop]
            for dst, hop in first_hop.items()
            if dst != self.addr and hop in best_ports
        }

    def handle_packet(self, port, packet):
        """Process incoming packet."""
        if packet.is_traceroute:
            out_port = self.forwarding_table.get(packet.dst_addr)
            if out_port is not None:
                self.send(out_port, packet)
        elif packet.is_routing:
            if port not in self.port_info or packet.content in self.active_raw:
                return

            data = json.loads(packet.content)
            origin = data["origin"]
            seq = data["seq"]
            links = data["links"]

            if origin == self.addr:
                return

            current = self.lsdb.get(origin)
            if current is None or seq > current[0]:
                links_changed = (current is None) or (links != current[1])
                self._update_lsdb_entry(origin, seq, links, payload=packet.content)
                if links_changed:
                    self._recompute_forwarding_table()
                self._flood_payload(packet.content, exclude_port=port)

    def handle_new_link(self, port, endpoint, cost):
        """Handle new link."""
        self.port_info[port] = (endpoint, cost)
        self._rebuild_local_links()

        self.seq_num += 1
        own_payload = self._update_lsdb_entry(
            self.addr, self.seq_num, dict(self.local_links)
        )
        self._recompute_forwarding_table()
        self._flood_payload(own_payload)

        # Sync existing LSDB entries to the newly connected neighbor without re-serializing
        for origin, payload in self.lsdb_raw.items():
            if origin == self.addr:
                continue
            pkt = Packet(Packet.ROUTING, self.addr, endpoint, content=payload)
            self.send(port, pkt)

    def handle_remove_link(self, port):
        """Handle removed link."""
        if self.port_info.pop(port, None) is not None:
            self._rebuild_local_links()
            self.seq_num += 1
            own_payload = self._update_lsdb_entry(
                self.addr, self.seq_num, dict(self.local_links)
            )
            self._recompute_forwarding_table()
            self._flood_payload(own_payload)

    def handle_time(self, time_ms):
        """Handle current time."""
        if time_ms - self.last_time >= self.heartbeat_time:
            self.last_time = time_ms
            self._flood_payload(self.lsdb_raw[self.addr])

    def __repr__(self):
        """Representation for debugging in the network visualizer."""
        return (
            f"LSrouter(addr={self.addr}, seq={self.seq_num})\n"
            f"Links: {self.local_links}\n"
            f"FT: {self.forwarding_table}"
        )
