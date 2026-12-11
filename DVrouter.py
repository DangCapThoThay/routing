####################################################
# DVrouter.py
# Name: Nguyen Thanh Tung
# HUID: 24020681
#####################################################

import json
from router import Router
from packet import Packet


class DVrouter(Router):
    """Distance vector routing protocol implementation."""

    def __init__(self, addr, heartbeat_time):
        Router.__init__(self, addr)  # Initialize base class - DO NOT REMOVE
        self.heartbeat_time = heartbeat_time
        self.last_time = 0
        self.INFINITY = 16

        self.port_info = {}         # port -> (neighbor_addr, cost)
        self.neighbor_vectors = {}  # neighbor_addr -> {dst_addr: cost}
        self.neighbor_raw = {}      # neighbor_addr -> raw JSON string
        self.dv = {self.addr: 0}    # dst_addr -> min_cost
        self.forwarding_table = {}  # dst_addr -> out_port

    def _recompute_dv(self):
        """Recompute distance vector and forwarding table using Bellman-Ford."""
        all_dests = {self.addr}
        for nbr, _ in self.port_info.values():
            all_dests.add(nbr)
        for vec in self.neighbor_vectors.values():
            all_dests.update(vec.keys())

        new_dv = {self.addr: 0}
        new_forwarding_table = {}

        for dst in all_dests:
            if dst == self.addr:
                continue

            best_cost = self.INFINITY
            best_port = None

            for port, (nbr, link_cost) in self.port_info.items():
                if nbr == dst and link_cost < best_cost:
                    best_cost = link_cost
                    best_port = port

                nbr_vec = self.neighbor_vectors.get(nbr)
                if nbr_vec and dst in nbr_vec:
                    total_cost = link_cost + nbr_vec[dst]
                    if total_cost < best_cost:
                        best_cost = total_cost
                        best_port = port

            if best_cost < self.INFINITY:
                new_dv[dst] = best_cost
                new_forwarding_table[dst] = best_port

        changed = (new_dv != self.dv) or (new_forwarding_table != self.forwarding_table)
        self.dv = new_dv
        self.forwarding_table = new_forwarding_table

        if changed:
            self._broadcast_dv()
        return changed

    def _send_dv_to_port(self, port, neighbor_addr, base_json):
        """Send DV to a single neighbor with Poison Reverse."""
        poisoned = False
        dv_to_send = dict(self.dv)
        for dst, out_port in self.forwarding_table.items():
            if out_port == port:
                dv_to_send[dst] = self.INFINITY
                poisoned = True

        content = json.dumps(dv_to_send) if poisoned else base_json
        pkt = Packet(Packet.ROUTING, self.addr, neighbor_addr, content=content)
        self.send(port, pkt)

    def _broadcast_dv(self):
        """Broadcast this router's distance vector to all neighbors with Poison Reverse."""
        base_json = json.dumps(self.dv)
        for port, (neighbor_addr, _) in self.port_info.items():
            self._send_dv_to_port(port, neighbor_addr, base_json)

    def handle_packet(self, port, packet):
        """Process incoming packet."""
        if packet.is_traceroute:
            out_port = self.forwarding_table.get(packet.dst_addr)
            if out_port is not None:
                self.send(out_port, packet)
        elif packet.is_routing:
            link = self.port_info.get(port)
            if link is None:
                return

            sender = link[0]
            if self.neighbor_raw.get(sender) == packet.content:
                return

            received_dv = json.loads(packet.content)
            self.neighbor_raw[sender] = packet.content
            if self.neighbor_vectors.get(sender) != received_dv:
                self.neighbor_vectors[sender] = received_dv
                self._recompute_dv()

    def handle_new_link(self, port, endpoint, cost):
        """Handle new link."""
        old_link = self.port_info.get(port)
        self.port_info[port] = (endpoint, cost)
        if old_link is not None and old_link[0] != endpoint:
            self.neighbor_vectors.pop(old_link[0], None)
            self.neighbor_raw.pop(old_link[0], None)

        changed = self._recompute_dv()
        if not changed:
            self._send_dv_to_port(port, endpoint, json.dumps(self.dv))

    def handle_remove_link(self, port):
        """Handle removed link."""
        removed = self.port_info.pop(port, None)
        if removed is not None:
            endpoint = removed[0]
            if all(nbr != endpoint for nbr, _ in self.port_info.values()):
                self.neighbor_vectors.pop(endpoint, None)
                self.neighbor_raw.pop(endpoint, None)
            self._recompute_dv()

    def handle_time(self, time_ms):
        """Handle current time."""
        if time_ms - self.last_time >= self.heartbeat_time:
            self.last_time = time_ms
            self._broadcast_dv()

    def __repr__(self):
        return (
            f"DVrouter(addr={self.addr})\n"
            f"DV: {self.dv}\n"
            f"FT: {self.forwarding_table}"
        )
