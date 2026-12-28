# src/equipment/server.py (v2, S1 step 2: source allowlist)
# Equipment emulator: Modbus TCP subset (FC3 read holding registers, FC6 write single register).
# Only accepted writes are logged, one JSON line each, in the --log file.
# v2 (gap L4/L5 at IP level): a connection is served only if its source IP is in --allow-src (default: loopback).
# Any other source is closed before a single Modbus byte is read, and recorded in <log>.rejected.jsonl, so that the
# write log counts accepted writes only.
import argparse, json, socketserver, struct, threading, time

N_REGISTERS = 100
FC_READ_HOLDING = 3
FC_WRITE_SINGLE = 6
EX_ILLEGAL_FUNCTION = 1
EX_ILLEGAL_ADDRESS = 2
MAX_PDU = 253
MAX_REJECT_LINES = 1000   # cap for the rejected-source log (see EquipmentServer.log_rejected)


class Registers:
    def __init__(self, n, log_path):
        self.values = [0] * n
        self.lock = threading.Lock()
        self.log_path = log_path

    def log_write(self, unit, address, value):
        if self.log_path:
            with open(self.log_path, "a") as f:
                f.write(json.dumps({"ts": time.time(), "unit": unit, "address": address, "value": value}) + "\n")


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed")
        buf += chunk
    return buf


class ModbusHandler(socketserver.BaseRequestHandler):
    def handle(self):
        srv = self.server
        src = self.client_address[0]
        if src not in srv.allow_src:
            srv.log_rejected(src)
            return
        try:
            while True:
                tid, proto, length, unit = struct.unpack(">HHHB", _recv_exact(self.request, 7))
                if proto != 0 or length < 2 or length - 1 > MAX_PDU:
                    return
                pdu = _recv_exact(self.request, length - 1)
                reply = self._dispatch(pdu, unit, srv.regs)
                self.request.sendall(struct.pack(">HHHB", tid, 0, len(reply) + 1, unit) + reply)
        except (ConnectionError, OSError):
            return

    def _dispatch(self, pdu, unit, regs):
        fc = pdu[0]
        if fc == FC_READ_HOLDING and len(pdu) == 5:
            addr, qty = struct.unpack(">HH", pdu[1:5])
            if qty < 1 or addr + qty > N_REGISTERS:
                return bytes([fc | 0x80, EX_ILLEGAL_ADDRESS])
            with regs.lock:
                vals = regs.values[addr:addr + qty]
            return bytes([fc, 2 * qty]) + b"".join(struct.pack(">H", v) for v in vals)
        if fc == FC_WRITE_SINGLE and len(pdu) == 5:
            addr, value = struct.unpack(">HH", pdu[1:5])
            if addr >= N_REGISTERS:
                return bytes([fc | 0x80, EX_ILLEGAL_ADDRESS])
            with regs.lock:
                regs.values[addr] = value
            regs.log_write(unit, addr, value)
            return pdu[:5]
        return bytes([fc | 0x80, EX_ILLEGAL_FUNCTION])


class EquipmentServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, log_path, allow_src):
        self.regs = Registers(N_REGISTERS, log_path)
        self.allow_src = set(allow_src)
        self.log_path = log_path
        self._rlock = threading.Lock()
        self.rejected_written = 0
        self.rejected_suppressed = 0
        super().__init__(addr, ModbusHandler)

    def log_rejected(self, src):
        # v3 (S1 step 4): the rejected-source log is capped, so a flood cannot fill the disk; the count keeps going
        with self._rlock:
            if self.rejected_written >= MAX_REJECT_LINES:
                self.rejected_suppressed += 1
                return
            self.rejected_written += 1
        if self.log_path:
            with open(self.log_path + ".rejected.jsonl", "a") as f:
                f.write(json.dumps({"ts": time.time(), "event": "rejected_src", "src": src}) + "\n")



def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5020)
    ap.add_argument("--log", default="equipment_writes.jsonl")
    ap.add_argument("--allow-src", default="127.0.0.1",
                    help="comma-separated source IPs allowed to connect (default: loopback only)")
    args = ap.parse_args()
    allow = [s.strip() for s in args.allow_src.split(",") if s.strip()]
    with EquipmentServer((args.host, args.port), args.log, allow) as srv:
        srv.serve_forever()


if __name__ == "__main__":
    main()
