#!/usr/bin/env python3
"""Minimal GDB remote serial protocol client for QEMU's gdbstub.

No gdb on this machine, but the RSP protocol is small: this speaks enough of
it to set breakpoints, step, continue and read/write memory and registers.

usage: qemu_gdb.py [--port 1234] [--arch x86_64] [--script FILE]

With no --script it drops into an interactive prompt. Commands:
  r                 read registers
  m ADDR LEN        read memory (hex dump)
  w ADDR HEX        write memory
  b ADDR            insert software breakpoint
  d ADDR            remove breakpoint
  s                 single step
  c                 continue (wait for stop)
  p                 print rip/rsp/rbp/rax/rdi/rsi
  q                 quit (detach)
"""
import argparse
import socket
import sys


class RSP:
    def __init__(self, host="127.0.0.1", port=1234):
        self.s = socket.create_connection((host, port), timeout=10)
        self.s.settimeout(30)
        self.buf = b""
        self.no_ack = False
        self._negotiate()

    def _send(self, payload: bytes):
        pkt = b"$" + payload + b"#" + f"{sum(payload) & 0xFF:02x}".encode()
        self.s.sendall(pkt)

    def _recv_pkt(self) -> bytes:
        # may need to ack a retransmission; skip stray acks
        while True:
            while not self.buf.startswith(b"$"):
                if self.buf[:1] in (b"+", b"-"):
                    self.buf = self.buf[1:]
                elif self.buf.startswith(b"$"):
                    break
                else:
                    d = self.s.recv(4096)
                    if not d:
                        raise ConnectionError("gdbstub closed")
                    self.buf += d
            # find packet end #xx
            end = self.buf.find(b"#")
            if end < 0:
                self.buf += self.s.recv(4096)
                continue
            payload = self.buf[1:end]
            self.buf = self.buf[end + 3:]
            if not self.no_ack:
                self.s.sendall(b"+")
            return payload

    def _negotiate(self):
        q = b"qSupported:multiprocess-;swbreak+;hwbreak+"
        self._send(q)
        resp = self._recv_pkt().decode("ascii", "replace")
        if "QStartNoAckMode" in resp:
            self._send(b"QStartNoAckMode")
            self._recv_pkt()
            self.no_ack = True

    def cmd(self, payload: bytes) -> bytes:
        self._send(payload)
        return self._recv_pkt()

    # -- registers ---------------------------------------------------------
    def regs_hex(self) -> str:
        return self.cmd(b"g").decode("ascii")

    def regs(self) -> dict:
        h = self.regs_hex()
        order = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
                 "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
                 "rip", "eflags", "cs", "ss", "ds", "es", "fs", "gs"]
        out = {}
        for i, name in enumerate(order):
            chunk = h[i * 8:(i + 1) * 8]
            if len(chunk) < 8:
                continue
            val = int.from_bytes(bytes.fromhex(chunk), "little")
            out[name] = val
        return out

    # -- memory ------------------------------------------------------------
    def read_mem(self, addr: int, length: int) -> bytes:
        out = b""
        while len(out) < length:
            n = min(length - len(out), 0x1000)
            r = self.cmd(f"m{addr + len(out):x},{n:x}".encode())
            if r[:1] == b"E":
                raise RuntimeError(f"mem read error at {addr + len(out):#x}: {r!r}")
            out += bytes.fromhex(r.decode())
        return out

    def write_mem(self, addr: int, data: bytes):
        r = self.cmd(f"M{addr:x},{len(data):x}:{data.hex()}".encode())
        if r != b"OK":
            raise RuntimeError(f"mem write failed at {addr:#x}: {r!r}")

    # -- execution ---------------------------------------------------------
    def set_bp(self, addr: int):
        r = self.cmd(f"Z0,{addr:x},1".encode())
        if r != b"OK":
            raise RuntimeError(f"bp insert failed at {addr:#x}: {r!r}")

    def remove_bp(self, addr: int):
        self.cmd(f"z0,{addr:x},1".encode())

    def step(self):
        self.cmd(b"s")
        return self.stop_reason()

    def cont(self):
        self.cmd(b"c")
        return self.stop_reason()

    def stop_reason(self) -> str:
        # returns the stop reply payload, e.g. T05thread:1; or S05
        payload = self.buf
        return payload.decode("ascii", "replace") if payload else ""

    def wait_stop(self) -> str:
        p = self._recv_pkt()
        return p.decode("ascii", "replace")

    def detach(self):
        try:
            self._send(b"D")
        except OSError:
            pass
        self.s.close()


def hexdump(data: bytes, addr: int):
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print(f"{addr + i:#018x}  {hx:<48}  {asc}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=1234)
    ap.add_argument("--script", help="file of commands, one per line")
    args = ap.parse_args()

    g = RSP(port=args.port)
    print("connected (no-ack mode)" if g.no_ack else "connected")

    out = sys.stdout

    def run(cmdline: str):
        parts = cmdline.strip().split()
        if not parts or parts[0].startswith("#"):
            return
        op = parts[0]
        if op == "r":
            regs = g.regs()
            for k, v in regs.items():
                print(f"{k}={v:#x}", file=out)
        elif op == "p":
            regs = g.regs()
            for k in ("rip", "rsp", "rbp", "rax", "rbx", "rcx", "rdx", "rdi", "rsi"):
                if k in regs:
                    print(f"{k}={regs[k]:#x}", file=out)
        elif op == "m":
            addr, ln = int(parts[1], 0), int(parts[2], 0)
            hexdump(g.read_mem(addr, ln), addr)
        elif op == "w":
            addr, hx = int(parts[1], 0), parts[2]
            g.write_mem(addr, bytes.fromhex(hx))
            print("written", file=out)
        elif op == "b":
            g.set_bp(int(parts[1], 0))
            print("bp set", file=out)
        elif op == "d":
            g.remove_bp(int(parts[1], 0))
            print("bp removed", file=out)
        elif op == "s":
            print("stop:", g.step(), file=out)
        elif op == "c":
            print("stop:", g.cont(), file=out)
        elif op in ("q", "quit"):
            raise SystemExit(0)
        else:
            print(f"unknown command: {cmdline}", file=out)

    if args.script:
        for line in open(args.script):
            print(f"(gdb) {line.rstrip()}")
            run(line)
    else:
        while True:
            try:
                line = input("(gdb) ")
            except EOFError:
                break
            try:
                run(line)
            except SystemExit:
                break
            except Exception as exc:
                print("error:", exc)
    g.detach()


if __name__ == "__main__":
    main()
