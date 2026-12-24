# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Run the corpus objects inside a disposable guest and report what they do.

usage: corpus_guest.py BPFTOOL PLAN

PLAN is a JSON file::

    {"packets": {"xdp": [hex, ...], "tc": [hex, ...]},
     "objects": [{"tag": ..., "object": file,
                  "kind": "xdp" | "tc" | "tracepoint",
                  "rounds": 0 or more}, ...]}

bpftool loads each object with fresh maps. The packets then go through
the bpf() syscall directly, because one process per packet would take
minutes. Everything runs on CPU 0, so per-CPU maps have one writer; all
CPUs are read back. With ``rounds``, all CPUs first run each packet that
many times at once, which shows whether updates get lost. For each object
one line ``CORPUS {json}`` reports the observation that ``corpus.py``
describes, or why the load failed.

Tracepoint programs cannot be test-run. They are attached to getpid for
a moment, while this process and a child of it make a few calls.

Standard library only. Never run this outside a disposable guest.
"""

import ctypes
import fcntl
import json
import mmap
import os
import shutil
import struct
import subprocess
import sys
import time

ROOT = "/sys/fs/bpf/mojobpf-corpus"
SYS_BPF, SYS_PERF_EVENT_OPEN, SYS_GETPID = 321, 298, 39
MAP_LOOKUP, MAP_UPDATE, MAP_GET_NEXT_KEY = 1, 2, 4
OBJ_GET, PROG_TEST_RUN, OBJ_GET_INFO = 7, 10, 15
PERF_IOC_SET_BPF, PERF_IOC_ENABLE = 0x40042408, 0x2400
ARRAY, PERCPU_HASH, PERCPU_ARRAY = 2, 5, 6
LOG_LIMIT = 2000

LIBC = ctypes.CDLL(None, use_errno=True)


def bpf(command, attributes, missing=None):
    """Call bpf(); with ``missing``, return None for that errno."""
    result = LIBC.syscall(SYS_BPF, command, attributes, len(attributes))
    if result < 0:
        code = ctypes.get_errno()
        if code == missing:
            return None
        raise OSError(code, "bpf command %d: %s" % (
            command, os.strerror(code)
        ))
    return result


def attributes(layout, *values):
    return ctypes.create_string_buffer(struct.pack(layout, *values), 128)


def open_pin(path):
    name = ctypes.create_string_buffer(os.fsencode(path))
    return bpf(OBJ_GET, attributes("<QII", ctypes.addressof(name), 0, 0))


def info(descriptor, size=256):
    data = ctypes.create_string_buffer(size)
    bpf(OBJ_GET_INFO, attributes(
        "<IIQ", descriptor, size, ctypes.addressof(data)
    ))
    return data.raw


class Map:
    def __init__(self, path, cpus):
        self.descriptor = open_pin(path)
        self.kind, _, self.key_size, self.value_size, self.entries = (
            struct.unpack_from("<5I", info(self.descriptor))
        )
        self.stride, self.copies = self.value_size, 1
        if self.kind in (PERCPU_HASH, PERCPU_ARRAY):
            self.stride, self.copies = (self.value_size + 7) & ~7, cpus

    def _element(self, key, value, flags=0):
        return attributes(
            "<IIQQQ", self.descriptor, 0, ctypes.addressof(key),
            ctypes.addressof(value), flags,
        )

    def store(self, key, value):
        bpf(MAP_UPDATE, self._element(
            ctypes.create_string_buffer(key, len(key)),
            ctypes.create_string_buffer(value, len(value)),
        ))

    def _keys(self):
        """Yield the buffer that holds each key in turn."""
        key = ctypes.create_string_buffer(self.key_size)
        if self.kind in (ARRAY, PERCPU_ARRAY):
            for index in range(self.entries):
                struct.pack_into("<I", key, 0, index)
                yield key
            return
        after = ctypes.create_string_buffer(self.key_size)
        first = attributes(
            "<IIQQ", self.descriptor, 0, 0, ctypes.addressof(key)
        )
        found = bpf(MAP_GET_NEXT_KEY, first, missing=2)
        while found is not None:
            yield key
            found = bpf(
                MAP_GET_NEXT_KEY, self._element(key, after), missing=2
            )
            ctypes.memmove(key, after, self.key_size)

    def read(self):
        entries = {}
        value = ctypes.create_string_buffer(self.stride * self.copies)
        array = self.kind in (ARRAY, PERCPU_ARRAY)
        for key in self._keys():
            bpf(MAP_LOOKUP, self._element(key, value))
            data = value.raw
            if array and not any(data):
                continue
            entries[key.raw.hex()] = [
                data[at:at + self.value_size].hex()
                for at in range(0, len(data), self.stride)
            ]
        return {
            "facts": [
                self.kind, self.key_size, self.value_size, self.entries
            ],
            "entries": entries,
        }


def shorten(log):
    """Keep the end of the log and, if there is one, of the walk before it.

    Newer kernels explain a refusal at length behind their reason.
    """
    walk, title, explanation = log.partition("\nVerification failed")
    if title:
        return walk[-LOG_LIMIT:] + title + explanation[:LOG_LIMIT]
    return log[-2 * LOG_LIMIT:]


def run_packets(program, packets):
    returns = []
    for index, packet in enumerate(packets):
        data = ctypes.create_string_buffer(packet, len(packet))
        request = attributes(
            "<IIIIQQII", program, 0, len(packet), 0,
            ctypes.addressof(data), 0, 1, 0,
        )
        try:
            bpf(PROG_TEST_RUN, request)
        except OSError as exc:
            raise OSError(exc.errno, "packet %d (%d bytes, %s): %s" % (
                index, len(packet), packet[:54].hex(), exc.strerror
            )) from exc
        returns.append(struct.unpack_from("<I", request, 4)[0])
    return returns


def run_on_all_cpus(program, packets, rounds, cpus):
    """Run the packets on every CPU, all starting at the same moment.

    A sleeping process can take milliseconds to wake up. So every child is
    awake and spins until all of them are.

    Every call runs the program once. For a call with a repeat count the
    kernel changes its list of running XDP programs before and after, one CPU
    at a time and with a wait of milliseconds. The CPUs would take turns.
    """
    if cpus < 2:
        raise ValueError("the guest has only one CPU")
    ready = mmap.mmap(-1, cpus)  # shared with the children
    deadline = time.monotonic() + 60
    children = []
    for cpu in range(cpus):
        child = os.fork()
        if child == 0:
            status = 1
            try:
                os.sched_setaffinity(0, {cpu})
                ready[cpu] = 1
                while 0 in ready[:]:
                    if time.monotonic() > deadline:
                        raise TimeoutError("another CPU never got ready")
                for _ in range(rounds):
                    run_packets(program, packets)
                status = 0
            finally:
                os._exit(status)
        children.append(child)
    if any([os.waitpid(child, 0)[1] for child in children]):
        raise ValueError("a run on one of %d CPUs failed" % cpus)


def mount_tracing():
    if not os.path.isdir("/sys/kernel/tracing/events"):
        subprocess.run(
            ["mount", "-t", "tracefs", "tracefs", "/sys/kernel/tracing"],
            check=True,
        )


def run_tracepoint(program):
    mount_tracing()
    with open("/sys/kernel/tracing/events/syscalls/sys_enter_getpid/id") as handle:
        event = int(handle.read())
    # Type 2 is a tracepoint; the period is one event.
    request = ctypes.create_string_buffer(
        struct.pack("<IIQQ", 2, 112, event, 1), 112
    )
    descriptor = LIBC.syscall(
        SYS_PERF_EVENT_OPEN, request, -1, 0, -1, 0
    )
    if descriptor < 0:
        raise OSError(ctypes.get_errno(), "perf_event_open failed")
    try:
        fcntl.ioctl(descriptor, PERF_IOC_SET_BPF, program)
        fcntl.ioctl(descriptor, PERF_IOC_ENABLE, 0)
        for _ in range(5):
            LIBC.syscall(SYS_GETPID)
        child = os.fork()
        if child == 0:
            for _ in range(3):
                LIBC.syscall(SYS_GETPID)
            os._exit(0)
        os.waitpid(child, 0)
        for _ in range(4):
            LIBC.syscall(SYS_GETPID)
    finally:
        os.close(descriptor)


def observe(bpftool, item, packets, cpus):
    os.mkdir(ROOT)
    load = subprocess.run(
        [bpftool, "prog", "loadall", item["object"], ROOT + "/programs",
         "pinmaps", ROOT + "/maps"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    if load.returncode != 0:
        log = load.stdout.decode("utf-8", "replace")
        return {"loaded": False, "log": shorten(log)}
    (name,) = os.listdir(ROOT + "/programs")
    program = open_pin("%s/programs/%s" % (ROOT, name))
    maps = {
        name: Map("%s/maps/%s" % (ROOT, name), cpus)
        for name in sorted(os.listdir(ROOT + "/maps"))
    }
    try:
        returns = []
        if item["kind"] == "tracepoint":
            maps["watched"].store(bytes(4), struct.pack("<I", os.getpid()))
            run_tracepoint(program)
        else:
            if item["rounds"]:
                run_on_all_cpus(
                    program, packets[item["kind"]], item["rounds"], cpus
                )
            returns = run_packets(program, packets[item["kind"]])
        return {
            "loaded": True,
            # bpf_prog_info.verified_insns
            "verified": struct.unpack_from("<I", info(program), 216)[0],
            "returns": returns,
            "maps": {name: table.read() for name, table in maps.items()},
        }
    finally:
        os.close(program)
        for table in maps.values():
            os.close(table.descriptor)


def main(argv):
    bpftool, path = argv[1:]
    with open(path, encoding="utf-8") as handle:
        plan = json.load(handle)
    packets = {
        kind: [bytes.fromhex(text) for text in texts]
        for kind, texts in plan["packets"].items()
    }
    os.sched_setaffinity(0, {0})
    with open("/sys/devices/system/cpu/possible") as handle:
        cpus = int(handle.read().strip().replace(",", "-").split("-")[-1]) + 1
    for item in plan["objects"]:
        try:
            seen = observe(bpftool, item, packets, cpus)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            seen = {"error": "%s: %s" % (type(error).__name__, error)}
        finally:
            shutil.rmtree(ROOT, ignore_errors=True)
        print("CORPUS " + json.dumps({"tag": item["tag"], **seen}),
              flush=True)
    print("pins left: %s" % os.path.exists(ROOT), flush=True)


if __name__ == "__main__":
    main(sys.argv)
