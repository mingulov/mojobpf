<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# Protocol counter

This XDP program counts IPv4 packets and bytes for each IP protocol (1 is
ICMP, 6 is TCP, 17 is UDP). It passes every frame on. The program is
[protocol_counter.mojo](protocol_counter.mojo).

It shows the parts that most programs need.

* A map with its own name and types, declared in the source:
  `HashMap["protocols", UInt32, Totals, 256]`. The manifest has no map table.
* A struct value, `Totals`, with the packet count and the byte count.
* A length check before the program reads packet bytes. Without it, the
  kernel refuses to load the program.
* A lookup, an `update` with `BPF_NOEXIST` for a new protocol, and
  `atomic_add`, so that no count is lost when several CPUs run the program.

## Build

With the [installed command](../../docs/install.md), from the source root:

```bash
mojobpf build --manifest examples/protocol_counter/mojobpf.toml \
    --lockfile toolchains.local.lock.json --out-dir out
```

[`mojobpf lock`](../../docs/install.md#lockfile-for-your-machine) writes the
lock file. Without the installed command, run
`sh quickstart/counter --manifest examples/protocol_counter/mojobpf.toml`.

## Look at the map

This loads the program in a virtual machine that runs your own kernel, gives
it one TCP frame three times and prints the map. Nothing is loaded on your
machine. You need virtme-ng, QEMU, `bpftool` and a kernel image that you can
read; see [step 7 of the quickstart](../../docs/quickstart.md#7-load-in-a-disposable-guest).

```bash
python3 - <<'PY'
frame = bytearray(64)
frame[12:15] = 0x08, 0x00, 0x45  # IPv4
frame[23] = 6                    # TCP
open("out/tcp.bin", "wb").write(frame)
PY
cat > out/run.sh <<'SH'
set -e
cd "$1"
bpftool prog load protocol_counter.bpf.o /sys/fs/bpf/protocols type xdp
bpftool prog run pinned /sys/fs/bpf/protocols data_in tcp.bin repeat 3
bpftool map dump name protocols
rm /sys/fs/bpf/protocols
SH
vng --run "$(uname -r)" --user root --rwdir "$PWD" \
    --exec "bash $PWD/out/run.sh $PWD/out"
```

```text
Return value: 2, duration (average): 1458ns
key: 06 00 00 00  value: 03 00 00 00 00 00 00 00  c0 00 00 00 00 00 00 00
Found 1 element
```

The key is protocol 6. The value holds two numbers of 8 bytes, the lowest
byte first: 3 packets and 0xc0 = 192 bytes. The map describes a struct only
by its size, so `bpftool` shows bytes and not field names.
