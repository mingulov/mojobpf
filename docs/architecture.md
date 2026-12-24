<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->

# MojoBPF architecture

MojoBPF turns a Mojo program into an `EM_BPF` ELF object that unmodified
libbpf and `bpftool` load.

## Pipeline

```text
Mojo source
  -> Mojo frontend IR (`mojo build --emit llvm`)
  -> lowering (`mojobpf-lower --mode general`)
  -> BPF backend (`llc -mtriple=bpfel -mcpu=v3 -filetype=obj`)
  -> ELF object
  -> libbpf/bpftool
  -> Linux kernel (load and verify)
```

The kernel code always comes from your Mojo source. There is no translation
to C, no hidden C code and no runtime stub. The build keeps the frontend's
output next to the lowered file, so you can compare them.

The Python package drives the steps: it reads the manifest, runs the tools,
checks the finished object and writes a record of the inputs
([artifact format](artifact-format.md)). The C++ lowering is a separate
binary that you build from `compiler/`.

## The lowering

The build hands the frontend's IR to `mojobpf-lower --mode general`
(`compiler/lib/General.cpp`). It checks general properties, not the shape of
the program, so helper calls, loops and arithmetic are free.

A program names its maps in one of two ways, not both. A map declared in
the source (`ArrayMap`, `HashMap` and so on) leads to calls of symbols that
spell its facts, for example `__mojobpf_map_lookup_v2.hits.array.4.8.256`.
A handle (`MapHandle`, `RingbufHandle` and so on) stands for a map in the
manifest's `[[maps]]` table: a ring buffer handle for the one ring buffer,
any other handle for the one map with keys.

The rules are:

1. One exported entry with the manifest's name that takes the context
   and returns `Int32`, and at most one function that is not inlined
   (only under a profile with subprograms, and without map access).
2. Every call is a known SDK operation with the right operands. There is
   no foreign assembly, module data, exception or recursion.
3. Values are integers of at most 64 bits and pointers.
4. Every map has one set of facts, valid for its kind. The SDK passes an
   integer key or value as it is and a struct by the address of a local
   copy. That copy must have exactly the declared size and no padding, on
   x86-64 as well as on BPF. The SDK looks at the struct's fields while
   Mojo compiles, and reports a type it cannot use through a reserved
   symbol, so that the lowering can refuse it at the author's line.
   A handle must fit the kind of its map in the manifest, and the size
   given to `RingbufHandle.load` must be the ring buffer's
   (`compiler/tests/test_manifest_maps.py::test_the_handle_must_fit_the_manifest`).
5. No kernel address reaches a map, any other memory or the return
   value. Differences of packet pointers are lengths and are allowed.
   A value counts as an address unless a rule shows that it is a number:
   part of a packet pointer, a context field that is not listed for the
   program type, and memory of unknown origin are all refused. Comparisons
   are not tracked, so a program can still learn an address bit by bit.
6. Allocations have constant sizes and the frame fits 512 bytes. All
   stack slots are placed by LLVM. A local array starts as zeros, except
   where the compiler can show that the program writes it first. The copy
   of a struct for a map operation starts as zeros too, and lives only from
   its first write to the call, so LLVM can give several copies one place
   (`compiler/tests/test_general_lowering.py::test_copies_of_structs_share_the_stack`).
7. Every `key_slot` and `value_slot` call makes a slot of its own, so
   writing one never changes another
   (`compiler/tests/test_manifest_maps.py::test_each_slot_keeps_its_own_content`).
   A slot from one round of a loop cannot be kept after that round
   (`compiler/tests/test_manifest_maps.py::test_a_slot_from_the_round_before`).
   The `event_slot` functions all point into the program's one event record.
8. The program and its helpers stay inside a slot, an event record or a
   reserved record, and helpers inside local variables
   (`compiler/tests/test_manifest_maps.py::test_access_past_a_slot`).
   A function that is not inlined gets no slot. Where its position is a
   constant it stays inside the variable of every call, and behind a
   condition inside the variable of at least one call
   (`compiler/tests/test_general_lowering.py::test_such_a_function_stays_inside_the_variable_it_gets`).
9. On every path a reserved record is checked for null, used through one
   pointer, and submitted or discarded once
   (`compiler/tests/test_manifest_maps.py::test_misused_records`). It starts
   as zeros where the program does not write it
   (`compiler/tests/test_manifest_maps.py::test_a_reserved_record_holds_no_old_bytes`).

After these checks, LLVM's full-unroll pass unrolls short loops with a
constant number of rounds, because Linux 7.4 refuses some loops over
packet bytes that it accepts as straight code
(`tests/compile/test_general_programs.py::test_short_search_loop_is_unrolled`).
Its usual limits apply, and a range with a step stays a loop. Unrolling
comes after the checks, so it changes only one refusal: an unrolled loop
can need more stack for the values it keeps, or less.

The kernel has to see the limits of every index, and five things that LLVM
does stand in its way. After the last optimization the lowering therefore

- makes a signed comparison unsigned if it is known that no side is negative,
  because the kernel learns only one limit from a signed one
  (`compiler/tests/test_general_lowering.py::test_signed_comparison_of_numbers_that_are_not_negative`).
  The length of an XDP packet is such a number
  (`compiler/tests/test_general_lowering.py::test_the_length_of_a_packet_is_not_negative`);
- compares a number with a constant right before the branch that asks. If the
  number moves to the stack in between, the kernel may not connect the two
  (`compiler/tests/test_general_lowering.py::test_an_index_is_checked_next_to_the_branch`);
- computes the address of an element of a map value or local variable in the
  block that uses it, not before the check of the index
  (`compiler/tests/test_general_lowering.py::test_address_is_computed_after_the_check_of_its_index`).
  A packet address stays where it is, because its check holds only for copies
  of the checked register, not for the same sum made again
  (`compiler/tests/test_general_lowering.py::test_a_packet_address_is_computed_once`);
- passes the result of a division or remainder through an empty assembly
  template. `llc` would drop the mask in `n % 10 & 15`, which changes nothing,
  but Linux up to 6.18 knows nothing about the result without it
  (`compiler/tests/test_general_lowering.py::test_limit_after_a_division_stays`).
  The result is hidden while loops are unrolled, too
  (`compiler/tests/test_general_lowering.py::test_limit_after_a_division_stays_in_a_short_loop`);
- passes a variable offset into a local variable, also one chosen from two
  constants, through such a template. `llc` would add it with `|=`
  where the bits of offset and address cannot overlap, and the kernel refuses
  that on an address
  (`compiler/tests/test_general_lowering.py::test_variable_index_into_a_local_array`,
  `compiler/tests/test_general_lowering.py::test_address_chosen_inside_a_local_array`).

It also writes signed minimum and maximum as a comparison and a select,
because `llc` 22.1.8 can give wrong results for the intrinsics
(`compiler/tests/test_general_lowering.py::test_minimum_compared_in_a_loop`).

Linux 6.6 refuses a loop whose last instruction runs on into the loop's
first one; only a jump may close a loop. `llc` sometimes makes such a loop,
so the driver checks every object for it (`src/mojobpf/control_flow.py`).
If it finds one, it runs `llc` once more with `-disable-block-placement
-disable-branch-fold`. `llc` then keeps the order of its input, in which
the lowering has put the head of every loop first
(`tests/compile/test_general_programs.py::test_backend_runs_again_for_a_loop_that_linux_6_6_refuses`).
A loop that is still there gives the warning `MBPF339`.

LLVM may assume that an operation without a defined result never happens;
BPF gives every operation a result. So before the first optimization, the
lowering drops all flags and attributes that promise something about a
value, and defines division by zero, shift counts and similar cases as BPF
does (`tests/compile/test_general_programs.py::test_division_by_zero_is_defined`,
`compiler/tests/test_general_lowering.py::test_every_round_has_the_result_of_bpf`).
It decides this without LLVM's analyses, which themselves assume that no
divisor is zero. As a second defense, every value that is stored, added
in a map or returned is frozen, and every operand that the optimizations
of the lowering have made undefined becomes zero after the last of them.
Such a store then stays, instead of leaving old stack bytes in its place
(`compiler/tests/test_general_lowering.py::test_an_undefined_result_is_written_as_zero`).
This neither makes the value right nor covers what only `llc` would find
undefined; the definitions above do both.
Memory is the exception: a program that indexes a local array out of
bounds has no defined result, as in C.

The build driver then checks the finished object without relying on the
lowering's report: its helpers, sections, relocations and license fit
the profile, and its map BTF equals the facts in the frontend's output or,
for handles, in the manifest
(`tests/compile/test_general_programs.py::test_protocol_counter_with_two_maps_and_no_map_table`,
`tests/compile/test_general_programs.py::test_map_table_must_match_the_source`).
Null checks, packet bounds and loop bounds are left to the kernel
verifier. The build only warns about a lookup whose result nothing tests
(`tests/compile/test_general_programs.py::test_missing_null_check_still_builds`).

The fields that `mojobpf.core` reads become accesses to external globals
with the names and debug types from which `llc` writes CO-RE relocations
(`compiler/tests/test_general_lowering.py::test_fields_of_the_kernel_become_relocations`).

Atomic operations are limited to adding to a 32-bit or 64-bit integer in a
map. Map BTF describes structs only by their size, and a ring buffer can only
be declared in the manifest.

## How it is checked

* The compiler tests run objects in a small userspace interpreter and compare
  them with a model (`tests/compile/test_general_programs.py`). The
  interpreter is not a verifier.
* The kernel tests load programs in virtual machines and compare them with C
  programs that do the same (`tests/kernel/test_corpus.py`); see
  [compatibility](compatibility.md).
* Nothing in the repository loads a program into the kernel of the build
  machine.

Trust boundary: MojoBPF does not prove a program safe. The kernel verifier
does. A fault in the lowering could make a program compute something wrong
and still load; the comparison with C is what guards against that. The
lowering trusts the Mojo frontend's output. See also the
[threat model](threat-model.md).
