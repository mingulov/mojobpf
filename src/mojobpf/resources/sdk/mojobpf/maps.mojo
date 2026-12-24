# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Array, per-CPU array, hash, LRU hash, and per-CPU hash map definitions.
#
# The supported maps hold u32 keys and u64 values, declared in the
# standard loader-compatible form with map BTF: arrays, per-CPU
# arrays, hash maps, LRU hash maps, and per-CPU hash maps with the
# manifest-declared entry counts (1, 2, 3, or 4).
# The map address is loaded from the map metadata section by
# `MapHandle.load` (arrays), `PercpuHandle.load` (per-CPU
# arrays, which additionally tags the program as per-CPU so the
# pipeline emits the per-CPU map description),
# `HashHandle.load` (hash maps, which tags the program as hash
# so the pipeline emits the hash map description),
# `LruHandle.load` (LRU hash maps, which tags the program as LRU
# so the pipeline emits the LRU map description), or
# `PercpuHashHandle.load` (per-CPU hash maps, which tags the
# program as per-CPU hash so the pipeline emits the per-CPU-hash
# map description). Key and value
# scratch slots live in fixed stack slots prepared by `key_slot`,
# `key_slot1`, `key_slot2`, `key_slot3`, and `value_slot`. All
# four key preparations share one stack cell: each stores its own
# key (0, 1, 2, and 3 respectively), and each stays live only
# until the next key preparation overwrites the cell, so every
# helper call consumes a freshly prepared key on a straight-line
# fallthrough. The value slot is left for the program to store
# through. Every item is force-inlined, so kernel programs built
# on this module contain only the intended map reference and slot
# shapes.
#
# Mutation semantics (array and per-CPU array):
#
# * Lookup takes a key slot holding a valid key and returns a
#   nullable result: branch on `is_null` before converting with
#   `unsafe_value_ptr`. The kernel rejects any use that skips the
#   check, even though an in-range lookup never misses.
# * Update takes key and value slots plus flags. Only `BPF_ANY` (0,
#   unconditional replace) lowers; `BPF_NOEXIST` and `BPF_EXIST` are
#   named here so call sites spell their intent, and the compile
#   pipeline refuses them until their behavior is qualified.
# * Each key preparation stores its own key into the shared cell:
#   `key_slot` stores 0, `key_slot1` stores 1, `key_slot2`
#   stores 2, `key_slot3` stores 3. Only the latest preparation
#   is live: a program prepares each key immediately before the
#   helper call that consumes it, with no other key preparation
#   between them. A program's key preparations must cover exactly
#   its map's entries (keys 0 through N-1 for an N-entry map);
#   any other key is refused before the kernel sees it.
# * The delete spelling lives in `helpers.mojo`. Both map kinds
#   preallocate their entries, so deletion always fails in the
#   kernel (`-EINVAL`). There is no from-program iteration
#   spelling: programs walk entries with open-coded lookup
#   sequences, and userspace walks live maps with the `bpf()`
#   get-next-key command. Out-of-range access from userspace fails
#   in the kernel instead of misdecoding.
#
# Mutation semantics (hash maps):
#
# * Lookup takes a key slot and returns a nullable result with
#   the same null-check discipline. Absent keys miss (null);
#   present keys hit. A program that skips the check is rejected
#   by the kernel verifier.
# * Update takes key and value slots plus flags. Only `BPF_ANY`
#   (0) lowers; it creates the entry when the key is absent and
#   replaces the value when it is present. `BPF_NOEXIST` and
#   `BPF_EXIST` stay refused spellings here too.
# * A program's key slots cover exactly keys 0 through N-1 for
#   an N-entry map, as with the preallocated kinds; userspace
#   may additionally use any other u32 key up to the entry
#   budget, and iteration order over those keys is unspecified.
# * Delete removes the entry and reports success (`0`); deleting
#   an absent key fails. There is no from-program iteration
#   spelling: userspace walks live maps with the `bpf()`
#   get-next-key command.
#
# Mutation semantics (LRU hash maps):
#
# * Lookup, update, and delete follow the hash discipline above:
#   absent keys miss, `BPF_ANY` creates-or-replaces, delete
#   removes and reports success. The one difference is the full
#   map: where a hash update fails, an LRU update evicts the
#   least-recently-used entry and inserts the new key.
#
# Mutation semantics (per-CPU hash maps):
#
# * Lookup, update, and delete follow the hash discipline above:
#   absent keys miss, `BPF_ANY` creates-or-replaces, delete
#   removes and reports success. Values are per-CPU: each CPU
#   reads and writes its own slot, and userspace reads every
#   CPU's slot.
#
# Maps declared in the source (`Map` and the names built on it):
#
# * One `comptime` declaration gives a map its name, kind, key and
#   value types and entry count. Any number up to 64 may be used
#   in one program, and the manifest needs no `[[maps]]` table.
# * There are no slots: pass keys and values as they are. They are
#   integers of at most 64 bits, or structs whose fields are such
#   integers, fixed arrays of them (`FixedArray[UInt8, 16]`) and
#   further structs. A struct may not have padding, the unused bytes
#   that align a wide field after a narrow one: the kernel compares
#   keys byte by byte.
# * `lookup` returns a `MapValue`: test it, then read or change the
#   stored value through `[]`. The kernel refuses to load a program
#   that leaves the test out.
# * `update` takes any of the three flags below. `update` and
#   `delete` return 0 or a negative kernel error code; `delete`
#   always fails on array maps.
# * Changing a value through `[]` is not atomic: on an array or
#   hash map that several CPUs change at once, counts can be lost.
#   `value.add(n)` is atomic, and so is `atomic_add(value[].field,
#   n)` for one field of a struct; both take integers of 32 and 64
#   bits. Per-CPU maps have no such race.
# * A program uses either these maps or the handles below, not both.
#
# Vocabulary outside this module (other map types, key/value widths,
# other entry counts, helpers) is refused by the build driver and
# the IR audit with named diagnostics; nothing silently falls back.

from std.atomic import Atomic, Ordering
from std.builtin.int import index as _to_int
from std.builtin.rebind import downcast
from std.ffi import external_call
from std.reflection import reflect
from std.sys import inlined_assembly, size_of
from std.utils import StaticTuple

comptime MAP_TYPE_ARRAY = 2
comptime MAP_TYPE_HASH = 1
comptime MAP_TYPE_LRU_HASH = 9
comptime MAP_TYPE_PERCPU_ARRAY = 6
comptime MAP_TYPE_PERCPU_HASH = 5
comptime MAP_KEY_SIZE = 4
comptime MAP_VALUE_SIZE = 8
comptime MAP_MAX_ENTRIES = 1
comptime MAP_MAX_ENTRIES_COMBINED = 2
comptime MAP_MAX_ENTRIES_N3 = 3
comptime MAP_MAX_ENTRIES_N4 = 4

# Update flags. Maps declared in the source take all three. With the
# handle-based helpers only BPF_ANY (unconditional replace) lowers; the
# other two name refused spellings (the pipeline rejects any nonzero
# flags value rather than changing it).
comptime BPF_ANY = 0
comptime BPF_NOEXIST = 1
comptime BPF_EXIST = 2


comptime _is_integer[T: AnyType] = (
    T == UInt8
    or T == UInt16
    or T == UInt32
    or T == UInt64
    or T == Int8
    or T == Int16
    or T == Int32
    or T == Int64
    or T == Int
    or T == UInt
)
comptime _is_array_of[T: AnyType, E: TrivialRegisterPassable] = (
    T == StaticTuple[E, size_of[T]() // size_of[E]()]
)
comptime _is_integer_array[T: AnyType] = (
    _is_array_of[T, UInt8]
    or _is_array_of[T, UInt16]
    or _is_array_of[T, UInt32]
    or _is_array_of[T, UInt64]
    or _is_array_of[T, Int8]
    or _is_array_of[T, Int16]
    or _is_array_of[T, Int32]
    or _is_array_of[T, Int64]
    or _is_array_of[T, Int]
    or _is_array_of[T, UInt]
)


trait _Array:
    comptime Element: TrivialRegisterPassable


struct FixedArray[T: TrivialRegisterPassable, count: Int](
    Sized, TrivialRegisterPassable, _Array
):
    """`count` values of type `T`, for keys, values and local variables.

    `array[i]` is the element itself and not a copy, so on a stored
    value `value[].cells[i] += 1` and `atomic_add(value[].cells[i], 1)`
    change the map. The index is not checked. The kernel refuses a
    program that does not limit a variable index, for example with
    `i & (count - 1)`, but it checks only against the whole map value
    or the stack, not against the array.
    """

    comptime Element = Self.T
    var _elements: StaticTuple[Self.T, Self.count]

    @inline(.always)
    def __init__(out self, *, fill: Self.T):
        """Set every element to `fill`."""
        self._elements = StaticTuple[Self.T, Self.count](fill=fill)

    @inline(.always)
    def __getitem__[I: Indexer](ref self, index: I) -> ref[self] Self.T:
        return Pointer(to=self).unsafe_bitcast[Self.T]()[
            unsafe_offset=_to_int(index)
        ]

    @inline(.always)
    def __len__(self) -> Int:
        return Self.count


def _is_user_struct[T: AnyType]() -> Bool:
    comptime name = reflect[T].name[qualified_builtins=True]()
    return reflect[T].is_struct() and not name.startswith("std.")


def _layout_problem[T: AnyType]() -> String:
    """Why the bytes of `T` cannot be a key or value, or nothing.

    The answer is `reason|field|bytes|type`. The compile pipeline turns
    it into a message at the line of the map operation.
    """
    comptime if _is_integer[T] or _is_integer_array[T]:
        return ""
    elif conforms_to(T, _Array):
        var inner = _layout_problem[downcast[T, _Array].Element]()
        if inner.startswith("type|"):
            return "type||0|" + reflect[T].name()
        return inner
    elif not _is_user_struct[T]():
        return "type||0|" + reflect[T].name()
    else:
        comptime types = reflect[T].field_types()
        comptime names = reflect[T].field_names()
        var end = 0
        var last = String("")
        comptime for i in range(reflect[T].field_count()):
            comptime F = types[i]
            comptime name = names[i]
            comptime start = reflect[T].field_offset[index=i]()
            var inner = _layout_problem[F]()
            if inner and not inner.startswith("type|"):
                return inner
            if inner:
                return (
                    "field|"
                    + name
                    + "|0|"
                    + reflect[T].name()
                    + "|"
                    + reflect[F].name()
                )
            if start != end:
                return _padding[T](last, start - end)
            last = String(name)
            end = start + size_of[F]()
        if end != size_of[T]():
            return _padding[T](last, size_of[T]() - end)
        return ""


def _padding[T: AnyType](field: String, bytes: Int) -> String:
    return "padding|" + field + "|" + String(bytes) + "|" + reflect[T].name()


@inline(.always)
def atomic_add[T: TrivialRegisterPassable](mut target: T, amount: T):
    """Add `amount` to an integer inside a map, as one step.

    `target` is a stored value or one field of it, for example
    `atomic_add(flow[].packets, 1)`. No update is lost when several
    CPUs add to the same entry. The integer must have 32 or 64 bits.
    """
    comptime if _is_integer[T] and size_of[T]() >= 4:
        comptime Word = Scalar[
            DType.uint32 if size_of[T]() == 4 else DType.uint64
        ]
        _ = Atomic[Word].fetch_add[ordering=Ordering.RELAXED](
            Pointer(to=target).unsafe_bitcast[Word](),
            Pointer(to=amount).unsafe_bitcast[Word]()[],
        )
    else:
        comptime what = "narrow" if _is_integer[T] else "type"
        external_call[
            "__mojobpf_map_refuse_v2.add|" + what + "|" + reflect[T].name(),
            NoneType,
        ]()


@fieldwise_init
struct MapValue[V: TrivialRegisterPassable](TrivialRegisterPassable):
    """Result of a map lookup: a stored value, or nothing.

    Test it before use (`if value:`). `value[]` then reads or
    changes the value inside the map.
    """

    var raw: Int64

    @inline(.always)
    def __bool__(self) -> Bool:
        return self.raw != 0

    @inline(.always)
    def __getitem__(self) -> ref[MutAnyOrigin] Self.V:
        return inlined_assembly[
            "",
            MutPointer[Self.V, MutAnyOrigin],
            constraints="=r,0",
            has_side_effect=False,
        ](self.raw)[]

    @inline(.always)
    def add(self, amount: Self.V):
        """Add `amount` to the stored integer, as one step.

        For one field of a struct use `atomic_add`.
        """
        atomic_add(self[], amount)


struct Map[
    name: StaticString,
    kind: StaticString,
    K: TrivialRegisterPassable,
    V: TrivialRegisterPassable,
    max_entries: Int,
]:
    """A map declared in the source.

    `name` is the map's name in the object: a C identifier of at
    most 15 characters. `kind` is "array", "percpu_array", "hash",
    "lru_hash" or "percpu_hash"; the names below fill it in. `K` and
    `V` are integers or structs of integers without padding.
    """

    # The compile pipeline reads the declaration from the symbol of
    # each operation, so these facts are all it needs to know. Integers
    # are passed by value and structs by the address of a local copy.
    comptime facts = (
        Self.name
        + "."
        + Self.kind
        + "."
        + String(size_of[Self.K]())
        + "."
        + String(size_of[Self.V]())
        + "."
        + String(Self.max_entries)
    )
    comptime _key_problem = _layout_problem[Self.K]()
    comptime _value_problem = _layout_problem[Self.V]()
    comptime _is_usable = not Self._key_problem and not Self._value_problem

    @staticmethod
    @inline(.always)
    def _refuse() -> Int64:
        comptime problem = "key|" + Self._key_problem if Self._key_problem else (
            "value|" + Self._value_problem
        )
        return external_call[
            "__mojobpf_map_refuse_v2." + problem + "|" + Self.name, Int64
        ]()

    @staticmethod
    @inline(.always)
    def lookup(key: Self.K) -> MapValue[Self.V]:
        """Find the value stored under `key`."""
        comptime symbol = "__mojobpf_map_lookup_v2." + Self.facts
        comptime if not Self._is_usable:
            return MapValue[Self.V](Self._refuse())
        elif _is_integer[Self.K]:
            return MapValue[Self.V](external_call[symbol, Int64](key))
        else:
            var local = key
            return MapValue[Self.V](
                external_call[symbol, Int64](Pointer(to=local))
            )

    @staticmethod
    @inline(.always)
    def update(key: Self.K, value: Self.V, flags: UInt64 = 0) -> Int64:
        """Store `value` under `key`; return 0 or a negative error."""
        comptime symbol = "__mojobpf_map_update_v2." + Self.facts
        comptime if not Self._is_usable:
            return Self._refuse()
        elif _is_integer[Self.K] and _is_integer[Self.V]:
            return external_call[symbol, Int64](key, value, flags)
        elif _is_integer[Self.K]:
            var stored = value
            return external_call[symbol, Int64](
                key, Pointer(to=stored), flags
            )
        elif _is_integer[Self.V]:
            var local = key
            return external_call[symbol, Int64](
                Pointer(to=local), value, flags
            )
        else:
            var local = key
            var stored = value
            return external_call[symbol, Int64](
                Pointer(to=local), Pointer(to=stored), flags
            )

    @staticmethod
    @inline(.always)
    def delete(key: Self.K) -> Int64:
        """Remove `key`; return 0 or a negative error."""
        comptime symbol = "__mojobpf_map_delete_v2." + Self.facts
        comptime if not Self._is_usable:
            return Self._refuse()
        elif _is_integer[Self.K]:
            return external_call[symbol, Int64](key)
        else:
            var local = key
            return external_call[symbol, Int64](Pointer(to=local))


comptime ArrayMap[
    name: StaticString, V: TrivialRegisterPassable, max_entries: Int
] = Map[name, "array", UInt32, V, max_entries]
comptime PercpuArrayMap[
    name: StaticString, V: TrivialRegisterPassable, max_entries: Int
] = Map[name, "percpu_array", UInt32, V, max_entries]
comptime HashMap[
    name: StaticString,
    K: TrivialRegisterPassable,
    V: TrivialRegisterPassable,
    max_entries: Int,
] = Map[name, "hash", K, V, max_entries]
comptime LruHashMap[
    name: StaticString,
    K: TrivialRegisterPassable,
    V: TrivialRegisterPassable,
    max_entries: Int,
] = Map[name, "lru_hash", K, V, max_entries]
comptime PercpuHashMap[
    name: StaticString,
    K: TrivialRegisterPassable,
    V: TrivialRegisterPassable,
    max_entries: Int,
] = Map[name, "percpu_hash", K, V, max_entries]


@fieldwise_init
struct MapHandle(ImplicitlyCopyable):
    """Address of the single map, loaded from its metadata section."""

    var addr: Int64

    @staticmethod
    @inline(.always)
    def load() -> Self:
        var addr = inlined_assembly[
            "r0 = mojobpf_map0 ll",
            Int64,
            constraints="={r0}",
            has_side_effect=True,
        ]()
        return Self(addr)


@fieldwise_init
struct PercpuHandle(ImplicitlyCopyable):
    """Address of the single per-CPU map, loaded from its metadata section.

    The map-address load is the same audited shape as
    `MapHandle.load`; the additional kind tag marks the program as
    per-CPU so the pipeline emits the per-CPU map description. The
    tag ties the loaded address to its result through an empty
    template, so the backend emits nothing for it; its value is
    always the map address, and it is the value helper calls take
    as their map operand. Every per-CPU handle load tags exactly
    once; mixing tagged and untagged loads in one program is
    refused.
    """

    var addr: Int64

    @staticmethod
    @inline(.always)
    def load() -> Self:
        var addr = inlined_assembly[
            "r0 = mojobpf_map0 ll",
            Int64,
            constraints="={r0}",
            has_side_effect=True,
        ]()
        var tagged = inlined_assembly[
            "",
            Int64,
            constraints="=r,0",
            has_side_effect=False,
        ](addr)
        return Self(tagged)


@fieldwise_init
struct HashHandle(ImplicitlyCopyable):
    """Address of the single hash map, loaded from its metadata section.

    The map-address load is the same audited shape as
    `MapHandle.load`; the additional kind tag marks the program as
    hash so the pipeline emits the hash map description. The tag
    ties the loaded address to its result through an empty
    template, so the backend emits nothing for it; its value is
    always the map address, and it is the value helper calls take
    as their map operand. Every hash handle load tags exactly
    once; mixing tagged and untagged loads, or hash tags with
    per-CPU tags, in one program is refused.
    """

    var addr: Int64

    @staticmethod
    @inline(.always)
    def load() -> Self:
        var addr = inlined_assembly[
            "r0 = mojobpf_map0 ll",
            Int64,
            constraints="={r0}",
            has_side_effect=True,
        ]()
        var tagged = inlined_assembly[
            "",
            Int64,
            constraints="=r,0",
            has_side_effect=True,
        ](addr)
        return Self(tagged)


@fieldwise_init
struct LruHandle(ImplicitlyCopyable):
    """Address of the single LRU hash map, loaded from its metadata section.

    The map-address load is the same audited shape as
    `MapHandle.load`; the additional kind tag marks the program as
    LRU so the pipeline emits the LRU map description. The tag
    ties the loaded address to its result through an empty
    template with a memory clobber, so the backend emits nothing
    for it while the audit tells it apart from the per-CPU tag
    (no side effect) and the hash tag (no clobber); its value is
    always the map address, and it is the value helper calls take
    as their map operand. Every LRU handle load tags exactly
    once; mixing tagged and untagged loads, or LRU tags with
    per-CPU or hash tags, in one program is refused.
    """

    var addr: Int64

    @staticmethod
    @inline(.always)
    def load() -> Self:
        var addr = inlined_assembly[
            "r0 = mojobpf_map0 ll",
            Int64,
            constraints="={r0}",
            has_side_effect=True,
        ]()
        var tagged = inlined_assembly[
            "",
            Int64,
            constraints="=r,0,~{memory}",
            has_side_effect=True,
        ](addr)
        return Self(tagged)


@fieldwise_init
struct PercpuHashHandle(ImplicitlyCopyable):
    """Address of the single per-CPU hash map, loaded from its metadata section.

    The map-address load is the same audited shape as
    `MapHandle.load`; the additional kind tag marks the program as
    per-CPU hash so the pipeline emits the per-CPU-hash map
    description. The tag ties the loaded address to its result
    through an empty template with a memory clobber but no side
    effect, so the backend emits nothing for it while the audit
    tells it apart from the per-CPU tag (no clobber), the hash
    tag (side effect, no clobber), and the LRU tag (side
    effect); its value is always the map address, and it is the
    value helper calls take as their map operand. Every
    per-CPU-hash handle load tags exactly once; mixing tagged
    and untagged loads, or per-CPU-hash tags with per-CPU,
    hash, or LRU tags, in one program is refused.
    """

    var addr: Int64

    @staticmethod
    @inline(.always)
    def load() -> Self:
        var addr = inlined_assembly[
            "r0 = mojobpf_map0 ll",
            Int64,
            constraints="={r0}",
            has_side_effect=True,
        ]()
        var tagged = inlined_assembly[
            "",
            Int64,
            constraints="=r,0,~{memory}",
            has_side_effect=False,
        ](addr)
        return Self(tagged)


@inline(.always)
def key_slot() -> MutPointer[UInt32, MutAnyOrigin]:
    """Prepare the key scratch slot holding key 0."""
    return inlined_assembly[
        "r0 = r10\nr0 += -4\n*(u32 *)(r0 + 0) = r1",
        MutPointer[UInt32, MutAnyOrigin],
        constraints="={r0},{r1},~{memory}",
        has_side_effect=True,
    ](UInt32(0))


@inline(.always)
def key_slot1() -> MutPointer[UInt32, MutAnyOrigin]:
    """Prepare the key scratch slot holding key 1.

    The identical audited stack template as `key_slot`, holding the
    second entry of a multi-entry map.
    """
    return inlined_assembly[
        "r0 = r10\nr0 += -4\n*(u32 *)(r0 + 0) = r1",
        MutPointer[UInt32, MutAnyOrigin],
        constraints="={r0},{r1},~{memory}",
        has_side_effect=True,
    ](UInt32(1))


@inline(.always)
def key_slot2() -> MutPointer[UInt32, MutAnyOrigin]:
    """Prepare the key scratch slot holding key 2.

    The identical audited stack template as `key_slot`, holding the
    third entry of a multi-entry map.
    """
    return inlined_assembly[
        "r0 = r10\nr0 += -4\n*(u32 *)(r0 + 0) = r1",
        MutPointer[UInt32, MutAnyOrigin],
        constraints="={r0},{r1},~{memory}",
        has_side_effect=True,
    ](UInt32(2))


@inline(.always)
def key_slot3() -> MutPointer[UInt32, MutAnyOrigin]:
    """Prepare the key scratch slot holding key 3.

    The identical audited stack template as `key_slot`, holding the
    fourth entry of a multi-entry map.
    """
    return inlined_assembly[
        "r0 = r10\nr0 += -4\n*(u32 *)(r0 + 0) = r1",
        MutPointer[UInt32, MutAnyOrigin],
        constraints="={r0},{r1},~{memory}",
        has_side_effect=True,
    ](UInt32(3))


@inline(.always)
def value_slot() -> MutPointer[UInt64, MutAnyOrigin]:
    """Reserve the value scratch slot (program stores through it)."""
    return inlined_assembly[
        "r0 = r10\nr0 += -16",
        MutPointer[UInt64, MutAnyOrigin],
        constraints="={r0}",
        has_side_effect=True,
    ]()
