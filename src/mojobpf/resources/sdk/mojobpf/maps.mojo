# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
# Maps: array, per-CPU array, hash, LRU hash and per-CPU hash.
#
# Declare a map once, with `comptime`, and use it by that name:
#
#     comptime flows = HashMap["flows", Flow, Stats, 4096]
#
# The manifest needs no `[[maps]]` table. A program may use up to 64 maps.
# Keys and values are integers of 8 to 64 bits, or structs of them without
# padding (the kernel compares keys byte by byte). Arrays have `UInt32`
# keys.
#
# * `lookup` returns a `MapValue`: test it, then read or change the stored
#   value through `[]`. The kernel refuses a program that reads a result
#   without the test.
# * `update` and `delete` return 0 or a negative kernel error code. `delete`
#   always fails on an array. A full LRU hash map drops an old entry where a
#   full hash map refuses a new one.
# * Changing a value through `[]` is not atomic. When several CPUs change
#   one entry, use `value.add(n)` or `atomic_add`, or a per-CPU map.
#
# The handles (`MapHandle` and the others) and the slot functions are the
# 1.0 interface, for maps declared in the manifest, with `UInt32` keys and
# `UInt64` values. A program uses either the handles or maps declared in
# the source, not both.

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

# Update flags: create or replace, only create, only replace. The kernel
# refuses unknown flags with -EINVAL.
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
    """The array map of the manifest. Pass `.load().addr` to the helpers."""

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
    """The per-CPU array map of the manifest. Pass `.load().addr` to the helpers."""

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
    """The hash map of the manifest. Pass `.load().addr` to the helpers."""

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
    """The LRU hash map of the manifest. Pass `.load().addr` to the helpers."""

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
    """The per-CPU hash map of the manifest. Pass `.load().addr` to the helpers."""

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
    """Make a new key on the stack that holds 0.

    Every call gives another key. Keep the result in a variable to use it
    again.
    """
    return inlined_assembly[
        "r0 = r10\nr0 += -4\n*(u32 *)(r0 + 0) = r1",
        MutPointer[UInt32, MutAnyOrigin],
        constraints="={r0},{r1},~{memory}",
        has_side_effect=True,
    ](UInt32(0))


@inline(.always)
def key_slot1() -> MutPointer[UInt32, MutAnyOrigin]:
    """Make a new key on the stack that holds 1."""
    return inlined_assembly[
        "r0 = r10\nr0 += -4\n*(u32 *)(r0 + 0) = r1",
        MutPointer[UInt32, MutAnyOrigin],
        constraints="={r0},{r1},~{memory}",
        has_side_effect=True,
    ](UInt32(1))


@inline(.always)
def key_slot2() -> MutPointer[UInt32, MutAnyOrigin]:
    """Make a new key on the stack that holds 2."""
    return inlined_assembly[
        "r0 = r10\nr0 += -4\n*(u32 *)(r0 + 0) = r1",
        MutPointer[UInt32, MutAnyOrigin],
        constraints="={r0},{r1},~{memory}",
        has_side_effect=True,
    ](UInt32(2))


@inline(.always)
def key_slot3() -> MutPointer[UInt32, MutAnyOrigin]:
    """Make a new key on the stack that holds 3."""
    return inlined_assembly[
        "r0 = r10\nr0 += -4\n*(u32 *)(r0 + 0) = r1",
        MutPointer[UInt32, MutAnyOrigin],
        constraints="={r0},{r1},~{memory}",
        has_side_effect=True,
    ](UInt32(3))


@inline(.always)
def value_slot() -> MutPointer[UInt64, MutAnyOrigin]:
    """Make a new value slot that holds 0.

    Every call gives another slot. Keep the result in a variable, store
    the value through it and pass the same variable to the helper.
    """
    return inlined_assembly[
        "r0 = r10\nr0 += -16",
        MutPointer[UInt64, MutAnyOrigin],
        constraints="={r0}",
        has_side_effect=True,
    ]()
