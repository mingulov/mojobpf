// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// One lowering for every program whose maps are declared in its source.
//
// The order is: simplify, check, lower. The first optimization that looks at
// what values are runs at the end of the lowering. LLVM's optimizations keep
// only results that LLVM defines, so before that three steps define the rest:
//
//   checkInstruction   refuses undef and poison operands and every operation
//                      that is not on its list
//   defineOperations   gives each operation on that list the result BPF gives,
//                      for all operands, and drops all promises about values
//   clearStack         gives every byte of every local variable the value zero,
//                      once, at the start of its function
//
// Should the optimizations here still make a value undefined, a second line of
// defense keeps the write of it, which would otherwise disappear and leave old
// stack bytes in its place. freezeResults alone does not do that: LLVM removes
// the freeze of a division, because it takes the divisor as nonzero. So
// zeroUndefined runs after the last optimization and puts zero for every
// undefined operand. No program is known that needs it. This does not give such a value the result of BPF, and it
// does not cover what only the backend finds undefined.
//
// One thing stays the author's: a load or store through a pointer must stay
// inside the variable, packet or map value that the pointer belongs to.
//
//   simplify    one-lane vectors and structs become scalars, locals become
//               values
//   check       functions, calls, map facts, instructions, module data,
//               stack size, kernel addresses
//   lower       target, defined operations, license, maps, map operations,
//               helpers, zeroed stack, unrolled loops, block order, map BTF
#include "mojobpf/General.h"
#include "mojobpf/Lowering.h"
#include "llvm/ADT/PostOrderIterator.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/ADT/StringSwitch.h"
#include "llvm/Analysis/CFG.h"
#include "llvm/Analysis/CaptureTracking.h"
#include "llvm/Analysis/PostDominators.h"
#include "llvm/Analysis/Utils/Local.h"
#include "llvm/Analysis/ValueTracking.h"
#include "llvm/BinaryFormat/Dwarf.h"
#include "llvm/IR/ConstantRange.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DIBuilder.h"
#include "llvm/IR/DebugInfo.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/IntrinsicsBPF.h"
#include "llvm/IR/PatternMatch.h"
#include "llvm/IR/Verifier.h"
#include "llvm/MC/TargetRegistry.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/TargetSelect.h"
#include "llvm/Target/TargetMachine.h"
#include "llvm/TargetParser/Triple.h"
#include "llvm/Transforms/Scalar/DeadStoreElimination.h"
#include "llvm/Transforms/Scalar/LoopInstSimplify.h"
#include "llvm/Transforms/Scalar/LoopPassManager.h"
#include "llvm/Transforms/Scalar/LoopRotation.h"
#include "llvm/Transforms/Scalar/LoopSimplifyCFG.h"
#include "llvm/Transforms/Scalar/LoopUnrollPass.h"
#include "llvm/Transforms/Scalar/SROA.h"
#include "llvm/Transforms/Scalar/Scalarizer.h"
#include "llvm/Transforms/Utils/Cloning.h"
#include "llvm/Transforms/Utils/Local.h"
#include "llvm/Transforms/Utils/LoopUtils.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"
#include "llvm/Transforms/Utils/SimplifyIndVar.h"
#include <map>
#include <set>
#include <tuple>

using namespace llvm;
namespace mojobpf {

char CompilerError::ID;
CompilerError::CompilerError(StringRef Code, StringRef Stage, StringRef Explanation,
                             StringRef Location, StringRef Remedy)
    : Code(Code), Stage(Stage), Severity("error"), Explanation(Explanation),
      Location(Location), Remedy(Remedy) {}
void CompilerError::log(raw_ostream &OS) const {
  OS << Code << " (" << Stage << "/" << Severity << "): " << Explanation
     << "; location: " << Location << "; remedy: " << Remedy;
}
std::error_code CompilerError::convertToErrorCode() const {
  return inconvertibleErrorCode();
}
json::Object CompilerError::diagnostic() const {
  return json::Object{{"code", Code}, {"stage", Stage}, {"severity", Severity},
          {"explanation", Explanation}, {"location", Location}, {"remedy", Remedy}};
}
Error compilerError(StringRef Code, StringRef Stage, StringRef Explanation,
                    StringRef Location, StringRef Remedy) {
  return make_error<CompilerError>(Code, Stage, Explanation, Location, Remedy);
}
json::Array takeDiagnostics(Error ErrorValue) {
  json::Array Result;
  handleAllErrors(std::move(ErrorValue), [&](const CompilerError &E) {
    Result.push_back(E.diagnostic());
  }, [&](const ErrorInfoBase &E) {
    Result.push_back(CompilerError("MBPF319", "adapter.target", E.message(),
                                  "module", "retain the input and report this compiler failure").diagnostic());
  });
  return Result;
}
namespace {

// Kernel limits: BPF_OBJ_NAME_LEN minus the NUL, MAX_USED_MAPS and
// MAX_BPF_STACK.
constexpr unsigned MaxMapName = 15, MaxMaps = 64, MaxFrame = 512;
constexpr unsigned MaxValueBytes = INT32_MAX;
// The largest struct or array, in scalars, that is split into values.
constexpr unsigned MaxLeaves = 64;
constexpr StringLiteral MapPrefix = "__mojobpf_map_";

// --- diagnostics ---------------------------------------------------------

Error refuse(StringRef Code, const Twine &Why, StringRef Remedy,
             const Instruction *At = nullptr, const Function *In = nullptr) {
  std::string Where = "module";
  if (At && !In) In = At->getFunction();
  if (At && At->getDebugLoc())
    Where = ("line " + Twine(At->getDebugLoc().getLine())).str();
  else if (In && In->getSubprogram())
    Where = ("line " + Twine(In->getSubprogram()->getLine())).str();
  return compilerError(Code, "adapter.audit", Why.str(), Where, Remedy);
}

Error internal(const Twine &Why) {
  return compilerError("MBPF319", "adapter.lower", Why.str(), "module",
                       "report this as a compiler defect");
}

// Mojo symbols spell out every parameter; the part before them is the name.
std::string displayName(const Function &F) {
  return F.getName().take_until([](char C) { return C == '[' || C == '('; }).str();
}

bool isIdentifier(StringRef S) {
  return !S.empty() && !isDigit(S.front()) &&
         all_of(S, [](char C) { return isAlnum(C) || C == '_'; });
}

// --- map facts -----------------------------------------------------------

struct KindRow { StringLiteral Name; unsigned Type; bool Array; };
constexpr KindRow Kinds[] = {{"array", 2, true}, {"percpu_array", 6, true},
                             {"hash", 1, false}, {"lru_hash", 9, false},
                             {"percpu_hash", 5, false}};

StringRef kindName(unsigned Type) {
  const KindRow *Kind = find_if(Kinds, [&](const KindRow &K) { return K.Type == Type; });
  return Kind == std::end(Kinds) ? "ringbuf" : StringRef(Kind->Name);
}

enum HelperID : unsigned {
  MapLookup = 1, MapUpdate = 2, MapDelete = 3, RingOutput = 130, RingReserve = 131,
  RingSubmit = 132, RingDiscard = 133
};

struct MapOperation { unsigned Helper; MapFacts Facts; };

// Parse and validate "<operation>_v2.<name>.<kind>.<key>.<value>.<entries>".
Expected<MapOperation> parseMapSymbol(StringRef Symbol, const Instruction *At) {
  auto [Operation, Declaration] = Symbol.drop_front(MapPrefix.size()).split('.');
  unsigned Helper = StringSwitch<unsigned>(Operation).Case("lookup_v2", MapLookup)
      .Case("update_v2", MapUpdate).Case("delete_v2", MapDelete).Default(0);
  // Split from the right, so that a dot in the name is reported as such.
  StringRef Fields[4], Name = Declaration;
  for (StringRef &Field : reverse(Fields)) std::tie(Name, Field) = Name.rsplit('.');
  if (!Helper || Fields[0].empty())
    return refuse("MBPF313", "'" + Symbol + "' is not a map operation of this SDK",
                  "use the map types of mojobpf.maps", At);
  MapFacts M;
  M.Name = Name.str();
  if (!isIdentifier(Name) || Name.size() > MaxMapName)
    return refuse("MBPF335", "'" + Name + "' is not a usable map name",
                  "use letters, digits and underscores, not starting with a digit, "
                  "at most 15 characters", At);
  const KindRow *Kind = find_if(Kinds, [&](const KindRow &K) { return K.Name == Fields[0]; });
  if (Kind == std::end(Kinds))
    return refuse("MBPF335", "map '" + Name + "' has the unknown kind '" + Fields[0] + "'",
                  "use array, percpu_array, hash, lru_hash or percpu_hash", At);
  M.Kind = Kind->Name;
  M.Type = Kind->Type;
  if (Fields[3].getAsInteger(10, M.MaxEntries) || !M.MaxEntries || M.MaxEntries > UINT32_MAX)
    return refuse("MBPF335", "map '" + Name + "' has max_entries " + Fields[3],
                  "set max_entries to a number from 1 to 4294967295", At);
  // A key has to fit the stack, from which the kernel reads it.
  auto Size = [](StringRef Text, uint64_t &Bytes, uint64_t Largest) {
    return !Text.getAsInteger(10, Bytes) && Bytes && Bytes <= Largest;
  };
  if (!Size(Fields[1], M.KeyBytes, MaxFrame) || !Size(Fields[2], M.ValueBytes, MaxValueBytes))
    return refuse("MBPF335", "map '" + Name + "' has a key of " + Fields[1] +
                  " bytes and a value of " + Fields[2] + " bytes",
                  "use a key of 1 to 512 bytes and a value of at least 1 byte", At);
  if (Kind->Array && M.KeyBytes != 4)
    return refuse("MBPF335", "map '" + Name + "' is an array with a key of " +
                  Fields[1] + " bytes", "use UInt32 keys for array maps", At);
  return MapOperation{Helper, M};
}

// The SDK looks at the fields of a key or value type, which are gone here, and
// calls "refuse_v2.<role>|<reason>|<field>|<bytes>|<type>|...|<map>" for a type
// that cannot be one, or "refuse_v2.add|<reason>|<type>" for an addition.
constexpr StringLiteral RefusePrefix = "__mojobpf_map_refuse_v2.";

// Mojo spells UInt32 as SIMD[DType.uint32, 1].
std::string typeName(StringRef Name) {
  StringRef Scalar = Name;
  if (!Scalar.consume_front("SIMD[DType.") || !Scalar.consume_back(", 1]")) return Name.str();
  const size_t Capitals = Scalar.starts_with("uint") ? 2 : 1;
  return Scalar.take_front(Capitals).upper() + Scalar.drop_front(Capitals).str();
}

Error refuseDeclaredType(StringRef Symbol, const Instruction *At) {
  SmallVector<StringRef, 8> Part;
  Symbol.drop_front(RefusePrefix.size()).split(Part, '|');
  Part.resize(std::max<size_t>(Part.size(), 6));
  if (Part[0] == "add") {
    const std::string Type = typeName(Part[2]);
    if (Part[1] == "narrow")
      return refuse("MBPF322", "an atomic add to a value of type " + Type +
                    "; the kernel has atomic adds for 32 and 64 bits only",
                    "use a 32-bit or 64-bit integer, or a per-CPU map with value[] += amount", At);
    return refuse("MBPF322", "an atomic add to the whole of '" + Type +
                  "', which is not an integer",
                  "add to one of its integer fields: atomic_add(value[].field, amount)", At);
  }
  const std::string Whole = ("the " + Part[0] + " type of map '" + Part.back() + "'").str();
  const std::string Type = typeName(Part[4]);
  if (Part[1] == "padding")
    return refuse("MBPF335", Whole + " has padding: '" + Type + "' has " + Part[3] +
                  (Part[3] == "1" ? " unused byte" : " unused bytes") + " after '" + Part[2] + "'",
                  "order the fields from wide to narrow, and add an explicit field for "
                  "bytes that are left at the end", At);
  if (Part[1] == "field")
    return refuse("MBPF335", Whole + " cannot hold '" + Part[2] + "' of '" + Type +
                  "', which has the type " + typeName(Part[5]),
                  "use integers, structs of them and a FixedArray of either; "
                  "UInt8 can stand for Bool", At);
  return refuse("MBPF335", Whole + " cannot be " + Type,
                "use an integer or a struct of integers; UInt8 can stand for Bool", At);
}

// --- helpers -------------------------------------------------------------

// Parameters: 'i' 32-bit integer, 'l' 64-bit integer, 'c' the context, 'r' and
// 'w' pointer to memory that the helper reads or writes, with its length as
// the next parameter. For the maps of the manifest: 'm' map with keys, 'k' and
// 'v' pointer to one of its keys or values, 'b' ring buffer, 's' the record
// that a reservation returned. Every helper returns a 64-bit integer.
struct HelperRow { StringLiteral Symbol; unsigned ID; StringLiteral Parameters; };
constexpr HelperRow Helpers[] = {
    {"__mojobpf_lookup_v1", MapLookup, "mk"},
    {"__mojobpf_update_v1", MapUpdate, "mkvl"},
    {"__mojobpf_delete_elem_v1", MapDelete, "mk"},
    {"__mojobpf_ktime_get_ns_v1", 5, ""},
    {"__mojobpf_get_smp_processor_id_v1", 8, ""},
    {"__mojobpf_skb_store_bytes_v1", 9, "ciril"},
    {"__mojobpf_get_pid_tgid_v1", 14, ""},
    {"__mojobpf_skb_load_bytes_v1", 26, "ciwi"},
    {"__mojobpf_ringbuf_output_v1", RingOutput, "brll"},
    {"__mojobpf_ringbuf_reserve_v1", RingReserve, "bll"},
    {"__mojobpf_ringbuf_submit_v1", RingSubmit, "sl"},
    {"__mojobpf_ringbuf_discard_v1", RingDiscard, "sl"},
};

// The two operations of mojobpf.core.
constexpr StringLiteral CoreRead = "__mojobpf_core_read_task_pid_v1";
constexpr StringLiteral CoreExists = "__mojobpf_core_exists_task_scx_v1";

const HelperRow *findHelper(StringRef Symbol) {
  const HelperRow *Row = find_if(Helpers, [&](const HelperRow &H) { return H.Symbol == Symbol; });
  return Row == std::end(Helpers) ? nullptr : Row;
}

bool matches(const CallInst &C, StringRef Parameters) {
  if (!C.getType()->isIntegerTy(64) || C.arg_size() != Parameters.size() ||
      C.hasOperandBundles())
    return false;
  return all_of(zip(C.args(), Parameters), [](auto Pair) {
    Type *T = std::get<0>(Pair)->getType();
    char P = std::get<1>(Pair);
    return StringRef("ilmb").contains(P) ? T->isIntegerTy(P == 'i' ? 32 : 64) : T->isPointerTy();
  });
}

// --- the 1.0 interface ---------------------------------------------------

// The SDK's handles for the maps of the manifest, and its key, value and event
// slots, arrive as assembly with fixed texts.
enum class SdkAssembly {
  None, Map, Ring,       // MapHandle and the like, RingbufHandle
  KindTag, SizeTag,      // what the handle says about its map
  Key, Value, Event      // a pointer to a slot
};
constexpr unsigned EventBytes = 32, RingType = 27;

struct SdkValue {
  SdkAssembly Kind = SdkAssembly::None;
  unsigned Number = 0; // KindTag: the map type; Event: the field's offset
};

SdkValue readAssembly(const CallBase &C) {
  auto *A = dyn_cast<InlineAsm>(C.getCalledOperand());
  if (!A) return {};
  const StringRef Text = A->getAsmString(), Operands = A->getConstraintString();
  const bool Pointer = C.getType()->isPointerTy(), Wide = C.getType()->isIntegerTy(64);
  auto Takes = [&](ArrayRef<unsigned> Widths) {
    return C.arg_size() == Widths.size() && all_of(zip(C.args(), Widths), [](auto Pair) {
      return std::get<0>(Pair)->getType()->isIntegerTy(std::get<1>(Pair));
    });
  };
  if (Wide && Takes({}) && Text == "r0 = mojobpf_map0 ll") return {SdkAssembly::Map};
  if (Wide && Takes({}) && Text == "r0 = mojobpf_map1 ll") return {SdkAssembly::Ring};
  if (Wide && Text.empty() && Takes({64, 64}) && Operands == "=r,0,r")
    return {SdkAssembly::SizeTag};
  if (Wide && Text.empty() && Takes({64})) {
    const bool Memory = Operands == "=r,0,~{memory}";
    if (!Memory && Operands != "=r,0") return {};
    if (A->hasSideEffects()) return {SdkAssembly::KindTag, Memory ? 9u : 1u};
    return {SdkAssembly::KindTag, Memory ? 5u : 6u};
  }
  if (Pointer && Takes({32}) && Text == "r0 = r10\nr0 += -4\n*(u32 *)(r0 + 0) = r1")
    return {SdkAssembly::Key};
  StringRef Place = Text;
  unsigned Below = 0;
  if (!Pointer || !Takes({}) || !Place.consume_front("r0 = r10\nr0 += -") ||
      Place.getAsInteger(10, Below))
    return {};
  if (Below == 16) return {SdkAssembly::Value};
  if (is_contained({64, 62, 60, 56, 52, 48, 40}, Below)) return {SdkAssembly::Event, 64 - Below};
  return {};
}

Error refuseOldMaps(const Instruction *At) {
  return refuse("MBPF337", "the program declares maps in its source and also uses the "
                "maps of the manifest (MapHandle, RingbufHandle and the like)",
                "declare every map in the source, for example "
                "ArrayMap[\"name\", UInt64, 4]; a ring buffer needs a separate program", At);
}

// The SDK turns a checked address into a pointer with an empty template, so
// that the verifier sees one register value in the guard and in the access.
bool isAddressCopy(const CallBase &C) {
  auto *A = dyn_cast<InlineAsm>(C.getCalledOperand());
  return A && A->getAsmString().empty() && A->getConstraintString() == "=r,0" &&
         !A->hasSideEffects() && C.getType()->isPointerTy() && C.arg_size() == 1 &&
         C.getArgOperand(0)->getType()->isIntegerTy(64);
}

// --- types ---------------------------------------------------------------

bool isScalar(const Type *T) {
  return (T->isPointerTy() && !T->getPointerAddressSpace()) ||
         (T->isIntegerTy() && T->getIntegerBitWidth() <= 64);
}
// Arrays and structs of scalars have one layout on x86-64 and on BPF.
bool isMemoryType(Type *T) {
  if (auto *A = dyn_cast<ArrayType>(T)) return isMemoryType(A->getElementType());
  if (auto *S = dyn_cast<StructType>(T))
    return !S->isOpaque() && all_of(S->elements(), isMemoryType);
  return isScalar(T);
}
// A constant expression with a flag such as inbounds, which can be broken.
bool makesPromise(const Constant *C) {
  auto *E = dyn_cast<ConstantExpr>(C);
  return E && (cast<Operator>(E)->hasPoisonGeneratingFlags() ||
               any_of(E->operands(), [](const Use &U) { return makesPromise(cast<Constant>(U)); }));
}
// Whether every byte of the type belongs to an integer.
bool isPlainData(Type *T, const DataLayout &DL) {
  if (auto *A = dyn_cast<ArrayType>(T)) return isPlainData(A->getElementType(), DL);
  if (auto *S = dyn_cast<StructType>(T)) {
    uint64_t Bytes = 0;
    for (Type *Field : S->elements()) {
      if (!isPlainData(Field, DL)) return false;
      Bytes += DL.getTypeAllocSize(Field);
    }
    return Bytes == DL.getTypeAllocSize(S);
  }
  return T->isIntegerTy() && isScalar(T) &&
         DL.getTypeSizeInBits(T) == DL.getTypeAllocSizeInBits(T);
}
// Whether V is a variable of this size without a byte outside its fields. If
// that holds for two targets, every field has the same place on both.
bool isExactVariable(const Value *V, uint64_t Bytes, const DataLayout &DL) {
  auto *A = dyn_cast<AllocaInst>(V);
  return A && A->isStaticAlloca() && A->getAllocationSize(DL) == TypeSize::getFixed(Bytes) &&
         isPlainData(A->getAllocatedType(), DL);
}
bool holdsArray(const Type *T) {
  return T->isArrayTy() || any_of(T->subtypes(), [](const Type *Part) { return holdsArray(Part); });
}
Error refuseType(const Type *T, const Instruction &At) {
  T = T->getScalarType();
  if (T->isFloatingPointTy())
    return refuse("MBPF305", "floating-point arithmetic does not exist in BPF",
                  "use fixed-width integer scalars only", &At);
  if (T->isIntegerTy() && T->getIntegerBitWidth() > 64)
    return refuse("MBPF305", "a " + Twine(T->getIntegerBitWidth()) +
                  "-bit integer does not fit a BPF register",
                  "use integers of at most 64 bits", &At);
  return refuse("MBPF305", "a vector, struct or array is used as one value",
                holdsArray(T) ? "work on single elements of a FixedArray, in a loop to set or copy "
                                "all of them; give a function that is not inlined only the "
                                "elements that it needs, or remove its @no_inline"
                              : "work on its integer fields one by one", &At);
}

// --- simplification ------------------------------------------------------

// The Scalarizer leaves casts between a scalar and a one-lane vector alone.
void splitOneLaneCasts(Function &F) {
  auto OneLane = [](Type *T) {
    auto *V = dyn_cast<FixedVectorType>(T);
    return V && V->getNumElements() == 1;
  };
  for (Instruction &I : make_early_inc_range(instructions(F))) {
    auto *Cast = dyn_cast<BitCastInst>(&I);
    if (!Cast) continue;
    Value *From = Cast->getOperand(0);
    Type *To = Cast->getType();
    IRBuilder<> B(Cast);
    if (OneLane(From->getType()) && !To->isVectorTy())
      Cast->replaceAllUsesWith(B.CreateBitCast(B.CreateExtractElement(From, uint64_t(0)), To));
    else if (OneLane(To) && !From->getType()->isVectorTy())
      Cast->replaceAllUsesWith(B.CreateInsertElement(PoisonValue::get(To),
          B.CreateBitCast(From, To->getScalarType()), uint64_t(0)));
    else
      continue;
    Cast->eraseFromParent();
  }
}

// Only allocas of the entry block become values.
void hoistFixedAllocas(Function &F) {
  BasicBlock &Entry = F.getEntryBlock();
  for (Instruction &I : make_early_inc_range(instructions(F)))
    if (auto *A = dyn_cast<AllocaInst>(&I);
        A && A->getParent() != &Entry && isa<ConstantInt>(A->getArraySize()))
      A->moveBefore(Entry.getFirstInsertionPt());
}

// The position of every scalar in a struct or array.
void collectLeaves(Type *T, SmallVector<unsigned, 4> &Path,
                   SmallVectorImpl<SmallVector<unsigned, 4>> &Leaves) {
  if (!T->isAggregateType()) {
    Leaves.push_back(Path);
    return;
  }
  uint64_t Count = T->isStructTy() ? T->getStructNumElements() : T->getArrayNumElements();
  for (uint64_t I = 0; I < Count && Leaves.size() <= MaxLeaves; ++I) {
    Path.push_back(I);
    collectLeaves(ExtractValueInst::getIndexedType(T, I), Path, Leaves);
    Path.pop_back();
  }
}

// SROA reads and writes the structs in local variables field by field. Do the
// same for the structs in a map, which are not local.
void splitAggregateAccess(Function &F) {
  const DataLayout &DL = F.getParent()->getDataLayout();
  for (Instruction &I : make_early_inc_range(instructions(F))) {
    auto *L = dyn_cast<LoadInst>(&I);
    auto *S = dyn_cast<StoreInst>(&I);
    if (!(L && L->isSimple()) && !(S && S->isSimple())) continue;
    Type *T = getLoadStoreType(&I);
    if (!T->isAggregateType() || !isMemoryType(T)) continue;
    SmallVector<unsigned, 4> Path;
    SmallVector<SmallVector<unsigned, 4>, 8> Leaves;
    collectLeaves(T, Path, Leaves);
    if (Leaves.size() > MaxLeaves) continue;
    IRBuilder<> B(&I);
    Value *Whole = PoisonValue::get(T);
    for (ArrayRef<unsigned> Leaf : Leaves) {
      SmallVector<Value *, 4> Index{B.getInt32(0)};
      for (unsigned N : Leaf) Index.push_back(B.getInt32(N));
      const uint64_t Offset = DL.getIndexedOffsetInType(T, Index);
      const Align Known = commonAlignment(getLoadStoreAlignment(&I), Offset);
      Value *At = B.CreateConstInBoundsGEP1_64(B.getInt8Ty(), getLoadStorePointerOperand(&I),
                                               Offset);
      if (L)
        Whole = B.CreateInsertValue(
            Whole, B.CreateAlignedLoad(ExtractValueInst::getIndexedType(T, Leaf), At, Known), Leaf);
      else
        B.CreateAlignedStore(B.CreateExtractValue(S->getValueOperand(), Leaf), At, Known);
    }
    if (L) L->replaceAllUsesWith(Whole);
    I.eraseFromParent();
  }
}

// Mojo sets only some scalars of a struct in cases like an empty Optional.
// In a choice between structs, what is not set becomes zero.
Value *fieldOrZero(IRBuilder<> &B, Value *Whole, ArrayRef<unsigned> Leaf) {
  Value *Set = FindInsertedValue(Whole, Leaf);
  if (isa_and_nonnull<UndefValue>(Set)) return Constant::getNullValue(Set->getType());
  return B.CreateExtractValue(Whole, Leaf);
}

// A function that returns a struct from two places leaves a phi or select of
// the whole struct. Choose each of its scalars instead.
void splitAggregateChoices(Function &F) {
  SmallVector<Instruction *, 4> Choices;
  for (Instruction &I : instructions(F))
    if (isa<PHINode, SelectInst>(I) && I.getType()->isAggregateType()) Choices.push_back(&I);
  for (Instruction *I : Choices) {
    auto *Phi = dyn_cast<PHINode>(I);
    // The result of an invoke has no place for the split; it is refused later.
    if (Phi && any_of(Phi->incoming_values(), [](Value *V) {
          auto *From = dyn_cast<Instruction>(V);
          return From && From->isTerminator();
        }))
      continue;
    SmallVector<unsigned, 4> Path;
    SmallVector<SmallVector<unsigned, 4>, 8> Leaves;
    collectLeaves(I->getType(), Path, Leaves);
    if (Leaves.size() > MaxLeaves) continue;
    IRBuilder<> Here(I), After(I);
    if (Phi) After.SetInsertPoint(I->getParent(), I->getParent()->getFirstInsertionPt());
    After.SetCurrentDebugLocation(I->getDebugLoc());
    Value *Whole = PoisonValue::get(I->getType());
    for (ArrayRef<unsigned> Leaf : Leaves) {
      Value *Part;
      if (Phi) {
        auto *Choice = Here.CreatePHI(ExtractValueInst::getIndexedType(I->getType(), Leaf),
                                      Phi->getNumIncomingValues());
        // One block may enter over several edges, always with one value.
        SmallDenseMap<BasicBlock *, Value *> Known;
        for (auto [Value, From] : zip(Phi->incoming_values(), Phi->blocks())) {
          auto *&Given = Known[From];
          IRBuilder<> Leaving(From->getTerminator());
          if (!Given) Given = fieldOrZero(Leaving, Value, Leaf);
          Choice->addIncoming(Given, From);
        }
        Part = Choice;
      } else {
        auto *Select = cast<SelectInst>(I);
        Part = Here.CreateSelect(Select->getCondition(),
                                 fieldOrZero(Here, Select->getTrueValue(), Leaf),
                                 fieldOrZero(Here, Select->getFalseValue(), Leaf));
      }
      Whole = After.CreateInsertValue(Whole, Part, Leaf);
    }
    I->replaceAllUsesWith(Whole);
    I->eraseFromParent();
  }
}

// Use the scalars that were put into a struct instead of taking them out.
void foldAggregates(Function &F) {
  for (bool Changed = true; Changed;) {
    Changed = false;
    for (Instruction &I : make_early_inc_range(instructions(F))) {
      auto *Taken = dyn_cast<ExtractValueInst>(&I);
      Value *Known = Taken ? FindInsertedValue(Taken->getAggregateOperand(), Taken->getIndices(),
                                               Taken->getIterator())
                           : nullptr;
      if (!Known || Known == Taken) continue;
      Taken->replaceAllUsesWith(Known);
      Taken->eraseFromParent();
      Changed = true;
    }
  }
  SmallVector<WeakTrackingVH, 16> Unused;
  for (Instruction &I : instructions(F))
    if (isa<InsertValueInst, ExtractValueInst, PHINode>(I)) Unused.push_back(&I);
  RecursivelyDeleteTriviallyDeadInstructionsPermissive(Unused);
}

// Simplify what depends on a loop's counter, such as max(7 - i, 0) where i
// stays below 7. LLVM's own IndVarSimplify also rewrites the exit test from
// "i < n" to "i != n", from which older kernels learn no bound.
struct SimplifyCounters : PassInfoMixin<SimplifyCounters> {
  PreservedAnalyses run(Loop &L, LoopAnalysisManager &, LoopStandardAnalysisResults &AR,
                        LPMUpdater &) {
    SmallVector<WeakTrackingVH, 8> Dead;
    if (!simplifyLoopIVs(&L, &AR.SE, &AR.DT, &AR.LI, &AR.TTI, Dead))
      return PreservedAnalyses::all();
    RecursivelyDeleteTriviallyDeadInstructionsPermissive(Dead);
    return getLoopPassPreservedAnalyses();
  }
};

struct FullUnroll : PassInfoMixin<FullUnroll> {
  bool &Done;
  explicit FullUnroll(bool &Done) : Done(Done) {}
  PreservedAnalyses run(Loop &L, LoopAnalysisManager &AM, LoopStandardAnalysisResults &AR,
                        LPMUpdater &U) {
    // That pass also peels rounds off a loop that stays, but not off one that
    // has been peeled as often as LLVM allows.
    addStringMetadataToLoop(&L, "llvm.loop.peeled.count", 1000);
    PreservedAnalyses Kept = LoopFullUnrollPass().run(L, AM, AR, U);
    Done |= !Kept.areAllPreserved();
    return Kept;
  }
};

void runPasses(Function &F, FunctionPassManager &FPM, TargetMachine *Machine = nullptr) {
  LoopAnalysisManager LAM;
  FunctionAnalysisManager FAM;
  CGSCCAnalysisManager CAM;
  ModuleAnalysisManager MAM;
  PassBuilder PB(Machine);
  PB.registerModuleAnalyses(MAM);
  PB.registerCGSCCAnalyses(CAM);
  PB.registerFunctionAnalyses(FAM);
  PB.registerLoopAnalyses(LAM);
  PB.crossRegisterProxies(LAM, FAM, CAM, MAM);
  FPM.run(F, FAM);
}

void simplify(Module &M) {
  FunctionPassManager FPM;
  ScalarizerPassOptions Lanes;
  Lanes.ScalarizeLoadStore = true;
  FPM.addPass(ScalarizerPass(Lanes));
  // Keep the author's control flow; the verifier sees what was written.
  FPM.addPass(SROAPass(SROAOptions::PreserveCFG));
  for (Function &F : M) {
    if (F.isDeclaration()) continue;
    splitOneLaneCasts(F);
    hoistFixedAllocas(F);
    runPasses(F, FPM);
    splitAggregateAccess(F);
    splitAggregateChoices(F);
    foldAggregates(F);
  }
}

// --- kernel addresses ----------------------------------------------------

// What the kernel puts into the context of each program type the manifest
// accepts. Every byte that is not listed counts as an address.
struct ByteRange { int64_t Begin, End; };
struct ContextLayout {
  StringLiteral ProgramType, Section;
  ArrayRef<ByteRange> Numbers;
  // 32-bit fields that the kernel replaces by whole packet pointers.
  ArrayRef<int64_t> PacketWords;
};
// struct xdp_md: data, data_end and data_meta, then three numbers.
constexpr ByteRange XdpNumbers[] = {{12, 24}};
constexpr int64_t XdpPackets[] = {0, 4, 8};
// struct __sk_buff: data and data_end at 76, data_meta at 140; flow_keys at
// 144 and sk at 168 are kernel pointers.
constexpr ByteRange SkbNumbers[] = {{0, 76}, {84, 140}, {152, 168}, {176, 181}, {184, 192}};
constexpr int64_t SkbPackets[] = {76, 80, 140};
// The record of a system call: a kernel pointer to the registers, then the
// number of the call.
constexpr ByteRange SyscallNumbers[] = {{8, 12}};
// struct pt_regs of the traced user process, 21 registers.
constexpr ByteRange UserRegisters[] = {{0, 168}};
constexpr ContextLayout Contexts[] = {
    {"xdp", "xdp", XdpNumbers, XdpPackets},
    {"tc", "classifier", SkbNumbers, SkbPackets},
    {"socket", "socket", SkbNumbers, SkbPackets},
    {"tracepoint", "tracepoint/syscalls/sys_enter_getpid", SyscallNumbers, {}},
    {"uprobe", "uprobe", UserRegisters, {}},
};
const ContextLayout *findContext(StringRef ProgramType, StringRef Section) {
  const ContextLayout *Row = find_if(Contexts, [&](const ContextLayout &C) {
    return C.ProgramType == ProgramType && C.Section == Section;
  });
  return Row == std::end(Contexts) ? nullptr : Row;
}

// Which addresses can be part of a value. A value is a set of these, one for
// every path it may come from. Packet is a packet pointer plus a number, or
// the low half of one if the value has 32 bits. It is separate because the
// difference of two of them is a length, which is ordinary data; Negated is
// the intermediate "number - packet pointer" of such a difference. Whatever is
// computed from the context stays Context, because loads from it are special.
// Address is every other address, any part of one, and whatever this analysis
// does not understand. Only what is known to be a number is Number. Field is
// an Address too: a context field that a function read through a parameter
// which is not always the context. It only selects a better message.
enum Origin : uint8_t {
  Number = 1, Packet = 2, Negated = 4, Context = 8, Address = 16, Field = 32
};

class AddressFlow {
public:
  AddressFlow(Function &Entry, Function *Sub, const ContextLayout &Layout)
      : Entry(Entry), Sub(Sub), Layout(Layout), DL(Entry.getParent()->getDataLayout()) {
    Origins[Entry.getArg(0)] = Context;
    ContextPointers.insert(Entry.getArg(0));
    // A parameter that is the entry's context in every call is as good.
    if (Sub)
      for (const Argument &A : Sub->args())
        if (all_of(Sub->users(), [&](const User *U) {
              auto *Call = dyn_cast<CallInst>(U);
              return Call && Call->getCalledOperand() == Sub &&
                     Call->getArgOperand(A.getArgNo()) == Entry.getArg(0);
            }))
          ContextPointers.insert(&A);
    propagate();
    // An empty set means that no rule reached the value. A pointer that is
    // only a number points to memory nothing is known about.
    bool Unknown = false;
    for (Function *F : {&Entry, Sub}) {
      if (!F) continue;
      for (const Argument &A : F->args())
        if (!of(&A)) Unknown |= add(&A, Address);
      for (const Instruction &I : instructions(*F)) {
        auto *L = dyn_cast<LoadInst>(&I);
        if (!I.getType()->isVoidTy() &&
            (!of(&I) || (L && of(L->getPointerOperand()) == Number)))
          Unknown |= add(&I, Address);
      }
    }
    if (Unknown) propagate();
  }
  bool mayBeAddress(const Value *V) const { return of(V) != Number; }
  bool mayBeField(const Value *V) const { return of(V) & Field; }
  bool mayBeContext(const Value *V) const { return !of(V) || (of(V) & Context); }

private:
  Function &Entry;
  Function *Sub;
  const ContextLayout &Layout;
  const DataLayout &DL;
  DenseMap<const Value *, uint8_t> Origins;
  SmallPtrSet<const Value *, 4> ContextPointers;

  // The sets only grow and each has six members, so this terminates.
  void propagate() {
    for (bool Changed = true; Changed;) {
      Changed = false;
      for (Function *F : {&Entry, Sub})
        if (F) for (Instruction &I : instructions(*F)) Changed |= visit(I);
    }
  }
  uint8_t of(const Value *V) const {
    if (auto *C = dyn_cast<Constant>(V)) {
      if (auto *E = dyn_cast<ConstantExpr>(C); E && E->isCast()) return of(E->getOperand(0));
      return isa<ConstantData>(C) ? Number : Address;
    }
    return Origins.lookup(V);
  }
  bool add(const Value *V, uint8_t Set) {
    uint8_t &Old = Origins[V];
    bool Changed = (Old | Set) != Old;
    Old |= Set;
    return Changed;
  }
  template <typename Rule> static uint8_t combine(uint8_t A, uint8_t B, Rule R) {
    uint8_t Out = 0;
    for (uint8_t X = 1; X <= Field; X <<= 1)
      for (uint8_t Y = 1; Y <= Field; Y <<= 1)
        if ((A & X) && (B & Y)) Out |= R(X, Y);
    return Out;
  }
  static uint8_t other(uint8_t X, uint8_t Y) {
    uint8_t Both = X | Y;
    return Both == Number ? Number : Both & Context ? Context : Both & Field ? Field : Address;
  }
  static uint8_t sum(uint8_t X, uint8_t Y) {
    if (X == Number) return Y;
    if (Y == Number) return X;
    return (X | Y) == (Packet | Negated) ? Number : other(X, Y);
  }
  static uint8_t negate(uint8_t X) {
    return X == Packet ? Negated : X == Negated ? Packet : X;
  }

  uint8_t binary(const BinaryOperator &I) const {
    uint8_t A = of(I.getOperand(0)), B = of(I.getOperand(1));
    auto *C = dyn_cast<ConstantInt>(I.getOperand(1));
    if (I.getOpcode() == Instruction::Add) return combine(A, B, sum);
    if (I.getOpcode() == Instruction::Sub)
      return combine(A, B, [](uint8_t X, uint8_t Y) { return sum(X, negate(Y)); });
    if (I.getOpcode() == Instruction::Xor && C && C->isMinusOne()) // -X - 1
      return combine(A, Number, [](uint8_t X, uint8_t) { return negate(X); });
    return combine(A, B, other);
  }
  uint8_t load(const LoadInst &I) const {
    // No address is ever stored and the stack starts as zeros, so memory
    // holds numbers; the context is the one place from which the kernel hands
    // out addresses.
    uint8_t From = of(I.getPointerOperand());
    if (!(From & Context)) return From ? Number : 0;
    APInt Offset(64, 0);
    const Value *Base = I.getPointerOperand()->stripAndAccumulateConstantOffsets(DL, Offset, true);
    if (!ContextPointers.contains(Base)) return isa<Argument>(Base) ? Field : Address;
    int64_t Begin = Offset.getSExtValue();
    int64_t End = Begin + int64_t(DL.getTypeStoreSize(I.getType()).getFixedValue());
    if (I.getType()->isIntegerTy(32) && is_contained(Layout.PacketWords, Begin)) return Packet;
    return any_of(Layout.Numbers, [&](ByteRange R) { return R.Begin <= Begin && End <= R.End; })
               ? Number : Address;
  }
  // A part of a packet pointer is not a packet pointer: subtracting it from
  // the whole leaves the rest of the address. Only the low half is kept,
  // because 32-bit arithmetic on two halves still gives a length. It becomes
  // whole again in one case: the kernel turns a load of a 32-bit packet word
  // into a load of the pointer.
  uint8_t cast(const CastInst &I) const {
    uint8_t From = of(I.getOperand(0));
    uint64_t Old = DL.getTypeSizeInBits(I.getSrcTy()), New = DL.getTypeSizeInBits(I.getDestTy());
    if (Old == New || (Old == 64 && New == 32) ||
        (Old == 32 && New == 64 && !isa<SExtInst>(I) && isa<LoadInst>(I.getOperand(0))))
      return From;
    return combine(From, From, other);
  }
  bool visitCall(const CallInst &C) {
    if (isAddressCopy(C)) return add(&C, of(C.getArgOperand(0)));
    if (auto *II = dyn_cast<IntrinsicInst>(&C)) {
      uint8_t All = 0;
      for (const Use &U : C.args()) if (!U->getType()->isMetadataTy()) All |= of(U);
      if (!isa<MinMaxIntrinsic>(II)) All = combine(All, All, other);
      return add(&C, All);
    }
    const Function *Callee = C.getCalledFunction();
    if (Callee && Callee == Sub) {
      bool Changed = false;
      for (auto [Parameter, Argument] : zip(Sub->args(), C.args()))
        Changed |= add(&Parameter, of(Argument));
      for (const Instruction &I : instructions(*Sub))
        if (auto *R = dyn_cast<ReturnInst>(&I); R && R->getReturnValue())
          Changed |= add(&C, of(R->getReturnValue()));
      return Changed;
    }
    // The other operations return a status, a time or an identifier.
    StringRef Name = Callee ? Callee->getName() : "";
    const HelperRow *Helper = findHelper(Name);
    bool Counts = Name == CoreRead || Name == CoreExists ||
                  Name.starts_with("__mojobpf_map_update_v2.") ||
                  Name.starts_with("__mojobpf_map_delete_v2.") ||
                  (Helper && Helper->ID != MapLookup && Helper->ID != RingReserve);
    return add(&C, Counts ? Number : Address);
  }
  bool visit(const Instruction &I) {
    // Calls first: one without a result still passes arguments.
    if (auto *C = dyn_cast<CallInst>(&I)) return visitCall(*C);
    if (I.getType()->isVoidTy()) return false;
    if (auto *L = dyn_cast<LoadInst>(&I)) return add(&I, load(*L));
    if (auto *B = dyn_cast<BinaryOperator>(&I)) return add(&I, binary(*B));
    if (isa<CmpInst>(I)) return add(&I, Number);
    if (isa<AllocaInst>(I)) return add(&I, Address);
    if (auto *C = dyn_cast<CastInst>(&I)) return add(&I, cast(*C));
    if (isa<FreezeInst>(I)) return add(&I, of(I.getOperand(0)));
    if (auto *S = dyn_cast<SelectInst>(&I))
      return add(&I, of(S->getTrueValue()) | of(S->getFalseValue()));
    if (auto *P = dyn_cast<PHINode>(&I)) {
      uint8_t All = 0;
      for (const Use &U : P->incoming_values()) All |= of(U);
      return add(&I, All);
    }
    if (auto *G = dyn_cast<GetElementPtrInst>(&I)) {
      uint8_t All = of(G->getPointerOperand());
      for (const Use &U : G->indices())
        All = combine(All, of(U), [](uint8_t X, uint8_t Y) {
          return uint8_t(Y == Number ? X : other(X, Y));
        });
      return add(&I, All);
    }
    return add(&I, Address);
  }
};

// --- limits of numbers ---------------------------------------------------

// Which numbers a value can be where the block At runs. This looks only at
// how the value is computed and at the branches that lead to At. It uses the
// results that BPF gives, for all operands, and none of LLVM's own analyses:
// those believe promises, such as that a divisor is not zero, which the
// program may break.
class NumberLimits {
public:
  // Frame is the context of an XDP program, if F has it.
  explicit NumberLimits(Function &F, const Argument *Frame = nullptr)
      : Dominators(F), Frame(Frame) {}

  ConstantRange of(const Value *V, const BasicBlock *At, unsigned Depth = 0) const {
    const unsigned Width = V->getType()->getIntegerBitWidth();
    if (auto *C = dyn_cast<ConstantInt>(V)) return ConstantRange(C->getValue());
    // What is not followed any further can be any number.
    if (Depth == 12 || !Steps) return ConstantRange::getFull(Width);
    --Steps;
    const ConstantRange Limits = tested(V, At);
    auto *I = dyn_cast<Instruction>(V);
    return I ? Limits.intersectWith(computed(*I, At, Depth + 1)) : Limits;
  }

  // The length of a packet: it does not end before its start.
  bool isPacketLength(const Value *V) const {
    const Value *End, *Start;
    return match(V, PatternMatch::m_Sub(PatternMatch::m_Value(End), PatternMatch::m_Value(Start))) &&
           isFrameField(End, 4) && isFrameField(Start, 0);
  }

private:
  DominatorTree Dominators;
  const Argument *Frame;
  mutable unsigned Steps = 100000;

  // Whether V is a field of struct xdp_md, widened: data is at 0, data_end at 4.
  bool isFrameField(const Value *V, uint64_t Offset) const {
    const Value *Address;
    if (!Frame || !match(V, PatternMatch::m_ZExt(PatternMatch::m_Load(
                                PatternMatch::m_Value(Address)))) ||
        !cast<User>(V)->getOperand(0)->getType()->isIntegerTy(32))
      return false;
    APInt At(64, 0);
    Address = Address->stripAndAccumulateConstantOffsets(
        Frame->getParent()->getDataLayout(), At, /*AllowNonInbounds=*/true);
    return Address == Frame && At == Offset;
  }

  // What the tests on the only way to At say about V.
  ConstantRange tested(const Value *V, const BasicBlock *At) const {
    ConstantRange Limits = ConstantRange::getFull(V->getType()->getIntegerBitWidth());
    for (auto *Node = Dominators.getNode(At); Node && Node->getIDom(); Node = Node->getIDom()) {
      const BasicBlock *From = Node->getIDom()->getBlock();
      auto *Branch = dyn_cast<BranchInst>(From->getTerminator());
      if (!Branch || !Branch->isConditional()) continue;
      for (bool Taken : {true, false})
        if (Dominators.dominates(BasicBlockEdge(From, Branch->getSuccessor(Taken ? 0 : 1)), At))
          Limits = Limits.intersectWith(where(Branch->getCondition(), Taken, V));
    }
    return Limits;
  }

  // The numbers V can be if the condition has this outcome.
  static ConstantRange where(const Value *Condition, bool Outcome, const Value *V,
                             unsigned Depth = 0) {
    const ConstantRange Any = ConstantRange::getFull(V->getType()->getIntegerBitWidth());
    const Value *A, *B;
    if (Depth == 6) return Any;
    // Mojo writes "a != b" as "not (a == b)".
    if (match(Condition, PatternMatch::m_Not(PatternMatch::m_Value(A))))
      return where(A, !Outcome, V, Depth + 1);
    // Both parts of "a and b" hold if it is true, and neither of "a or b" if
    // it is false.
    if (Outcome ? match(Condition, PatternMatch::m_LogicalAnd(PatternMatch::m_Value(A),
                                                              PatternMatch::m_Value(B)))
                : match(Condition, PatternMatch::m_LogicalOr(PatternMatch::m_Value(A),
                                                             PatternMatch::m_Value(B))))
      return where(A, Outcome, V, Depth + 1).intersectWith(where(B, Outcome, V, Depth + 1));
    auto *Test = dyn_cast<ICmpInst>(Condition);
    if (!Test) return Any;
    CmpInst::Predicate Relation = Test->getPredicate();
    auto *C = dyn_cast<ConstantInt>(Test->getOperand(1));
    if (Test->getOperand(0) != V || !C) return Any;
    if (!Outcome) Relation = CmpInst::getInversePredicate(Relation);
    return ConstantRange::makeExactICmpRegion(Relation, C->getValue());
  }

  // A loop counter starts at a constant and grows by a constant. If the tests
  // of each round keep that addition from overflowing, it never falls below
  // its start. Signed and unsigned numbers overflow at different places.
  std::optional<ConstantRange> counter(const PHINode &P) const {
    if (P.getNumIncomingValues() != 2) return std::nullopt;
    for (unsigned First : {0, 1}) {
      auto *Start = dyn_cast<ConstantInt>(P.getIncomingValue(First));
      const APInt *Step;
      if (!Start || !match(P.getIncomingValue(1 - First), PatternMatch::m_Add(
                        PatternMatch::m_Specific(&P), PatternMatch::m_APInt(Step))) ||
          !Step->isStrictlyPositive())
        continue;
      const ConstantRange Round = tested(&P, P.getIncomingBlock(1 - First));
      // If the loop ends before its second round, the limits wrap around and
      // hold as well.
      const APInt &Low = Start->getValue();
      bool Over;
      APInt Last = Round.getSignedMax().sadd_ov(*Step, Over);
      if (!Over) return ConstantRange::getNonEmpty(Low, Last + 1);
      Last = Round.getUnsignedMax().uadd_ov(*Step, Over);
      if (!Over) return ConstantRange::getNonEmpty(Low, Last + 1);
    }
    return std::nullopt;
  }

  ConstantRange computed(const Instruction &I, const BasicBlock *At, unsigned Depth) const {
    const unsigned Width = I.getType()->getIntegerBitWidth();
    const ConstantRange Any = ConstantRange::getFull(Width);
    auto Part = [&](unsigned N) { return of(I.getOperand(N), At, Depth); };
    switch (I.getOpcode()) {
    case Instruction::Sub:
      if (isPacketLength(&I)) return ConstantRange(APInt(Width, 0), APInt::getOneBitSet(Width, 32));
      [[fallthrough]];
    case Instruction::Add: case Instruction::Mul: case Instruction::And: case Instruction::Xor:
      return Part(0).binaryOp(cast<BinaryOperator>(I).getOpcode(), Part(1));
    // Only with a constant that LLVM and BPF treat in the same way.
    case Instruction::Shl: case Instruction::LShr: case Instruction::AShr:
    case Instruction::UDiv: case Instruction::URem: {
      auto *C = dyn_cast<ConstantInt>(I.getOperand(1));
      if (!C || (I.isShift() ? C->getValue().uge(Width) : C->isZero())) return Any;
      return Part(0).binaryOp(cast<BinaryOperator>(I).getOpcode(), Part(1));
    }
    case Instruction::ZExt: return Part(0).zeroExtend(Width);
    case Instruction::Trunc: return Part(0).truncate(Width);
    case Instruction::Select: {
      auto Side = [&](unsigned N) {
        return Part(N).intersectWith(where(I.getOperand(0), N == 1, I.getOperand(N)));
      };
      return Side(1).unionWith(Side(2));
    }
    case Instruction::PHI: {
      if (auto Limits = counter(cast<PHINode>(I))) return *Limits;
      // A value from the round before counts where that round ended.
      ConstantRange All = ConstantRange::getEmpty(Width);
      for (auto [Value, From] : zip(cast<PHINode>(I).incoming_values(), cast<PHINode>(I).blocks()))
        All = All.unionWith(of(Value, From, Depth));
      return All;
    }
    case Instruction::Call: {
      auto *Choice = dyn_cast<MinMaxIntrinsic>(&I);
      if (!Choice) return Any;
      const ConstantRange A = Part(0), B = Part(1);
      switch (Choice->getIntrinsicID()) {
      case Intrinsic::umin: return A.umin(B);
      case Intrinsic::umax: return A.umax(B);
      case Intrinsic::smin: return A.smin(B);
      default: return A.smax(B);
      }
    }
    default: return Any;
    }
  }
};

// --- the program ---------------------------------------------------------

class GeneralLowering {
public:
  GeneralLowering(Module &M, const GeneralSpec &Spec) : M(M), Spec(Spec) {}

  Error run(json::Object &Report) {
    if (auto E = selectFunctions()) return E;
    simplify(M);
    if (auto E = readSlots()) return E;
    if (auto E = checkHandles()) return E;
    if (auto E = checkCalls()) return E;
    for (Function *F : functions())
      for (Instruction &I : instructions(*F))
        if (auto E = checkInstruction(I)) return E;
    for (Function *F : functions()) divideUnsigned(*F);
    if (auto E = checkModuleData()) return E;
    if (auto E = checkFrames()) return E;
    if (auto E = checkAddresses()) return E;
    if (auto E = checkRecords()) return E;
    if (auto E = checkMemoryBounds()) return E;
    if (auto E = checkKeys()) return E;
    Report["warnings"] = findMissingChecks();
    StripDebugInfo(M);
    if (auto E = lower()) return E;
    json::Array Rows;
    for (const MapFacts &X : Maps)
      Rows.push_back(json::Object{{"name", X.Name}, {"kind", X.Kind},
          {"key_bytes", int64_t(X.KeyBytes)}, {"value_bytes", int64_t(X.ValueBytes)},
          {"max_entries", int64_t(X.MaxEntries)}});
    Report["maps"] = std::move(Rows);
    return Error::success();
  }

private:
  Module &M;
  const GeneralSpec &Spec;
  Function *Entry = nullptr, *Sub = nullptr;
  std::vector<MapFacts> Maps;
  std::unique_ptr<TargetMachine> Machine;
  struct MapCall { CallInst *Call; unsigned Helper; size_t Map; };
  SmallVector<MapCall, 16> MapCalls;
  struct HelperCall { CallInst *Call; const HelperRow *Helper; };
  SmallVector<HelperCall, 8> HelperCalls;
  SmallVector<CallInst *, 2> FieldCalls;
  unsigned Accesses = 0;
  // The handles of the manifest's maps, with the index of their map.
  SmallVector<std::pair<CallInst *, size_t>, 8> Handles;
  // The variables that stand for slots, and the pointers to reserved records:
  // memory of the SDK, with its size.
  MapVector<const Value *, uint64_t> SdkMemory;
  SmallPtrSet<const AllocaInst *, 2> SharedSlots;
  AllocaInst *Event = nullptr; // the one record behind all event slots

  SmallVector<Function *, 2> functions() const {
    SmallVector<Function *, 2> Out{Entry};
    if (Sub) Out.push_back(Sub);
    return Out;
  }

  // The lookups whose result is read or changed although nothing asks whether
  // there is one. Any use that is not understood counts as such a question.
  json::Array findMissingChecks() const {
    SmallVector<std::pair<const CallInst *, StringRef>, 16> Lookups;
    for (const MapCall &C : MapCalls)
      if (C.Helper == MapLookup) Lookups.push_back({C.Call, Maps[C.Map].Name});
    for (auto [Call, Helper] : HelperCalls)
      if (Helper->ID == MapLookup) Lookups.push_back({Call, mapOf(*Call).Name});
    json::Array Found;
    for (auto [Lookup, Map] : Lookups) {
      const Instruction *Used = nullptr;
      bool Asks = false;
      SmallSetVector<const Value *, 8> Same;
      Same.insert(Lookup);
      for (unsigned N = 0; N < Same.size() && !Asks; ++N)
        for (const Use &U : Same[N]->uses()) {
          auto *I = cast<Instruction>(U.getUser());
          auto *Copy = dyn_cast<CallBase>(I);
          if (isa<CastInst, PHINode, FreezeInst>(I) || (Copy && isAddressCopy(*Copy)) ||
              (isa<GetElementPtrInst>(I) && !U.getOperandNo()) ||
              (isa<SelectInst>(I) && U.getOperandNo()))
            Same.insert(I);
          else if (isa<LoadInst>(I) || (isa<AtomicRMWInst>(I) && !U.getOperandNo()) ||
                   (isa<StoreInst>(I) && U.getOperandNo() == 1) ||
                   (Copy && (is_contained(FieldCalls, Copy) ||
                             any_of(HelperCalls, [&](auto &H) { return H.Call == Copy; }))))
            Used = I;
          else
            Asks = true;
        }
      if (Asks || !Used) continue;
      auto Warning = takeDiagnostics(refuse(
          "MBPF340", "the result of a lookup in map '" + Map + "' is used "
          "without a check; the kernel may refuse this, because the lookup may find nothing",
          "check the result first: if hit: before hit[], or return when found.is_null()", Used));
      Found.push_back(std::move(Warning.front()));
    }
    return Found;
  }

  // One exported entry with the declared name and signature, and at most one
  // function that is not inlined.
  Error selectFunctions() {
    if (M.getTargetTriple().str() != "x86_64-unknown-linux-gnu")
      return internal("the input module is not x86-64 Linux frontend output");
    SmallVector<Function *, 4> Exported;
    for (Function &F : M)
      if (!F.isDeclaration() && !F.hasLocalLinkage()) Exported.push_back(&F);
    Entry = M.getFunction(Spec.Entry);
    if (!Entry || !is_contained(Exported, Entry)) {
      std::string Names = join(map_range(Exported, [](Function *F) {
        return "'" + displayName(*F) + "'"; }), ", ");
      return refuse("MBPF302", "the source does not export the manifest's entry '" +
                    Spec.Entry + "'; it exports " + (Names.empty() ? "nothing" : Names),
                    "make programs.entry and the @export function agree", nullptr,
                    Exported.empty() ? nullptr : Exported.front());
    }
    if (Spec.Entry == Spec.Section || Spec.Entry == "license")
      return refuse("MBPF302", "the entry '" + Spec.Entry + "' has the name of a section of the "
                    "object", "give the function another name", nullptr, Entry);
    for (Function *F : Exported)
      if (F != Entry && !F->hasFnAttribute(Attribute::NoInline))
        return refuse("MBPF302", "the source also exports '" + displayName(*F) + "'",
                      "keep one @export function in each source file", nullptr, F);
    if (Entry->arg_size() != 1 || !Entry->getArg(0)->getType()->isPointerTy() ||
        !Entry->getReturnType()->isIntegerTy(32) || Entry->isVarArg())
      return refuse("MBPF302", "the entry '" + Spec.Entry +
                    "' does not take one context pointer and return Int32",
                    "write def name(ctx: MutPointer[UInt8, MutAnyOrigin]) abi(\"C\") -> Int32",
                    nullptr, Entry);
    if (auto E = followCalls(*Entry)) return E;
    if (Sub) if (auto E = followCalls(*Sub)) return E;
    // What is left was reachable only from code that is gone.
    SmallVector<Function *, 4> Dead;
    for (Function &F : M)
      if (!F.isDeclaration() && &F != Entry && &F != Sub) Dead.push_back(&F);
    for (Function *F : Dead) F->deleteBody();
    for (Function *F : Dead) if (F->use_empty()) F->eraseFromParent();
    return Error::success();
  }

  Error followCalls(Function &F) {
    for (Instruction &I : instructions(F)) {
      auto *Call = dyn_cast<CallBase>(&I);
      Function *Callee = Call ? Call->getCalledFunction() : nullptr;
      if (!Callee || Callee->isDeclaration()) continue;
      if (Callee == Entry || Callee == &F)
        return refuse("MBPF312", "'" + displayName(*Callee) + "' calls itself",
                      "use a loop with a fixed bound", &I);
      // The standard library keeps some of its userspace functions apart too.
      if (!Callee->hasFnAttribute(Attribute::NoInline) || Callee->getName().starts_with("std::"))
        return refuse("MBPF303", "the call to '" + displayName(*Callee) +
                      "' was not inlined and has no BPF implementation",
                      "printing, allocation, exceptions and checked array indexing need a "
                      "userspace runtime; "
                      "mark your own functions @inline(.always)", &I);
      if (&F == Sub || (Sub && Sub != Callee))
        return refuse("MBPF302", "'" + displayName(*Callee) +
                      "' is a second function that is not inlined",
                      "keep at most one @no_inline function", &I);
      if (!Spec.Subprograms)
        return refuse("MBPF302", "the target profile has no calls between BPF functions, but '" +
                      displayName(*Callee) + "' is not inlined",
                      "remove @no_inline or use the profile linux-bpfel-v3-subprog", &I);
      if (Callee->arg_size() > 5)
        return refuse("MBPF302", "'" + displayName(*Callee) + "' is not inlined and takes " +
                      Twine(Callee->arg_size()) + " arguments; BPF passes at most five",
                      "pass fewer values or remove @no_inline", &I);
      // Give the object an ordinary symbol instead of Mojo's full signature.
      std::string Plain = StringRef(displayName(*Callee)).rsplit("::").second.str();
      if (isIdentifier(Plain) && !M.getNamedValue(Plain)) Callee->setName(Plain);
      Sub = Callee;
    }
    return Error::success();
  }

  Expected<size_t> registerMap(const MapFacts &X, const Instruction &At) {
    auto Known = find_if(Maps, [&](const MapFacts &Y) { return Y.Name == X.Name; });
    if (Known != Maps.end()) {
      if (Known->sameFacts(X)) return Known - Maps.begin();
      return refuse("MBPF336", "map '" + X.Name + "' is declared as " + Known->describe() +
                    " and as " + X.describe(), "keep one declaration for each map name", &At);
    }
    if (M.getNamedValue(X.Name) || X.Name == "_license" || X.Name == "license" ||
        X.Name == Spec.Section)
      return refuse("MBPF336", "'" + X.Name + "' names a map and another part of the object",
                    "give the map another name", &At);
    if (Maps.size() == MaxMaps)
      return refuse("MBPF335", "the program uses more than 64 maps, the kernel's limit",
                    "merge maps or split the program", &At);
    Maps.push_back(X);
    return Maps.size() - 1;
  }

  // Every key_slot() and value_slot() gets a variable of its own, so one never
  // changes another. The event slots are views of one record. This is done
  // after the simplification, when it is known where each pointer is used.
  Error readSlots() {
    SmallVector<CallInst *, 16> Slots;
    for (Instruction &I : instructions(*Entry))
      if (auto *Call = dyn_cast<CallInst>(&I);
          Call && is_contained({SdkAssembly::Key, SdkAssembly::Value, SdkAssembly::Event},
                               readAssembly(*Call).Kind))
        Slots.push_back(Call);
    if (Slots.empty()) return Error::success();
    const DominatorTree Dominators(*Entry);
    for (CallInst *Slot : Slots)
      if (readAssembly(*Slot).Kind != SdkAssembly::Event)
        if (usedInNextRound(*Slot, Dominators))
          return refuse("MBPF318", "a key or value slot from one round of a loop is kept "
                        "after its round, when it may hold something else", "make the slot "
                        "before the loop, or use it in the round that makes it", Slot);
    for (CallInst *Slot : Slots)
      if (readAssembly(*Slot).Kind == SdkAssembly::Value && isReadButNeverWritten(*Slot))
        return refuse("MBPF307", "this value_slot() is never written",
                      "keep the slot that you write in a variable and use that variable; every "
                      "call of value_slot() gives a new slot. To store 0, write it: v[] = 0", Slot);
    // Each at the front, so the first slot of the program is the last here.
    auto Variable = [&](Type *T, StringRef Name) {
      BasicBlock &Block = Entry->getEntryBlock();
      IRBuilder<> Top(&Block, Block.begin());
      AllocaInst *A = Top.CreateAlloca(T, nullptr, Name);
      const uint64_t Size = M.getDataLayout().getTypeAllocSize(T);
      A->setAlignment(Align(std::min<uint64_t>(Size, 8)));
      SdkMemory[A] = Size;
      return A;
    };
    for (CallInst *Slot : Slots) {
      const SdkValue Found = readAssembly(*Slot);
      IRBuilder<> B(Slot);
      Value *Pointer;
      if (Found.Kind == SdkAssembly::Key) {
        Pointer = Variable(B.getInt32Ty(), "mojobpf.key");
        B.CreateAlignedStore(Slot->getArgOperand(0), Pointer, Align(4));
      } else if (Found.Kind == SdkAssembly::Value) {
        Pointer = Variable(B.getInt64Ty(), "mojobpf.value");
        if (keepsOldValue(*Slot, Dominators))
          B.CreateAlignedStore(B.getInt64(0), Pointer, Align(8));
      } else {
        if (!Event) Event = Variable(ArrayType::get(B.getInt8Ty(), EventBytes), "mojobpf.event");
        Pointer = B.CreateConstGEP1_64(B.getInt8Ty(), Event, Found.Number);
      }
      Slot->replaceAllUsesWith(Pointer);
      Slot->eraseFromParent();
    }
    return Error::success();
  }

  // Whether a value slot is made again in a loop and may still hold the value
  // of the round before, because its block does not fill it first.
  static bool keepsOldValue(const CallInst &Slot, const DominatorTree &Dominators) {
    if (!isPotentiallyReachable(Slot.getNextNode(), &Slot, nullptr, &Dominators)) return false;
    for (const Instruction *I = Slot.getNextNode(); I; I = I->getNextNode())
      if (is_contained(I->operands(), &Slot)) {
        auto *S = dyn_cast<StoreInst>(I);
        return !S || S->getPointerOperand() != &Slot ||
               !S->getValueOperand()->getType()->isIntegerTy(64);
      }
    return true;
  }

  static bool isReadButNeverWritten(const CallInst &Slot) {
    SmallPtrSet<const Value *, 16> Seen;
    SmallVector<const Value *, 16> Work{&Slot};
    bool Used = false;
    while (!Work.empty())
      for (const Use &U : Work.pop_back_val()->uses()) {
        auto *Call = dyn_cast<CallInst>(U.getUser());
        if (isa<StoreInst, AtomicRMWInst, MemIntrinsic>(U.getUser())) return false;
        if (isa<LoadInst>(U.getUser())) Used = true;
        if (isa<LoadInst, CmpInst>(U.getUser())) continue;
        if (Call && !isAddressCopy(*Call)) {
          const Function *F = Call->getCalledFunction();
          const HelperRow *Helper = F ? findHelper(F->getName()) : nullptr;
          if (!Helper || U.getOperandNo() >= Helper->Parameters.size() ||
              Helper->Parameters[U.getOperandNo()] == 'w')
            return false;
          Used = true;
        } else if (Seen.insert(U.getUser()).second) {
          Work.push_back(U.getUser());
        }
      }
    return Used;
  }

  // A pointer can outlive its round only in a phi at the head of a loop around
  // the place where it is made. Return whether there is one.
  bool usedInNextRound(const CallInst &Slot, const DominatorTree &Dominators) const {
    SmallPtrSet<const Instruction *, 16> Seen;
    SmallVector<const Instruction *, 16> Work{&Slot};
    while (!Work.empty())
      for (const User *U : Work.pop_back_val()->users()) {
        auto *I = cast<Instruction>(U);
        auto *Call = dyn_cast<CallInst>(I);
        if (isa<LoadInst, StoreInst, CmpInst>(I) || (Call && !isAddressCopy(*Call)) ||
            !Seen.insert(I).second)
          continue;
        if (isa<PHINode>(I) && Dominators.dominates(I->getParent(), Slot.getParent())) return true;
        Work.push_back(I);
      }
    return false;
  }

  // The map that an operand of a helper names, or nothing if it is no handle.
  const CallInst *handleOf(const Value *V) const {
    while (auto *Call = dyn_cast<CallInst>(V)) {
      const SdkAssembly Kind = readAssembly(*Call).Kind;
      if (Kind == SdkAssembly::Map || Kind == SdkAssembly::Ring) return Call;
      if (Kind != SdkAssembly::KindTag && Kind != SdkAssembly::SizeTag) return nullptr;
      V = Call->getArgOperand(0);
    }
    return nullptr;
  }

  // The map of a checked helper call.
  const MapFacts &mapOf(const CallInst &Call) const {
    const CallInst *Handle = handleOf(Call.getArgOperand(0));
    return Maps[find_if(Handles, [&](auto &H) { return H.first == Handle; })->second];
  }

  // Register the manifest's map for a handle, and compare what the source says
  // about it. A handle may only become the map operand of a helper.
  Error checkHandle(CallInst &Handle, bool Ring) {
    // The handle says the kind of its map, not the name.
    unsigned Kind = Ring ? RingType : 2;
    for (const User *U : Handle.users())
      if (auto *Call = dyn_cast<CallInst>(U))
        if (const SdkValue Tag = readAssembly(*Call); Tag.Kind == SdkAssembly::KindTag)
          Kind = Tag.Number;
    const MapFacts *Declared = nullptr;
    for (const MapFacts &X : Spec.Maps) {
      if (X.Type == Kind && Declared && Declared->Type == Kind)
        return refuse("MBPF216", "the manifest declares '" + Declared->Name + "' and '" + X.Name +
                      "', both of kind " + Twine(kindName(Kind)) + ", and the handle in the "
                      "source does not say which one it means", Ring ? "keep one ring buffer in the manifest"
                      : "declare the maps in the source, for example "
                        "ArrayMap[\"name\", UInt64, 4]", &Handle);
      if (X.Type == Kind || (!Declared && (X.Type == RingType) == Ring)) Declared = &X;
    }
    if (!Declared)
      return refuse("MBPF216", Ring ? "the program uses RingbufHandle, but the manifest declares "
                    "no ring buffer" : "the program uses a map handle, but the manifest declares "
                    "no map with keys", "add a [[maps]] entry to the manifest, or declare the map "
                    "in the source", &Handle);
    SmallVector<std::pair<const CallInst *, unsigned>, 4> Work{{&Handle, Ring ? RingType : 2}};
    bool Tagged = false;
    while (!Work.empty()) {
      const auto [From, Type] = Work.pop_back_val();
      for (const Use &U : From->uses()) {
        auto *Call = dyn_cast<CallInst>(U.getUser());
        const SdkValue Tag = Call ? readAssembly(*Call) : SdkValue();
        if (!U.getOperandNo() && (Tag.Kind == SdkAssembly::KindTag && !Ring)) {
          Work.push_back({Call, unsigned(Tag.Number)});
        } else if (!U.getOperandNo() && Tag.Kind == SdkAssembly::SizeTag && Ring) {
          auto *Size = dyn_cast<ConstantInt>(Call->getArgOperand(1));
          if (!Size || Size->getZExtValue() != Declared->MaxEntries)
            return refuse("MBPF216", "RingbufHandle.load has the size " +
                          (Size ? std::to_string(Size->getZExtValue()) : "of a variable") +
                          ", but the manifest declares " + std::to_string(Declared->MaxEntries) +
                          " bytes for map '" + Declared->Name + "'",
                          "use the same size in the source and the manifest", Call);
          Tagged = true;
          Work.push_back({Call, Type});
        } else {
          const Function *F = Call ? Call->getCalledFunction() : nullptr;
          const HelperRow *Helper = F ? findHelper(F->getName()) : nullptr;
          if (F && F->isDeclaration() && !F->isIntrinsic() && !Helper)
            continue; // checkCalls refuses the function itself
          if (Helper && U.getOperandNo() < Helper->Parameters.size() &&
              StringRef("mb").contains(Helper->Parameters[U.getOperandNo()])) {
            if (Type == Declared->Type) continue;
            return refuse("MBPF216", "the source uses a handle for a map of kind " +
                          Twine(kindName(Type)) + ", but the manifest declares '" +
                          Declared->Name + "' as " + kindName(Declared->Type),
                          "use the handle that fits the manifest: MapHandle, PercpuHandle, "
                          "HashHandle, LruHandle or PercpuHashHandle", &Handle);
          }
          return refuse("MBPF307", "a map handle is used as something other than the map of a "
                        "helper", "pass handle.addr to a map function directly",
                        cast<Instruction>(U.getUser()));
        }
      }
    }
    if (Ring && !Tagged && !Handle.use_empty())
      return refuse("MBPF216", "a ring buffer handle does not say its size",
                    "use RingbufHandle.load(size)", &Handle);
    // A relocated read looks at a copy of a kernel structure in a larger value.
    if (!Ring && (Declared->KeyBytes != 4 ||
                  (Declared->ValueBytes != 8 && !M.getFunction(CoreRead))))
      return refuse("MBPF216", "a map handle takes UInt32 keys and UInt64 values, but the manifest "
                    "declares '" + Declared->Name + "' with keys of " +
                    Twine(Declared->KeyBytes) + " and values of " + Twine(Declared->ValueBytes) +
                    " bytes", "use key_type u32 and value_type u64, or declare the map in the "
                    "source", &Handle);
    auto Index = registerMap(*Declared, Handle);
    if (!Index) return Index.takeError();
    Handles.push_back({&Handle, *Index});
    return Error::success();
  }

  // The map with keys first, which is its place in the object.
  Error checkHandles() {
    for (SdkAssembly Kind : {SdkAssembly::Map, SdkAssembly::Ring})
      for (Instruction &I : instructions(*Entry)) {
        auto *Call = dyn_cast<CallInst>(&I);
        if (!Call || readAssembly(*Call).Kind != Kind) continue;
        if (any_of(M, [](const Function &F) {
              return F.getName().starts_with(MapPrefix) && !F.use_empty(); }))
          return refuseOldMaps(Call);
        if (auto E = checkHandle(*Call, Kind == SdkAssembly::Ring)) return E;
      }
    return Error::success();
  }

  // Every call is a map operation, a known helper, the SDK's address copy,
  // an LLVM intrinsic or the one function that is not inlined.
  Error checkCalls() {
    for (Function *F : functions())
      for (Instruction &I : instructions(*F)) {
        auto *Call = dyn_cast<CallInst>(&I);
        if (!Call) continue; // other call forms are refused by opcode
        if (auto E = checkCall(*Call)) return E;
      }
    return Error::success();
  }

  Error checkCall(CallInst &Call) {
    if (isa<IntrinsicInst>(Call) || isAddressCopy(Call)) return Error::success();
    if (auto *A = dyn_cast<InlineAsm>(Call.getCalledOperand())) {
      const SdkAssembly Kind = readAssembly(Call).Kind;
      if (Kind != SdkAssembly::None && Call.getFunction() == Sub)
        return refuse("MBPF303", "a function that is not inlined uses a map or slot",
                      "move the map access to the entry or remove @no_inline", &Call);
      // checkHandles has seen every handle.
      if (Kind == SdkAssembly::Map || Kind == SdkAssembly::Ring) return Error::success();
      if (Kind == SdkAssembly::KindTag || Kind == SdkAssembly::SizeTag) {
        if (handleOf(&Call)) return Error::success(); // checked with its handle
        return refuse("MBPF307", "a map handle is made from something that is no map",
                      "use the load function of the handle", &Call);
      }
      return refuse("MBPF306", "inline assembly outside the SDK has no BPF meaning",
                    "use the SDK helper and packet functions", &Call);
    }
    Function *Callee = Call.getCalledFunction();
    if (!Callee)
      return refuse("MBPF303", "an indirect call has no BPF implementation",
                    "call SDK functions by name", &Call);
    StringRef Name = Callee->getName();
    if (Callee == Sub) return Error::success();
    const HelperRow *Helper = findHelper(Name);
    const bool Reads = Name == CoreRead, Field = Reads || Name == CoreExists;
    if (!Name.starts_with(MapPrefix) && !Helper && !Field)
      return refuse("MBPF303", "the call to '" + displayName(*Callee) + "' has no BPF implementation",
                    "use the helper functions of the SDK; allocation, printing and "
                    "exceptions need a userspace runtime", &Call);
    if (Call.getFunction() == Sub)
      return refuse("MBPF303", "a function that is not inlined uses a map or helper",
                    "move the map access to the entry or remove @no_inline", &Call);
    if (Field) {
      if (!Call.getType()->isIntegerTy(32) || Call.arg_size() != (Reads ? 1 : 0) ||
          (Reads && !Call.getArgOperand(0)->getType()->isPointerTy()))
        return refuse("MBPF313", "'" + Name + "' is called with the wrong operands",
                      "use the functions of mojobpf.core", &Call);
      if (Reads && !isMapValue(Call.getArgOperand(0)))
        return refuse("MBPF314", "a relocated read gets an address that is not the start of a "
                      "map value", "pass the result of a map lookup", &Call);
      FieldCalls.push_back(&Call);
      return Error::success();
    }
    if (Helper) {
      if (!matches(Call, Helper->Parameters))
        return refuse("MBPF313", "'" + Name + "' is called with the wrong operands",
                      "use the SDK function for this helper", &Call);
      return checkHelper(Call, *Helper);
    }
    if (Name.starts_with(RefusePrefix)) return refuseDeclaredType(Name, &Call);
    auto Operation = parseMapSymbol(Name, &Call);
    if (!Operation) return Operation.takeError();
    const MapFacts &Facts = Operation->Facts;
    // An integer arrives as it is, a struct as the address of a variable.
    auto Holds = [&](unsigned Argument, uint64_t Bytes) {
      const Value *V = Call.getArgOperand(Argument);
      return V->getType()->isPointerTy() ? isExactVariable(V, Bytes, M.getDataLayout())
                                         : Bytes <= 8 && V->getType()->isIntegerTy(Bytes * 8);
    };
    bool Update = Operation->Helper == MapUpdate;
    if (!Call.getType()->isIntegerTy(64) || Call.arg_size() != (Update ? 3 : 1) ||
        !Holds(0, Facts.KeyBytes) ||
        (Update && (!Holds(1, Facts.ValueBytes) ||
                    !Call.getArgOperand(2)->getType()->isIntegerTy(64))))
      return refuse("MBPF313", "an operation on map '" + Facts.Name +
                    "' does not pass the declared key and value types",
                    "use the lookup, update and delete of the map types of mojobpf.maps", &Call);
    auto Index = registerMap(Facts, Call);
    if (!Index) return Index.takeError();
    MapCalls.push_back({&Call, Operation->Helper, *Index});
    return Error::success();
  }

  // Whether V is what a map lookup returned, whichever type it has.
  static bool isMapValue(const Value *V) {
    for (;;) {
      if (auto *C = dyn_cast<CastInst>(V)) {
        V = C->getOperand(0);
        continue;
      }
      auto *Call = dyn_cast<CallInst>(V);
      if (!Call) return false;
      if (isAddressCopy(*Call)) {
        V = Call->getArgOperand(0);
        continue;
      }
      const Function *Callee = Call->getCalledFunction();
      return Callee && (Callee->getName() == "__mojobpf_lookup_v1" ||
                        Callee->getName().starts_with("__mojobpf_map_lookup_v2."));
    }
  }

  // The operands of a helper that belong to a map or to a reserved record.
  Error checkHelper(CallInst &Call, const HelperRow &Helper) {
    for (const Use &U : Call.args()) {
      const char Kind = Helper.Parameters[U.getOperandNo()];
      if (Kind == 'm' || Kind == 'b') {
        const CallInst *Handle = handleOf(U);
        if (!Handle || (readAssembly(*Handle).Kind == SdkAssembly::Ring) != (Kind == 'b'))
          return refuse("MBPF314", Kind == 'b' ? "a ring buffer function gets something other than "
                        "a ring buffer" : "a map function gets something other than a map with keys",
                        Kind == 'b' ? "pass RingbufHandle.load(size).addr"
                                    : "pass the addr of a map handle, for example "
                                      "MapHandle.load().addr", &Call);
      }
    }
    if ((Helper.ID == RingSubmit || Helper.ID == RingDiscard) && !Call.use_empty())
      return refuse("MBPF316", "the kernel returns nothing when a record is submitted or discarded",
                    "do not use a result of this call", &Call);
    if (Helper.ID == RingReserve) {
      auto *Size = dyn_cast<ConstantInt>(Call.getArgOperand(1));
      if (!Size || Size->isZero() || Size->getZExtValue() > MaxFrame)
        return refuse("MBPF314", "the size of a reserved record is not a constant from 1 to 512",
                      "reserve a record of a fixed size", &Call);
    }
    HelperCalls.push_back({&Call, &Helper});
    return Error::success();
  }

  Error checkInstruction(const Instruction &I) {
    if (!I.getType()->isVoidTy() && !isScalar(I.getType())) return refuseType(I.getType(), I);
    for (const Use &U : I.operands()) {
      Type *T = U->getType();
      if (T->isMetadataTy() || T->isLabelTy() || (isa<CallBase>(I) && isa<InlineAsm>(U))) continue;
      if (!isScalar(T)) return refuseType(T, I);
      if (auto *C = dyn_cast<Constant>(U); C && makesPromise(C))
        return refuse("MBPF321", "a constant is computed with an operation that may overflow",
                      "compute the value or address in a variable", &I);
      if (isa<UndefValue>(U))
        // Mojo's loop over the arguments of max(a, b, c) leaves an address unset.
        return refuse("MBPF311", "a value is used before it is set, or is the result of a "
                      "division by the constant 0",
                      isa<PHINode>(I) && U->getType()->isPointerTy()
                          ? "set every variable on every path before its first use; if this line "
                            "calls max() or min() with three numbers, write max(max(a, b), c)"
                          : "set every variable on every path before its first use, and do not "
                            "divide by 0", &I);
    }
    switch (I.getOpcode()) {
    case Instruction::Ret: case Instruction::Br: case Instruction::Switch:
    case Instruction::Add: case Instruction::Sub: case Instruction::Mul:
    case Instruction::UDiv: case Instruction::URem: case Instruction::SDiv: case Instruction::SRem:
    case Instruction::And: case Instruction::Or: case Instruction::Xor:
    case Instruction::ICmp: case Instruction::PHI: case Instruction::Select:
    case Instruction::ZExt: case Instruction::SExt: case Instruction::Trunc:
    case Instruction::PtrToInt: case Instruction::PtrToAddr: case Instruction::IntToPtr:
    case Instruction::BitCast: case Instruction::Freeze:
      return Error::success();
    case Instruction::Shl: case Instruction::LShr: case Instruction::AShr:
      if (auto *N = dyn_cast<ConstantInt>(I.getOperand(1));
          N && N->getValue().uge(I.getType()->getIntegerBitWidth()))
        return refuse("MBPF311", "a " + Twine(I.getType()->getIntegerBitWidth()) +
                      "-bit value is shifted by " + Twine(N->getZExtValue()) + " bits",
                      "shift by less than the width of the value", &I);
      if (!isPowerOf2_32(I.getType()->getIntegerBitWidth()) && !isa<ConstantInt>(I.getOperand(1)))
        return refuse("MBPF311", "a " + Twine(I.getType()->getIntegerBitWidth()) +
                      "-bit value is shifted by a variable number of bits",
                      "shift a value of 8, 16, 32 or 64 bits", &I);
      return Error::success();
    case Instruction::Load:
      return cast<LoadInst>(I).isSimple() ? Error::success() : refuseOrdering(I);
    case Instruction::Store:
      return cast<StoreInst>(I).isSimple() ? Error::success() : refuseOrdering(I);
    case Instruction::AtomicRMW: return checkAtomic(cast<AtomicRMWInst>(I));
    case Instruction::AtomicCmpXchg: case Instruction::Fence: return refuseOrdering(I);
    case Instruction::GetElementPtr: {
      Type *T = cast<GetElementPtrInst>(I).getSourceElementType();
      return isMemoryType(T) ? Error::success() : refuseType(T, I);
    }
    case Instruction::Alloca: {
      auto &A = cast<AllocaInst>(I);
      if (!A.isStaticAlloca())
        return refuse("MBPF310", "a local array has no size known at compile time",
                      "use an array with a fixed length", &I);
      return isMemoryType(A.getAllocatedType()) ? Error::success()
                                                : refuseType(A.getAllocatedType(), I);
    }
    case Instruction::Call:
      return isa<IntrinsicInst>(I) ? checkIntrinsic(cast<IntrinsicInst>(I)) : Error::success();
    case Instruction::Unreachable: case Instruction::Invoke: case Instruction::Resume:
    case Instruction::LandingPad:
      return refuse("MBPF304", "a path aborts or raises instead of returning",
                    "return an action on every path", &I);
    default:
      return refuse("MBPF321", "the instruction '" + Twine(I.getOpcodeName()) +
                    "' has no BPF lowering", "use integer arithmetic, loads, stores and branches",
                    &I);
    }
  }

  Error refuseOrdering(const Instruction &I) {
    return refuse("MBPF322", "atomic and volatile memory access is not supported, "
                  "except for adding to a map value",
                  "use value.add or atomic_add of mojobpf.maps for exact counts, and ordinary "
                  "loads and stores otherwise", &I);
  }

  Error checkAtomic(const AtomicRMWInst &I) {
    const Type *T = I.getType();
    if (I.getOperation() != AtomicRMWInst::Add || I.isVolatile() ||
        !(T->isIntegerTy(32) || T->isIntegerTy(64)) ||
        I.getAlign().value() * 8 < T->getIntegerBitWidth())
      return refuseOrdering(I);
    if (isa<AllocaInst>(getUnderlyingObject(I.getPointerOperand())))
      return refuse("MBPF322", "an atomic add to a local variable does not change the map",
                    "add to the value in the map: atomic_add(value[].field, amount), or "
                    "atomic_add(value[].cells[i], amount) if cells is a FixedArray", &I);
    return Error::success();
  }

  Error checkIntrinsic(const IntrinsicInst &I) {
    switch (I.getIntrinsicID()) {
    case Intrinsic::umin: case Intrinsic::umax: case Intrinsic::smin: case Intrinsic::smax:
    case Intrinsic::abs: case Intrinsic::bswap: case Intrinsic::bitreverse:
    case Intrinsic::ctpop: case Intrinsic::ctlz: case Intrinsic::cttz: case Intrinsic::fshl:
    case Intrinsic::fshr: case Intrinsic::uadd_sat: case Intrinsic::usub_sat:
    case Intrinsic::assume: case Intrinsic::lifetime_start: case Intrinsic::lifetime_end:
    case Intrinsic::experimental_noalias_scope_decl:
      return Error::success();
    case Intrinsic::memcpy: case Intrinsic::memmove: case Intrinsic::memset: {
      // The backend expands at most 128 stores; a longer copy would become
      // a call to a C library.
      const auto &Copy = cast<MemIntrinsic>(I);
      const DataLayout &DL = M.getDataLayout();
      Align Unit = getKnownAlignment(Copy.getRawDest(), DL, &I);
      if (auto *T = dyn_cast<MemTransferInst>(&I))
        Unit = std::min(Unit, getKnownAlignment(T->getRawSource(), DL, &I));
      auto *Length = dyn_cast<ConstantInt>(Copy.getLength());
      if (Copy.isVolatile()) return refuseOrdering(I);
      if (Length && Length->getValue().ule(128 * std::min<uint64_t>(Unit.value(), 8)))
        return Error::success();
      return refuse("MBPF304", "a block of memory is copied or filled at once",
                    "copy fewer bytes, or copy them in a loop with a fixed bound", &I);
    }
    default:
      return refuse("MBPF304", "'" + Intrinsic::getBaseName(I.getIntrinsicID()) +
                    "' has no BPF lowering", "use integer arithmetic, loads and stores", &I);
    }
  }

  // Data outside the program would need sections the loader does not expect.
  Error checkModuleData() {
    if (!M.getModuleInlineAsm().empty() || !M.alias_empty() || !M.ifunc_empty())
      return refuse("MBPF309", "module-level assembly or aliases have no lowering",
                    "keep only functions and maps in the source", nullptr, Entry);
    for (GlobalVariable &G : make_early_inc_range(M.globals())) {
      G.removeDeadConstantUsers();
      if (G.use_empty() && G.hasLocalLinkage()) {
        G.eraseFromParent();
        continue;
      }
      SmallVector<const User *, 8> Users(G.users());
      const Instruction *At = nullptr;
      while (!Users.empty() && !At) {
        const User *U = Users.pop_back_val();
        At = dyn_cast<Instruction>(U);
        if (!At) Users.append(U->user_begin(), U->user_end());
      }
      return refuse("MBPF309", "the program needs constant or global data (a string or a table)",
                    "keep state in maps and compute small tables with comparisons", At, Entry);
    }
    return Error::success();
  }

  // The SDK copies a struct for every map operation, and a key or value slot is
  // mostly used like such a copy. It needs its stack only from its first write
  // to the call. Return that first write (or the call) and the call, or nothing
  // if A is any other variable.
  //
  // The rule: every access is a write to fixed bytes, all in the block of the
  // one map operation and before it. Then nothing reads the copy afterwards,
  // and in a loop each round writes the same bytes, so it is the same whether
  // the rest is zeroed once or in every round.
  std::pair<Instruction *, CallInst *> operandCopy(const AllocaInst &A) const {
    // There is only one event record, so it has nothing to share its stack with.
    if (&A == Event) return {};
    CallInst *Call = nullptr;
    SmallVector<Instruction *, 8> Writes;
    SmallVector<const Use *, 8> Uses(make_pointer_range(A.uses()));
    while (!Uses.empty()) {
      const Use &U = *Uses.pop_back_val();
      auto *I = cast<Instruction>(U.getUser());
      if (I->isLifetimeStartOrEnd()) continue;
      if (auto *G = dyn_cast<GetElementPtrInst>(I); G && G->hasAllConstantIndices()) {
        append_range(Uses, make_pointer_range(G->uses()));
        continue;
      }
      auto *C = dyn_cast<CallInst>(I);
      if (C && (any_of(MapCalls, [&](const MapCall &X) { return X.Call == C; }) ||
                any_of(HelperCalls, [&](const HelperCall &X) {
                  return X.Call == C && C->isArgOperand(&U) &&
                         StringRef("kvr").contains(X.Helper->Parameters[U.getOperandNo()]);
                }))) {
        if (Call && Call != C) return {};
        Call = C;
      } else if ((isa<StoreInst>(I) && U.getOperandNo() == StoreInst::getPointerOperandIndex()) ||
                 (isa<MemIntrinsic>(I) && U.getOperandNo() == 0)) {
        Writes.push_back(I);
      } else {
        return {};
      }
    }
    if (!Call) return {};
    Instruction *First = Call;
    for (Instruction *I : Writes) {
      if (I->getParent() != Call->getParent() || !I->comesBefore(Call)) return {};
      if (I->comesBefore(First)) First = I;
    }
    return {First, Call};
  }

  // Copies for map operations can share their stack, so count the largest.
  // Only the backend knows the final frame.
  Error checkFrames() {
    for (Function *F : functions()) {
      uint64_t Total = 0, Largest = 0, Shared = 0;
      const AllocaInst *Biggest = nullptr;
      for (const Instruction &I : instructions(*F))
        if (auto *A = dyn_cast<AllocaInst>(&I)) {
          uint64_t Size = A->getAllocationSize(M.getDataLayout())->getFixedValue();
          if (operandCopy(*A).second)
            Shared = std::max(Shared, Size);
          else
            Total = SaturatingAdd(Total, Size);
          if (Size > Largest) Largest = Size, Biggest = A;
        }
      Total = SaturatingAdd(Total, Shared);
      if (Total <= MaxFrame) continue;
      return refuse("MBPF310", "the local variables of '" + displayName(*F) + "' need " +
                    Twine(Total) + " bytes of stack, the largest " + Twine(Largest) +
                    "; BPF has 512",
                    "keep large data in a map, for example a per-CPU array with one entry",
                    Biggest);
    }
    return Error::success();
  }

  // The line to name for an address that a program returns. Several returns
  // are one instruction with the line of one of them, so follow the choice.
  static const Instruction *madeAt(const AddressFlow &Flow, const ReturnInst &Return) {
    const Instruction *At = &Return;
    if (!isa<PHINode, SelectInst>(Return.getReturnValue())) return At;
    SmallPtrSet<const Value *, 8> Seen;
    for (const Value *V = Return.getReturnValue(); Seen.insert(V).second;) {
      auto *I = dyn_cast<Instruction>(V);
      if (I && I->getDebugLoc()) At = I;
      if (!isa<PHINode, SelectInst>(V)) break;
      V = *find_if(drop_begin(I->operands(), isa<SelectInst>(I)),
                   [&](const Use &U) { return Flow.mayBeAddress(U); });
    }
    return At;
  }

  Error checkAddresses() {
    const ContextLayout *Layout = findContext(Spec.ProgramType, Spec.Section);
    if (!Layout) return internal("the program type has no known context");
    AddressFlow Flow(*Entry, Sub, *Layout);
    // Explain the value V, which may be an address, at the instruction At.
    auto Refuse = [&](const Twine &What, const Value *V, const Instruction *At) {
      if (Flow.mayBeField(V))
        return refuse("MBPF316", "a context field that a function which is not inlined read "
                      "may be a kernel address, because not every call passes it ctx itself",
                      "read the field in the entry and pass the number", At);
      return refuse("MBPF316", "a kernel address would be " + What,
                    "use a length (packet_len), an offset or the bytes at the address instead", At);
    };
    for (Function *F : functions())
      for (const Instruction &I : instructions(*F)) {
        const Value *Written = nullptr;
        if (auto *S = dyn_cast<StoreInst>(&I)) Written = S->getValueOperand();
        if (auto *S = dyn_cast<MemSetInst>(&I)) Written = S->getValue();
        if (auto *A = dyn_cast<AtomicRMWInst>(&I)) Written = A->getValOperand();
        if (Written && Flow.mayBeAddress(Written)) return Refuse("stored as data", Written, &I);
        // A copy out of the context could carry its packet pointers.
        if (auto *T = dyn_cast<MemTransferInst>(&I); T && Flow.mayBeContext(T->getRawSource()))
          return Refuse("stored as data", T->getRawSource(), &I);
        if (auto *R = dyn_cast<ReturnInst>(&I);
            R && F == Entry && Flow.mayBeAddress(R->getReturnValue()))
          return Refuse("returned by the program", R->getReturnValue(), madeAt(Flow, *R));
      }
    // A pointer is a struct in a local variable, and only the stores checked
    // above write to those.
    for (const MapCall &C : MapCalls)
      for (const Use &U : C.Call->args())
        if (!U->getType()->isPointerTy() && Flow.mayBeAddress(U))
          return Refuse("used as a key, value or flag of map '" + Maps[C.Map].Name + "'", U,
                        C.Call);
    // Helpers need the context and pointers to data. A number must be one, and
    // the data must not be the context, which holds addresses.
    for (auto [Call, Helper] : HelperCalls)
      for (const Use &U : Call->args()) {
        const char Kind = Helper->Parameters[U.getOperandNo()];
        if ((StringRef("kvrw").contains(Kind) && Flow.mayBeContext(U)) ||
            (StringRef("il").contains(Kind) && Flow.mayBeAddress(U)))
          return Refuse("used as data or a number by a helper", U, Call);
      }
    return Error::success();
  }

  // The kernel knows where a packet and a map value end, but of the stack only
  // which bytes the program has written. So it lets a helper read or write
  // past a local variable, into its neighbors. Refuse that here, and the same
  // for the program's own access to a slot or a reserved record.
  Error checkMemoryBounds() {
    const NumberLimits InEntry(*Entry, xdpFrame());
    std::optional<NumberLimits> InSub;
    if (Sub) InSub.emplace(*Sub);
    if (auto E = checkHelperMemory(InEntry, InSub ? *InSub : InEntry)) return E;
    if (auto E = checkSlotArguments()) return E;
    return checkOwnMemory(InEntry, InSub ? *InSub : InEntry);
  }

  Error checkHelperMemory(const NumberLimits &InEntry, const NumberLimits &InSub) {
    for (auto [Call, Helper] : HelperCalls)
      for (const Use &U : Call->args()) {
        const char Kind = Helper->Parameters[U.getOperandNo()];
        if (!StringRef("kvrw").contains(Kind)) continue;
        ConstantRange Bytes = fixedBytes(0);
        if (Kind == 'r' || Kind == 'w') {
          Bytes = (Call->getFunction() == Sub ? InSub : InEntry)
                      .of(Call->getArgOperand(U.getOperandNo() + 1), Call->getParent());
        } else {
          const MapFacts &X = mapOf(*Call);
          Bytes = fixedBytes(Kind == 'k' ? X.KeyBytes : X.ValueBytes);
        }
        if (auto E = checkAccess({*Call, Bytes, "the helper", Kind == 'w' ? "write" : "read",
                                  InEntry}, U)) return E;
        // Only the ring buffer takes an empty record.
        if (Bytes.getUnsignedMin().isZero() && Helper->ID != RingOutput)
          return refuse("MBPF314", Bytes.isSingleElement()
                        ? "the length is 0, which the kernel refuses"
                        : "the length can be 0, which the kernel refuses",
                        Bytes.isSingleElement() ? "pass at least 1 byte" :
                        lengthRemedy(Bytes.getUnsignedMax().getLimitedValue(MaxFrame)), Call);
      }
    return Error::success();
  }

  // Slots and records stay in the entry, where every access is checked.
  Error checkSlotArguments() {
    for (const CallInst *Call : callsOfSub())
      for (const Use &U : Call->args()) {
        SmallPtrSet<const Value *, 16> Seen;
        if (comesFrom(U, /*AnyVariable=*/false, Seen))
          return refuse("MBPF302", "a slot or a reserved record is given to '" +
                        displayName(*Sub) + "', which is not inlined",
                        "pass numbers and fill the slot in the entry, or remove @no_inline", Call);
      }
    return Error::success();
  }

  // The program's own access to a slot or a record, and access of the function
  // that is not inlined to a variable of the entry.
  Error checkOwnMemory(const NumberLimits &InEntry, const NumberLimits &InSub) {
    const DataLayout &DL = M.getDataLayout();
    for (Function *F : functions())
      for (const Instruction &I : instructions(*F))
        for (const Use &U : I.operands()) {
          ConstantRange Bytes = fixedBytes(0);
          if (auto *Block = dyn_cast<MemIntrinsic>(&I)) {
            if (U.getOperandNo() == 2 || !U->getType()->isPointerTy()) continue;
            Bytes = (F == Sub ? InSub : InEntry).of(Block->getLength(), I.getParent());
          } else if (U.get() == getLoadStorePointerOperand(&I)) {
            Bytes = fixedBytes(DL.getTypeStoreSize(getLoadStoreType(&I)));
          } else if (auto *Add = dyn_cast<AtomicRMWInst>(&I); Add && !U.getOperandNo()) {
            Bytes = fixedBytes(DL.getTypeStoreSize(Add->getType()));
          } else {
            continue;
          }
          SmallPtrSet<const Value *, 16> Seen;
          if (F == Entry && !comesFrom(U, /*AnyVariable=*/false, Seen)) continue;
          const bool Reads = isa<LoadInst>(I) || (isa<MemTransferInst>(I) && U.getOperandNo() == 1);
          if (auto E = checkAccess({I, Bytes, "the program", Reads ? "read" : "write", InEntry}, U))
            return E;
        }
    return Error::success();
  }

  static ConstantRange fixedBytes(uint64_t Bytes) { return ConstantRange(APInt(64, Bytes)); }

  SmallVector<const CallInst *, 4> callsOfSub() const {
    SmallVector<const CallInst *, 4> Calls;
    if (Sub)
      for (const User *U : Sub->users())
        if (auto *Call = dyn_cast<CallInst>(U)) Calls.push_back(Call);
    return Calls;
  }

  // An array has the keys 0 to max_entries - 1 and never another one, so with
  // a larger constant key every operation fails.
  Error checkKeys() {
    const DominatorTree Dominators(*Entry);
    auto Check = [&](const CallInst &Call, const Value *Key, const MapFacts &X) -> Error {
      if (X.Kind != "array" && X.Kind != "percpu_array") return Error::success();
      const ConstantInt *Number = constantKey(Key, Call, Dominators);
      if (!Number || Number->getValue().ult(X.MaxEntries)) return Error::success();
      const bool One = X.MaxEntries == 1;
      return refuse("MBPF307", "key " + Twine(Number->getZExtValue()) + " is past the end of map '" +
                    X.Name + "', an array with " + Twine(X.MaxEntries) +
                    (One ? " entry" : " entries"),
                    (One ? "use key 0" : "use a key from 0 to " + std::to_string(X.MaxEntries - 1)) +
                    ", or declare more entries", &Call);
    };
    for (const MapCall &C : MapCalls)
      if (auto E = Check(*C.Call, C.Call->getArgOperand(0), Maps[C.Map])) return E;
    for (auto [Call, Helper] : HelperCalls)
      if (Helper->Parameters.starts_with("mk"))
        if (auto E = Check(*Call, Call->getArgOperand(1), mapOf(*Call))) return E;
    return Error::success();
  }

  // The constant that Key is, or that the variable Key holds when Call runs:
  // the last store on every way to the call.
  static const ConstantInt *constantKey(const Value *Key, const CallInst &Call,
                                        const DominatorTree &Dominators) {
    if (!isa<AllocaInst>(Key)) return dyn_cast<ConstantInt>(Key);
    SmallVector<const StoreInst *, 4> Stores;
    for (const User *U : Key->users()) {
      if (auto *S = dyn_cast<StoreInst>(U)) Stores.push_back(S);
      else if (!isa<LoadInst, CmpInst>(U) && !isMapCall(*U)) return nullptr;
    }
    const StoreInst *Last = nullptr;
    for (const StoreInst *S : Stores)
      if (Dominators.dominates(S, &Call) && (!Last || Dominators.dominates(Last, S))) Last = S;
    for (const StoreInst *S : Stores)
      if (S != Last && isPotentiallyReachable(S, &Call, nullptr, &Dominators) &&
          !(Last && Dominators.dominates(S, Last)))
        return nullptr;
    auto *Number = Last ? dyn_cast<ConstantInt>(Last->getValueOperand()) : nullptr;
    return Number && Number->getBitWidth() == 32 ? Number : nullptr;
  }
  // The functions of maps only read their operands.
  static bool isMapCall(const User &U) {
    auto *Call = dyn_cast<CallInst>(&U);
    const Function *Callee = Call ? Call->getCalledFunction() : nullptr;
    const HelperRow *Helper = Callee ? findHelper(Callee->getName()) : nullptr;
    return Helper && Helper->Parameters.starts_with("mk");
  }

  // Whether a slot, a reserved record or (if AnyVariable) a local variable is
  // part of the computation of V. No address is ever stored, so a load does not
  // continue the search.
  bool comesFrom(const Value *V, bool AnyVariable, SmallPtrSetImpl<const Value *> &Seen) const {
    if (SdkMemory.contains(V) || (AnyVariable && isa<AllocaInst>(V))) return true;
    auto *I = dyn_cast<Instruction>(V);
    if (!I || isa<LoadInst, CmpInst>(I) || !Seen.insert(I).second) return false;
    // Helpers and map operations return no address of a variable.
    if (auto *C = dyn_cast<CallInst>(I); C && C->getCalledFunction() &&
        C->getCalledFunction()->getName().starts_with("__mojobpf_"))
      return false;
    return any_of(I->operands(), [&](const Use &U) { return comesFrom(U, AnyVariable, Seen); });
  }

  static std::string lengthRemedy(uint64_t Most) {
    const std::string N = std::to_string(std::max<uint64_t>(Most, 1));
    const std::string Mask = std::to_string(bit_floor(std::max<uint64_t>(Most, 1)) - 1);
    return "limit the length first: max(min(length, " + N + "), 1), or (length & " + Mask +
           ") + 1";
  }

  // One use of a number of bytes in memory: who does it, where, and how.
  struct MemoryUse {
    const Instruction &At;
    ConstantRange Bytes;
    StringRef Who, Verb;
    const NumberLimits &Limits;
  };

  // A pointer, the block that uses it, and the limits of an offset from it.
  using PointerUse = std::tuple<const Value *, const BasicBlock *, uint64_t, uint64_t>;

  // A place at a constant distance from a parameter of the function that is not
  // inlined is checked against what each call passes. An access behind a
  // condition has to fit one call: another argument can say how large the
  // variable is.
  Error checkAccess(const MemoryUse &Use, const Value *P) {
    SmallPtrSet<const Value *, 8> Path;
    std::set<PointerUse> Seen;
    if (Use.At.getFunction() == Entry)
      return checkMemory(Use, P, Use.At.getParent(), fixedBytes(0), Path, Seen);
    APInt Offset(64, 0);
    auto *A = dyn_cast<Argument>(P->stripAndAccumulateConstantOffsets(
        M.getDataLayout(), Offset, /*AllowNonInbounds=*/true));
    if (!A) return Error::success();
    const bool Always =
        PostDominatorTree(*Sub).dominates(Use.At.getParent(), &Sub->getEntryBlock());
    Error Problem = Error::success();
    for (const CallInst *Call : callsOfSub()) {
      Path.clear();
      Seen.clear();
      Error E = checkMemory(Use, Call->getArgOperand(A->getArgNo()), Call->getParent(),
                            ConstantRange(Offset), Path, Seen);
      consumeError(std::move(Problem));
      if (bool(E) == Always) return E;
      Problem = std::move(E);
    }
    return Problem;
  }

  // The use begins at P + Offset. P has its value where the block In runs.
  Error checkMemory(const MemoryUse &Use, const Value *P, const BasicBlock *In,
                    ConstantRange Offset, SmallPtrSetImpl<const Value *> &Path,
                    std::set<PointerUse> &Seen) {
    const DataLayout &DL = M.getDataLayout();
    const uint64_t Most = Use.Bytes.getUnsignedMax().getZExtValue();
    const std::string May = (Use.Who + " may " + Use.Verb).str();
    while (auto *G = dyn_cast<GetElementPtrInst>(P)) {
      SmallMapVector<Value *, APInt, 4> Indices;
      APInt Fixed(64, 0);
      if (!G->collectOffset(DL, 64, Indices, Fixed)) break;
      Offset = Offset.add(ConstantRange(Fixed));
      for (auto &[Index, Scale] : Indices)
        Offset = Offset.add(
            Use.Limits.of(Index, In).sextOrTrunc(64).multiply(ConstantRange(Scale)));
      P = G->getPointerOperand();
    }
    auto *A = dyn_cast<AllocaInst>(P);
    if (const auto Known = SdkMemory.find(P); A || Known != SdkMemory.end()) {
      const bool Sdk = Known != SdkMemory.end();
      const uint64_t Size = Sdk ? Known->second : A->getAllocationSize(DL)->getFixedValue();
      const APInt First = Offset.getUnsignedMin(), Last = Offset.getUnsignedMax();
      const std::string Variable = ((!Sdk ? "a local variable" : !A || Size == EventBytes
                                     ? "an event record" : "a key or value slot") +
                                    Twine(" of ") + Twine(Size) + " bytes").str();
      if (Last.ugt(Size))
        return refuse("MBPF314", May + " outside " + Variable +
                      ", because the position in it is not limited",
                      "limit an index before its use, for example index & 3 for four elements; "
                      "in a loop, count the elements with range(4) and multiply the counter",
                      &Use.At);
      if (Most <= Size - Last.getZExtValue()) return Error::success();
      if (Most > MaxFrame && !Use.Bytes.isSingleElement())
        return refuse("MBPF314", May + " past the end of " + Variable +
                      ", because the length " + (Use.Bytes.getSignedMax().ule(MaxFrame)
                      ? "can be negative" : "is not limited"),
                      Last == Size ? "stay inside it" : lengthRemedy(Size - Last.getZExtValue()),
                      &Use.At);
      const bool Sure = Use.Bytes.isSingleElement() && First == Last;
      return refuse("MBPF314", Use.Who + (Sure ? " would " : " may ") + Use.Verb + " " +
                    Twine(Most) + " bytes at byte " + Twine(First.getZExtValue()) +
                    (First == Last ? "" : " to " + std::to_string(Last.getZExtValue())) +
                    " of " + Variable, "stay inside it", &Use.At);
    }
    // One of two variables: each must do. A pointer that moves round by round
    // comes back to itself and has no certain position.
    if (isa<PHINode, SelectInst>(P) && !Path.contains(P)) {
      if (!Seen.insert({P, In, Offset.getLower().getZExtValue(),
                        Offset.getUpper().getZExtValue()}).second)
        return Error::success(); // checked on another way to it
      Path.insert(P);
      auto *Choice = cast<Instruction>(P);
      auto *Phi = dyn_cast<PHINode>(P);
      for (const llvm::Use &U : drop_begin(Choice->operands(), Phi ? 0 : 1))
        if (auto E = checkMemory(Use, U, Phi ? Phi->getIncomingBlock(U) : In, Offset, Path, Seen))
          return E;
      Path.erase(P);
      return Error::success();
    }
    SmallPtrSet<const Value *, 16> Visited;
    if (!comesFrom(P, /*AnyVariable=*/true, Visited)) return Error::success();
    return refuse("MBPF314", May + " outside a local variable, because its "
                  "address is computed from a number or moves in a loop",
                  "pass the variable itself or one of its elements, for example element i in a "
                  "loop", &Use.At);
  }

  // Follow a reserved record along every path: it is reserved, checked for
  // null, turned into a pointer, and submitted or discarded once. The verifier
  // follows it too, so this explains mistakes early. What only this ensures is
  // that every access goes through the one pointer whose bytes are zeroed.
  struct RecordState {
    enum Step { None, Unchecked, Held, Open } At = None;
    const CallInst *Reserve = nullptr;
    const Instruction *Left = nullptr; // where the path left its last block
    bool operator==(const RecordState &O) const {
      return At == O.At && (At == None || Reserve == O.Reserve);
    }
  };

  Error checkRecords() {
    // The reservation to which each pointer into a record belongs.
    DenseMap<const Value *, const CallInst *> Pointers;
    for (auto [Call, Helper] : HelperCalls) {
      if (Helper->ID != RingReserve) continue;
      for (const User *U : Call->users()) {
        auto *Copy = dyn_cast<CallInst>(U);
        if (Copy && isAddressCopy(*Copy)) {
          SdkMemory[Copy] = cast<ConstantInt>(Call->getArgOperand(1))->getZExtValue();
          Pointers[Copy] = Call;
        } else if (!isa<ICmpInst>(U)) {
          return refuse("MBPF314", "a reservation is used other than through is_null and "
                        "unsafe_reserve_ptr", "check is_null, then call unsafe_reserve_ptr once",
                        cast<Instruction>(U));
        }
      }
    }
    SmallVector<const Value *, 16> Work(make_first_range(Pointers));
    while (!Work.empty()) {
      const Value *P = Work.pop_back_val();
      const CallInst *Record = Pointers.lookup(P);
      for (const User *U : P->users())
        if (!isa<LoadInst, StoreInst, CmpInst, CallInst>(U) &&
            Pointers.try_emplace(U, Record).second)
          Work.push_back(U);
    }
    DenseMap<const BasicBlock *, RecordState> Before;
    for (const BasicBlock *Block : ReversePostOrderTraversal<const Function *>(Entry)) {
      RecordState Now = Before.lookup(Block);
      for (const Instruction &I : *Block)
        if (auto E = followRecord(I, Pointers, Now)) return E;
      auto *Branch = dyn_cast<BranchInst>(Block->getTerminator());
      for (auto [Index, Next] : enumerate(successors(Block))) {
        RecordState After = Now;
        if (Now.At == RecordState::Unchecked && Branch && Branch->isConditional())
          if (auto IsNull = nullTest(Branch->getCondition(), Now.Reserve))
            After.At = *IsNull == (Index == 0) ? RecordState::None : RecordState::Held;
        After.Left = Block->getTerminator();
        auto [Known, New] = Before.try_emplace(Next, After);
        if (!New && !(Known->second == After))
          return refuse("MBPF307", "a reserved record is submitted or discarded on only some "
                        "paths; this one still holds it", "submit or discard it on every path, once",
                        (After.At == RecordState::None ? Known->second : After).Left);
      }
    }
    return Error::success();
  }

  // Whether the condition is true exactly if the reservation is null (true) or
  // is not null (false).
  static std::optional<bool> nullTest(const Value *Condition, const Value *Reserve) {
    const Value *Inner;
    if (match(Condition, PatternMatch::m_Not(PatternMatch::m_Value(Inner)))) {
      auto Known = nullTest(Inner, Reserve);
      return Known ? std::optional(!*Known) : std::nullopt;
    }
    auto *Test = dyn_cast<ICmpInst>(Condition);
    if (!Test || !Test->isEquality() || Test->getOperand(0) != Reserve ||
        !match(Test->getOperand(1), PatternMatch::m_Zero()))
      return std::nullopt;
    return Test->getPredicate() == CmpInst::ICMP_EQ;
  }

  Error followRecord(const Instruction &I,
                     const DenseMap<const Value *, const CallInst *> &Pointers, RecordState &Now) {
    auto *Call = dyn_cast<CallInst>(&I);
    const auto Row = find_if(HelperCalls, [&](const HelperCall &C) { return C.Call == Call; });
    const unsigned ID = Row == HelperCalls.end() ? 0 : Row->Helper->ID;
    if (isa<ReturnInst>(I) && Now.At != RecordState::None)
      return refuse("MBPF307", Now.At == RecordState::Unchecked
                    ? "the program ends without checking a reservation for null"
                    : "the program ends while it still holds a reserved record",
                    "check is_null, and submit or discard the record on every path", &I);
    if (ID == RingReserve) {
      if (Now.At != RecordState::None)
        return refuse("MBPF307", "a record is reserved while the program still holds another one",
                      "submit or discard the first record before", &I);
      Now = {RecordState::Unchecked, Call, nullptr};
      return Error::success();
    }
    if (Call && isAddressCopy(*Call) && Pointers.contains(Call)) {
      const bool Mine = Now.Reserve == Pointers.lookup(Call);
      if (Mine && Now.At == RecordState::Held) {
        Now.At = RecordState::Open;
        return Error::success();
      }
      if (Mine && Now.At == RecordState::Open)
        return refuse("MBPF307", "unsafe_reserve_ptr is called twice for one record",
                      "keep its result in a variable", &I);
      return refuse("MBPF314", "a reservation is used before it is checked for null, or after the "
                    "record is gone", "return or go on without it if is_null() holds", &I);
    }
    for (const Use &U : I.operands()) {
      const CallInst *Owner = Pointers.lookup(U);
      if (Owner && (Now.At != RecordState::Open || Now.Reserve != Owner))
        return refuse("MBPF314", "a reserved record is used after it was submitted or discarded",
                      "finish all work on the record first", &I);
    }
    if (ID == RingSubmit || ID == RingDiscard) {
      const auto *Copy = dyn_cast<CallInst>(Call->getArgOperand(0));
      if (!Copy || !Pointers.contains(Copy))
        return refuse("MBPF314", "a ring buffer function gets something other than the pointer of "
                      "a reserved record", "pass the result of unsafe_reserve_ptr itself", &I);
      Now = {};
    }
    return Error::success();
  }

  // --- lowering ----------------------------------------------------------

  Error lower() {
    if (auto E = retarget()) return E;
    for (const MapCall &C : MapCalls)
      for (const Use &U : C.Call->args())
        if (const MapFacts &X = Maps[C.Map]; U->getType()->isPointerTy() &&
            !isExactVariable(U, U.getOperandNo() ? X.ValueBytes : X.KeyBytes, M.getDataLayout()))
          return internal("a struct of map '" + X.Name + "' changes its layout on BPF");
    shareSlots();
    defineOperations();
    // The kernel keeps no address of a key or value after the operation.
    for (const MapCall &C : MapCalls)
      for (const Use &U : C.Call->args())
        if (U->getType()->isPointerTy())
          C.Call->addParamAttr(U.getOperandNo(), Attribute::getWithCaptureInfo(
                                                     M.getContext(), CaptureInfo::none()));
    for (Function *F : functions()) storeEachAfterItsLoad(*F);
    // The author's variables, not the cells the map operations will add.
    DenseMap<Function *, SmallVector<AllocaInst *, 4>> Locals;
    for (Function *F : functions())
      for (Instruction &I : instructions(*F))
        if (auto *A = dyn_cast<AllocaInst>(&I); A && !SharedSlots.contains(A))
          Locals[F].push_back(A);
    emitLicenseAndMaps();
    lowerMapCalls();
    lowerHandles();
    for (auto [Call, Helper] : HelperCalls) Call->setCalledOperand(helperAddress(Helper->ID));
    for (CallInst *Call : FieldCalls) lowerFieldAccess(*Call);
    for (Function &F : make_early_inc_range(M)) {
      if (!F.isDeclaration() || F.isIntrinsic()) continue;
      if (!F.use_empty()) return internal("'" + F.getName() + "' still has uses");
      F.eraseFromParent();
    }
    // Unrolling deletes map calls, by which clearStack knows the copies. So
    // finish that for both functions first.
    SmallPtrSet<Function *, 2> WithCopies;
    for (Function *F : functions()) {
      freezeResults(*F);
      const bool Records = F == Entry && clearRecords();
      if (clearStack(*F, Locals[F]) || Records) WithCopies.insert(F);
    }
    for (Function *F : functions()) optimize(*F, !Locals[F].empty(), WithCopies.contains(F));
    if (!Maps.empty()) {
      SmallVector<MapDescription, 8> Rows;
      for (const MapFacts &X : Maps)
        Rows.push_back({X.Global, X.Type, X.MaxEntries, unsigned(X.KeyBytes),
                        unsigned(X.ValueBytes)});
      describeMaps(M, Rows);
    }
    if (!FieldCalls.empty()) describeFields(M, *Entry);
    std::string Text;
    raw_string_ostream OS(Text);
    if (verifyModule(M, &OS)) return internal("the lowered module is malformed: " + Text);
    return Error::success();
  }

public:
  Error createMachine() {
    LLVMInitializeBPFTargetInfo();
    LLVMInitializeBPFTarget();
    LLVMInitializeBPFTargetMC();
    std::string Problem;
    const auto *BPF = TargetRegistry::lookupTarget(Target, Problem);
    if (!BPF) return internal("LLVM has no BPF target: " + Problem);
    Machine.reset(BPF->createTargetMachine(Target, "v3", "", TargetOptions(), Reloc::Static));
    return Error::success();
  }

  // The optimizations and what has to follow them.
  void optimize(Function &F, bool HasLocals, bool HasCopies) {
    // Zeros in a loop would count towards the size up to which it is unrolled.
    if (HasCopies) removeDeadStores(F);
    hideDivisionsOfInputs(F);
    unrollLoops(F);
    showDivisions(F);
    if (HasLocals) removeDeadStores(F);
    zeroUndefined(F);
    expandTrailingZeros(F);
    expandSignedMinMax(F);
    compareUnsigned(F);
    addressWhereUsed(F);
    checkWhereUsed(F);
    hideDivisions(F);
    hideStackOffsets(F);
    putLoopHeadsFirst(F);
  }

private:
  const Triple Target{"bpfel-unknown-none"};

  Error retarget() {
    if (auto E = createMachine()) return E;
    M.setTargetTriple(Target);
    M.setDataLayout(Machine->createDataLayout());
    Entry->setSection(Spec.Section);
    for (Function *F : functions()) {
      F->removeFnAttr("target-cpu");
      F->removeFnAttr("target-features");
      F->addFnAttr("target-cpu", "v3");
      F->addFnAttr("target-features", "");
      for (Instruction &I : instructions(*F))
        if (auto *Call = dyn_cast<CallInst>(&I)) {
          Call->removeFnAttr("target-cpu");
          Call->removeFnAttr("target-features");
        }
    }
    return Error::success();
  }

  // Give every operation that the checks admit a result for all operands, and
  // the one that BPF gives. The optimizations after this may then use all that
  // LLVM knows. Until all operations are defined it must not be asked: it takes
  // x / y as proof that y is not zero. So nothing here depends on what a value
  // may be, only on constants and on which instruction made an operand.
  void defineOperations() {
    for (Function *F : functions()) {
      F->setAttributes(withoutPromises(F->getAttributes(), F->arg_size(), false));
      for (Instruction &I : make_early_inc_range(instructions(*F))) dropPromises(I);
    }
    for (Function *F : functions())
      for (Instruction &I : make_early_inc_range(instructions(*F))) defineOperation(I);
  }

  // Remove what only promises something about a value or the program: flags
  // such as nuw and inbounds, metadata, attributes and assumptions.
  void dropPromises(Instruction &I) {
    I.dropPoisonGeneratingFlags();
    I.dropUnknownNonDebugMetadata();
    if (isa<AssumeInst, NoAliasScopeDeclInst>(I)) {
      I.eraseFromParent();
      return;
    }
    if (auto *Call = dyn_cast<CallInst>(&I))
      Call->setAttributes(withoutPromises(Call->getAttributes(), Call->arg_size(),
                                          isa<MemIntrinsic>(I)));
  }

  // Whether one side is a variable of its own, so that the two cannot overlap.
  static bool areApart(const Value *To, const Value *From) {
    To = getUnderlyingObject(To, /*MaxLookup=*/0);
    From = getUnderlyingObject(From, /*MaxLookup=*/0);
    auto IsApart = [](const Value *A, const Value *B) {
      // LLVM looks at 100 uses by default; a copied array has more.
      return isa<AllocaInst>(A) &&
             (isa<AllocaInst>(B) ||
              (!isa<PHINode, SelectInst>(B) &&
               !PointerMayBeCaptured(A, /*ReturnCaptures=*/true, /*MaxUsesToExplore=*/2000)));
    };
    return To != From && (IsApart(To, From) || IsApart(From, To));
  }

  void defineOperation(Instruction &I) {
    // The frontend's lifetimes would make the zeros of clearStack undefined.
    if (I.isLifetimeStartOrEnd()) return void(I.eraseFromParent());
    if (I.isShift()) return defineShift(I);
    if (I.getOpcode() == Instruction::UDiv || I.getOpcode() == Instruction::URem)
      return defineDivision(I);
    if (auto *N = dyn_cast<IntrinsicInst>(&I);
        N && is_contained({Intrinsic::ctlz, Intrinsic::cttz, Intrinsic::abs}, N->getIntrinsicID()))
      N->setArgOperand(1, ConstantInt::getFalse(M.getContext()));
    IRBuilder<> B(&I);
    // The two sides of a memcpy may not overlap. A memmove may need more
    // registers, so keep the copy where one side is a variable of its own.
    if (auto *Copy = dyn_cast<MemCpyInst>(&I)) {
      if (areApart(Copy->getRawDest(), Copy->getRawSource())) return;
      B.CreateMemMove(Copy->getRawDest(), Copy->getDestAlign(), Copy->getRawSource(),
                      Copy->getSourceAlign(), Copy->getLength());
      I.eraseFromParent();
      return;
    }
    // A Bool in memory may have other bits than the lowest set.
    if (auto *L = dyn_cast<LoadInst>(&I); L && L->getType()->isIntegerTy()) {
      unsigned Width = L->getType()->getIntegerBitWidth();
      if (Width % 8 == 0) return;
      Value *Whole = B.CreateAlignedLoad(B.getIntNTy(alignTo(Width, 8)), L->getPointerOperand(),
                                         L->getAlign());
      L->replaceAllUsesWith(B.CreateTrunc(Whole, L->getType()));
      L->eraseFromParent();
    }
  }

  // SROA makes of a copied array the loads of all elements and then their
  // stores, so every element needs a register or stack at the same time. Load
  // each one just before its store if nothing in between can change it. Leave
  // short copies alone; they fit the registers.
  void storeEachAfterItsLoad(Function &F) {
    for (Instruction &I : make_early_inc_range(instructions(F))) {
      auto *L = dyn_cast<LoadInst>(&I);
      auto *S = L && L->isSimple() && L->hasOneUse() ? dyn_cast<StoreInst>(*L->user_begin())
                                                     : nullptr;
      if (!S || S->getValueOperand() != L || S->getParent() != L->getParent()) continue;
      unsigned Loads = 0;
      const bool Unchanged = all_of(
          make_range(std::next(L->getIterator()), S->getIterator()), [&](const Instruction &Next) {
            Loads += isa<LoadInst>(Next);
            auto *Other = dyn_cast<StoreInst>(&Next);
            return !Next.mayWriteToMemory() ||
                   (Other && areApart(Other->getPointerOperand(), L->getPointerOperand()));
          });
      if (Unchanged && Loads >= 8) L->moveBefore(S->getIterator());
    }
  }

  // An alignment of a block copy only selects the width of its loads.
  AttributeList withoutPromises(const AttributeList &All, unsigned Arguments, bool KeepAlign) {
    LLVMContext &C = M.getContext();
    auto Keep = [&](AttributeSet Set) {
      AttrBuilder B(C);
      for (Attribute A : Set)
        if (A.isStringAttribute() || A.isTypeAttribute() || A.hasAttribute(Attribute::ZExt) ||
            A.hasAttribute(Attribute::SExt) || A.hasAttribute(Attribute::NoInline) ||
            A.hasAttribute(Attribute::NoUnwind) ||
            (KeepAlign && A.hasAttribute(Attribute::Alignment)))
          B.addAttribute(A);
      return AttributeSet::get(C, B);
    };
    SmallVector<AttributeSet, 5> Parameters;
    for (unsigned I = 0; I < Arguments; ++I) Parameters.push_back(Keep(All.getParamAttrs(I)));
    return AttributeList::get(C, Keep(All.getFnAttrs()), Keep(All.getRetAttrs()), Parameters);
  }

  const Argument *xdpFrame() const {
    return Spec.ProgramType == "xdp" ? Entry->getArg(0) : nullptr;
  }

  // BPF v3 divides only unsigned numbers. Where a number can be negative,
  // divide its size and give the result the sign. The smallest number has no
  // positive counterpart, but as an unsigned number it is its own size.
  void divideUnsigned(Function &F) {
    const NumberLimits Limits(F, &F == Entry ? xdpFrame() : nullptr);
    SmallVector<WeakTrackingVH, 8> Replaced;
    for (Instruction &I : make_early_inc_range(instructions(F))) {
      // Mojo rounds a quotient down with "x >> 63" or "x < 0", which often is 0.
      Value *Tested;
      CmpPredicate Less;
      const bool Asks = match(&I, PatternMatch::m_ICmp(Less, PatternMatch::m_Value(Tested),
                                                       PatternMatch::m_Zero())) &&
                        Less == CmpInst::ICMP_SLT && Tested->getType()->isIntegerTy();
      if (Asks ? Limits.of(Tested, I.getParent()).isAllNonNegative()
               : I.isShift() && Limits.of(&I, I.getParent()) == ConstantRange(
                                    APInt(I.getType()->getIntegerBitWidth(), 0))) {
        I.replaceAllUsesWith(Constant::getNullValue(I.getType()));
        Replaced.push_back(&I);
        continue;
      }
      const bool Rest = I.getOpcode() == Instruction::SRem;
      if (!Rest && I.getOpcode() != Instruction::SDiv) continue;
      IRBuilder<> B(&I);
      Value *X = I.getOperand(0), *Y = I.getOperand(1);
      Value *Zero = Constant::getNullValue(X->getType());
      auto IsNegative = [&](Value *V) -> Value * {
        if (Limits.of(V, I.getParent()).isAllNonNegative()) return nullptr;
        return B.CreateICmpSLT(V, Zero);
      };
      auto NegateIf = [&](Value *Negative, Value *V) {
        return Negative ? B.CreateSelect(Negative, B.CreateNeg(V), V) : V;
      };
      Value *LessX = IsNegative(X), *LessY = IsNegative(Y);
      Value *SizeX = NegateIf(LessX, X), *SizeY = NegateIf(LessY, Y);
      Value *Sign = Rest || !LessY ? LessX : LessX ? B.CreateXor(LessX, LessY) : LessY;
      Value *Result = NegateIf(Sign, divide(B, Rest, SizeX, SizeY));
      // Mojo writes "x % y" as "x - x / y * y". A mask or a remainder says more
      // to the kernel.
      if (!Rest && !Sign)
        for (User *U : I.users())
          for (User *Difference : U->users())
            if (match(U, PatternMatch::m_c_Mul(PatternMatch::m_Specific(&I),
                                               PatternMatch::m_Specific(Y))) &&
                match(Difference, PatternMatch::m_Sub(PatternMatch::m_Specific(X),
                                                      PatternMatch::m_Specific(U)))) {
              IRBuilder<> At(cast<Instruction>(Difference));
              Difference->replaceAllUsesWith(divide(At, /*Rest=*/true, X, Y));
              Replaced.push_back(Difference);
            }
      I.replaceAllUsesWith(Result);
      Replaced.push_back(&I);
    }
    RecursivelyDeleteTriviallyDeadInstructionsPermissive(Replaced);
  }

  static Value *divide(IRBuilder<> &B, bool Rest, Value *X, Value *Y) {
    if (auto *N = dyn_cast<ConstantInt>(Y); N && N->isZero()) return Rest ? X : Y;
    if (auto *N = dyn_cast<ConstantInt>(Y); N && N->getValue().isPowerOf2())
      return Rest ? B.CreateAnd(X, N->getValue() - 1)
                  : B.CreateLShr(X, N->getValue().logBase2());
    return Rest ? B.CreateURem(X, Y) : B.CreateUDiv(X, Y);
  }

  // BPF uses the low bits of a shift count. The constant counts of the program
  // have been checked, but divideUnsigned can make new ones.
  void defineShift(Instruction &I) {
    const unsigned Width = I.getType()->getIntegerBitWidth();
    if (auto *N = dyn_cast<ConstantInt>(I.getOperand(1)); N && N->getValue().ult(Width)) return;
    IRBuilder<> B(&I);
    I.setOperand(1, B.CreateAnd(I.getOperand(1), Width - 1));
  }

  // BPF defines x / 0 as 0 and x % 0 as x.
  void defineDivision(Instruction &I) {
    Value *X = I.getOperand(0), *Y = I.getOperand(1);
    if (auto *C = dyn_cast<ConstantInt>(Y); C && !C->isZero()) return;
    IRBuilder<> B(&I);
    Value *IsZero = B.CreateIsNull(Y);
    I.setOperand(1, B.CreateSelect(IsZero, ConstantInt::get(Y->getType(), 1), Y));
    B.SetInsertPoint(I.getNextNode());
    Value *ForZero = I.getOpcode() == Instruction::URem ? X : Constant::getNullValue(X->getType());
    auto *Result = cast<Instruction>(B.Insert(SelectInst::Create(IsZero, ForZero, &I)));
    I.replaceUsesWithIf(Result, [&](Use &U) { return U.getUser() != Result; });
  }

  // Give every value that is stored, added or returned some number, whatever
  // LLVM later concludes about it. This includes the cells for keys and values
  // and each field of a struct, which is always stored by itself.
  void freezeResults(Function &F) {
    for (Instruction &I : instructions(F)) {
      if (!isa<StoreInst, ReturnInst, MemSetInst, AtomicRMWInst>(I) || !I.getNumOperands())
        continue;
      Use &Written = I.getOperandUse(isa<MemSetInst, AtomicRMWInst>(I) ? 1 : 0);
      if (!isa<Constant>(Written)) Written.set(IRBuilder<>(&I).CreateFreeze(Written));
    }
  }

  // The backend drops the store of an undefined value, and gives a register
  // that needs one whatever it held before.
  void zeroUndefined(Function &F) {
    for (Instruction &I : instructions(F))
      for (Use &U : I.operands())
        if (isa<UndefValue>(U)) U.set(Constant::getNullValue(U->getType()));
  }

  // For 32 and 64 bits, llc counts trailing zeros with a table, which would be
  // global data. Count the ones of a mask of these zeros instead. This has to
  // follow the optimizations, which can make the intrinsic again.
  void expandTrailingZeros(Function &F) {
    for (Instruction &I : make_early_inc_range(instructions(F))) {
      auto *Call = dyn_cast<IntrinsicInst>(&I);
      if (!Call || Call->getIntrinsicID() != Intrinsic::cttz) continue;
      IRBuilder<> B(Call);
      Value *X = Call->getArgOperand(0), *One = ConstantInt::get(X->getType(), 1);
      Value *Mask = B.CreateAnd(B.CreateNot(X), B.CreateSub(X, One));
      Call->replaceAllUsesWith(B.CreateUnaryIntrinsic(Intrinsic::ctpop, Mask));
      Call->eraseFromParent();
    }
  }

  // Work around a fault of LLVM 22.1.8: sinkMinMax() in BPFCheckAndAdjustIR.cpp,
  // which llc runs, splits "min(a, b) <= x" in a loop into "a <= x || b <= x" if
  // the minimum is outside the loop. It does so for a signed minimum or maximum
  // that is compared as an unsigned number or after a zero extension, which is
  // wrong if a or b is negative. It knows only the intrinsics, not a select.
  void expandSignedMinMax(Function &F) {
    for (Instruction &I : make_early_inc_range(instructions(F))) {
      auto *Call = dyn_cast<MinMaxIntrinsic>(&I);
      if (!Call || !Call->isSigned()) continue;
      IRBuilder<> B(Call);
      Value *X = Call->getLHS(), *Y = Call->getRHS();
      Call->replaceAllUsesWith(B.CreateSelect(B.CreateICmp(Call->getPredicate(), X, Y), X, Y));
      Call->eraseFromParent();
    }
  }

  // Mojo's Int is signed, so "if i < 16" is a signed comparison. The kernel then
  // learns only the upper bound, and after a division it knows no lower one. If
  // it is known that no side is negative, the unsigned comparison has the same
  // result and gives the kernel both bounds. This has to follow
  // expandSignedMinMax: max(a, 0) is not negative, but a can be.
  void compareUnsigned(Function &F) {
    const NumberLimits Limits(F, &F == Entry ? xdpFrame() : nullptr);
    for (Instruction &I : instructions(F)) {
      auto *C = dyn_cast<ICmpInst>(&I);
      if (!C || !C->isSigned()) continue;
      // llc makes "x != 0" of "x >= 1" if it is unsigned, and from that Linux 6.6
      // learns no lower bound. So leave a test for zero signed.
      const bool Left = isa<ConstantInt>(C->getOperand(0));
      if (auto *Limit = dyn_cast<ConstantInt>(C->getOperand(Left ? 0 : 1))) {
        auto Fits = ConstantRange::makeExactICmpRegion(
            ICmpInst::getUnsignedPredicate(Left ? C->getSwappedPredicate() : C->getPredicate()),
            Limit->getValue());
        if (Fits.isSingleElement() || Fits.inverse().isSingleElement()) continue;
      }
      const SimplifyQuery Here(M.getDataLayout(), C);
      if (all_of(C->operands(), [&](const Value *V) {
            return Limits.isPacketLength(V) || isKnownNonNegative(V, Here);
          }))
        C->setPredicate(C->getUnsignedPredicate());
    }
  }

  // LLVM drops a limit that changes nothing, such as the mask in "n % 10 & 15"
  // or the check "n % 10 < 10". Up to Linux 6.18 the kernel knows nothing about
  // the result of a division and needs the limit. So hide from llc what it
  // knows, with an empty template.
  void hideDivisions(Function &F) {
    replaceDivisions(F, [](IRBuilder<> &B, Instruction &I) {
      Type *Wide = I.getType()->getIntegerBitWidth() > 32 ? B.getInt64Ty() : B.getInt32Ty();
      auto *Same = FunctionType::get(Wide, {Wide}, false);
      auto *Hidden = InlineAsm::get(Same, "", "=r,0", /*hasSideEffects=*/false);
      return B.CreateTrunc(B.CreateCall(Hidden, B.CreateZExt(&I, Wide)), I.getType());
    });
  }

  // The same for the passes that unroll loops. A template would count as a call
  // there, so that fewer loops are unrolled; an annotation costs nothing. The
  // analysis of loop counters looks through an annotation, but not through a
  // freeze. Other analyses do the opposite, so this takes both. A divided loop
  // counter stays visible, because it becomes a constant.
  void hideDivisionsOfInputs(Function &F) {
    replaceDivisions(F, [](IRBuilder<> &B, Instruction &I) -> Value * {
      if (!dependsOnInput(I)) return &I;
      Constant *None = ConstantPointerNull::get(B.getPtrTy());
      return B.CreateFreeze(B.CreateIntrinsic(Intrinsic::annotation, {I.getType(), B.getPtrTy()},
                                              {&I, None, None, B.getInt32(0)}));
    });
  }

  // compareUnsigned needs to know that a quotient is not negative.
  void showDivisions(Function &F) {
    for (Instruction &I : make_early_inc_range(instructions(F))) {
      auto *Call = dyn_cast<IntrinsicInst>(&I);
      if (!Call || Call->getIntrinsicID() != Intrinsic::annotation) continue;
      for (User *U : Call->users())
        if (isa<FreezeInst>(U)) U->replaceAllUsesWith(Call->getArgOperand(0));
      Call->replaceAllUsesWith(Call->getArgOperand(0));
      Call->eraseFromParent();
    }
  }

  void replaceDivisions(Function &F, function_ref<Value *(IRBuilder<> &, Instruction &)> Make) {
    for (Instruction &I : make_early_inc_range(instructions(F))) {
      if (I.getOpcode() != Instruction::UDiv && I.getOpcode() != Instruction::URem) continue;
      SmallVector<Use *, 8> Uses(make_pointer_range(I.uses()));
      IRBuilder<> B(I.getNextNode());
      Value *New = Make(B, I);
      for (Use *U : Uses) U->set(New);
    }
  }

  static bool dependsOnInput(Instruction &I) {
    SmallVector<Value *, 8> Work{&I};
    SmallPtrSet<Value *, 8> Seen;
    while (!Work.empty()) {
      Value *V = Work.pop_back_val();
      if (isa<Constant>(V) || !Seen.insert(V).second) continue;
      if (!isa<PHINode, BinaryOperator, CastInst, SelectInst, CmpInst, FreezeInst>(V)) return true;
      append_range(Work, cast<Instruction>(V)->operands());
    }
    return false;
  }

  // Whether V points into a map value or a local variable, as far as the
  // lowering can follow it.
  bool pointsIntoValue(const Value *V) {
    SmallVector<const Value *, 4> Work{V};
    SmallPtrSet<const Value *, 8> Seen;
    while (!Work.empty()) {
      V = getUnderlyingObject(Work.pop_back_val(), /*MaxLookup=*/0);
      if (isa<AllocaInst>(V) || !Seen.insert(V).second) continue;
      if (auto *C = dyn_cast<Constant>(V); C && C->isNullValue()) continue;
      if (auto *Call = dyn_cast<CallInst>(V)) {
        if (Call->getCalledOperand() == helperAddress(MapLookup)) continue;
        // Mojo makes a pointer of a number by an empty template.
        if (!Call->isInlineAsm() || Call->arg_size() != 1) return false;
        Work.push_back(Call->getArgOperand(0));
      } else if (auto *S = dyn_cast<SelectInst>(V)) {
        Work.append({S->getTrueValue(), S->getFalseValue()});
      } else if (isa<PHINode, CastInst, FreezeInst>(V)) {
        append_range(Work, cast<Instruction>(V)->operands());
      } else {
        return false;
      }
    }
    return true;
  }

  // Mojo computes the address of an element as early as it can, also before the
  // check of its index. The kernel refuses to add a number without bounds to an
  // address, even if the sum is used only after the check. So compute it in
  // each block that uses it. But leave an address into the packet: the check of
  // it holds for copies of the sum, not for the same sum made again.
  void addressWhereUsed(Function &F) {
    SmallVector<GetElementPtrInst *, 16> Early;
    for (Instruction &I : instructions(F))
      if (auto *G = dyn_cast<GetElementPtrInst>(&I); G && pointsIntoValue(G)) Early.push_back(G);
    // Users come after what they use, so this also moves an address that
    // another one is computed from.
    for (GetElementPtrInst *G : reverse(Early)) {
      SmallDenseMap<BasicBlock *, Instruction *> Copies;
      for (Use &U : make_early_inc_range(G->uses())) {
        auto *User = cast<Instruction>(U.getUser());
        BasicBlock *Block = User->getParent();
        if (Block == G->getParent() || isa<PHINode>(User)) continue;
        Instruction *&Copy = Copies[Block];
        if (!Copy) Copy = G->clone(), Copy->insertBefore(*Block, Block->getFirstInsertionPt());
        U.set(Copy);
      }
      if (G->use_empty()) G->eraseFromParent();
    }
  }

  // Mojo also computes a check as early as it can. If the number moves to the
  // stack before the branch, the kernel may not connect it with the check. So
  // compare numbers with constants right before the branch that asks.
  void checkWhereUsed(Function &F) {
    SmallVector<WeakTrackingVH, 8> Early;
    for (BasicBlock &Block : F) {
      auto *Branch = dyn_cast<BranchInst>(Block.getTerminator());
      if (!Branch || !Branch->isConditional()) continue;
      SmallVector<Use *, 4> Work{&Branch->getOperandUse(0)};
      while (!Work.empty()) {
        Use &U = *Work.pop_back_val();
        auto *I = dyn_cast<Instruction>(U);
        if (!I || I->getParent() == &Block) continue;
        const bool Joins = isa<SelectInst>(I) || I->isBitwiseLogicOp();
        if (!Joins && !(isa<ICmpInst>(I) && isa<ConstantInt>(I->getOperand(1)))) continue;
        Instruction *Copy = I->clone();
        Copy->insertBefore(cast<Instruction>(U.getUser())->getIterator());
        U.set(Copy);
        Early.push_back(I);
        if (Joins)
          for (Use &Part : Copy->operands()) Work.push_back(&Part);
      }
    }
    RecursivelyDeleteTriviallyDeadInstructionsPermissive(Early);
  }

  // The offset of V from the variable that all of V's sources point into.
  Value *offsetInVariable(Value *V, DenseMap<Value *, Value *> &Known) {
    if (Value *Offset = Known.lookup(V)) return Offset;
    auto *I = cast<Instruction>(V);
    IRBuilder<> B(I);
    if (auto *Phi = dyn_cast<PHINode>(I)) {
      auto *Offset = B.CreatePHI(B.getInt64Ty(), Phi->getNumIncomingValues());
      Known[V] = Offset;
      for (auto [From, Block] : zip(Phi->incoming_values(), Phi->blocks()))
        Offset->addIncoming(offsetInVariable(From, Known), Block);
      return Offset;
    }
    Value *Offset;
    if (auto *S = dyn_cast<SelectInst>(I)) {
      Value *Yes = offsetInVariable(S->getTrueValue(), Known);
      Offset = B.CreateSelect(S->getCondition(), Yes, offsetInVariable(S->getFalseValue(), Known));
    } else {
      auto *G = cast<GetElementPtrInst>(I);
      Offset = B.CreateAdd(offsetInVariable(G->getPointerOperand(), Known),
                           emitGEPOffset(&B, M.getDataLayout(), G));
    }
    return Known[V] = Offset;
  }

  // The backend adds with an "or" where the bits of an offset and of an aligned
  // variable's address cannot overlap. The kernel refuses that on an address.
  // An empty template hides what the backend knows about a variable offset; the
  // kernel still sees the register and its bounds.
  void hideStackOffsets(Function &F) {
    // The same happens to a choice between two elements, "a[5 if c else 3]":
    // make it the variable plus the chosen offset.
    SmallVector<Instruction *, 4> Choices;
    for (Instruction &I : instructions(F))
      if (isa<PHINode, SelectInst>(I) && I.getType()->isPointerTy()) Choices.push_back(&I);
    for (Instruction *I : Choices) {
      SmallVector<const Value *, 4> Objects;
      getUnderlyingObjects(I, Objects, /*LI=*/nullptr, /*MaxLookup=*/0);
      auto *A = dyn_cast<AllocaInst>(const_cast<Value *>(Objects[0]));
      if (!A || Objects.size() != 1) continue;
      DenseMap<Value *, Value *> Known{{A, ConstantInt::get(M.getContext(), APInt(64, 0))}};
      Value *Offset = offsetInVariable(I, Known);
      IRBuilder<> B(I->getParent(), isa<PHINode>(I) ? I->getParent()->getFirstInsertionPt()
                                                    : I->getIterator());
      I->replaceAllUsesWith(B.CreatePtrAdd(A, Offset));
    }
    for (Instruction *I : Choices)
      if (I->use_empty()) I->eraseFromParent();
    for (Instruction &I : make_early_inc_range(instructions(F))) {
      auto *G = dyn_cast<GetElementPtrInst>(&I);
      if (!G || G->hasAllConstantIndices()) continue;
      SmallVector<const Value *, 4> Objects;
      getUnderlyingObjects(G, Objects, /*LI=*/nullptr, /*MaxLookup=*/0);
      if (none_of(Objects, [](const Value *V) { return isa<AllocaInst>(V); })) continue;
      IRBuilder<> B(G);
      Value *Offset = emitGEPOffset(&B, M.getDataLayout(), G);
      auto *Same = FunctionType::get(B.getInt64Ty(), {B.getInt64Ty()}, false);
      Offset = B.CreateCall(InlineAsm::get(Same, "", "=r,0", /*hasSideEffects=*/false), Offset);
      G->replaceAllUsesWith(B.CreatePtrAdd(G->getPointerOperand(), Offset));
      G->eraseFromParent();
    }
  }

  // Old stack bytes can hold kernel addresses, and the kernel lets privileged
  // programs read them. Zero every variable that is still in memory: the copy
  // for a map operation where it is made, so that the backend can give several
  // of them the same place, and all others at the start. Return whether there
  // are such copies.
  bool clearStack(Function &F, ArrayRef<AllocaInst *> Locals) {
    bool AnyCopy = false;
    for (AllocaInst *A : Locals) {
      uint64_t Size = A->getAllocationSize(M.getDataLayout())->getFixedValue();
      if (!Size) continue;
      // Whole registers keep the block within the backend's 128 stores.
      if (Size >= 8) A->setAlignment(std::max(A->getAlign(), Align(8)));
      auto [First, Call] = operandCopy(*A);
      IRBuilder<> B(Call ? First : A->getNextNode());
      if (Call) B.CreateLifetimeStart(A);
      B.CreateMemSet(A, B.getInt8(0), Size, A->getAlign());
      if (Call) IRBuilder<>(Call->getNextNode()).CreateLifetimeEnd(A);
      AnyCopy |= Call != nullptr;
    }
    return AnyCopy;
  }

  // Unroll short loops with a constant number of rounds, by the same pass and
  // limits as clang -O2: completely or not at all. Linux 7.4 refuses some
  // loops over packet bytes that older kernels follow round by round. This
  // comes after the checks and the zeros, so that LLVM's limits decide neither
  // what is refused nor what an unset array element holds.
  void unrollLoops(Function &F) {
    // The unroller counts the rounds and the cost of loops in clang's form,
    // with the test at the end and without empty blocks. That form gains
    // nothing if no loop is unrolled, so try it on a copy. If one is, the
    // other loops of the function keep that form too. A stepped range stays a
    // loop: it carries a second value, whether its counter has wrapped, and
    // LLVM would need more passes to see that it never does.
    ValueToValueMapTy Copied;
    Function *Copy = CloneFunction(&F, Copied);
    bool Unrolled = false;
    LoopPassManager Prepare, Unroll;
    Prepare.addPass(LoopInstSimplifyPass());
    Prepare.addPass(LoopSimplifyCFGPass());
    Prepare.addPass(LoopRotatePass());
    Unroll.addPass(SimplifyCounters());
    Unroll.addPass(FullUnroll(Unrolled));
    FunctionPassManager FPM;
    FPM.addPass(createFunctionToLoopPassAdaptor(std::move(Prepare)));
    FPM.addPass(createFunctionToLoopPassAdaptor(std::move(Unroll)));
    runPasses(*Copy, FPM, Machine.get());
    if (Unrolled) {
      for (BasicBlock &Block : F) Block.dropAllReferences();
      while (!F.empty()) F.begin()->eraseFromParent();
      F.splice(F.begin(), Copy);
      for (auto [From, To] : zip(Copy->args(), F.args())) From.replaceAllUsesWith(&To);
    }
    Copy->eraseFromParent();
  }

  // Linux 6.6 refuses a loop whose last instruction runs on into the loop's
  // head instead of jumping to it. That cannot happen where the head comes
  // before the rest of its loop, as in this order, for loops with one entry.
  // The driver checks the object, and if the backend has changed the order it
  // runs it again with options that keep it.
  void putLoopHeadsFirst(Function &F) {
    removeUnreachableBlocks(F);
    ReversePostOrderTraversal<Function *> Order(&F);
    // Without a loop the author's order is as good.
    SmallPtrSet<const BasicBlock *, 16> Before;
    if (all_of(Order, [&](const BasicBlock *Block) {
          Before.insert(Block);
          return none_of(successors(Block), [&](auto *Next) { return Before.contains(Next); });
        }))
      return;
    for (BasicBlock *Block : Order) Block->moveAfter(&F.back());
  }

  // Remove the zeros that LLVM can show to be overwritten.
  void removeDeadStores(Function &F) {
    FunctionPassManager FPM;
    FPM.addPass(DSEPass());
    runPasses(F, FPM);
  }

  void emitLicenseAndMaps() {
    LLVMContext &C = M.getContext();
    Constant *Text = ConstantDataArray::getString(C, Spec.KernelLicense, true);
    auto *License = new GlobalVariable(M, Text->getType(), false,
        GlobalValue::ExternalLinkage, Text, "_license");
    License->setDSOLocal(true);
    License->setSection("license");
    License->setAlignment(Align(1));
    SmallVector<GlobalValue *, 8> Retained{License, Entry};
    for (MapFacts &X : Maps) {
      // A ring buffer has no key and no value.
      SmallVector<Type *, 4> Fields(X.KeyBytes ? 4 : 2, PointerType::getUnqual(C));
      auto *T = StructType::create(C, Fields, "mojobpf.map." + X.Name);
      X.Global = new GlobalVariable(M, T, false, GlobalValue::ExternalLinkage,
                                    ConstantAggregateZero::get(T), X.Name);
      X.Global->setSection(".maps");
      X.Global->setAlignment(M.getDataLayout().getABITypeAlign(T));
      Retained.push_back(X.Global);
    }
    appendToCompilerUsed(M, Retained);
  }

  Constant *helperAddress(unsigned ID) {
    LLVMContext &C = M.getContext();
    return ConstantExpr::getIntToPtr(ConstantInt::get(Type::getInt64Ty(C), ID),
                                     PointerType::getUnqual(C));
  }

  // Most slots are filled and passed to a map function within one block. As
  // long as two of them are not in use at the same time, they can have one
  // variable. It needs no zeros, because each fills it completely.
  void shareSlots() {
    // For each type of slot its variable, and the times when it is in use.
    MapVector<Type *, SmallVector<std::pair<Instruction *, Instruction *>, 8>> Times;
    MapVector<Type *, SmallVector<AllocaInst *, 8>> Slots;
    SmallVector<AllocaInst *, 16> All;
    for (Instruction &I : Entry->getEntryBlock())
      if (auto *A = dyn_cast<AllocaInst>(&I); A && SdkMemory.contains(A)) All.push_back(A);
    for (AllocaInst *A : reverse(All)) { // in the order of the program
      Type *T = A->getAllocatedType();
      auto [First, Call] = operandCopy(*A);
      const bool Filled = any_of(A->users(), [&](const User *U) {
        auto *S = dyn_cast<StoreInst>(U);
        return S && S->getPointerOperand() == A && S->getValueOperand()->getType() == T;
      });
      if (!Call || !Filled || any_of(Times[T], [&](auto &Other) {
            return First->getParent() == Other.first->getParent() &&
                   !Other.second->comesBefore(First) && !Call->comesBefore(Other.first);
          }))
        continue;
      Times[T].push_back({First, Call});
      Slots[T].push_back(A);
    }
    // Keys before values, at the front.
    for (auto &[T, Group] : reverse(Slots)) {
      AllocaInst *Shared = Group.front();
      Shared->moveBefore(Entry->getEntryBlock().begin());
      for (AllocaInst *A : drop_begin(Group)) {
        A->replaceAllUsesWith(Shared);
        SdkMemory.erase(A);
        A->eraseFromParent();
      }
      SharedSlots.insert(Shared);
    }
  }

  void lowerHandles() {
    for (auto [Handle, Map] : Handles) {
      Handle->replaceAllUsesWith(
          ConstantExpr::getPtrToInt(Maps[Map].Global, Type::getInt64Ty(M.getContext())));
      Handle->eraseFromParent();
    }
    // What a handle says about the kind of its map has been checked. The size
    // of a ring buffer too, but its assembly stays: it takes one instruction,
    // and without it objects would differ from those that version 1.0 builds.
    for (Instruction &I : make_early_inc_range(instructions(*Entry)))
      if (auto *Call = dyn_cast<CallInst>(&I);
          Call && readAssembly(*Call).Kind == SdkAssembly::KindTag) {
        Call->replaceAllUsesWith(Call->getArgOperand(0));
        Call->eraseFromParent();
      }
  }

  // The kernel does not clear a reserved record, and hands it to user space
  // whole. Return whether there is one.
  bool clearRecords() {
    bool Any = false;
    for (auto [Pointer, Size] : SdkMemory) {
      auto *Copy = dyn_cast<CallInst>(Pointer);
      if (!Copy) continue;
      IRBuilder<> B(const_cast<CallInst *>(Copy)->getNextNode());
      B.CreateMemSet(const_cast<CallInst *>(Copy), B.getInt8(0), Size, Align(8));
      Any = true;
    }
    return Any;
  }

  // The kernel takes keys and values by address. A struct already has one. An
  // integer is stored immediately before its call into a stack cell that LLVM
  // places, so one cell for each role and width is enough and no spill can
  // overlap it.
  // Read a number that the loader writes into the instruction. The
  // passthrough keeps LLVM from merging it with other calculations.
  void lowerFieldAccess(CallInst &Call) {
    const bool Reads = Call.arg_size();
    IRBuilder<> B(&Call);
    Type *Int = B.getInt32Ty();
    const StringRef Name = Reads ? StringRef(PidOffset) : StringRef(ScxExists);
    GlobalVariable *Field = M.getGlobalVariable(Name);
    if (!Field)
      Field = new GlobalVariable(M, Int, false, GlobalValue::ExternalLinkage, nullptr, Name);
    Value *Result = B.CreateIntrinsic(Intrinsic::bpf_passthrough, {Int, Int},
                                      {B.getInt32(Accesses++), B.CreateLoad(Int, Field)});
    if (Reads)
      Result = B.CreateAlignedLoad(Int, B.CreatePtrAdd(Call.getArgOperand(0),
                                   B.CreateZExt(Result, B.getInt64Ty())), Align(4));
    Call.replaceAllUsesWith(Result);
    Call.eraseFromParent();
  }

  void lowerMapCalls() {
    std::map<std::pair<StringRef, unsigned>, AllocaInst *> Cells;
    for (MapCall &C : MapCalls) {
      IRBuilder<> B(C.Call);
      auto InCell = [&](StringRef Role, Value *V) -> Value * {
        if (V->getType()->isPointerTy()) return V;
        const Align Natural(V->getType()->getIntegerBitWidth() / 8);
        AllocaInst *&Cell = Cells[{Role, V->getType()->getIntegerBitWidth()}];
        if (!Cell) {
          // Found anew each time: the first instruction may be a map call,
          // which this loop erases.
          BasicBlock &Block = Entry->getEntryBlock();
          IRBuilder<> Top(&Block, Block.begin());
          Cell = Top.CreateAlloca(V->getType(), nullptr, "mojobpf." + Role);
          Cell->setAlignment(Natural);
        }
        B.CreateAlignedStore(V, Cell, Natural);
        return Cell;
      };
      SmallVector<Value *, 4> Arguments{Maps[C.Map].Global,
                                        InCell("key", C.Call->getArgOperand(0))};
      if (C.Helper == MapUpdate) {
        Arguments.push_back(InCell("value", C.Call->getArgOperand(1)));
        Arguments.push_back(C.Call->getArgOperand(2));
      }
      SmallVector<Type *, 4> Types;
      for (Value *V : Arguments) Types.push_back(V->getType());
      auto *New = B.CreateCall(FunctionType::get(B.getInt64Ty(), Types, false),
                               helperAddress(C.Helper), Arguments);
      New->takeName(C.Call);
      C.Call->replaceAllUsesWith(New);
      C.Call->eraseFromParent();
      C.Call = New;
    }
  }
};
} // namespace

Expected<GeneralSpec> readGeneralSpec(StringRef JSON) {
  auto Bad = [](const Twine &Why) {
    return compilerError("MBPF202", "adapter.request", Why.str(), "spec",
                         "supply the complete version-1 general specification");
  };
  auto Parsed = json::parse(JSON);
  if (!Parsed) return Bad("the specification is not JSON: " + toString(Parsed.takeError()));
  const json::Object *O = Parsed->getAsObject();
  if (!O) return Bad("the specification is not an object");
  GeneralSpec Spec;
  auto Subprograms = O->getBoolean("subprograms");
  const json::Array *Declared = O->getArray("maps");
  if (O->getInteger("schema_version") != 1 || !Subprograms || !Declared || O->size() != 7)
    return Bad("the specification has missing, unknown or unsupported fields");
  Spec.Subprograms = *Subprograms;
  for (const json::Value &Row : *Declared) {
    const json::Object *Map = Row.getAsObject();
    MapFacts X;
    auto Name = Map ? Map->getString("name") : std::nullopt;
    auto Number = [&](StringRef Field, auto &Target, uint64_t Largest) {
      auto N = Map->getInteger(Field);
      if (!N || *N < 0 || uint64_t(*N) > Largest) return false;
      Target = *N;
      return true;
    };
    if (!Name || Map->size() != 5 || !Number("type", X.Type, RingType) ||
        !Number("key_bytes", X.KeyBytes, MaxFrame) ||
        !Number("value_bytes", X.ValueBytes, MaxValueBytes) ||
        !Number("max_entries", X.MaxEntries, UINT32_MAX) || !X.MaxEntries ||
        !isIdentifier(*Name) || Name->size() > MaxMapName ||
        (X.Type == RingType ? X.KeyBytes || X.ValueBytes || !isPowerOf2_64(X.MaxEntries) ||
                                  X.MaxEntries % 4096
                            : kindName(X.Type) == "ringbuf" || !X.KeyBytes || !X.ValueBytes))
      return Bad("a map of the specification is malformed");
    X.Name = Name->str();
    X.Kind = kindName(X.Type);
    Spec.Maps.push_back(X);
  }
  for (auto [Field, Target] : {std::pair<StringRef, std::string *>{"entry", &Spec.Entry},
                               {"program_type", &Spec.ProgramType}, {"section", &Spec.Section},
                               {"kernel_license", &Spec.KernelLicense}}) {
    auto Text = O->getString(Field);
    if (!Text || Text->empty() || Text->contains('\0'))
      return Bad("the field '" + Field + "' is not a non-empty string");
    *Target = Text->str();
  }
  if (!isIdentifier(Spec.Entry)) return Bad("the entry is not an identifier");
  if (!findContext(Spec.ProgramType, Spec.Section))
    return Bad("nothing is known about the context of program type '" + Spec.ProgramType +
               "' with section '" + Spec.Section + "'");
  return Spec;
}

void recordInputLines(Module &M, const AsmParserContext &Context) {
  StripDebugInfo(M);
  DIBuilder B(M);
  auto *File = B.createFile("input", "");
  B.createCompileUnit(dwarf::DW_LANG_Mojo, File, "input lines", false, "", 0);
  auto *Type = B.createSubroutineType(B.getOrCreateTypeArray({}));
  for (Function &F : M) {
    auto Header = Context.getFunctionLocation(&F);
    if (F.isDeclaration() || !Header) continue;
    // The parser counts lines from zero.
    const unsigned Line = Header->Start.Line + 1;
    auto *Scope = B.createFunction(File, F.getName(), "", File, Line, Type, Line,
                                   DINode::FlagZero, DISubprogram::SPFlagDefinition);
    F.setSubprogram(Scope);
    for (Instruction &I : instructions(F))
      if (auto At = Context.getInstructionLocation(&I))
        I.setDebugLoc(DILocation::get(M.getContext(), At->Start.Line + 1, 0, Scope));
  }
  B.finalize();
}

Error optimizeForTest(Module &M) {
  const GeneralSpec None;
  GeneralLowering Lowering(M, None);
  if (auto E = Lowering.createMachine()) return E;
  for (Function &F : M)
    if (!F.isDeclaration()) Lowering.optimize(F, /*HasLocals=*/true, /*HasCopies=*/true);
  return Error::success();
}

Error lowerGeneral(Module &M, const GeneralSpec &Spec, json::Object &Report) {
  return GeneralLowering(M, Spec).run(Report);
}
} // namespace mojobpf
