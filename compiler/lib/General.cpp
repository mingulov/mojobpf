// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// One lowering for every program whose maps are declared in its source.
//
// The order is: simplify, check, lower. Nothing the checks established is
// invalidated by the lowering, because no optimization runs in between.
//
//   simplify    one-lane vectors become scalars, locals become values
//   check       functions, calls, map facts, instructions, module data,
//               stack size, kernel addresses
//   lower       target, license, maps, map operations, helpers, map BTF
#include "mojobpf/General.h"
#include "mojobpf/Lowering.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/ADT/StringSwitch.h"
#include "llvm/Analysis/ValueTracking.h"
#include "llvm/BinaryFormat/Dwarf.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DIBuilder.h"
#include "llvm/IR/DebugInfo.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Verifier.h"
#include "llvm/MC/TargetRegistry.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/KnownBits.h"
#include "llvm/Support/TargetSelect.h"
#include "llvm/Target/TargetMachine.h"
#include "llvm/TargetParser/Triple.h"
#include "llvm/Transforms/Scalar/SROA.h"
#include "llvm/Transforms/Scalar/Scalarizer.h"
#include "llvm/Transforms/Utils/Local.h"
#include "llvm/Transforms/Utils/ModuleUtils.h"
#include <map>

using namespace llvm;
namespace mojobpf {
namespace {

// Kernel limits: BPF_OBJ_NAME_LEN minus the NUL, MAX_USED_MAPS and
// MAX_BPF_STACK.
constexpr unsigned MaxMapName = 15, MaxMaps = 64, MaxFrame = 512;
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

struct MapFacts {
  std::string Name;
  StringRef Kind;
  unsigned Type = 0;
  uint64_t KeyBytes = 0, ValueBytes = 0, MaxEntries = 0;
  GlobalVariable *Global = nullptr;

  bool sameFacts(const MapFacts &O) const {
    return Type == O.Type && KeyBytes == O.KeyBytes && ValueBytes == O.ValueBytes &&
           MaxEntries == O.MaxEntries;
  }
  std::string describe() const {
    return formatv("{0} with {1}-byte keys, {2}-byte values and {3} entries", Kind,
                   KeyBytes, ValueBytes, MaxEntries);
  }
};

struct KindRow { StringLiteral Name; unsigned Type; bool Array; };
constexpr KindRow Kinds[] = {{"array", 2, true}, {"percpu_array", 6, true},
                             {"hash", 1, false}, {"lru_hash", 9, false},
                             {"percpu_hash", 5, false}};

enum HelperID : unsigned { MapLookup = 1, MapUpdate = 2, MapDelete = 3 };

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
  auto IntegerSize = [](StringRef Text, uint64_t &Bytes) {
    return !Text.getAsInteger(10, Bytes) && isPowerOf2_64(Bytes) && Bytes <= 8;
  };
  if (!IntegerSize(Fields[1], M.KeyBytes) || !IntegerSize(Fields[2], M.ValueBytes))
    return refuse("MBPF335", "map '" + Name + "' has a key of " + Fields[1] +
                  " bytes and a value of " + Fields[2] + " bytes",
                  "use integer keys and values of 1, 2, 4 or 8 bytes", At);
  if (Kind->Array && M.KeyBytes != 4)
    return refuse("MBPF335", "map '" + Name + "' is an array with a key of " +
                  Fields[1] + " bytes", "use UInt32 keys for array maps", At);
  return MapOperation{Helper, M};
}

// --- helpers without a map -----------------------------------------------

// Parameters: 'p' pointer, 'i' 32-bit integer, 'l' 64-bit integer. Every
// helper returns a 64-bit integer.
struct HelperRow { StringLiteral Symbol; unsigned ID; StringLiteral Parameters; };
constexpr HelperRow Helpers[] = {
    {"__mojobpf_ktime_get_ns_v1", 5, ""},
    {"__mojobpf_get_smp_processor_id_v1", 8, ""},
    {"__mojobpf_skb_store_bytes_v1", 9, "pipil"},
    {"__mojobpf_get_pid_tgid_v1", 14, ""},
    {"__mojobpf_skb_load_bytes_v1", 26, "pipi"},
};

bool matches(const CallInst &C, StringRef Parameters) {
  if (!C.getType()->isIntegerTy(64) || C.arg_size() != Parameters.size() ||
      C.hasOperandBundles())
    return false;
  return all_of(zip(C.args(), Parameters), [](auto Pair) {
    Type *T = std::get<0>(Pair)->getType();
    char P = std::get<1>(Pair);
    return P == 'p' ? T->isPointerTy() : T->isIntegerTy(P == 'i' ? 32 : 64);
  });
}

// The 1.0 map interface: handles and slots with fixed names and offsets.
bool isOldMapSymbol(StringRef Name) {
  return StringSwitch<bool>(Name)
      .Cases({"__mojobpf_lookup_v1", "__mojobpf_update_v1", "__mojobpf_delete_elem_v1"}, true)
      .StartsWith("__mojobpf_ringbuf_", true).Default(false);
}
bool isOldMapAssembly(StringRef Text) {
  return Text.starts_with("r0 = mojobpf_map") || Text.starts_with("r0 = r10\n");
}
Error refuseOldMaps(const Instruction *At) {
  return refuse("MBPF337", "the program declares maps in its source and also uses the "
                "1.0 map interface (MapHandle, key_slot, RingbufHandle and the like)",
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
                "work on its integer fields one by one", &At);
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

void simplify(Module &M) {
  LoopAnalysisManager LAM;
  FunctionAnalysisManager FAM;
  CGSCCAnalysisManager CAM;
  ModuleAnalysisManager MAM;
  PassBuilder PB;
  PB.registerModuleAnalyses(MAM);
  PB.registerCGSCCAnalyses(CAM);
  PB.registerFunctionAnalyses(FAM);
  PB.registerLoopAnalyses(LAM);
  PB.crossRegisterProxies(LAM, FAM, CAM, MAM);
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
    FPM.run(F, FAM);
  }
}

// --- kernel addresses ----------------------------------------------------

// Which addresses can be part of a value. A value is a set of these, one for
// every path it may come from. Packet pointers are separate because the
// difference of two of them is a length, which is ordinary data; Negated is
// the intermediate "number - packet pointer" of such a difference. Whatever is
// computed from the context stays Context, because loads from it are special.
enum Origin : uint8_t { Number = 1, Packet = 2, Negated = 4, Context = 8, Address = 16 };

class AddressFlow {
public:
  AddressFlow(Function &Entry, Function *Sub, StringRef ProgramType)
      : Entry(Entry), Sub(Sub), DL(Entry.getParent()->getDataLayout()) {
    if (ProgramType == "xdp") PacketWords = {0, 4, 8};
    if (ProgramType == "tc") PacketWords = {76, 80, 140}, SocketWord = 168;
    Origins[Entry.getArg(0)] = Context;
    // The sets only grow and each has five members, so this terminates.
    for (bool Changed = true; Changed;) {
      Changed = false;
      for (Function *F : {&Entry, Sub})
        if (F) for (Instruction &I : instructions(*F)) Changed |= visit(I);
    }
  }
  bool mayBeAddress(const Value *V) const { return of(V) & ~Number; }
  bool mayBeContext(const Value *V) const { return of(V) & Context; }

private:
  Function &Entry;
  Function *Sub;
  const DataLayout &DL;
  SmallVector<int64_t, 3> PacketWords;
  std::optional<int64_t> SocketWord;
  DenseMap<const Value *, uint8_t> Origins;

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
    for (uint8_t X = 1; X <= Address; X <<= 1)
      for (uint8_t Y = 1; Y <= Address; Y <<= 1)
        if ((A & X) && (B & Y)) Out |= R(X, Y);
    return Out;
  }
  static uint8_t other(uint8_t X, uint8_t Y) {
    return (X | Y) == Number ? Number : (X | Y) & Context ? Context : Address;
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
    auto *Disjoint = dyn_cast<PossiblyDisjointInst>(&I);
    if (I.getOpcode() == Instruction::Add || (Disjoint && Disjoint->isDisjoint()))
      return combine(A, B, sum);
    if (I.getOpcode() == Instruction::Sub)
      return combine(A, B, [](uint8_t X, uint8_t Y) { return sum(X, negate(Y)); });
    if (I.getOpcode() == Instruction::Xor && C && C->isMinusOne()) // -X - 1
      return combine(A, Number, [](uint8_t X, uint8_t) { return negate(X); });
    return combine(A, B, other);
  }
  uint8_t load(const LoadInst &I) const {
    // No address is ever stored, so memory holds numbers; the context is
    // the one place from which the kernel hands out addresses.
    uint8_t From = of(I.getPointerOperand());
    if (!(From & Context)) return From ? Number : 0;
    APInt Offset(64, 0);
    const Value *Base = I.getPointerOperand()->stripAndAccumulateConstantOffsets(DL, Offset, true);
    if (Base != Entry.getArg(0)) return Address;
    int64_t Begin = Offset.getSExtValue();
    int64_t End = Begin + int64_t(DL.getTypeStoreSize(I.getType()).getFixedValue());
    if (SocketWord && Begin < *SocketWord + 8 && End > *SocketWord) return Address;
    return any_of(PacketWords, [&](int64_t W) { return Begin < W + 4 && End > W; })
               ? Packet : Number;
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
    return add(&C, Callee && Callee->getName().starts_with("__mojobpf_map_lookup_")
                       ? Address : Number);
  }
  bool visit(const Instruction &I) {
    if (I.getType()->isVoidTy()) return false;
    if (auto *C = dyn_cast<CallInst>(&I)) return visitCall(*C);
    if (auto *L = dyn_cast<LoadInst>(&I)) return add(&I, load(*L));
    if (auto *B = dyn_cast<BinaryOperator>(&I)) return add(&I, binary(*B));
    if (isa<CmpInst>(I)) return add(&I, Number);
    if (isa<AllocaInst>(I)) return add(&I, Address);
    if (isa<CastInst>(I) || isa<FreezeInst>(I)) return add(&I, of(I.getOperand(0)));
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

// --- the program ---------------------------------------------------------

class GeneralLowering {
public:
  GeneralLowering(Module &M, const GeneralSpec &Spec) : M(M), Spec(Spec) {}

  Error run(json::Object &Report) {
    if (auto E = selectFunctions()) return E;
    simplify(M);
    if (auto E = checkCalls()) return E;
    for (Function *F : functions())
      for (Instruction &I : instructions(*F))
        if (auto E = checkInstruction(I)) return E;
    if (auto E = checkModuleData()) return E;
    if (auto E = checkFrames()) return E;
    if (auto E = checkAddresses()) return E;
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
  struct MapCall { CallInst *Call; unsigned Helper; size_t Map; };
  SmallVector<MapCall, 16> MapCalls;
  SmallVector<std::pair<CallInst *, unsigned>, 8> HelperCalls;

  SmallVector<Function *, 2> functions() const {
    SmallVector<Function *, 2> Out{Entry};
    if (Sub) Out.push_back(Sub);
    return Out;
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
    if (M.getNamedValue(X.Name) || X.Name == "_license")
      return refuse("MBPF336", "'" + X.Name + "' names a map and another symbol of the object",
                    "give the map another name", &At);
    if (Maps.size() == MaxMaps)
      return refuse("MBPF335", "the program uses more than 64 maps, the kernel's limit",
                    "merge maps or split the program", &At);
    Maps.push_back(X);
    return Maps.size() - 1;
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
      if (isOldMapAssembly(A->getAsmString())) return refuseOldMaps(&Call);
      return refuse("MBPF306", "inline assembly outside the SDK has no BPF meaning",
                    "use the SDK helper and packet functions", &Call);
    }
    Function *Callee = Call.getCalledFunction();
    if (!Callee)
      return refuse("MBPF303", "an indirect call has no BPF implementation",
                    "call SDK functions by name", &Call);
    StringRef Name = Callee->getName();
    if (Callee == Sub) return Error::success();
    if (isOldMapSymbol(Name)) return refuseOldMaps(&Call);
    if (Name.starts_with("__mojobpf_core_"))
      return refuse("MBPF303", "CO-RE field access does not work with maps declared in the source",
                    "keep the CO-RE program on the 1.0 map interface", &Call);
    const HelperRow *Helper = find_if(Helpers, [&](const HelperRow &H) { return H.Symbol == Name; });
    bool IsMap = Name.starts_with(MapPrefix), IsHelper = Helper != std::end(Helpers);
    if (!IsMap && !IsHelper)
      return refuse("MBPF303", "the call to '" + displayName(*Callee) + "' has no BPF implementation",
                    "use the helper functions of the SDK; allocation, printing and "
                    "exceptions need a userspace runtime", &Call);
    if (Call.getFunction() == Sub)
      return refuse("MBPF303", "a function that is not inlined uses a map or helper",
                    "move the map access to the entry or remove @no_inline", &Call);
    if (IsHelper) {
      if (!matches(Call, Helper->Parameters))
        return refuse("MBPF313", "'" + Name + "' is called with the wrong operands",
                      "use the SDK function for this helper", &Call);
      HelperCalls.push_back({&Call, Helper->ID});
      return Error::success();
    }
    auto Operation = parseMapSymbol(Name, &Call);
    if (!Operation) return Operation.takeError();
    const MapFacts &Facts = Operation->Facts;
    auto Holds = [&](unsigned Argument, uint64_t Bytes) {
      return Call.getArgOperand(Argument)->getType()->isIntegerTy(Bytes * 8);
    };
    bool Update = Operation->Helper == MapUpdate;
    if (!Call.getType()->isIntegerTy(64) || Call.arg_size() != (Update ? 3 : 1) ||
        !Holds(0, Facts.KeyBytes) || (Update && (!Holds(1, Facts.ValueBytes) || !Holds(2, 8))))
      return refuse("MBPF313", "an operation on map '" + Facts.Name +
                    "' does not pass the declared key and value types",
                    "use the map types of mojobpf.maps with integer keys and values", &Call);
    auto Index = registerMap(Facts, Call);
    if (!Index) return Index.takeError();
    MapCalls.push_back({&Call, Operation->Helper, *Index});
    return Error::success();
  }

  Error checkInstruction(const Instruction &I) {
    if (!I.getType()->isVoidTy() && !isScalar(I.getType())) return refuseType(I.getType(), I);
    for (const Use &U : I.operands()) {
      Type *T = U->getType();
      if (T->isMetadataTy() || T->isLabelTy() || (isa<CallBase>(I) && isa<InlineAsm>(U))) continue;
      if (!isScalar(T)) return refuseType(T, I);
      if (isa<UndefValue>(U))
        return refuse("MBPF311", "a value is used before it is set",
                      "set every variable on every path before its first use", &I);
    }
    switch (I.getOpcode()) {
    case Instruction::Ret: case Instruction::Br: case Instruction::Switch:
    case Instruction::Add: case Instruction::Sub: case Instruction::Mul:
    case Instruction::UDiv: case Instruction::URem:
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
      return Error::success();
    case Instruction::SDiv: case Instruction::SRem:
      return refuse("MBPF321", "signed division has no BPF v3 instruction",
                    "divide unsigned values, or shift right to divide by a power of two", &I);
    case Instruction::Load:
      return cast<LoadInst>(I).isSimple() ? Error::success() : refuseOrdering(I);
    case Instruction::Store:
      return cast<StoreInst>(I).isSimple() ? Error::success() : refuseOrdering(I);
    case Instruction::AtomicRMW: case Instruction::AtomicCmpXchg: case Instruction::Fence:
      return refuseOrdering(I);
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
    return refuse("MBPF322", "atomic and volatile memory access is not supported",
                  "use ordinary loads and stores, or a per-CPU map for exact counts", &I);
  }

  Error checkIntrinsic(const IntrinsicInst &I) {
    switch (I.getIntrinsicID()) {
    case Intrinsic::umin: case Intrinsic::umax: case Intrinsic::smin: case Intrinsic::smax:
    case Intrinsic::abs: case Intrinsic::bswap: case Intrinsic::bitreverse:
    case Intrinsic::ctpop: case Intrinsic::ctlz: case Intrinsic::fshl: case Intrinsic::fshr:
    case Intrinsic::uadd_sat: case Intrinsic::usub_sat:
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

  Error checkFrames() {
    for (Function *F : functions()) {
      uint64_t Total = 0, Largest = 0;
      const AllocaInst *Biggest = nullptr;
      for (const Instruction &I : instructions(*F))
        if (auto *A = dyn_cast<AllocaInst>(&I)) {
          uint64_t Size = A->getAllocationSize(M.getDataLayout())->getFixedValue();
          Total = SaturatingAdd(Total, Size);
          if (Size > Largest) Largest = Size, Biggest = A;
        }
      if (Total <= MaxFrame) continue;
      return refuse("MBPF310", "local variables need " + Twine(Total) +
                    " bytes of stack; BPF has 512",
                    "keep large data in a map, for example a per-CPU array with one entry",
                    Biggest);
    }
    return Error::success();
  }

  Error checkAddresses() {
    AddressFlow Flow(*Entry, Sub, Spec.ProgramType);
    constexpr StringLiteral Remedy =
        "use a length (packet_len), an offset or the bytes at the address instead";
    auto Stored = [&](const Instruction &I) {
      return refuse("MBPF316", "a kernel address would be stored as data", Remedy, &I);
    };
    for (Function *F : functions())
      for (const Instruction &I : instructions(*F)) {
        if (auto *S = dyn_cast<StoreInst>(&I); S && Flow.mayBeAddress(S->getValueOperand()))
          return Stored(I);
        if (auto *S = dyn_cast<MemSetInst>(&I); S && Flow.mayBeAddress(S->getValue()))
          return Stored(I);
        // A copy out of the context could carry its packet pointers.
        if (auto *T = dyn_cast<MemTransferInst>(&I); T && Flow.mayBeContext(T->getRawSource()))
          return Stored(I);
        if (auto *R = dyn_cast<ReturnInst>(&I);
            R && F == Entry && Flow.mayBeAddress(R->getReturnValue()))
          return refuse("MBPF316", "the program would return a kernel address", Remedy, &I);
      }
    for (const MapCall &C : MapCalls)
      for (const Use &U : C.Call->args())
        if (Flow.mayBeAddress(U))
          return refuse("MBPF316", "a kernel address would be used as a key, value or flag of map '" +
                        Maps[C.Map].Name + "'", Remedy, C.Call);
    return Error::success();
  }

  // --- lowering ----------------------------------------------------------

  Error lower() {
    if (auto E = retarget()) return E;
    defineShiftCounts();
    emitLicenseAndMaps();
    lowerMapCalls();
    for (auto [Call, ID] : HelperCalls) Call->setCalledOperand(helperAddress(ID));
    for (Function &F : make_early_inc_range(M)) {
      if (!F.isDeclaration() || F.isIntrinsic()) continue;
      if (!F.use_empty()) return internal("'" + F.getName() + "' still has uses");
      F.eraseFromParent();
    }
    if (!Maps.empty()) {
      SmallVector<MapDescription, 8> Rows;
      for (const MapFacts &X : Maps)
        Rows.push_back({X.Global, X.Type, X.MaxEntries, unsigned(X.KeyBytes),
                        unsigned(X.ValueBytes)});
      describeMaps(M, Rows);
    }
    std::string Text;
    raw_string_ostream OS(Text);
    if (verifyModule(M, &OS)) return internal("the lowered module is malformed: " + Text);
    return Error::success();
  }

  Error retarget() {
    LLVMInitializeBPFTargetInfo();
    LLVMInitializeBPFTarget();
    LLVMInitializeBPFTargetMC();
    const Triple Target("bpfel-unknown-none");
    std::string Problem;
    const auto *BPF = TargetRegistry::lookupTarget(Target, Problem);
    if (!BPF) return internal("LLVM has no BPF target: " + Problem);
    std::unique_ptr<TargetMachine> Machine(
        BPF->createTargetMachine(Target, "v3", "", TargetOptions(), Reloc::Static));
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

  // LLVM gives no meaning to a shift by the width or more; BPF uses the low
  // bits of the count. State that wherever the count is not known to fit.
  void defineShiftCounts() {
    for (Function *F : functions())
      for (Instruction &I : instructions(*F)) {
        if (!I.isShift() || isa<ConstantInt>(I.getOperand(1))) continue;
        unsigned Width = I.getType()->getIntegerBitWidth();
        if (computeKnownBits(I.getOperand(1), M.getDataLayout()).getMaxValue().ult(Width) ||
            !isPowerOf2_32(Width))
          continue;
        IRBuilder<> B(&I);
        I.setOperand(1, B.CreateAnd(I.getOperand(1), Width - 1));
      }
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
      SmallVector<Type *, 4> Fields(4, PointerType::getUnqual(C));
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

  // The kernel takes keys and values by address. Each is stored immediately
  // before its call into a stack cell that LLVM places, so one cell for each
  // role and width is enough and no spill can overlap it.
  void lowerMapCalls() {
    std::map<std::pair<StringRef, unsigned>, AllocaInst *> Cells;
    for (const MapCall &C : MapCalls) {
      IRBuilder<> B(C.Call);
      auto InCell = [&](StringRef Role, Value *V) {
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
  if (O->getInteger("schema_version") != 1 || !Subprograms || O->size() != 6)
    return Bad("the specification has missing, unknown or unsupported fields");
  Spec.Subprograms = *Subprograms;
  for (auto [Field, Target] : {std::pair<StringRef, std::string *>{"entry", &Spec.Entry},
                               {"program_type", &Spec.ProgramType}, {"section", &Spec.Section},
                               {"kernel_license", &Spec.KernelLicense}}) {
    auto Text = O->getString(Field);
    if (!Text || Text->empty() || Text->contains('\0'))
      return Bad("the field '" + Field + "' is not a non-empty string");
    *Target = Text->str();
  }
  if (!isIdentifier(Spec.Entry)) return Bad("the entry is not an identifier");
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

Error lowerGeneral(Module &M, const GeneralSpec &Spec, json::Object &Report) {
  return GeneralLowering(M, Spec).run(Report);
}
} // namespace mojobpf
