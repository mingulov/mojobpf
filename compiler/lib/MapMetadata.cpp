// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// The debug types from which the backend writes map BTF and CO-RE relocations.
#include "mojobpf/Lowering.h"
#include "llvm/BinaryFormat/Dwarf.h"
#include "llvm/IR/DIBuilder.h"
#include "llvm/IR/DebugInfoMetadata.h"

using namespace llvm;
namespace mojobpf {
namespace {
constexpr StringLiteral MetadataProducer = "MojoBPF typed LLVM adapter; source producer binding is external";
constexpr StringLiteral MetadataFile = "mojobpf-generated-map";
} // namespace

static StringRef mapBtfName(unsigned Type) {
  switch (Type) {
  case 1: return "mojobpf_hash_map";
  case 5: return "mojobpf_percpu_hash_map";
  case 6: return "mojobpf_percpu_map";
  case 9: return "mojobpf_lru_map";
  case 27: return "mojobpf_ringbuf_map";
  default: return "mojobpf_array_map";
  }
}

void describeMaps(Module &M, ArrayRef<MapDescription> Maps) {
  const DataLayout &DL = M.getDataLayout();
  const unsigned PointerBits = DL.getPointerSizeInBits(0);
  const unsigned PointerAlign = DL.getPointerABIAlignment(0).value() * 8;
  DIBuilder Builder(M);
  // This file describes adapter-generated metadata, not original source
  // line information. No source filename, subprogram or line is invented.
  auto *File = Builder.createFile(MetadataFile, "");
  auto *CU = Builder.createCompileUnit(dwarf::DW_LANG_Mojo, File, MetadataProducer,
                                       false, "", 0);
  auto *Int = Builder.createBasicType("int", 32, dwarf::DW_ATE_signed);
  auto Pointer = [&](DIType *Base) {
    return Builder.createPointerType(Base, PointerBits, PointerAlign);
  };
  auto Number = [&](uint64_t Count) {
    return Pointer(Builder.createArrayType(32 * Count, 32, Int,
        Builder.getOrCreateArray({Builder.getOrCreateSubrange(0, int64_t(Count))})));
  };
  auto Integer = [&](unsigned Bytes) {
    return Pointer(Builder.createBasicType(("UInt" + Twine(Bytes * 8)).str(), Bytes * 8,
                                           dwarf::DW_ATE_unsigned));
  };
  for (const MapDescription &Map : Maps) {
    auto *T = cast<StructType>(Map.Global->getValueType());
    const StructLayout *Layout = DL.getStructLayout(T);
    const unsigned Align = DL.getABITypeAlign(T).value() * 8;
    SmallVector<std::pair<StringRef, DIType *>, 4> Fields{
        {"type", Number(Map.Type)}, {"max_entries", Number(Map.MaxEntries)}};
    // Ring buffers bind no key and no value.
    auto IsInteger = [](unsigned Bytes) { return isPowerOf2_32(Bytes) && Bytes <= 8; };
    if (Map.KeyBytes && IsInteger(Map.KeyBytes) && IsInteger(Map.ValueBytes)) {
      Fields.push_back({"key", Integer(Map.KeyBytes)});
      Fields.push_back({"value", Integer(Map.ValueBytes)});
    } else if (Map.KeyBytes) {
      // The loader takes types for both or for neither. A size says all that
      // is known about a struct.
      Fields.push_back({"key_size", Number(Map.KeyBytes)});
      Fields.push_back({"value_size", Number(Map.ValueBytes)});
    }
    SmallVector<Metadata *, 4> Members;
    for (auto [Index, Field] : enumerate(Fields))
      Members.push_back(Builder.createMemberType(CU, Field.first, File, 0, PointerBits,
          PointerAlign, Layout->getElementOffsetInBits(Index), DINode::FlagZero, Field.second));
    auto *Type = Builder.createStructType(CU, mapBtfName(Map.Type), File, 0,
        DL.getTypeAllocSize(T).getFixedValue() * 8, Align, DINode::FlagZero, nullptr,
        Builder.getOrCreateArray(Members));
    StringRef Name = Map.Global->getName();
    Map.Global->addDebugInfo(Builder.createGlobalVariableExpression(CU, Name, Name, File, 0,
        Type, false, true, Builder.createExpression(), nullptr, nullptr, Align));
  }
  if (!M.getModuleFlag("Debug Info Version"))
    M.addModuleFlag(Module::Warning, "Debug Info Version", DEBUG_METADATA_VERSION);
  Builder.finalize();
}

void describeFields(Module &M, Function &Entry) {
  DIBuilder Builder(M);
  auto *File = Builder.createFile(MetadataFile, "");
  auto *CU = Builder.createCompileUnit(dwarf::DW_LANG_Mojo, File, MetadataProducer, false, "", 0);
  auto *Int = Builder.createBasicType("int", 32, dwarf::DW_ATE_signed);
  auto *Word = Builder.createBasicType("unsigned long long", 64, dwarf::DW_ATE_unsigned);
  auto Words = [&](unsigned Count) {
    return Builder.createArrayType(64 * Count, 0, Word,
        Builder.getOrCreateArray({Builder.getOrCreateSubrange(0, Count)}));
  };
  // The loader looks for the names and types of the members. Sizes and the
  // members between them are made up.
  auto Struct = [&](StringRef Name, ArrayRef<std::pair<StringRef, DIType *>> Fields) {
    SmallVector<Metadata *, 5> Members;
    uint64_t Bits = 0;
    for (auto [Field, Type] : Fields) {
      Members.push_back(Builder.createMemberType(CU, Field, File, 0, Type->getSizeInBits(), 0,
                                                 Bits, DINode::FlagZero, Type));
      Bits += Type->getSizeInBits();
    }
    return Builder.createStructType(CU, Name, File, 0, Bits, 0, DINode::FlagZero, nullptr,
                                    Builder.getOrCreateArray(Members));
  };
  auto *Task = Struct("task_struct", {{"__before", Words(4)}, {"pid", Int}, {"tgid", Int},
                                      {"__between", Words(8)}, {"scx", Struct("scx", {{"__w", Words(26)}})}});
  for (StringRef Name : {PidOffset, ScxExists})
    if (auto *Field = M.getGlobalVariable(Name)) {
      Field->addMetadata(LLVMContext::MD_preserve_access_index, *Task);
      Field->addAttribute("btf_ama");
    }
  auto *Context = Builder.createPointerType(nullptr, 64);
  auto *Type = Builder.createSubroutineType(Builder.getOrCreateTypeArray({Int, Context}));
  auto *Described = Builder.createFunction(File, Entry.getName(), Entry.getName(), File, 0, Type, 0,
                                           DINode::FlagPrototyped, DISubprogram::SPFlagDefinition);
  Builder.createParameterVariable(Described, "ctx", 1, File, 0, Context, true, DINode::FlagZero);
  Entry.setSubprogram(Described);
  if (!M.getModuleFlag("Debug Info Version"))
    M.addModuleFlag(Module::Warning, "Debug Info Version", DEBUG_METADATA_VERSION);
  Builder.finalize();
}
} // namespace mojobpf
