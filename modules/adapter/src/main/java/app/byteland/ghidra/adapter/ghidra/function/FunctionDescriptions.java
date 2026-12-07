package app.byteland.ghidra.adapter.ghidra.function;

import app.byteland.ghidra.adapter.ghidra.AddressUtil;
import app.byteland.ghidra.adapter.ghidra.CppSymbolNames;
import app.byteland.ghidra.adapter.ghidra.FieldProjections;
import app.byteland.ghidra.adapter.ghidra.GhidraDataTypeReferences;
import app.byteland.ghidra.service.datatype.DataTypeReference;
import app.byteland.ghidra.service.function.FunctionResource;
import app.byteland.ghidra.service.function.VariableStorageReference;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.DynamicEntry;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.LocalSymbolMap;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Converts Ghidra {@link Function} and {@link HighFunction} state into domain resources. */
public final class FunctionDescriptions {
  private FunctionDescriptions() {}

  static FunctionResource describe(Function function, Set<String> includes) {
    return describe(function, includes, null, null);
  }

  static FunctionResource describe(
      Function function, Set<String> includes, HighFunction highFunction) {
    return describe(function, includes, highFunction, null);
  }

  static FunctionResource describe(Function function, Set<String> includes, Set<String> fields) {
    return describe(function, includes, null, fields);
  }

  static FunctionResource describe(
      Function function, Set<String> includes, HighFunction highFunction, Set<String> fields) {
    boolean needEntry = FieldProjections.allows(fields, "entry");
    boolean needName = FieldProjections.allows(fields, "name");
    boolean needDemangled = FieldProjections.allows(fields, "demangled_name");
    Address entryPoint = needEntry || needDemangled ? function.getEntryPoint() : null;
    String name = needName || needDemangled ? function.getName() : null;
    Integer stackPurgeSize = null;
    if (FieldProjections.allows(fields, "stack_purge_size")) {
      int rawPurgeSize = function.getStackPurgeSize();
      stackPurgeSize = rawPurgeSize < 0 ? null : rawPurgeSize;
    }
    return new FunctionResource(
        needEntry ? AddressUtil.canonicalAddress(entryPoint) : null,
        needName ? name : null,
        FieldProjections.allows(fields, "namespace")
            ? String.valueOf(function.getParentNamespace())
            : null,
        FieldProjections.allows(fields, "body") ? describeBody(function, fields) : null,
        FieldProjections.allows(fields, "signature")
            ? String.valueOf(function.getSignature())
            : null,
        FieldProjections.allows(fields, "return_type")
            ? GhidraDataTypeReferences.toReference(function.getReturnType())
            : null,
        FieldProjections.allows(fields, "return_storage")
            ? describeStorage(function.getReturn().getVariableStorage())
            : null,
        FieldProjections.allows(fields, "parameter_count") ? function.getParameterCount() : 0,
        FieldProjections.allows(fields, "calling_convention")
            ? String.valueOf(function.getCallingConventionName())
            : null,
        includes.contains("parameters") && FieldProjections.allows(fields, "parameters")
            ? describeParameters(function, fields)
            : null,
        includes.contains("locals") && FieldProjections.allows(fields, "local_variables")
            ? describeLocalVariables(function, highFunction, fields)
            : null,
        FieldProjections.allows(fields, "comment") ? function.getComment() : null,
        FieldProjections.allows(fields, "is_inline") && function.isInline(),
        FieldProjections.allows(fields, "has_no_return") && function.hasNoReturn(),
        FieldProjections.allows(fields, "has_var_args") && function.hasVarArgs(),
        FieldProjections.allows(fields, "has_custom_variable_storage")
            && function.hasCustomVariableStorage(),
        stackPurgeSize,
        FieldProjections.allows(fields, "external") && function.isExternal(),
        FieldProjections.allows(fields, "thunk") && function.isThunk(),
        FieldProjections.allows(fields, "repeatable_comment")
            ? function.getRepeatableComment()
            : null,
        FieldProjections.allows(fields, "tags") ? describeTags(function) : null,
        needDemangled
            ? CppSymbolNames.demangled(function.getProgram(), name, entryPoint)
            : null);
  }

  private static FunctionResource.Body describeBody(Function function, Set<String> fields) {
    AddressSetView body = function.getBody();
    if (body.isEmpty()) return null;
    return new FunctionResource.Body(
        FieldProjections.allowsSubfield(fields, "body", "start")
            ? AddressUtil.canonicalAddress(body.getMinAddress())
            : null,
        FieldProjections.allowsSubfield(fields, "body", "end")
            ? AddressUtil.canonicalAddress(body.getMaxAddress())
            : null,
        FieldProjections.allowsSubfield(fields, "body", "num_addresses")
            ? body.getNumAddresses()
            : 0L);
  }

  static List<FunctionResource.ParameterResource> describeParameters(Function function) {
    return describeParameters(function, null);
  }

  static List<FunctionResource.ParameterResource> describeParameters(
      Function function, Set<String> fields) {
    List<FunctionResource.ParameterResource> items = new ArrayList<>();
    for (Parameter parameter : function.getParameters()) {
      items.add(describeParameter(parameter, fields));
    }
    return List.copyOf(items);
  }

  static FunctionResource.ParameterResource describeParameter(Parameter parameter) {
    return describeParameter(parameter, null);
  }

  static FunctionResource.ParameterResource describeParameter(
      Parameter parameter, Set<String> fields) {
    return new FunctionResource.ParameterResource(
        FieldProjections.allowsSubfield(fields, "parameters", "ordinal")
            ? parameter.getOrdinal()
            : 0,
        FieldProjections.allowsSubfield(fields, "parameters", "name") ? parameter.getName() : null,
        FieldProjections.allowsSubfield(fields, "parameters", "data_type")
            ? GhidraDataTypeReferences.toReference(parameter.getFormalDataType())
            : null,
        FieldProjections.allowsSubfield(fields, "parameters", "storage")
            ? describeStorage(parameter.getVariableStorage())
            : null);
  }

  static List<FunctionResource.LocalVariableResource> describeLocalVariables(Function function) {
    return describeLocalVariables(function, null, null);
  }

  static List<FunctionResource.LocalVariableResource> describeLocalVariables(
      Function function, Set<String> fields) {
    return describeLocalVariables(function, null, fields);
  }

  /** Merges committed Function DB locals with uncommitted non-parameter {@link HighSymbol}s. */
  public static List<FunctionResource.LocalVariableResource> describeLocalVariables(
      Function function, HighFunction highFunction) {
    return describeLocalVariables(function, highFunction, null);
  }

  /** Merges Function DB locals with non-parameter {@link HighSymbol}s for selected fields. */
  public static List<FunctionResource.LocalVariableResource> describeLocalVariables(
      Function function, HighFunction highFunction, Set<String> fields) {
    boolean needName = FieldProjections.allowsSubfield(fields, "local_variables", "name");
    boolean needDataType =
        FieldProjections.allowsSubfield(fields, "local_variables", "data_type");
    boolean needStorage = FieldProjections.allowsSubfield(fields, "local_variables", "storage");
    List<FunctionResource.LocalVariableResource> items = new ArrayList<>();
    Map<String, HighSymbol> highByName = new HashMap<>();
    List<HighSymbol> extraHighSymbols = new ArrayList<>();
    if (highFunction != null && highFunction.getLocalSymbolMap() != null) {
      LocalSymbolMap symbolMap = highFunction.getLocalSymbolMap();
      Iterator<HighSymbol> iterator = symbolMap.getSymbols();
      while (iterator.hasNext()) {
        HighSymbol symbol = iterator.next();
        if (symbol == null || symbol.isParameter() || symbol.isGlobal()) {
          continue;
        }
        String name = symbol.getName();
        if (name == null || name.isBlank()) {
          continue;
        }
        highByName.putIfAbsent(name, symbol);
        if (symbol.getSymbol() == null && HighFunctionDBUtil.getFunctionVariable(symbol) == null) {
          extraHighSymbols.add(symbol);
        }
      }
    }

    boolean trackDeduplication = !extraHighSymbols.isEmpty();
    boolean resolveHighTypes = needDataType && !highByName.isEmpty();
    Set<String> seenNames = trackDeduplication ? new HashSet<>() : Set.of();
    Set<String> seenKeys = trackDeduplication ? new HashSet<>() : Set.of();
    for (Variable variable : function.getLocalVariables()) {
      String name =
          needName || trackDeduplication || resolveHighTypes ? variable.getName() : null;
      VariableStorage storage =
          needStorage || trackDeduplication ? variable.getVariableStorage() : null;
      String serialization =
          needStorage || trackDeduplication ? storage.getSerializationString() : null;
      if (trackDeduplication) {
        seenNames.add(name);
        seenKeys.add(serialization + "\0" + name);
      }
      DataTypeReference dataTypeRef = null;
      if (needDataType) {
        DataType dataType = variable.getDataType();
        HighSymbol mapped = resolveHighTypes ? highByName.get(name) : null;
        if (mapped != null
            && Undefined.isUndefined(dataType)
            && !mapped.isTypeLocked()
            && mapped.getDataType() != null) {
          dataType = mapped.getDataType();
        }
        dataTypeRef = GhidraDataTypeReferences.toReference(dataType);
      }
      items.add(
          new FunctionResource.LocalVariableResource(
              needName ? name : null,
              dataTypeRef,
              needStorage ? VariableStorageReference.serialization(serialization) : null));
    }

    for (HighSymbol symbol : extraHighSymbols) {
      String name = symbol.getName();
      VariableStorage storage = effectiveStorage(symbol);
      if (storage == null || storage.isBadStorage() || storage.isUnassignedStorage()) {
        continue;
      }
      DataType dataType = symbol.getDataType();
      if (dataType == null) {
        continue;
      }
      String serialization = storage.getSerializationString();
      String key = serialization + "\0" + name;
      if (seenNames.contains(name) || !seenKeys.add(key)) {
        continue;
      }
      items.add(
          new FunctionResource.LocalVariableResource(
              needName ? name : null,
              needDataType ? GhidraDataTypeReferences.toReference(dataType) : null,
              needStorage ? VariableStorageReference.serialization(serialization) : null));
    }
    return List.copyOf(items);
  }

  /** Returns the canonical {@link VariableStorage} used by Ghidra for {@code symbol}. */
  public static VariableStorage effectiveStorage(HighSymbol symbol) {
    if (symbol == null || symbol.getFirstWholeMap() == null) {
      return null;
    }
    VariableStorage storage = symbol.getStorage();
    if (storage == null) {
      return null;
    }
    HighVariable highVariable = symbol.getHighVariable();
    if (!storage.isHashStorage()
        && highVariable != null
        && highVariable.requiresDynamicStorage()
        && highVariable.getRepresentative() != null) {
      return DynamicEntry.build(highVariable.getRepresentative()).getStorage();
    }
    return storage;
  }

  private static VariableStorageReference describeStorage(VariableStorage storage) {
    return VariableStorageReference.serialization(storage.getSerializationString());
  }

  private static List<String> describeTags(Function function) {
    List<String> tags = new ArrayList<>();
    for (Object tag : function.getTags()) tags.add(String.valueOf(tag));
    return List.copyOf(tags);
  }
}
