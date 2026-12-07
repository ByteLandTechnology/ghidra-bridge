package app.byteland.ghidra.api;

import static app.byteland.ghidra.api.ApiRegistry.PATCH_DATA_TYPE_TARGET;
import static app.byteland.ghidra.api.ApiRegistry.addressScan;
import static app.byteland.ghidra.api.ApiRegistry.bool;
import static app.byteland.ghidra.api.ApiRegistry.dataType;
import static app.byteland.ghidra.api.ApiRegistry.filter;
import static app.byteland.ghidra.api.ApiRegistry.integer;
import static app.byteland.ghidra.api.ApiRegistry.nullableText;
import static app.byteland.ghidra.api.ApiRegistry.object;
import static app.byteland.ghidra.api.ApiRegistry.optionalInteger;
import static app.byteland.ghidra.api.ApiRegistry.optionalText;
import static app.byteland.ghidra.api.ApiRegistry.patch;
import static app.byteland.ghidra.api.ApiRegistry.requestedIncludes;
import static app.byteland.ghidra.api.ApiRegistry.resource;
import static app.byteland.ghidra.api.ApiRegistry.selector;
import static app.byteland.ghidra.api.ApiRegistry.storage;
import static app.byteland.ghidra.api.ApiRegistry.stringList;
import static app.byteland.ghidra.api.ApiRegistry.text;

import app.byteland.ghidra.api.ApiMethod.MethodEffects;
import app.byteland.ghidra.service.AddressScanOptions;
import app.byteland.ghidra.service.datatype.DataTypeReference;
import app.byteland.ghidra.service.function.FunctionCallGraphResource;
import app.byteland.ghidra.service.function.FunctionCallGraphResource.Expansion;
import app.byteland.ghidra.service.function.FunctionCallGraphResource.FunctionCallGraphQuery;
import app.byteland.ghidra.service.function.FunctionResource;
import app.byteland.ghidra.service.function.FunctionService.FunctionAttributePatch;
import app.byteland.ghidra.service.function.FunctionService.FunctionQuery;
import app.byteland.ghidra.service.function.VariableStorageReference;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Set;

final class FunctionMethods implements ApiMethodProvider {
  private final ApiRegistry registry;

  FunctionMethods(ApiRegistry registry) {
    this.registry = registry;
  }

  @Override
  public void register() {
    Map<String, Object> entrySelector = ApiRegistry.selectorSchema(ApiVocabulary.ENTRY);
    registry.read(
        "function.get",
        ApiSchemaCatalog.selectorInput(entrySelector),
        ApiSchemaCatalog.functionFields(),
        List.of(ApiVocabulary.ENTRY),
        request ->
            registry
                .services()
                .functionService()
                .getFunction(
                    text(selector(request), ApiVocabulary.ENTRY), requestedIncludes(request)));
    Map<String, Object> functionFilter =
        WireSchema.object(
            ApiSchemaCatalog.props(
                ApiVocabulary.NAME,
                WireSchema.string(),
                ApiVocabulary.ENTRY,
                WireSchema.string(),
                "contains",
                WireSchema.string(),
                "external",
                WireSchema.bool(),
                "thunk",
                WireSchema.bool()));
    registry.scanList(
        "function.list",
        ApiSchemaCatalog.scanListInput(functionFilter),
        ApiSchemaCatalog.functionFields(),
        List.of(ApiVocabulary.ENTRY),
        (request, page) -> {
          Map<String, Object> filter = filter(request);
          return registry
              .services()
              .functionService()
              .listFunctions(
                  new FunctionQuery(
                      addressScan(request),
                      page.limit(),
                      page.cursor(),
                      optionalText(filter, ApiVocabulary.NAME),
                      optionalText(filter, ApiVocabulary.ENTRY),
                      optionalText(filter, "contains"),
                      bool(filter, "external").orElse(null),
                      bool(filter, "thunk").orElse(null),
                      requestedIncludes(request)));
        });
    Map<String, Object> functionResource =
        WireSchema.object(
            ApiSchemaCatalog.props(
                ApiVocabulary.ENTRY, WireSchema.nonBlankString(),
                ApiVocabulary.NAME, WireSchema.nonBlankString()),
            ApiVocabulary.ENTRY);
    registry.writeResource(
        "function.create",
        MethodEffects.mutation(false, false),
        "Create a function at its entry. Set disassemble to decode code.",
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.RESOURCE, functionResource,
                "disassemble", WireSchema.withDefault(WireSchema.bool(), false)),
            ApiVocabulary.RESOURCE),
        ApiSchemaCatalog.functionFields(),
        List.of(ApiVocabulary.ENTRY),
        request -> {
          Map<String, Object> resource = resource(request);
          return registry.services().functionService().createFunction(
              text(resource, ApiVocabulary.ENTRY),
              optionalText(resource, ApiVocabulary.NAME),
              bool(request, "disassemble").orElse(false));
        });
    registry.writeResource(
        "function.patch",
        MethodEffects.mutation(true, true),
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.SELECTOR,
                entrySelector,
                ApiVocabulary.PATCH,
                ApiSchemaCatalog.functionPatchSchema()),
            ApiVocabulary.SELECTOR,
            ApiVocabulary.PATCH),
        ApiSchemaCatalog.functionFields(),
        List.of(ApiVocabulary.ENTRY),
        request -> {
          String entry = text(selector(request), ApiVocabulary.ENTRY);
          patchFunction(request);
          return registry
              .services()
              .functionService()
              .getFunction(entry, Set.of(ApiVocabulary.PARAMETERS, ApiVocabulary.LOCALS));
        });
    registry.writeResult(
        "function.delete",
        MethodEffects.mutation(true, true),
        "Delete a function. Keep instructions and data.",
        ApiSchemaCatalog.selectorOnlyInput(entrySelector),
        ApiSchemaCatalog.DELETED_RECEIPT_SCHEMA,
        request -> {
          registry.services().functionService().deleteFunction(
              text(selector(request), ApiVocabulary.ENTRY));
          return Map.of(ApiVocabulary.DELETED, true);
        });
    registerFunctionVariableMethods(entrySelector);
    registry.list(
        "function_call.list",
        ApiSchemaCatalog.requiredListInput(
            WireSchema.object(
                ApiSchemaCatalog.props(
                    ApiVocabulary.ENTRY,
                    WireSchema.nonBlankString(),
                    ApiVocabulary.DIRECTION,
                    WireSchema.withDefault(
                        WireSchema.stringEnum("callers", "callees"), "callees")),
                ApiVocabulary.ENTRY)),
        Set.of(ApiVocabulary.ENTRY, ApiVocabulary.NAME, "call_site", ApiVocabulary.DIRECTION,
            ApiVocabulary.NAMESPACE, "demangled_name"),
        List.of(ApiVocabulary.ENTRY),
        (request, page) -> {
          Map<String, Object> filter = filter(request);
          String entry = text(filter, ApiVocabulary.ENTRY);
          return "callers".equals(optionalText(filter, ApiVocabulary.DIRECTION, "callees"))
              ? registry.services().functionService().getCallers(entry, page.limit(), page.cursor())
              : registry
                  .services()
                  .functionService()
                  .getCallees(entry, page.limit(), page.cursor());
        });
    registerCallGraphMethod(entrySelector);
  }

  private void registerCallGraphMethod(Map<String, Object> entrySelector) {
    registry.read(
        "function_call_graph.get",
        "Get a bounded call graph from a root function."
            + " Return nodes, call site edges, and limit status.",
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.SELECTOR,
                entrySelector,
                "callers_depth",
                ApiSchemaCatalog.integerWithDefault(
                    0,
                    FunctionCallGraphResource.MAX_DEPTH,
                    FunctionCallGraphResource.DEFAULT_DEPTH),
                "callees_depth",
                ApiSchemaCatalog.integerWithDefault(
                    0,
                    FunctionCallGraphResource.MAX_DEPTH,
                    FunctionCallGraphResource.DEFAULT_DEPTH),
                "max_nodes",
                ApiSchemaCatalog.integerWithDefault(
                    1,
                    FunctionCallGraphResource.MAX_NODES,
                    FunctionCallGraphResource.DEFAULT_MAX_NODES),
                "max_edges",
                ApiSchemaCatalog.integerWithDefault(
                    1,
                    FunctionCallGraphResource.MAX_EDGES,
                    FunctionCallGraphResource.DEFAULT_MAX_EDGES),
                "expansion",
                ApiSchemaCatalog.callGraphExpansionSchema(),
                "timeout_ms",
                ApiSchemaCatalog.scanTimeoutSchema(),
                ApiVocabulary.FIELDS,
                ApiRegistry.fieldsSchema()),
            ApiVocabulary.SELECTOR),
        ApiSchemaCatalog.callGraphFields(),
        List.of("root"),
        request -> {
          Expansion expansion = null;
          if (request.get("expansion") instanceof Map<?, ?>) {
            Map<String, Object> rawExpansion = object(request, "expansion");
            expansion =
                new Expansion(
                    stringList(rawExpansion.get("callers")),
                    stringList(rawExpansion.get("callees")));
          }
          return registry
              .services()
              .functionService()
              .getCallGraph(
                  new FunctionCallGraphQuery(
                      text(selector(request), ApiVocabulary.ENTRY),
                      integer(request, "callers_depth", FunctionCallGraphResource.DEFAULT_DEPTH),
                      integer(request, "callees_depth", FunctionCallGraphResource.DEFAULT_DEPTH),
                      integer(request, "max_nodes", FunctionCallGraphResource.DEFAULT_MAX_NODES),
                      integer(request, "max_edges", FunctionCallGraphResource.DEFAULT_MAX_EDGES),
                      BatchMethod.clampTimeoutMs(
                          integer(request, "timeout_ms", AddressScanOptions.DEFAULT_TIMEOUT_MS)),
                      expansion));
        });
  }

  private void registerFunctionVariableMethods(Map<String, Object> entrySelector) {
    Map<String, Object> storage = ApiSchemaCatalog.storageSchema();
    Map<String, Object> parameterSelector =
        WireSchema.object(
            ApiSchemaCatalog.props(
                ApiVocabulary.ENTRY, WireSchema.nonBlankString(),
                ApiVocabulary.ORDINAL, WireSchema.integer(0, Integer.MAX_VALUE)),
            ApiVocabulary.ENTRY,
            ApiVocabulary.ORDINAL);
    Map<String, Object> parameterResource =
        WireSchema.object(
            ApiSchemaCatalog.props(
                ApiVocabulary.ORDINAL, WireSchema.integer(0, Integer.MAX_VALUE),
                ApiVocabulary.NAME, WireSchema.nonBlankString(),
                ApiVocabulary.DATA_TYPE, WireSchema.dataTypeReference(),
                ApiVocabulary.STORAGE, storage),
            ApiVocabulary.ORDINAL,
            ApiVocabulary.NAME,
            ApiVocabulary.DATA_TYPE);
    Set<String> parameterFields =
        Set.of(
            ApiVocabulary.ORDINAL,
            ApiVocabulary.NAME,
            ApiVocabulary.DATA_TYPE,
            ApiVocabulary.STORAGE);
    registry.writeResource(
        "function_parameter.create",
        MethodEffects.mutation(false, false),
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.SELECTOR, entrySelector, ApiVocabulary.RESOURCE, parameterResource),
            ApiVocabulary.SELECTOR,
            ApiVocabulary.RESOURCE),
        parameterFields,
        List.of(ApiVocabulary.ORDINAL),
        request -> {
          Map<String, Object> resource = resource(request);
          String entry = text(selector(request), ApiVocabulary.ENTRY);
          int ordinal = integer(resource, ApiVocabulary.ORDINAL, -1);
          registry
              .services()
              .functionService()
              .addParameter(
                  entry,
                  ordinal,
                  text(resource, ApiVocabulary.NAME),
                  dataType(resource.get(ApiVocabulary.DATA_TYPE), "/resource/data_type"),
                  storage(resource.get(ApiVocabulary.STORAGE)));
          return functionParameter(entry, ordinal);
        });

    Map<String, Object> parameterPatch =
        ApiSchemaCatalog.nonEmptyObject(
            ApiSchemaCatalog.props(
                ApiVocabulary.NAME, WireSchema.nonBlankString(),
                ApiVocabulary.DATA_TYPE, WireSchema.dataTypeReference(),
                ApiVocabulary.STORAGE, storage));
    registry.writeResource(
        "function_parameter.patch",
        MethodEffects.mutation(true, true),
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.SELECTOR, parameterSelector, ApiVocabulary.PATCH, parameterPatch),
            ApiVocabulary.SELECTOR,
            ApiVocabulary.PATCH),
        parameterFields,
        List.of(ApiVocabulary.ORDINAL),
        request -> {
          String entry = text(selector(request), ApiVocabulary.ENTRY);
          int ordinal = integer(selector(request), ApiVocabulary.ORDINAL, -1);
          registry
              .services()
              .functionService()
              .patchParameter(
                  entry,
                  ordinal,
                  optionalText(patch(request), ApiVocabulary.NAME),
                  dataType(patch(request).get(ApiVocabulary.DATA_TYPE), PATCH_DATA_TYPE_TARGET),
                  storage(patch(request).get(ApiVocabulary.STORAGE)));
          return functionParameter(entry, ordinal);
        });
    registry.writeResult(
        "function_parameter.delete",
        MethodEffects.mutation(true, true),
        ApiSchemaCatalog.selectorOnlyInput(parameterSelector),
        ApiSchemaCatalog.DELETED_RECEIPT_SCHEMA,
        request -> {
          registry
              .services()
              .functionService()
              .removeParameter(
                  text(selector(request), ApiVocabulary.ENTRY),
                  integer(selector(request), ApiVocabulary.ORDINAL, -1));
          return Map.of(ApiVocabulary.DELETED, true);
        });

    Map<String, Object> localSelector =
        WireSchema.object(
            ApiSchemaCatalog.props(
                ApiVocabulary.ENTRY, WireSchema.nonBlankString(),
                ApiVocabulary.NAME, WireSchema.nonBlankString(),
                ApiVocabulary.STORAGE, storage),
            ApiVocabulary.ENTRY,
            ApiVocabulary.NAME);
    Map<String, Object> localPatch =
        ApiSchemaCatalog.nonEmptyObject(
            ApiSchemaCatalog.props(
                ApiVocabulary.NAME, WireSchema.nonBlankString(),
                ApiVocabulary.DATA_TYPE, WireSchema.dataTypeReference()));
    Set<String> localVariableFields =
        Set.of(ApiVocabulary.NAME, ApiVocabulary.DATA_TYPE, ApiVocabulary.STORAGE);
    registry.writeResource(
        "function_local_variable.patch",
        MethodEffects.mutation(true, true),
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.SELECTOR, localSelector, ApiVocabulary.PATCH, localPatch),
            ApiVocabulary.SELECTOR,
            ApiVocabulary.PATCH),
        localVariableFields,
        List.of(ApiVocabulary.NAME),
        request -> {
          Map<String, Object> localSel = selector(request);
          String entry = text(localSel, ApiVocabulary.ENTRY);
          String oldName = text(localSel, ApiVocabulary.NAME);
          VariableStorageReference selectorStorage = storage(localSel.get(ApiVocabulary.STORAGE));
          String newName = optionalText(patch(request), ApiVocabulary.NAME);
          registry
              .services()
              .functionService()
              .patchLocalVariable(
                  entry,
                  oldName,
                  selectorStorage,
                  newName,
                  dataType(patch(request).get(ApiVocabulary.DATA_TYPE), PATCH_DATA_TYPE_TARGET));
          return functionLocalVariable(entry, newName == null ? oldName : newName, selectorStorage);
        });
  }

  private void patchFunction(Map<String, Object> request) {
    String entry = text(selector(request), ApiVocabulary.ENTRY);
    Map<String, Object> patch = patch(request);
    DataTypeReference returnType = dataType(patch.get("return_type"), "/patch/return_type");
    registry
        .services()
        .functionService()
        .patchFunction(
            entry,
            nullableText(patch, ApiVocabulary.NAME),
            nullableText(patch, "comment"),
            patch.containsKey("comment"),
            returnType,
            storage(patch.get("return_storage")),
            optionalText(patch, "calling_convention"),
            new FunctionAttributePatch(
                bool(patch, "is_inline").orElse(null),
                bool(patch, "has_no_return").orElse(null),
                bool(patch, "has_var_args").orElse(null),
                bool(patch, "has_custom_variable_storage").orElse(null),
                optionalInteger(patch, "stack_purge_size")));
  }

  private FunctionResource.ParameterResource functionParameter(String entry, int ordinal) {
    FunctionResource function =
        registry.services().functionService().getFunction(entry, Set.of(ApiVocabulary.PARAMETERS));
    if (function.parameters() != null) {
      for (FunctionResource.ParameterResource parameter : function.parameters()) {
        if (parameter.ordinal() == ordinal) return parameter;
      }
    }
    throw new NoSuchElementException("function parameter was not found after mutation");
  }

  private FunctionResource.LocalVariableResource functionLocalVariable(
      String entry, String name, VariableStorageReference selectorStorage) {
    FunctionResource function =
        registry.services().functionService().getFunction(entry, Set.of(ApiVocabulary.LOCALS));
    if (function.localVariables() != null) {
      if (selectorStorage != null) {
        for (FunctionResource.LocalVariableResource variable : function.localVariables()) {
          if (name.equals(variable.name())
              && matchesStorage(selectorStorage, variable.storage(), false)) {
            return variable;
          }
        }
        for (FunctionResource.LocalVariableResource variable : function.localVariables()) {
          if (name.equals(variable.name())
              && matchesStorage(selectorStorage, variable.storage(), true)) {
            return variable;
          }
        }
      }
      for (FunctionResource.LocalVariableResource variable : function.localVariables()) {
        if (name.equals(variable.name())) return variable;
      }
    }
    throw new NoSuchElementException("function local variable was not found after mutation");
  }

  private static boolean matchesStorage(
      VariableStorageReference expected, VariableStorageReference actual, boolean ignoreSize) {
    if (expected == null || actual == null) return false;
    if (expected.equals(actual)) return true;
    if (expected instanceof VariableStorageReference.Register register
        && actual instanceof VariableStorageReference.Serialization serialization) {
      String raw = serialization.serialization();
      int separator = raw.indexOf(':');
      String prefix = separator >= 0 ? raw.substring(0, separator) : raw;
      return register.register().equalsIgnoreCase(prefix);
    }
    if (ignoreSize
        && expected instanceof VariableStorageReference.Serialization expSer
        && actual instanceof VariableStorageReference.Serialization actSer) {
      return stripTrailingSize(expSer.serialization())
          .equals(stripTrailingSize(actSer.serialization()));
    }
    return false;
  }

  private static String stripTrailingSize(String serialization) {
    int lastColon = serialization.lastIndexOf(':');
    return lastColon > 0 ? serialization.substring(0, lastColon) : serialization;
  }
}
