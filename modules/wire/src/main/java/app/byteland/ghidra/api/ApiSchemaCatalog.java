package app.byteland.ghidra.api;

import static app.byteland.ghidra.api.ApiVocabulary.ADDRESS;
import static app.byteland.ghidra.api.ApiVocabulary.BASE_TYPE;
import static app.byteland.ghidra.api.ApiVocabulary.BODY;
import static app.byteland.ghidra.api.ApiVocabulary.BYTES;
import static app.byteland.ghidra.api.ApiVocabulary.CALLING_CONVENTION;
import static app.byteland.ghidra.api.ApiVocabulary.CATEGORY_PATH;
import static app.byteland.ghidra.api.ApiVocabulary.COMMENT;
import static app.byteland.ghidra.api.ApiVocabulary.CURSOR;
import static app.byteland.ghidra.api.ApiVocabulary.DATA_TYPE;
import static app.byteland.ghidra.api.ApiVocabulary.END;
import static app.byteland.ghidra.api.ApiVocabulary.ENTRY;
import static app.byteland.ghidra.api.ApiVocabulary.FIELDS;
import static app.byteland.ghidra.api.ApiVocabulary.FILTER;
import static app.byteland.ghidra.api.ApiVocabulary.FUNCTION;
import static app.byteland.ghidra.api.ApiVocabulary.HAS_NO_RETURN;
import static app.byteland.ghidra.api.ApiVocabulary.HAS_VAR_ARGS;
import static app.byteland.ghidra.api.ApiVocabulary.ITEMS;
import static app.byteland.ghidra.api.ApiVocabulary.KIND;
import static app.byteland.ghidra.api.ApiVocabulary.LENGTH;
import static app.byteland.ghidra.api.ApiVocabulary.LIMIT;
import static app.byteland.ghidra.api.ApiVocabulary.LOCAL_VARIABLES;
import static app.byteland.ghidra.api.ApiVocabulary.MEMORY_BLOCK;
import static app.byteland.ghidra.api.ApiVocabulary.MEMORY_BLOCKS;
import static app.byteland.ghidra.api.ApiVocabulary.NAME;
import static app.byteland.ghidra.api.ApiVocabulary.NAMESPACE;
import static app.byteland.ghidra.api.ApiVocabulary.OPERAND_INDEX;
import static app.byteland.ghidra.api.ApiVocabulary.ORDINAL;
import static app.byteland.ghidra.api.ApiVocabulary.PARAMETERS;
import static app.byteland.ghidra.api.ApiVocabulary.PROGRESS;
import static app.byteland.ghidra.api.ApiVocabulary.REFERENCES;
import static app.byteland.ghidra.api.ApiVocabulary.RETURN_TYPE;
import static app.byteland.ghidra.api.ApiVocabulary.SIGNATURE;
import static app.byteland.ghidra.api.ApiVocabulary.SIZE;
import static app.byteland.ghidra.api.ApiVocabulary.SOURCE_TYPE;
import static app.byteland.ghidra.api.ApiVocabulary.START;
import static app.byteland.ghidra.api.ApiVocabulary.STORAGE;
import static app.byteland.ghidra.api.ApiVocabulary.SYMBOL;
import static app.byteland.ghidra.api.ApiVocabulary.TOKENS;
import static app.byteland.ghidra.api.ApiVocabulary.TYPE;
import static app.byteland.ghidra.api.ApiVocabulary.VALUES;

import app.byteland.ghidra.service.AddressScanOptions;
import app.byteland.ghidra.service.datatype.DataTypeService;
import app.byteland.ghidra.service.function.FunctionCallGraphResource;
import app.byteland.ghidra.service.listing.BasicBlockResource;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

final class ApiSchemaCatalog {
  static final int MAX_NESTED_ITEMS = 1000;
  static final int MAX_STRUCT_SIZE = DataTypeService.MAX_STRUCT_SIZE;

  private ApiSchemaCatalog() {}

  static final Map<String, Object> SAVED_RECEIPT_SCHEMA =
      WireSchema.object(Map.of("saved", WireSchema.bool()), "saved");
  static final Map<String, Object> SHUTDOWN_RECEIPT_SCHEMA =
      WireSchema.object(Map.of("shutdown", WireSchema.bool()), "shutdown");
  static final Map<String, Object> DELETED_RECEIPT_SCHEMA =
      WireSchema.object(Map.of("deleted", WireSchema.bool()), "deleted");
  static final Map<String, Object> MEMORY_WRITE_RECEIPT_SCHEMA =
      WireSchema.object(
          Map.of(
              START, WireSchema.nonBlankString(),
              LENGTH, WireSchema.integer(1, Integer.MAX_VALUE)),
          START,
          LENGTH);
  static final Map<String, Object> ADDRESS_RANGE_SCHEMA =
      WireSchema.object(props(START, WireSchema.string(), END, WireSchema.string()));
  static final Map<String, Object> SCAN_PROGRESS_SCHEMA =
      WireSchema.object(
          props(
              KIND,
              WireSchema.stringEnum(ADDRESS),
              "requested_start",
              WireSchema.string(),
              "requested_end",
              WireSchema.string(),
              "scanned_start",
              WireSchema.string(),
              "scanned_end",
              WireSchema.string(),
              "complete",
              WireSchema.bool(),
              "stop_reason",
              WireSchema.stringEnum("completed", LIMIT, "timeout"),
              "elapsed_ms",
              WireSchema.integer(0, Long.MAX_VALUE)),
          KIND,
          "complete",
          "stop_reason",
          "elapsed_ms");

  static Map<String, Object> nonEmptyObject(Map<String, Map<String, Object>> properties) {
    Map<String, Object> schema = new LinkedHashMap<>(WireSchema.object(properties));
    schema.put(ApiVocabulary.MIN_PROPERTIES, 1);
    return Collections.unmodifiableMap(schema);
  }

  static Map<String, Object> input(
      Map<String, Map<String, Object>> properties, String... required) {
    return WireSchema.withDefinitions(WireSchema.object(properties, required));
  }

  static Map<String, Object> input(Map<String, Map<String, Object>> properties) {
    return WireSchema.withDefinitions(WireSchema.object(properties));
  }

  static Map<String, Object> listInput(Map<String, Object> filter) {
    return pagedListInput(filter, false, false, false);
  }

  static Map<String, Object> scanListInput(Map<String, Object> filter) {
    return pagedListInput(filter, true, true, false);
  }

  static Map<String, Object> requiredListInput(Map<String, Object> filter) {
    return pagedListInput(filter, false, false, true);
  }

  static Map<String, Object> requiredScanListInput(Map<String, Object> filter) {
    return pagedListInput(filter, false, true, true);
  }

  private static Map<String, Object> pagedListInput(
      Map<String, Object> filter,
      boolean includeRange,
      boolean includeTimeout,
      boolean requireFilter) {
    Map<String, Map<String, Object>> properties = new LinkedHashMap<>();
    properties.put(FILTER, filter);
    if (includeRange) {
      properties.put("range", ADDRESS_RANGE_SCHEMA);
    }
    if (includeTimeout) {
      properties.put("timeout_ms", scanTimeoutSchema());
    }
    properties.put(LIMIT, ApiRegistry.limitSchema());
    properties.put(CURSOR, ApiRegistry.cursorSchema());
    properties.put(FIELDS, ApiRegistry.fieldsSchema());
    return requireFilter ? input(properties, FILTER) : input(properties);
  }

  static Map<String, Object> selectorInput(Map<String, Object> selector) {
    return input(
        props(ApiVocabulary.SELECTOR, selector, FIELDS, ApiRegistry.fieldsSchema()),
        ApiVocabulary.SELECTOR);
  }

  static Map<String, Object> selectorOnlyInput(Map<String, Object> selector) {
    return input(props(ApiVocabulary.SELECTOR, selector), ApiVocabulary.SELECTOR);
  }

  static Map<String, Object> scanTimeoutSchema() {
    return integerWithDefault(
        AddressScanOptions.MIN_TIMEOUT_MS,
        AddressScanOptions.MAX_TIMEOUT_MS,
        AddressScanOptions.DEFAULT_TIMEOUT_MS);
  }

  static Map<String, Object> integerWithDefault(int minimum, int maximum, int defaultValue) {
    Map<String, Object> schema = new LinkedHashMap<>(WireSchema.integer(minimum, maximum));
    schema.put("default", defaultValue);
    return schema;
  }

  @SuppressWarnings("unchecked")
  static Map<String, Map<String, Object>> props(Object... pairs) {
    Map<String, Map<String, Object>> properties = new LinkedHashMap<>();
    for (int index = 0; index < pairs.length; index += 2) {
      properties.put((String) pairs[index], (Map<String, Object>) pairs[index + 1]);
    }
    return properties;
  }

  static Map<String, Object> flowSelector() {
    return WireSchema.taggedOneOf(
        KIND,
        WireSchema.object(
            props(KIND, WireSchema.stringEnum(ADDRESS), ADDRESS, WireSchema.nonBlankString()),
            KIND,
            ADDRESS),
        WireSchema.object(
            props(KIND, WireSchema.stringEnum(FUNCTION), ENTRY, WireSchema.nonBlankString()),
            KIND,
            ENTRY),
        WireSchema.object(
            props(
                KIND, WireSchema.stringEnum("range"),
                START, WireSchema.nonBlankString(),
                END, WireSchema.nonBlankString()),
            KIND,
            START,
            END));
  }

  static Map<String, Object> flowOverride() {
    return WireSchema.stringEnum("none", "branch", "call", "call_return", "return");
  }

  static Map<String, Object> callGraphExpansionSchema() {
    return WireSchema.object(
        props(
            "callers",
            WireSchema.array(WireSchema.nonBlankString(), 0, FunctionCallGraphResource.MAX_NODES),
            "callees",
            WireSchema.array(WireSchema.nonBlankString(), 0, FunctionCallGraphResource.MAX_NODES)));
  }

  static Map<String, Object> functionPatchSchema() {
    Map<String, Object> storage = storageSchema();
    return nonEmptyObject(
        props(
            NAME,
            WireSchema.nonBlankString(),
            COMMENT,
            WireSchema.nullable(WireSchema.string()),
            RETURN_TYPE,
            WireSchema.dataTypeReference(),
            "return_storage",
            storage,
            CALLING_CONVENTION,
            WireSchema.string(),
            "is_inline",
            WireSchema.bool(),
            HAS_NO_RETURN,
            WireSchema.bool(),
            HAS_VAR_ARGS,
            WireSchema.bool(),
            "has_custom_variable_storage",
            WireSchema.bool(),
            "stack_purge_size",
            WireSchema.integer(0, Integer.MAX_VALUE)));
  }

  static Map<String, Object> storageSchema() {
    return WireSchema.taggedOneOf(
        KIND,
        WireSchema.object(
            props(
                KIND,
                WireSchema.stringEnum("serialization"),
                "serialization",
                WireSchema.nonBlankString()),
            KIND,
            "serialization"),
        WireSchema.object(
            props(KIND, WireSchema.stringEnum("register"), "register", WireSchema.nonBlankString()),
            KIND,
            "register"));
  }

  static Map<String, Object> dataTypeResourceSchema() {
    Map<String, Object> categoryPath = WireSchema.withDefault(WireSchema.string(), "/");
    Map<String, Object> initialField =
        WireSchema.object(
            props(
                NAME,
                WireSchema.string(),
                "offset",
                WireSchema.integer(0, MAX_STRUCT_SIZE),
                LENGTH,
                WireSchema.integer(1, MAX_STRUCT_SIZE),
                DATA_TYPE,
                WireSchema.dataTypeReference(),
                COMMENT,
                WireSchema.nullable(WireSchema.string())));
    Map<String, Object> initialValue =
        WireSchema.object(
            props(
                NAME,
                WireSchema.string(),
                "value",
                WireSchema.integer(Long.MIN_VALUE, Long.MAX_VALUE),
                COMMENT,
                WireSchema.nullable(WireSchema.string())));
    Map<String, Object> struct =
        WireSchema.object(
            props(
                KIND, WireSchema.stringEnum("struct"),
                CATEGORY_PATH, categoryPath,
                NAME, WireSchema.nonBlankString(),
                SIZE, integerWithDefault(0, MAX_STRUCT_SIZE, 0),
                FIELDS, WireSchema.array(initialField, 0, MAX_NESTED_ITEMS)),
            KIND,
            NAME);
    Map<String, Object> union =
        WireSchema.object(
            props(
                KIND, WireSchema.stringEnum("union"),
                CATEGORY_PATH, categoryPath,
                NAME, WireSchema.nonBlankString(),
                FIELDS, WireSchema.array(initialField, 0, MAX_NESTED_ITEMS)),
            KIND,
            NAME);
    Map<String, Object> enumType =
        WireSchema.object(
            props(
                KIND, WireSchema.stringEnum("enum"),
                CATEGORY_PATH, categoryPath,
                NAME, WireSchema.nonBlankString(),
                SIZE, integerWithDefault(1, 8, 4),
                VALUES, WireSchema.array(initialValue, 0, MAX_NESTED_ITEMS)),
            KIND,
            NAME);
    return WireSchema.taggedOneOf(
        KIND,
        struct,
        union,
        enumType,
        typedefDataTypeResourceSchema(),
        functionDataTypeResourceSchema());
  }

  static Map<String, Object> typedefDataTypeResourceSchema() {
    return WireSchema.object(
        props(
            KIND, WireSchema.stringEnum("typedef"),
            CATEGORY_PATH, WireSchema.withDefault(WireSchema.string(), "/"),
            NAME, WireSchema.nonBlankString(),
            BASE_TYPE, WireSchema.dataTypeReference()),
        KIND,
        NAME,
        BASE_TYPE);
  }

  static Map<String, Object> upsertDataTypeResourceSchema() {
    return WireSchema.taggedOneOf(
        KIND, typedefDataTypeResourceSchema(), functionDataTypeResourceSchema());
  }

  static Map<String, Object> functionDataTypeResourceSchema() {
    return WireSchema.object(
        props(
            KIND, WireSchema.stringEnum(FUNCTION),
            CATEGORY_PATH, WireSchema.withDefault(WireSchema.string(), "/"),
            NAME, WireSchema.nonBlankString(),
            SIGNATURE, functionSignatureSchema()),
        KIND,
        NAME,
        SIGNATURE);
  }

  static Map<String, Object> functionSignatureSchema() {
    return functionSignatureSchema(false);
  }

  static Map<String, Object> functionSignatureSchema(boolean projectable) {
    Map<String, Object> parameter =
        WireSchema.object(
            props(
                NAME, WireSchema.string(),
                DATA_TYPE, WireSchema.dataTypeReference()),
            DATA_TYPE);
    Map<String, Map<String, Object>> properties =
        props(
            RETURN_TYPE, WireSchema.dataTypeReference(),
            PARAMETERS, WireSchema.array(parameter, 0, MAX_NESTED_ITEMS),
            CALLING_CONVENTION, WireSchema.nonBlankString(),
            HAS_VAR_ARGS, WireSchema.bool(),
            HAS_NO_RETURN, WireSchema.bool());
    return projectable
        ? nonEmptyObject(properties)
        : WireSchema.object(
            properties,
            RETURN_TYPE,
            PARAMETERS,
            CALLING_CONVENTION,
            HAS_VAR_ARGS,
            HAS_NO_RETURN);
  }

  static Map<String, Object> dataTypePatchSchema() {
    Map<String, Object> field =
        WireSchema.object(
            props(
                NAME,
                WireSchema.string(),
                "new_name",
                WireSchema.string(),
                "offset",
                WireSchema.integer(0, MAX_STRUCT_SIZE),
                LENGTH,
                WireSchema.integer(1, MAX_STRUCT_SIZE),
                DATA_TYPE,
                WireSchema.dataTypeReference(),
                COMMENT,
                WireSchema.nullable(WireSchema.string())));
    Map<String, Object> value =
        WireSchema.object(
            props(
                NAME,
                WireSchema.string(),
                "new_name",
                WireSchema.string(),
                "value",
                WireSchema.integer(Long.MIN_VALUE, Long.MAX_VALUE),
                COMMENT,
                WireSchema.nullable(WireSchema.string())));
    return WireSchema.taggedOneOf(
        KIND,
        compositePatch("struct", field),
        compositePatch("union", field),
        WireSchema.object(
            props(
                KIND,
                WireSchema.stringEnum("enum"),
                "add_values",
                WireSchema.array(value, 1, MAX_NESTED_ITEMS),
                "remove_values",
                WireSchema.array(value, 1, MAX_NESTED_ITEMS),
                "rename_values",
                WireSchema.array(value, 1, MAX_NESTED_ITEMS),
                "update_values",
                WireSchema.array(value, 1, MAX_NESTED_ITEMS)),
            KIND),
        WireSchema.object(
            props(
                KIND,
                WireSchema.stringEnum("typedef"),
                BASE_TYPE,
                WireSchema.dataTypeReference()),
            KIND,
            BASE_TYPE));
  }

  static Map<String, Object> compositePatch(String kind, Map<String, Object> field) {
    return WireSchema.object(
        props(
            KIND,
            WireSchema.stringEnum(kind),
            "add_fields",
            WireSchema.array(field, 1, MAX_NESTED_ITEMS),
            "rename_fields",
            WireSchema.array(field, 1, MAX_NESTED_ITEMS),
            "update_fields",
            WireSchema.array(field, 1, MAX_NESTED_ITEMS),
            "remove_fields",
            WireSchema.array(field, 1, MAX_NESTED_ITEMS)),
        KIND);
  }

  static Set<String> programFields() {
    return Set.of(
        NAME,
        "executable_path",
        "executable_format",
        "image_base",
        "min_address",
        "max_address",
        "language_id",
        "compiler_spec_id",
        "created_at",
        "modified_at",
        "function_count",
        "symbol_count");
  }

  static Map<String, Object> resourceSchema(Set<String> fields) {
    return resourceSchema(fields, List.of());
  }

  static Map<String, Object> resourceSchema(Set<String> fields, List<String> identityFields) {
    return resourceSchema(fields, identityFields, true);
  }

  static Map<String, Object> resourceSchema(
      Set<String> fields, List<String> identityFields, boolean projectable) {
    FieldSelection selection = FieldSelection.from(fields);
    Map<String, Map<String, Object>> properties = new LinkedHashMap<>();
    for (Map.Entry<String, FieldSelection> entry : selection.children().entrySet()) {
      String root = entry.getKey();
      Map<String, Object> fieldSchema =
          outputFieldSchema(root, projectable && hasDottedChildren(fields, root));
      properties.put(root, WireSchema.project(fieldSchema, entry.getValue()));
    }
    List<String> required =
        identityFields.stream().filter(selection::containsKey).toList();
    return WireSchema.withDefinitions(
        WireSchema.object(properties, required.toArray(String[]::new)));
  }

  private static boolean hasDottedChildren(Set<String> fields, String root) {
    String prefix = root + ".";
    for (String path : fields) {
      if (path.startsWith(prefix)) {
        return true;
      }
    }
    return false;
  }

  static Map<String, Object> listSchema(Set<String> fields, List<String> identityFields) {
    return pagedListSchema(fields, identityFields, false);
  }

  static Map<String, Object> scanListSchema(Set<String> fields, List<String> identityFields) {
    return pagedListSchema(fields, identityFields, true);
  }

  private static Map<String, Object> pagedListSchema(
      Set<String> fields, List<String> identityFields, boolean includeScan) {
    Map<String, Map<String, Object>> properties = new LinkedHashMap<>();
    properties.put(
        ITEMS, WireSchema.array(resourceSchema(fields, identityFields), 0, Integer.MAX_VALUE));
    properties.put(ApiVocabulary.NEXT_CURSOR, WireSchema.nonBlankString());
    if (includeScan) {
      properties.put(ApiVocabulary.SCAN, SCAN_PROGRESS_SCHEMA);
    }
    return WireSchema.withDefinitions(WireSchema.object(properties, ITEMS));
  }

  static Map<String, Object> outputFieldSchema(String field) {
    return outputFieldSchema(field, false);
  }

  static Map<String, Object> outputFieldSchema(String field, boolean projectable) {
    if (Set.of(
            "count",
            LENGTH,
            SIZE,
            "address_size",
            "function_count",
            "symbol_count",
            "parameter_count",
            "stack_purge_size",
            "category_count",
            "data_type_count",
            ORDINAL,
            "elapsed_ms")
        .contains(field)) {
      return WireSchema.integer(0, Long.MAX_VALUE);
    }
    if (OPERAND_INDEX.equals(field)) return WireSchema.integer(-1, Integer.MAX_VALUE);
    if (Set.of(
            "read",
            "write",
            "execute",
            "initialized",
            "volatile",
            "overlay",
            "default",
            "valid",
            "in_memory",
            "is_inline",
            HAS_NO_RETURN,
            HAS_VAR_ARGS,
            "has_custom_variable_storage",
            "external",
            "thunk",
            "primary",
            "completed",
            "comments_complete",
            "analyzed",
            "limited",
            "unresolved_jump",
            "edges_limited")
        .contains(field)) {
      return WireSchema.bool();
    }
    if (Set.of(RETURN_TYPE, DATA_TYPE, BASE_TYPE).contains(field)) {
      return WireSchema.dataTypeReference();
    }
    if (BYTES.equals(field)) return byteSequenceSchema(projectable);
    if ("return_storage".equals(field) || STORAGE.equals(field)) return storageSchema();
    if (BODY.equals(field)) {
      Map<String, Map<String, Object>> properties =
          props(
              START,
              WireSchema.string(),
              END,
              WireSchema.string(),
              "num_addresses",
              WireSchema.integer(0, Long.MAX_VALUE));
      return projectable
          ? nonEmptyObject(properties)
          : WireSchema.object(properties, START, END, "num_addresses");
    }
    if (PARAMETERS.equals(field)) {
      Map<String, Map<String, Object>> properties =
          props(
              ORDINAL, WireSchema.integer(0, Integer.MAX_VALUE),
              NAME, WireSchema.string(),
              DATA_TYPE, WireSchema.dataTypeReference(),
              STORAGE, storageSchema());
      return WireSchema.array(
          projectable
              ? nonEmptyObject(properties)
              : WireSchema.object(properties, ORDINAL, NAME, DATA_TYPE, STORAGE),
          0,
          MAX_NESTED_ITEMS);
    }
    if (LOCAL_VARIABLES.equals(field)) {
      Map<String, Map<String, Object>> properties =
          props(
              NAME, WireSchema.string(),
              DATA_TYPE, WireSchema.dataTypeReference(),
              STORAGE, storageSchema());
      return WireSchema.array(
          projectable
              ? nonEmptyObject(properties)
              : WireSchema.object(properties, NAME, DATA_TYPE, STORAGE),
          0,
          MAX_NESTED_ITEMS);
    }
    if (FIELDS.equals(field)) {
      return WireSchema.array(
          WireSchema.object(
              props(
                  ORDINAL,
                  WireSchema.integer(0, Integer.MAX_VALUE),
                  NAME,
                  WireSchema.string(),
                  "offset",
                  WireSchema.integer(0, Integer.MAX_VALUE),
                  "end_offset",
                  WireSchema.integer(0, Integer.MAX_VALUE),
                  KIND,
                  WireSchema.string(),
                  LENGTH,
                  WireSchema.integer(0, Integer.MAX_VALUE),
                  COMMENT,
                  WireSchema.string(),
                  "is_undefined",
                  WireSchema.bool(),
                  DATA_TYPE,
                  WireSchema.dataTypeReference())),
          0,
          MAX_NESTED_ITEMS);
    }
    if (VALUES.equals(field)) {
      return WireSchema.array(
          WireSchema.object(
              props(
                  NAME,
                  WireSchema.string(),
                  "value",
                  WireSchema.integer(Long.MIN_VALUE, Long.MAX_VALUE),
                  COMMENT,
                  WireSchema.string()),
              NAME,
              "value"),
          0,
          MAX_NESTED_ITEMS);
    }
    if (SIGNATURE.equals(field)) {
      return WireSchema.oneOf(WireSchema.string(), functionSignatureSchema(projectable));
    }
    if (Set.of("operands", "tags", "warnings").contains(field)) {
      return WireSchema.array(WireSchema.string(), 0, Integer.MAX_VALUE);
    }
    if (REFERENCES.equals(field)) {
      return WireSchema.array(referenceResourceSchema(), 0, Integer.MAX_VALUE);
    }
    if (TOKENS.equals(field)) {
      return WireSchema.array(
          WireSchema.object(
              props(
                  KIND,
                  WireSchema.stringEnum(
                      "keyword",
                      COMMENT,
                      TYPE,
                      FUNCTION,
                      "variable",
                      "constant",
                      "parameter",
                      "global",
                      ApiVocabulary.DEFAULT,
                      "error",
                      "special"),
                  "text",
                  WireSchema.string(),
                  ADDRESS,
                  WireSchema.string()),
              KIND,
              ApiVocabulary.TEXT),
          0,
          Integer.MAX_VALUE);
    }
    if ("lines".equals(field)) return DecompilationSchemas.lines();
    if ("comments".equals(field)) {
      return WireSchema.array(
          resourceSchema(commentFields(), List.of(ADDRESS, TYPE)), 0, Integer.MAX_VALUE);
    }
    if ("code_unit".equals(field)) {
      return WireSchema.object(
          props(ADDRESS, WireSchema.string(), END, WireSchema.string()), ADDRESS, END);
    }
    if (MEMORY_BLOCKS.equals(field)) {
      return WireSchema.array(memoryBlockSummarySchema(), 0, Integer.MAX_VALUE);
    }
    if (PROGRESS.equals(field)) return WireSchema.number(0.0, 100.0);
    if (MEMORY_BLOCK.equals(field)) return memoryBlockSummarySchema();
    if (Set.of(FUNCTION, "from_function", "to_function").contains(field)) {
      return functionSummarySchema();
    }
    if (SYMBOL.equals(field)) return symbolSummarySchema();
    if ("nodes".equals(field)) return callGraphNodesSchema();
    if ("edges".equals(field)) return callGraphEdgesSchema();
    if ("instructions".equals(field)) return basicBlockInstructionsSchema();
    if ("destinations".equals(field)) return basicBlockDestinationsSchema();
    return WireSchema.string();
  }

  static Map<String, Object> callGraphNodesSchema() {
    Map<String, Object> branchState =
        WireSchema.object(
            props("expanded", WireSchema.bool(), "count", WireSchema.integer(0, Integer.MAX_VALUE)),
            "expanded");
    Map<String, Object> branches =
        WireSchema.object(props("callers", branchState, "callees", branchState));
    return WireSchema.array(
        WireSchema.object(
            props(
                ENTRY,
                WireSchema.string(),
                NAME,
                WireSchema.string(),
                NAMESPACE,
                WireSchema.string(),
                "demangled_name",
                WireSchema.string(),
                "caller_distance",
                WireSchema.integer(0, Integer.MAX_VALUE),
                "callee_distance",
                WireSchema.integer(0, Integer.MAX_VALUE),
                "branches",
                branches),
            ENTRY,
            NAME),
        0,
        FunctionCallGraphResource.MAX_NODES);
  }

  static Map<String, Object> callGraphEdgesSchema() {
    return WireSchema.array(
        WireSchema.object(
            props(
                ApiVocabulary.FROM,
                WireSchema.string(),
                "to",
                WireSchema.string(),
                "sites",
                WireSchema.array(WireSchema.string(), 0, Integer.MAX_VALUE)),
            ApiVocabulary.FROM,
            "to",
            "sites"),
        0,
        FunctionCallGraphResource.MAX_EDGES);
  }

  static Map<String, Object> basicBlockInstructionsSchema() {
    return WireSchema.array(
        WireSchema.object(
            props(
                ADDRESS,
                WireSchema.string(),
                LENGTH,
                WireSchema.integer(1, Integer.MAX_VALUE),
                "mnemonic",
                WireSchema.string(),
                "operands",
                WireSchema.array(WireSchema.string(), 0, Integer.MAX_VALUE),
                "flow_type",
                WireSchema.string(),
                "fall_through",
                WireSchema.string()),
            ADDRESS,
            LENGTH),
        0,
        Integer.MAX_VALUE);
  }

  static Map<String, Object> basicBlockDestinationsSchema() {
    return WireSchema.array(
        WireSchema.object(
            props(
                ApiVocabulary.FROM,
                WireSchema.string(),
                "to",
                WireSchema.string(),
                TYPE,
                WireSchema.string()),
            ApiVocabulary.FROM,
            "to",
            TYPE),
        0,
        BasicBlockResource.MAX_EDGES);
  }

  static Map<String, Object> memoryBlockSummarySchema() {
    return WireSchema.object(
        props(
            NAME,
            WireSchema.string(),
            START,
            WireSchema.string(),
            END,
            WireSchema.string(),
            LENGTH,
            WireSchema.integer(0, Long.MAX_VALUE),
            "read",
            WireSchema.bool(),
            "write",
            WireSchema.bool(),
            "execute",
            WireSchema.bool()),
        NAME);
  }

  static Map<String, Object> functionSummarySchema() {
    return WireSchema.object(
        props(ENTRY, WireSchema.string(), NAME, WireSchema.string()), ENTRY, NAME);
  }

  static Map<String, Object> symbolSummarySchema() {
    return WireSchema.object(
        props("id", WireSchema.string(), NAME, WireSchema.string(), TYPE, WireSchema.string()),
        "id",
        NAME,
        TYPE);
  }

  static Map<String, Object> referenceResourceSchema() {
    return WireSchema.object(
        props(
            "from",
            WireSchema.string(),
            "to",
            WireSchema.string(),
            TYPE,
            WireSchema.string(),
            SOURCE_TYPE,
            WireSchema.string(),
            OPERAND_INDEX,
            WireSchema.integer(-1, Integer.MAX_VALUE),
            "primary",
            WireSchema.bool(),
            "from_function",
            functionSummarySchema(),
            "to_function",
            functionSummarySchema()),
        "from",
        "to",
        TYPE,
        OPERAND_INDEX);
  }

  static Map<String, Object> byteSequenceSchema() {
    return byteSequenceSchema(false);
  }

  static Map<String, Object> byteSequenceSchema(boolean projectable) {
    Map<String, Map<String, Object>> properties =
        props(
            "encoding",
            WireSchema.stringEnum("hex", "base64"),
            "data",
            WireSchema.string(),
            LENGTH,
            WireSchema.integer(0, Integer.MAX_VALUE));
    return projectable
        ? nonEmptyObject(properties)
        : WireSchema.object(properties, "encoding", "data", LENGTH);
  }

  static Set<String> memoryBlockFields() {
    return Set.of(
        NAME,
        START,
        END,
        LENGTH,
        "read",
        "write",
        "execute",
        "initialized",
        "volatile",
        "overlay",
        KIND,
        COMMENT);
  }

  static Set<String> instructionFields() {
    return Set.of(
        ADDRESS,
        LENGTH,
        BYTES,
        "mnemonic",
        "operands",
        "flow_override",
        "default_flow_type",
        "flow_type",
        "fall_through");
  }

  static Set<String> basicBlockFields() {
    return Set.of(
        START,
        END,
        LENGTH,
        "flow_type",
        "unresolved_jump",
        "edges_limited",
        "instructions",
        "destinations");
  }

  static Set<String> callGraphFields() {
    return Set.of("root", "nodes", "edges", "limited", "stop_reason", "elapsed_ms");
  }

  static Set<String> functionFields() {
    return Set.of(
        ENTRY,
        NAME,
        "demangled_name",
        NAMESPACE,
        BODY,
        "body.start",
        "body.end",
        "body.num_addresses",
        SIGNATURE,
        RETURN_TYPE,
        "return_storage",
        "parameter_count",
        CALLING_CONVENTION,
        PARAMETERS,
        "parameters.ordinal",
        "parameters.name",
        "parameters.data_type",
        "parameters.storage",
        LOCAL_VARIABLES,
        "local_variables.name",
        "local_variables.data_type",
        "local_variables.storage",
        COMMENT,
        "is_inline",
        HAS_NO_RETURN,
        HAS_VAR_ARGS,
        "has_custom_variable_storage",
        "stack_purge_size",
        "external",
        "thunk",
        "repeatable_comment",
        "tags");
  }

  static Set<String> symbolFields() {
    return Set.of(
        "id", NAME, ADDRESS, TYPE, NAMESPACE, SOURCE_TYPE, "primary", "demangled_name");
  }

  static Set<String> commentFields() {
    return Set.of(ADDRESS, TYPE, ApiVocabulary.TEXT);
  }

  static Set<String> dataTypeFields() {
    return Set.of(
        "path",
        NAME,
        CATEGORY_PATH,
        KIND,
        LENGTH,
        "description",
        SIZE,
        FIELDS,
        VALUES,
        BASE_TYPE,
        SIGNATURE,
        "signature.return_type",
        "signature.parameters");
  }

  static Map<String, Object> commentTypeSchema() {
    return WireSchema.stringEnum("plate", "pre", "eol", "repeatable", "post");
  }
}
