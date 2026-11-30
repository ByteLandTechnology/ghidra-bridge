package app.byteland.ghidra.api;

import static app.byteland.ghidra.api.ApiRegistry.MAX_LIMIT;
import static app.byteland.ghidra.api.ApiRegistry.dataType;
import static app.byteland.ghidra.api.ApiRegistry.dataTypePath;
import static app.byteland.ghidra.api.ApiRegistry.filter;
import static app.byteland.ghidra.api.ApiRegistry.functionSignature;
import static app.byteland.ghidra.api.ApiRegistry.integer;
import static app.byteland.ghidra.api.ApiRegistry.nullableText;
import static app.byteland.ghidra.api.ApiRegistry.objectAt;
import static app.byteland.ghidra.api.ApiRegistry.optionalInteger;
import static app.byteland.ghidra.api.ApiRegistry.optionalText;
import static app.byteland.ghidra.api.ApiRegistry.patch;
import static app.byteland.ghidra.api.ApiRegistry.resource;
import static app.byteland.ghidra.api.ApiRegistry.selector;
import static app.byteland.ghidra.api.ApiRegistry.text;

import app.byteland.ghidra.api.ApiMethod.MethodEffects;
import app.byteland.ghidra.service.Page;
import app.byteland.ghidra.service.datatype.DataTypePatch;
import app.byteland.ghidra.service.datatype.DataTypeReference;
import app.byteland.ghidra.service.datatype.DataTypeResource;
import app.byteland.ghidra.service.datatype.DataTypeService;
import app.byteland.ghidra.service.datatype.FunctionSignature;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Set;

final class DataTypeMethods implements ApiMethodProvider {
  private final ApiRegistry registry;

  DataTypeMethods(ApiRegistry registry) {
    this.registry = registry;
  }

  @Override
  public void register() {
    Map<String, Object> pathSelector = ApiRegistry.selectorSchema(ApiVocabulary.PATH);
    registry.list(
        "data_type_category.list",
        ApiSchemaCatalog.listInput(
            WireSchema.object(
                ApiSchemaCatalog.props(
                    ApiVocabulary.PATH, WireSchema.withDefault(WireSchema.string(), "/")))),
        Set.of(ApiVocabulary.PATH, ApiVocabulary.NAME, "category_count", "data_type_count"),
        List.of(ApiVocabulary.PATH),
        (request, page) ->
            registry
                .services()
                .dataTypeService()
                .listCategories(
                    optionalText(filter(request), ApiVocabulary.PATH, "/"),
                    page.limit(),
                    page.cursor()));
    registry.read(
        "data_type.get",
        ApiSchemaCatalog.selectorInput(pathSelector),
        ApiSchemaCatalog.dataTypeFields(),
        List.of(ApiVocabulary.PATH),
        request ->
            registry
                .services()
                .dataTypeService()
                .getDataType(text(selector(request), ApiVocabulary.PATH)));
    registry.list(
        "data_type.list",
        ApiSchemaCatalog.listInput(
            WireSchema.object(
                ApiSchemaCatalog.props(
                    "query",
                    WireSchema.withDefault(WireSchema.string(), ""),
                    ApiVocabulary.CATEGORY_PATH,
                    WireSchema.string(),
                    ApiVocabulary.KIND,
                    WireSchema.string()))),
        ApiSchemaCatalog.dataTypeFields(),
        List.of(ApiVocabulary.PATH),
        (request, page) -> {
          Map<String, Object> filter = filter(request);
          return registry
              .services()
              .dataTypeService()
              .searchDataTypes(
                  optionalText(filter, "query", ""),
                  optionalText(filter, ApiVocabulary.CATEGORY_PATH),
                  optionalText(filter, ApiVocabulary.KIND),
                  page.limit(),
                  page.cursor());
        });
    registry.writeResource(
        "data_type.create",
        MethodEffects.mutation(false, false),
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.RESOURCE, ApiSchemaCatalog.dataTypeResourceSchema()),
            ApiVocabulary.RESOURCE),
        ApiSchemaCatalog.dataTypeFields(),
        List.of(ApiVocabulary.PATH),
        request -> {
          createDataType(request);
          return registry.services().dataTypeService().getDataType(dataTypePath(resource(request)));
        });
    registry.writeResource(
        "data_type.patch",
        MethodEffects.mutation(true, false),
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.SELECTOR,
                pathSelector,
                ApiVocabulary.PATCH,
                ApiSchemaCatalog.dataTypePatchSchema()),
            ApiVocabulary.SELECTOR,
            ApiVocabulary.PATCH),
        ApiSchemaCatalog.dataTypeFields(),
        List.of(ApiVocabulary.PATH),
        request -> {
          patchDataType(request);
          return registry
              .services()
              .dataTypeService()
              .getDataType(text(selector(request), ApiVocabulary.PATH));
        });
    registry.writeResource(
        "data_type.upsert",
        MethodEffects.mutation(true, true),
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.RESOURCE, ApiSchemaCatalog.upsertDataTypeResourceSchema()),
            ApiVocabulary.RESOURCE),
        ApiSchemaCatalog.dataTypeFields(),
        List.of(ApiVocabulary.PATH),
        request -> {
          upsertDataType(request);
          return registry.services().dataTypeService().getDataType(dataTypePath(resource(request)));
        });
    registry.writeListResult(
        "data_type.parse_c",
        MethodEffects.mutation(true, false),
        "Parse C declarations and create data types in the active program.",
        ApiSchemaCatalog.input(
            ApiSchemaCatalog.props(
                ApiVocabulary.DECLARATIONS,
                WireSchema.nonBlankString(),
                ApiVocabulary.CATEGORY_PATH,
                WireSchema.withDefault(WireSchema.string(), "/"),
                ApiVocabulary.CONFLICT_MODE,
                WireSchema.withDefault(
                    WireSchema.stringEnum("keep", "rename", "replace"), "replace"),
                ApiVocabulary.FIELDS,
                ApiRegistry.fieldsSchema()),
            ApiVocabulary.DECLARATIONS),
        ApiSchemaCatalog.dataTypeFields(),
        List.of(ApiVocabulary.PATH),
        this::parseCDeclarations);
    registry.writeResult(
        "data_type.delete",
        MethodEffects.mutation(true, true),
        ApiSchemaCatalog.selectorOnlyInput(pathSelector),
        ApiSchemaCatalog.DELETED_RECEIPT_SCHEMA,
        request -> {
          if (!registry
              .services()
              .dataTypeService()
              .deleteDataType(text(selector(request), ApiVocabulary.PATH))) {
            throw new ApiException(
                409, "data_type_not_removed", "data type could not be removed", "/selector");
          }
          return Map.of(ApiVocabulary.DELETED, true);
        });
  }

  private Page<DataTypeResource> parseCDeclarations(Map<String, Object> request) {
    String declarations = text(request, ApiVocabulary.DECLARATIONS);
    if (ApiRegistry.utf8BytesExceed(declarations, DataTypeService.MAX_DECLARATIONS_BYTES)) {
      throw ApiException.badRequest(
          ApiVocabulary.INVALID_VALUE,
          "/declarations exceeds maximum size of "
              + DataTypeService.MAX_DECLARATIONS_BYTES
              + " UTF-8 bytes",
          "/declarations");
    }
    if (declarations.isBlank()) {
      throw ApiException.badRequest(
          ApiVocabulary.INVALID_VALUE, "/declarations must not be blank", "/declarations");
    }
    String categoryPath = optionalText(request, ApiVocabulary.CATEGORY_PATH, "/");
    String rawConflictMode = optionalText(request, ApiVocabulary.CONFLICT_MODE, "replace");
    DataTypeService.ConflictMode conflictMode =
        DataTypeService.ConflictMode.valueOf(rawConflictMode.toUpperCase(Locale.ROOT));
    return Page.of(
        registry
            .services()
            .dataTypeService()
            .parseCDeclarations(declarations, categoryPath, conflictMode),
        MAX_LIMIT,
        null);
  }

  private void createDataType(Map<String, Object> request) {
    Map<String, Object> resource = resource(request);
    try {
      registry.services().dataTypeService().getDataType(dataTypePath(resource));
      throw new ApiException(409, "data_type_exists", "data type already exists", "/resource");
    } catch (NoSuchElementException ignored) {
    }
    createDataTypeResource(resource);
  }

  private void upsertDataType(Map<String, Object> request) {
    createDataTypeResource(resource(request));
  }

  private void createDataTypeResource(Map<String, Object> resource) {
    String kind = text(resource, ApiVocabulary.KIND);
    FunctionSignature signature = null;
    if (ApiVocabulary.FUNCTION.equals(kind)) {
      signature = functionSignature(resource.get("signature"), "/resource/signature");
    }
    DataTypeReference baseType = dataType(resource.get("base_type"), "/resource/base_type");
    List<DataTypePatch.CompositeField> fields =
        convertedDataTypeFields(resource.get(ApiVocabulary.FIELDS), "/resource/fields");
    List<DataTypePatch.EnumValue> values =
        convertedEnumValues(resource.get(ApiVocabulary.VALUES), "/resource/values");
    registry
        .services()
        .dataTypeService()
        .createDataType(
            optionalText(resource, ApiVocabulary.CATEGORY_PATH, "/"),
            DataTypeResource.Kind.valueOf(kind.toUpperCase(java.util.Locale.ROOT)),
            text(resource, ApiVocabulary.NAME),
            baseType,
            integer(resource, "size", 0),
            signature,
            fields,
            values);
  }

  private void patchDataType(Map<String, Object> request) {
    String path = text(selector(request), ApiVocabulary.PATH);
    Map<String, Object> patch = patch(request);
    String kind = text(patch, ApiVocabulary.KIND);
    DataTypePatch typedPatch =
        switch (kind) {
          case "struct", "union" -> compositePatch(kind, patch);
          case "enum" ->
              new DataTypePatch.EnumPatch(
                  convertedEnumValues(patch.get("add_values"), "/patch/add_values"),
                  convertedEnumValues(patch.get("remove_values"), "/patch/remove_values"),
                  convertedEnumValues(patch.get("rename_values"), "/patch/rename_values"),
                  convertedEnumValues(patch.get("update_values"), "/patch/update_values"));
          case "typedef" ->
              new DataTypePatch.Typedef(
                  dataType(patch.get(ApiVocabulary.BASE_TYPE), "/patch/base_type"));
          default -> throw new AssertionError(kind);
        };
    registry.services().dataTypeService().patchDataType(path, typedPatch);
  }

  private DataTypePatch compositePatch(String kind, Map<String, Object> patch) {
    List<DataTypePatch.CompositeField> addFields =
        convertedDataTypeFields(patch.get("add_fields"), "/patch/add_fields");
    List<DataTypePatch.CompositeField> renameFields =
        convertedDataTypeFields(patch.get("rename_fields"), "/patch/rename_fields");
    List<DataTypePatch.CompositeField> updateFields =
        convertedDataTypeFields(patch.get("update_fields"), "/patch/update_fields");
    List<DataTypePatch.CompositeField> removeFields =
        convertedDataTypeFields(patch.get("remove_fields"), "/patch/remove_fields");
    return "struct".equals(kind)
        ? new DataTypePatch.Struct(addFields, renameFields, updateFields, removeFields)
        : new DataTypePatch.Union(addFields, renameFields, updateFields, removeFields);
  }

  private List<DataTypePatch.CompositeField> convertedDataTypeFields(Object raw, String target) {
    if (!(raw instanceof List<?> list)) return null;
    List<DataTypePatch.CompositeField> result = new ArrayList<>();
    for (int index = 0; index < list.size(); index++) {
      Map<String, Object> field = objectAt(list.get(index), target + "/" + index);
      result.add(
          new DataTypePatch.CompositeField(
              optionalText(field, ApiVocabulary.NAME),
              optionalText(field, "new_name"),
              optionalInteger(field, "offset"),
              optionalInteger(field, ApiVocabulary.LENGTH),
              dataType(field.get(ApiVocabulary.DATA_TYPE), target + "/" + index + "/data_type"),
              nullableText(field, ApiVocabulary.COMMENT),
              field.containsKey(ApiVocabulary.COMMENT)));
    }
    return List.copyOf(result);
  }

  private List<DataTypePatch.EnumValue> convertedEnumValues(Object raw, String target) {
    if (!(raw instanceof List<?> list)) return null;
    List<DataTypePatch.EnumValue> result = new ArrayList<>();
    for (int index = 0; index < list.size(); index++) {
      Map<String, Object> value = objectAt(list.get(index), target + "/" + index);
      result.add(
          new DataTypePatch.EnumValue(
              optionalText(value, ApiVocabulary.NAME),
              optionalText(value, "new_name"),
              value.get("value") instanceof Number number ? number.longValue() : null,
              nullableText(value, ApiVocabulary.COMMENT),
              value.containsKey(ApiVocabulary.COMMENT)));
    }
    return List.copyOf(result);
  }
}
