package app.byteland.ghidra.api;

import app.byteland.ghidra.api.ApiMethod.MethodEffects;
import app.byteland.ghidra.service.AddressScanOptions;
import app.byteland.ghidra.service.BridgeServices;
import app.byteland.ghidra.service.Page;
import app.byteland.ghidra.service.datatype.DataTypeReference;
import app.byteland.ghidra.service.datatype.FunctionSignature;
import app.byteland.ghidra.service.function.VariableStorageReference;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/**
 * Central registry that defines and dispatches all public API methods.
 */
public final class ApiRegistry {
  public static final String INTERFACE_VERSION = "0.2.0";
  public static final int DEFAULT_LIMIT = 100;
  public static final int MAX_LIMIT = Page.MAX_LIMIT;

  static final int NOT_FOUND_STATUS = 404;
  static final String ANALYSIS_START_METHOD = "analysis.start";
  static final String PATCH_DATA_TYPE_TARGET = "/patch/data_type";

  private final BridgeServices bridgeServices;
  private final String sessionId;
  private final Supplier<Map<String, Object>> sessionSupplier;
  private final Runnable shutdownAction;
  private final LongSupplier nanoTime;
  private final Map<String, ApiMethod<Map<String, Object>, Object>> methodsByName =
      new LinkedHashMap<>();
  private final ApiCatalog catalogSnapshot;
  private BatchMethod batchMethod;

  public ApiRegistry(
      BridgeServices services,
      String sessionId,
      Supplier<Map<String, Object>> sessionSupplier,
      Runnable shutdownAction) {
    this(services, sessionId, sessionSupplier, shutdownAction, System::nanoTime);
  }

  public ApiRegistry(
      BridgeServices services,
      String sessionId,
      Supplier<Map<String, Object>> sessionSupplier,
      Runnable shutdownAction,
      LongSupplier nanoTime) {
    this.bridgeServices = java.util.Objects.requireNonNull(services, "services");
    this.sessionId = sessionId;
    this.sessionSupplier = sessionSupplier;
    this.shutdownAction = shutdownAction;
    this.nanoTime = java.util.Objects.requireNonNull(nanoTime, "nanoTime");
    registerAll();
    registerInterface();
    catalogSnapshot = ApiCatalog.from(INTERFACE_VERSION, methodsByName.values());
  }

  /** Builds the method catalog without an open Ghidra program. */
  public static ApiCatalog catalog() {
    return new ApiRegistry(metadataServices(), "schema", Map::of, () -> {}).methodCatalog();
  }

  private static BridgeServices metadataServices() {
    return new BridgeServices(
        inertService(app.byteland.ghidra.service.program.ProgramService.class),
        inertService(app.byteland.ghidra.service.address.AddressService.class),
        inertService(app.byteland.ghidra.service.comment.CommentService.class),
        inertService(app.byteland.ghidra.service.reference.ReferenceService.class),
        inertService(app.byteland.ghidra.service.memory.MemoryService.class),
        inertService(app.byteland.ghidra.service.listing.ListingService.class),
        inertService(app.byteland.ghidra.service.function.FunctionService.class),
        inertService(app.byteland.ghidra.service.globalvariable.GlobalVariableService.class),
        inertService(app.byteland.ghidra.service.analysis.AnalysisService.class),
        inertService(app.byteland.ghidra.service.decompilation.DecompilationService.class),
        inertService(app.byteland.ghidra.service.symbol.SymbolService.class),
        inertService(app.byteland.ghidra.service.datatype.DataTypeService.class),
        inertService(app.byteland.ghidra.service.TransactionRunner.class),
        "metadata");
  }

  @SuppressWarnings(ApiVocabulary.UNCHECKED)
  private static <T> T inertService(Class<T> type) {
    return (T)
        java.lang.reflect.Proxy.newProxyInstance(
            ApiRegistry.class.getClassLoader(),
            new Class<?>[] {type},
            (proxy, method, args) -> {
              if (method.getDeclaringClass() == Object.class) {
                return switch (method.getName()) {
                  case "toString" -> "metadata-only " + type.getSimpleName();
                  case "hashCode" -> System.identityHashCode(proxy);
                  case "equals" -> proxy == args[0];
                  default -> null;
                };
              }
              throw new UnsupportedOperationException(
                  "metadata-only API catalog cannot invoke " + type.getSimpleName());
            });
  }

  static Map<String, Object> fieldsSchema() {
    return WireSchema.array(WireSchema.nonBlankString(), 1, 256);
  }

  static Map<String, Object> limitSchema() {
    return ApiSchemaCatalog.integerWithDefault(1, MAX_LIMIT, DEFAULT_LIMIT);
  }

  static Map<String, Object> cursorSchema() {
    return WireSchema.nonBlankString();
  }

  static Map<String, Object> addressSelector() {
    return selectorSchema(ApiVocabulary.ADDRESS);
  }

  static Map<String, Object> selectorSchema(String key) {
    return WireSchema.object(Map.of(key, WireSchema.nonBlankString()), key);
  }

  BridgeServices services() {
    return bridgeServices;
  }

  public ApiCatalog methodCatalog() {
    return catalogSnapshot;
  }

  public ApiMethod<Map<String, Object>, Object> method(String name) {
    return methodsByName.get(name);
  }

  /**
   * Represents a validated API request ready for handler execution and post-lock encoding.
   *
   * @param methodName target dotted method name
   * @param readOnly true when the request can execute concurrently under a shared read lock
   * @param execution handler delegate to run inside the dispatch lock
   * @param encoder response encoder and projector to run outside the dispatch lock
   */
  public record PreparedDispatch(
      String methodName, boolean readOnly, Execution execution, ResponseEncoder encoder) {
    public Object execute() throws Exception {
      return execution.run();
    }

    public Object encodeResponse(Object rawResponse) {
      return encoder.encode(rawResponse);
    }

    @FunctionalInterface
    public interface Execution {
      Object run() throws Exception;
    }

    @FunctionalInterface
    public interface ResponseEncoder {
      Object encode(Object rawResponse);
    }
  }

  public PreparedDispatch prepareDispatch(String name, Map<String, Object> params) {
    if (name == null || name.isBlank()) {
      throw ApiException.badRequest("missing_method", "method is required", "/method");
    }
    ApiMethod<Map<String, Object>, Object> method = methodsByName.get(name);
    if (method == null) {
      throw new ApiException(404, "unknown_method", "No such method: " + name, "/method");
    }
    Map<String, Object> decoded = method.decodeRequest(params);
    Set<String> selected = method.selectProjection(decoded);
    boolean readOnly = isReadOnly(method, decoded);
    return new PreparedDispatch(
        name,
        readOnly,
        () -> invokeHandler(method, decoded, selected, true),
        rawResponse -> method.encodeResponse(rawResponse, selected));
  }

  public Object dispatch(String name, Map<String, Object> params) throws Exception {
    ApiMethod<Map<String, Object>, Object> method = methodsByName.get(name);
    if (method == null) {
      throw new ApiException(404, "unknown_method", "No such method: " + name, "/method");
    }
    Map<String, Object> decoded = method.decodeRequest(params);
    Set<String> selected = method.selectProjection(decoded);
    Object rawResponse = invokeHandler(method, decoded, selected, true);
    return method.encodeResponse(rawResponse, selected);
  }

  <T> T inTransaction(app.byteland.ghidra.service.TransactionRunner.Operation<T> operation) {
    return bridgeServices.transactionRunner().run(operation);
  }

  private Object invokeHandler(
      ApiMethod<Map<String, Object>, Object> method,
      Map<String, Object> decoded,
      Set<String> selected,
      boolean ownTransaction)
      throws Exception {
    if (!allowedDuringAnalysis(method, decoded) && analysisRunning()) {
      if (ANALYSIS_START_METHOD.equals(method.name())) {
        throw new ApiException(
            409, "analysis_already_running", "analysis is already running", "/method");
      }
      throw new ApiException(
          409,
          "analysis_in_progress",
          "writes are unavailable while analysis is running",
          "/method");
    }
    if (method.effects().requiresTransaction() && ownTransaction) {
      return bridgeServices.transactionRunner().run(() -> method.invokeHandler(decoded, selected));
    }
    return method.invokeHandler(decoded, selected);
  }

  private void registerInterface() {
    register(
        "interface.get",
        MethodEffects.metadata(),
        null,
        ApiSchemaCatalog.input(Map.of()),
        interfaceSchema(methodsByName.size() + 1),
        Set.of(),
        List.of(),
        request -> interfaceDescription());
    ApiMethod<Map<String, Object>, Object> interfaceMethod = methodsByName.remove("interface.get");
    Map<String, ApiMethod<Map<String, Object>, Object>> reordered = new LinkedHashMap<>();
    reordered.put("interface.get", interfaceMethod);
    reordered.putAll(methodsByName);
    methodsByName.clear();
    methodsByName.putAll(reordered);
  }

  private void registerAll() {
    List<ApiMethodProvider> providers =
        List.of(
            new SessionMethods(this, sessionSupplier, shutdownAction),
            new ProgramMethods(this),
            new AddressMethods(this),
            new MemoryMethods(this),
            new CodeUnitMethods(this),
            new GlobalVariableMethods(this),
            new InstructionMethods(this),
            new FunctionMethods(this),
            new AnalysisMethods(this),
            new DecompilationMethods(this),
            new SymbolMethods(this),
            new ReferenceMethods(this),
            new CommentMethods(this),
            new DataTypeMethods(this));
    for (ApiMethodProvider provider : providers) {
      provider.register();
    }
    registerBatch();
  }

  record PageRequest(int limit, String cursor, String queryFingerprint) {}

  @FunctionalInterface
  interface PagedHandler {
    Page<?> handle(Map<String, Object> request, PageRequest page) throws Exception;
  }

  @FunctionalInterface
  interface ProjectedPagedHandler extends PagedHandler {
    Page<?> handleProjected(
        Map<String, Object> request, PageRequest page, Set<String> selectedFields) throws Exception;

    @Override
    default Page<?> handle(Map<String, Object> request, PageRequest page) throws Exception {
      return handleProjected(request, page, null);
    }
  }

  void read(
      String name,
      Map<String, Object> input,
      Set<String> fields,
      List<String> identityFields,
      ApiMethod.Handler<Map<String, Object>, Object> handler) {
    read(name, null, input, fields, identityFields, handler);
  }

  void read(
      String name,
      Map<String, Object> input,
      Set<String> fields,
      List<String> identityFields,
      ProjectedHandler<Map<String, Object>, Object> handler) {
    read(name, null, input, fields, identityFields, handler);
  }

  void read(
      String name,
      String description,
      Map<String, Object> input,
      Set<String> fields,
      List<String> identityFields,
      ApiMethod.Handler<Map<String, Object>, Object> handler) {
    registerResource(
        name,
        MethodEffects.readOnlyMethod(),
        description,
        input,
        fields,
        identityFields,
        true,
        handler);
  }

  void read(
      String name,
      String description,
      Map<String, Object> input,
      Set<String> fields,
      List<String> identityFields,
      ProjectedHandler<Map<String, Object>, Object> handler) {
    registerResource(
        name,
        MethodEffects.readOnlyMethod(),
        description,
        input,
        fields,
        identityFields,
        true,
        handler);
  }

  private static Map<String, Object> interfaceSchema(int methodCount) {
    Map<String, Object> descriptor =
        WireSchema.object(
            ApiSchemaCatalog.props(
                ApiVocabulary.NAME,
                WireSchema.nonBlankString(),
                "description",
                WireSchema.nonBlankString(),
                "input_schema",
                WireSchema.openObject(),
                "output_schema",
                WireSchema.openObject(),
                "effects",
                WireSchema.openObject()),
            ApiVocabulary.NAME,
            "description",
            "input_schema",
            "output_schema",
            "effects");
    return WireSchema.object(
        ApiSchemaCatalog.props(
            "interface_version", WireSchema.nonBlankString(),
            "methods", WireSchema.array(descriptor, methodCount, methodCount)),
        "interface_version",
        "methods");
  }

  private Map<String, Object> interfaceDescription() {
    return catalogSnapshot.interfaceDescription();
  }

  void readWith(
      String name,
      Map<String, Object> input,
      Map<String, Object> output,
      Set<String> fields,
      List<String> identityFields,
      ApiMethod.Handler<Map<String, Object>, Object> handler) {
    Set<String> allowedRoots = WireValues.rootFields(fields);
    register(
        name,
        MethodEffects.readOnlyMethod(),
        null,
        input,
        output,
        fields,
        identityFields,
        (ProjectedHandler<Map<String, Object>, Object>)
            (request, selected) -> {
              Object raw =
                  handler instanceof ProjectedHandler<Map<String, Object>, Object> projectedHandler
                      ? projectedHandler.handleProjected(request, selected)
                      : handler.handle(request);
              return selected != null
                  ? WireValues.resource(raw, selected)
                  : WireValues.resourceRestrictingRoots(raw, allowedRoots);
            });
  }

  void readWith(
      String name,
      Map<String, Object> input,
      Map<String, Object> output,
      Set<String> fields,
      List<String> identityFields,
      ProjectedHandler<Map<String, Object>, Object> handler) {
    readWith(
        name,
        input,
        output,
        fields,
        identityFields,
        (ApiMethod.Handler<Map<String, Object>, Object>) handler);
  }

  void list(
      String name,
      Map<String, Object> input,
      Set<String> fields,
      List<String> identityFields,
      PagedHandler handler) {
    list(name, null, input, fields, identityFields, handler);
  }

  void list(
      String name,
      Map<String, Object> input,
      Set<String> fields,
      List<String> identityFields,
      ProjectedPagedHandler handler) {
    list(name, null, input, fields, identityFields, (PagedHandler) handler);
  }

  void list(
      String name,
      String description,
      Map<String, Object> input,
      Set<String> fields,
      List<String> identityFields,
      PagedHandler handler) {
    registerPagedList(name, description, input, fields, identityFields, false, handler);
  }

  void list(
      String name,
      String description,
      Map<String, Object> input,
      Set<String> fields,
      List<String> identityFields,
      ProjectedPagedHandler handler) {
    registerPagedList(name, description, input, fields, identityFields, false, handler);
  }

  void scanList(
      String name,
      Map<String, Object> input,
      Set<String> fields,
      List<String> identityFields,
      PagedHandler handler) {
    scanList(name, scanDescription(name), input, fields, identityFields, handler);
  }

  void scanList(
      String name,
      Map<String, Object> input,
      Set<String> fields,
      List<String> identityFields,
      ProjectedPagedHandler handler) {
    scanList(name, scanDescription(name), input, fields, identityFields, (PagedHandler) handler);
  }

  private static String scanDescription(String name) {
    return "List each "
        + name.substring(0, name.indexOf('.')).replace('_', ' ')
        + " in address order. Set a range or time limit if necessary."
        + " Use next_cursor to get the next page.";
  }

  void scanList(
      String name,
      String description,
      Map<String, Object> input,
      Set<String> fields,
      List<String> identityFields,
      PagedHandler handler) {
    registerPagedList(name, description, input, fields, identityFields, true, handler);
  }

  void scanList(
      String name,
      String description,
      Map<String, Object> input,
      Set<String> fields,
      List<String> identityFields,
      ProjectedPagedHandler handler) {
    registerPagedList(name, description, input, fields, identityFields, true, handler);
  }

  private void registerPagedList(
      String name,
      String description,
      Map<String, Object> input,
      Set<String> fields,
      List<String> identityFields,
      boolean includeScan,
      PagedHandler handler) {
    Set<String> allowedRoots = WireValues.rootFields(fields);
    register(
        name,
        MethodEffects.readOnlyMethod(),
        description,
        input,
        includeScan
            ? ApiSchemaCatalog.scanListSchema(fields, identityFields)
            : ApiSchemaCatalog.listSchema(fields, identityFields),
        fields,
        identityFields,
        (ProjectedHandler<Map<String, Object>, Object>)
            (request, selected) -> {
              String resource = name.substring(0, name.indexOf('.'));
              PageRequest page = decodePage(request, resource);
              Page<?> rawPage =
                  handler instanceof ProjectedPagedHandler projectedHandler
                      ? projectedHandler.handleProjected(request, page, selected)
                      : handler.handle(request, page);
              return canonicalList(resource, request, rawPage, page, selected, allowedRoots);
            });
  }

  void writeResult(
      String name,
      MethodEffects effects,
      Map<String, Object> input,
      Map<String, Object> output,
      ApiMethod.Handler<Map<String, Object>, Object> handler) {
    writeResult(name, effects, null, input, output, handler);
  }

  void writeResult(
      String name,
      MethodEffects effects,
      String description,
      Map<String, Object> input,
      Map<String, Object> output,
      ApiMethod.Handler<Map<String, Object>, Object> handler) {
    register(
        name,
        effects,
        description,
        input,
        output,
        Set.of(),
        List.of(),
        request -> WireValues.resource(handler.handle(request)));
  }

  void writeResource(
      String name,
      MethodEffects effects,
      Map<String, Object> input,
      Set<String> fields,
      List<String> identityFields,
      ApiMethod.Handler<Map<String, Object>, Object> handler) {
    writeResource(name, effects, null, input, fields, identityFields, handler);
  }

  void writeResource(
      String name,
      MethodEffects effects,
      String description,
      Map<String, Object> input,
      Set<String> fields,
      List<String> identityFields,
      ApiMethod.Handler<Map<String, Object>, Object> handler) {
    registerResource(name, effects, description, input, fields, identityFields, false, handler);
  }

  private void registerResource(
      String name,
      MethodEffects effects,
      String description,
      Map<String, Object> input,
      Set<String> fields,
      List<String> identityFields,
      boolean projectable,
      ApiMethod.Handler<Map<String, Object>, Object> handler) {
    Set<String> allowedRoots = WireValues.rootFields(fields);
    register(
        name,
        effects,
        description,
        input,
        ApiSchemaCatalog.resourceSchema(fields, identityFields, projectable),
        fields,
        identityFields,
        (ProjectedHandler<Map<String, Object>, Object>)
            (request, selected) -> {
              Object raw =
                  handler instanceof ProjectedHandler<Map<String, Object>, Object> projectedHandler
                      ? projectedHandler.handleProjected(request, selected)
                      : handler.handle(request);
              return selected != null
                  ? WireValues.resource(raw, selected)
                  : WireValues.resourceRestrictingRoots(raw, allowedRoots);
            });
  }

  void writeListResult(
      String name,
      MethodEffects effects,
      String description,
      Map<String, Object> input,
      Set<String> fields,
      List<String> identityFields,
      ApiMethod.Handler<Map<String, Object>, Page<?>> handler) {
    Set<String> allowedRoots = WireValues.rootFields(fields);
    register(
        name,
        effects,
        description,
        input,
        WireSchema.withDefinitions(
            WireSchema.object(
                Map.of(
                    ApiVocabulary.ITEMS,
                    WireSchema.array(
                        ApiSchemaCatalog.resourceSchema(fields, identityFields, false),
                        0,
                        Integer.MAX_VALUE)),
                ApiVocabulary.ITEMS)),
        fields,
        identityFields,
        (ProjectedHandler<Map<String, Object>, Object>)
            (request, selected) -> {
              Page<?> rawPage = handler.handle(request);
              Map<String, Object> normalizedList =
                  selected != null
                      ? WireValues.list(rawPage, selected)
                      : WireValues.listRestrictingRoots(rawPage, allowedRoots);
              return Map.of(
                  ApiVocabulary.ITEMS,
                  Collections.unmodifiableList((List<?>) normalizedList.get(ApiVocabulary.ITEMS)));
            });
  }

  private void registerBatch() {
    batchMethod =
        new BatchMethod(
            methodsByName,
            new BatchMethod.BatchRuntime() {
              @Override
              public Object invokeHandler(
                  ApiMethod<Map<String, Object>, Object> method,
                  Map<String, Object> request,
                  Set<String> selectedFields,
                  boolean ownTransaction)
                  throws Exception {
                return ApiRegistry.this.invokeHandler(
                    method, request, selectedFields, ownTransaction);
              }

              @Override
              public <T> T inTransaction(
                  app.byteland.ghidra.service.TransactionRunner.Operation<T> operation) {
                return ApiRegistry.this.inTransaction(operation);
              }
            },
            nanoTime);
    BatchMethod.Registration registration = batchMethod.registration();
    registerWithCodecs(
        BatchMethod.NAME,
        registration.effects(),
        "Check a batch. Run its items in order. Use per_item to keep item errors."
            + " Use all_or_none to revert the batch after an error.",
        registration.requestCodec(),
        registration.responseCodec(),
        Set.of(),
        List.of(),
        registration.handler());
  }

  private void register(
      String name,
      MethodEffects effects,
      String description,
      Map<String, Object> input,
      Map<String, Object> output,
      Set<String> fields,
      List<String> identityFields,
      ApiMethod.Handler<Map<String, Object>, Object> handler) {
    Map<String, Object> selectableInput = withSelectableFields(input, fields);
    Map<String, Object> publishedInput = StrictObjectCodec.canonicalSchema(selectableInput);
    registerWithCodec(
        name,
        effects,
        description,
        new StrictObjectCodec(publishedInput, input),
        output,
        fields,
        identityFields,
        handler);
  }

  @SuppressWarnings(ApiVocabulary.UNCHECKED)
  private static Map<String, Object> withSelectableFields(
      Map<String, Object> input, Set<String> selectableFields) {
    if (selectableFields.isEmpty()) return input;
    Object rawProperties = input.get("properties");
    if (!(rawProperties instanceof Map<?, ?> properties)
        || !properties.containsKey(ApiVocabulary.FIELDS)) {
      return input;
    }
    Map<String, Object> fieldsSchema =
        new LinkedHashMap<>((Map<String, Object>) properties.get(ApiVocabulary.FIELDS));
    List<String> orderedFields = selectableFields.stream().sorted().toList();
    fieldsSchema.put(
        ApiVocabulary.ITEMS, WireSchema.stringEnum(orderedFields.toArray(String[]::new)));
    fieldsSchema.put("uniqueItems", true);
    Map<String, Object> publishedProperties = new LinkedHashMap<>((Map<String, Object>) properties);
    publishedProperties.put(ApiVocabulary.FIELDS, fieldsSchema);
    Map<String, Object> publishedInput = new LinkedHashMap<>(input);
    publishedInput.put("properties", publishedProperties);
    return Collections.unmodifiableMap(publishedInput);
  }

  private void registerWithCodec(
      String name,
      MethodEffects effects,
      String description,
      JsonCodec<Map<String, Object>> requestCodec,
      Map<String, Object> output,
      Set<String> fields,
      List<String> identityFields,
      ApiMethod.Handler<Map<String, Object>, Object> handler) {
    registerWithCodecs(
        name,
        effects,
        description,
        requestCodec,
        new JsonValueCodec(output),
        fields,
        identityFields,
        handler);
  }

  private void registerWithCodecs(
      String name,
      MethodEffects effects,
      String description,
      JsonCodec<Map<String, Object>> requestCodec,
      JsonCodec<Object> responseCodec,
      Set<String> fields,
      List<String> identityFields,
      ApiMethod.Handler<Map<String, Object>, Object> handler) {

    ApiMethod<Map<String, Object>, Object> method =
        new ApiMethod<>(
            name,
            description != null ? description : defaultDescription(name),
            effects,
            requestCodec,
            responseCodec,
            fields,
            identityFields,
            handler);
    if (methodsByName.putIfAbsent(name, method) != null) {
      throw new IllegalStateException("duplicate API method: " + name);
    }
  }

  private boolean isReadOnly(
      ApiMethod<Map<String, Object>, Object> method, Map<String, Object> request) {
    if (method.effects().readOnly()) return true;
    return BatchMethod.NAME.equals(method.name())
        && batchMethod != null
        && batchMethod.isReadOnly(request);
  }

  private boolean allowedDuringAnalysis(
      ApiMethod<Map<String, Object>, Object> method, Map<String, Object> request) {
    if (method.effects().allowedDuringAnalysis()) return true;
    return BatchMethod.NAME.equals(method.name())
        && batchMethod != null
        && batchMethod.allowedDuringAnalysis(request);
  }

  private static String defaultDescription(String name) {
    switch (name) {
      case "interface.get" -> {
        return "Describe all API methods, their schemas, and their effects.";
      }
      case "session.get" -> {
        return "Get the bridge session id, status, and program name.";
      }
      case "memory.read" -> {
        return "Read up to 65536 bytes at an address as hex or base64."
            + " The default length is 256 and the default encoding is hex.";
      }
      case "memory.write" -> {
        return "Write hex or base64 bytes at an address.";
      }
      case "address.resolve" -> {
        return "Resolve an address and report its memory block, the function that contains it,"
            + " and its primary symbol.";
      }
      case "function_call.list" -> {
        return "List the callers or callees of a function. The default direction is callees.";
      }
      default -> {
        // Use the generic description below.
      }
    }
    int separator = name.indexOf('.');
    String resource = name.substring(0, separator).replace('_', ' ');
    String operation = name.substring(separator + 1);
    return switch (operation) {
      case "get" -> "Get " + resource + " data from the active program.";
      case "list" -> "List " + resource + " data in the active program.";
      case "create" -> "Create " + resource + " data in the active program.";
      case ApiVocabulary.PATCH -> "Change " + resource + " data in the active program.";
      case "upsert" -> "Create or replace " + resource + " data in the active program.";
      case "delete" -> "Delete " + resource + " data from the active program.";
      case "save" -> "Save the active program to its project file.";
      case ApiVocabulary.START -> "Start automatic analysis of the active program.";
      case "shutdown" -> "Stop the current Ghidra Bridge session.";
      case "execute" -> "Run a batch of methods in order.";
      default -> "Run the " + name + " method.";
    };
  }

  private Map<String, Object> canonicalList(
      String resource,
      Map<String, Object> request,
      Page<?> raw,
      PageRequest page,
      Set<String> selected,
      Set<String> allowedRoots) {
    Map<String, Object> result =
        selected != null
            ? WireValues.list(raw, selected)
            : WireValues.listRestrictingRoots(raw, allowedRoots);
    List<?> normalizedItems =
        Collections.unmodifiableList((List<?>) result.get(ApiVocabulary.ITEMS));
    Optional<Object> next = Optional.ofNullable(result.get("next_cursor"));
    result.put(ApiVocabulary.ITEMS, normalizedItems);
    result.remove("next_cursor");
    if (next.isPresent()) {
      String fingerprint =
          page.queryFingerprint() != null
              ? page.queryFingerprint()
              : CursorTokens.queryFingerprint(request);
      result.put(
          "next_cursor",
          CursorTokens.encode(
              resource, sessionId, fingerprint, String.valueOf(next.orElseThrow())));
    }
    return result;
  }

  private boolean analysisRunning() {
    return bridgeServices.analysisService().getStatus().status()
        == app.byteland.ghidra.service.analysis.AnalysisResource.Status.RUNNING;
  }

  private PageRequest decodePage(Map<String, Object> request, String resource) {
    String token = optionalText(request, "cursor");
    if (token == null) {
      return new PageRequest(pageLimit(request), null, null);
    }
    String fingerprint = CursorTokens.queryFingerprint(request);
    String cursor = CursorTokens.decode(token, resource, sessionId, fingerprint, "/page/cursor");
    return new PageRequest(pageLimit(request), cursor, fingerprint);
  }

  static AddressScanOptions addressScan(Map<String, Object> request) {
    return addressScan(request, null);
  }

  static AddressScanOptions addressScan(Map<String, Object> request, String filterStartField) {
    Map<String, Object> range =
        request.get("range") instanceof Map<?, ?> ? object(request, "range") : Map.of();
    String rangeStart = optionalText(range, ApiVocabulary.START);
    String rangeEnd = optionalText(range, ApiVocabulary.END);
    String filterStart =
        filterStartField == null ? null : optionalText(filter(request), filterStartField);
    if (rangeStart != null && filterStart != null && !rangeStart.equals(filterStart)) {
      throw ApiException.badRequest(
          "conflicting_range",
          "range.start conflicts with filter." + filterStartField,
          "/scan/range/start");
    }
    return new AddressScanOptions(
        rangeStart == null ? filterStart : rangeStart,
        rangeEnd,
        BatchMethod.clampTimeoutMs(
            integer(request, "timeout_ms", AddressScanOptions.DEFAULT_TIMEOUT_MS)));
  }

  static void validateByteLength(Map<String, Object> bytes, String target) {
    String encoding = text(bytes, ApiVocabulary.ENCODING);
    String data = text(bytes, ApiVocabulary.DATA);
    int expected = integer(bytes, ApiVocabulary.LENGTH, -1);
    int actual;
    try {
      actual =
          ApiVocabulary.HEX.equals(encoding)
              ? java.util.HexFormat.of().parseHex(data).length
              : java.util.Base64.getDecoder().decode(data).length;
    } catch (IllegalArgumentException invalid) {
      ApiException translated =
          ApiException.badRequest(
              "invalid_byte_data", "byte sequence data is not valid " + encoding, target + "/data");
      translated.initCause(invalid);
      throw translated;
    }
    if (actual != expected) {
      throw ApiException.badRequest(
          "length_mismatch", "byte sequence length does not match data", target + "/length");
    }
  }

  @SuppressWarnings(ApiVocabulary.UNCHECKED)
  static Map<String, Object> object(Map<String, Object> parent, String key) {
    return (Map<String, Object>) parent.getOrDefault(key, Map.of());
  }

  static Map<String, Object> selector(Map<String, Object> request) {
    return object(request, ApiVocabulary.SELECTOR);
  }

  static Map<String, Object> filter(Map<String, Object> request) {
    return object(request, "filter");
  }

  static Map<String, Object> patch(Map<String, Object> request) {
    return object(request, ApiVocabulary.PATCH);
  }

  static Map<String, Object> resource(Map<String, Object> request) {
    return object(request, ApiVocabulary.RESOURCE);
  }

  @SuppressWarnings(ApiVocabulary.UNCHECKED)
  static Map<String, Object> objectAt(Object value, String target) {
    if (!(value instanceof Map<?, ?> map)) {
      throw ApiException.badRequest("invalid_type", target + " must be an object", target);
    }
    return (Map<String, Object>) map;
  }

  static String text(Map<String, Object> value, String key) {
    return (String) value.get(key);
  }

  static String optionalText(Map<String, Object> value, String key) {
    return optionalText(value, key, null);
  }

  static String optionalText(Map<String, Object> value, String key, String fallback) {
    Object raw = value.get(key);
    return raw instanceof String text ? text : fallback;
  }

  static String nullableText(Map<String, Object> value, String key) {
    return value.containsKey(key) ? (String) value.get(key) : null;
  }

  static int integer(Map<String, Object> value, String key, int fallback) {
    Object raw = value.get(key);
    return raw instanceof Number number ? number.intValue() : fallback;
  }

  static Integer optionalInteger(Map<String, Object> value, String key) {
    Object raw = value.get(key);
    return raw instanceof Number number ? number.intValue() : null;
  }

  static Optional<Boolean> bool(Map<String, Object> value, String key) {
    Object raw = value.get(key);
    return raw instanceof Boolean booleanValue ? Optional.of(booleanValue) : Optional.empty();
  }

  static app.byteland.ghidra.service.ByteSequence.Encoding byteEncoding(String value) {
    return "base64".equals(value)
        ? app.byteland.ghidra.service.ByteSequence.Encoding.BASE64
        : app.byteland.ghidra.service.ByteSequence.Encoding.HEX;
  }

  static app.byteland.ghidra.service.comment.CommentResource.Type commentType(String value) {
    return value == null
        ? null
        : app.byteland.ghidra.service.comment.CommentResource.Type.valueOf(
            value.toUpperCase(java.util.Locale.ROOT));
  }

  private static int pageLimit(Map<String, Object> request) {
    return integer(request, "limit", DEFAULT_LIMIT);
  }

  static long longId(Map<String, Object> value, String key) {
    try {
      return Long.parseLong(text(value, key));
    } catch (NumberFormatException error) {
      ApiException translated =
          ApiException.badRequest(
              "invalid_id", "/selector/" + key + " must be a decimal id", "/selector/" + key);
      translated.initCause(error);
      throw translated;
    }
  }

  static app.byteland.ghidra.service.listing.FlowOverrideScope flowScope(
      Map<String, Object> selector) {
    return flowScope(selector, "/selector");
  }

  static app.byteland.ghidra.service.listing.FlowOverrideScope flowScope(
      Map<String, Object> selector, String target) {
    String kind = selector == null ? null : optionalText(selector, ApiVocabulary.KIND);
    if (kind == null) {
      throw ApiException.badRequest(
          ApiVocabulary.MISSING_FIELD, target + "/kind is required", target + "/kind");
    }
    return switch (kind) {
      case ApiVocabulary.ADDRESS ->
          new app.byteland.ghidra.service.listing.FlowOverrideScope.AddressScope(
              text(selector, ApiVocabulary.ADDRESS));
      case ApiVocabulary.FUNCTION ->
          new app.byteland.ghidra.service.listing.FlowOverrideScope.FunctionScope(
              text(selector, ApiVocabulary.ENTRY));
      case "range" ->
          new app.byteland.ghidra.service.listing.FlowOverrideScope.RangeScope(
              text(selector, ApiVocabulary.START), text(selector, ApiVocabulary.END));
      default ->
          throw ApiException.badRequest(
              "invalid_enum", target + "/kind has an unsupported value", target + "/kind");
    };
  }

  static List<app.byteland.ghidra.service.listing.FlowOverrideValue> flowOverrides(
      Object raw, List<String> defaults) {
    List<?> values = raw instanceof List<?> list ? list : defaults;
    return values.stream()
        .map(String::valueOf)
        .map(value -> value.toUpperCase(java.util.Locale.ROOT))
        .map(app.byteland.ghidra.service.listing.FlowOverrideValue::valueOf)
        .toList();
  }

  static List<String> stringList(Object value) {
    if (!(value instanceof List<?> list)) return null;
    return list.stream().map(String.class::cast).toList();
  }

  static Set<String> requestedIncludes(Set<String> selectedFields) {
    if (selectedFields == null) {
      return Set.of(ApiVocabulary.PARAMETERS, ApiVocabulary.LOCALS);
    }
    Set<String> includes = new LinkedHashSet<>();
    for (String path : selectedFields) {
      if (path.startsWith(ApiVocabulary.PARAMETERS)) includes.add(ApiVocabulary.PARAMETERS);
      if (path.startsWith("local_variables")) includes.add(ApiVocabulary.LOCALS);
      if (path.startsWith("calls")) includes.add("calls");
    }
    return includes;
  }

  static VariableStorageReference storage(Object raw) {
    if (!(raw instanceof Map<?, ?> storage)) return null;
    return "register".equals(storage.get(ApiVocabulary.KIND))
        ? new VariableStorageReference.Register(String.valueOf(storage.get("register")))
        : new VariableStorageReference.Serialization(String.valueOf(storage.get("serialization")));
  }

  static DataTypeReference dataType(Object raw, String target) {
    if (raw == null) return null;
    Map<String, Object> value = objectAt(raw, target);
    String kind = text(value, ApiVocabulary.KIND);
    return switch (kind) {
      case "named" -> DataTypeReference.named(text(value, ApiVocabulary.NAME));
      case "pointer" ->
          DataTypeReference.pointerTo(dataType(value.get("target"), target + "/target"));
      case "array" ->
          DataTypeReference.arrayOf(
              dataType(value.get("element"), target + "/element"), integer(value, "count", -1));
      case "untyped_pointer" -> DataTypeReference.untypedPointer();
      default ->
          throw ApiException.badRequest(
              "invalid_data_type_reference", "unsupported data type kind", target + "/kind");
    };
  }

  static FunctionSignature functionSignature(Object raw, String target) {
    Map<String, Object> value = objectAt(raw, target);
    Object rawParameters = value.get(ApiVocabulary.PARAMETERS);
    if (!(rawParameters instanceof List<?> parameters)) {
      throw ApiException.badRequest(
          "invalid_function_signature", "parameters must be an array", target + "/parameters");
    }
    List<FunctionSignature.Parameter> typedParameters = new ArrayList<>();
    for (int index = 0; index < parameters.size(); index++) {
      Map<String, Object> parameter =
          objectAt(parameters.get(index), target + "/parameters/" + index);
      typedParameters.add(
          new FunctionSignature.Parameter(
              optionalText(parameter, ApiVocabulary.NAME),
              dataType(
                  parameter.get(ApiVocabulary.DATA_TYPE),
                  target + "/parameters/" + index + "/data_type")));
    }
    DataTypeReference returnType = dataType(value.get("return_type"), target + "/return_type");
    String callingConvention = text(value, "calling_convention");
    boolean hasVarArgs = Boolean.TRUE.equals(bool(value, "has_var_args").orElse(null));
    boolean hasNoReturn = Boolean.TRUE.equals(bool(value, "has_no_return").orElse(null));
    try {
      return new FunctionSignature(
          returnType, typedParameters, callingConvention, hasVarArgs, hasNoReturn);
    } catch (IllegalArgumentException invalid) {
      ApiException translated =
          ApiException.badRequest(
              "invalid_value", invalid.getMessage(), target + "/calling_convention");
      translated.initCause(invalid);
      throw translated;
    }
  }

  static String dataTypePath(Map<String, Object> resource) {
    String category = optionalText(resource, ApiVocabulary.CATEGORY_PATH, "/");
    return (category.endsWith("/") ? category : category + "/")
        + text(resource, ApiVocabulary.NAME);
  }
}
