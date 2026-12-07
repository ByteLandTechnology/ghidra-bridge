package app.byteland.ghidra.adapter.ghidra.decompilation;

import app.byteland.ghidra.adapter.ghidra.AddressUtil;
import app.byteland.ghidra.adapter.ghidra.GhidraSession;
import app.byteland.ghidra.adapter.ghidra.function.FunctionDescriptions;
import app.byteland.ghidra.service.decompilation.DecompilationResource;
import app.byteland.ghidra.service.decompilation.DecompilationService;
import app.byteland.ghidra.service.function.FunctionResource;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.ClangTokenGroup;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import java.util.ArrayList;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.function.LongSupplier;

/**
 * Ghidra-backed implementation of {@link DecompilationService}.
 */
public final class DecompilationServiceImpl implements DecompilationService {
  private final GhidraSession context;
  private final DecompilerPool decompilerPool;
  private final LongSupplier nanoTime;

  /**
   * Creates a decompilation service with a pooled decompiler for the active program.
   *
   * @param context active Ghidra session
   */
  public DecompilationServiceImpl(GhidraSession context) {
    this(
        DecompilerPool.forSession(Objects.requireNonNull(context, "context")),
        context,
        System::nanoTime);
  }

  DecompilationServiceImpl(GhidraSession context, LeasePool<DecompInterface> decompilerPool) {
    this(context, decompilerPool, System::nanoTime);
  }

  DecompilationServiceImpl(
      GhidraSession context, LeasePool<DecompInterface> decompilerPool, LongSupplier nanoTime) {
    this(
        new DecompilerPool(
            Objects.requireNonNull(decompilerPool, "decompilerPool"),
            Objects.requireNonNull(context, "context")::currentProgramOrNull),
        context,
        Objects.requireNonNull(nanoTime, "nanoTime"));
  }

  private DecompilationServiceImpl(
      DecompilerPool decompilerPool, GhidraSession context, LongSupplier nanoTime) {
    this.context = Objects.requireNonNull(context, "context");
    this.decompilerPool = Objects.requireNonNull(decompilerPool, "decompilerPool");
    this.nanoTime = Objects.requireNonNull(nanoTime, "nanoTime");
  }

  /**
   * Creates a decompilation service that shares {@code decompilerPool}.
   *
   * @param context active Ghidra session
   * @param decompilerPool shared decompiler pool
   * @return decompilation service instance
   */
  public static DecompilationServiceImpl withPool(
      GhidraSession context, DecompilerPool decompilerPool) {
    return new DecompilationServiceImpl(
        Objects.requireNonNull(decompilerPool, "decompilerPool"),
        Objects.requireNonNull(context, "context"),
        System::nanoTime);
  }

  @Override
  public DecompilationResource decompileFunction(
      String rawAddress, DecompilationResource.Format format, Integer timeoutMs,
      boolean includeComments) {
    int timeout = timeoutMs == null ? DEFAULT_TIMEOUT_MS : timeoutMs;
    if (timeout < 1 || timeout > MAX_TIMEOUT_MS) {
      throw new IllegalArgumentException("timeoutMs must be in 1.." + MAX_TIMEOUT_MS);
    }
    var entry = context.parseAddress(rawAddress);
    Program program = context.currentProgramOrNull();
    Function function =
        program != null
            ? program.getListing().getFunctionAt(entry)
            : context.flatApi().getFunctionAt(entry);
    if (function == null) {
      throw new NoSuchElementException("function not found");
    }
    return decompile(function, timeout, format, includeComments);
  }

  /**
   * Closes and removes the decompiler pool for a closed program.
   *
   * @param program closed Ghidra program, or {@code null}
   */
  public void releaseProgram(Program program) {
    decompilerPool.releaseProgram(program);
  }

  @Override
  public void close() {
    decompilerPool.close();
  }

  private DecompilationResource decompile(
      Function function, int timeoutMs, DecompilationResource.Format format,
      boolean includeComments) {
    long startedAt = nanoTime.getAsLong();
    DecompileResults results = decompilerPool.decompile(function, timeoutMs, includeComments);
    boolean completed = results.decompileCompleted();
    List<String> warnings = new ArrayList<>();
    if (!completed && results.getErrorMessage() != null && !results.getErrorMessage().isBlank()) {
      warnings.add(results.getErrorMessage());
    }
    DecompilationResource.Format effectiveFormat =
        format == null ? DecompilationResource.Format.TEXT : format;
    ClangTokenGroup markup = results.getCCodeMarkup();
    HighFunction highFunction = completed ? results.getHighFunction() : null;
    List<FunctionResource.LocalVariableResource> localVariables =
        highFunction == null
            ? null
            : FunctionDescriptions.describeLocalVariables(function, highFunction);
    String code =
        effectiveFormat == DecompilationResource.Format.TEXT
            ? GuiDocument.renderText(function, results)
            : null;
    List<DecompilationResource.Token> tokens =
        effectiveFormat == DecompilationResource.Format.TOKENS ? renderTokens(markup) : null;
    List<DecompilationResource.Line> lines = null;
    if (effectiveFormat == DecompilationResource.Format.DOCUMENT) {
      GuiDocument document = GuiDocument.render(function, markup, highFunction);
      code = document.code();
      lines = document.lines();
    }
    FunctionComments comments =
        includeComments
            ? FunctionComments.read(function, startedAt, timeoutMs, completed, warnings, nanoTime)
            : null;
    long elapsedMs = Math.max(0L, nanoTime.getAsLong() - startedAt) / 1_000_000L;
    return new DecompilationResource(
        AddressUtil.canonicalAddress(function.getEntryPoint()),
        function.getName(), effectiveFormat, completed,
        elapsedMs,
        code, tokens, lines, localVariables,
        comments == null ? null : comments.items(),
        comments == null ? null : comments.complete(), warnings);
  }

  private List<DecompilationResource.Token> renderTokens(ClangTokenGroup markup) {
    if (markup == null) return List.of();
    List<DecompilationResource.Token> tokens = new ArrayList<>();
    java.util.Iterator<ClangToken> iterator = markup.tokenIterator(true);
    while (iterator.hasNext()) {
      ClangToken token = iterator.next();
      tokens.add(
          new DecompilationResource.Token(
              tokenKind(token),
              token.getText() == null ? "" : token.getText(),
              token.getMinAddress() == null
                  ? null
                  : AddressUtil.canonicalAddress(token.getMinAddress())));
    }
    return List.copyOf(tokens);
  }

  static DecompilationResource.Token.Kind tokenKind(ClangToken token) {
    return switch (token.getSyntaxType()) {
      case ClangToken.KEYWORD_COLOR -> DecompilationResource.Token.Kind.KEYWORD;
      case ClangToken.COMMENT_COLOR -> DecompilationResource.Token.Kind.COMMENT;
      case ClangToken.TYPE_COLOR -> DecompilationResource.Token.Kind.TYPE;
      case ClangToken.FUNCTION_COLOR -> DecompilationResource.Token.Kind.FUNCTION;
      case ClangToken.VARIABLE_COLOR -> DecompilationResource.Token.Kind.VARIABLE;
      case ClangToken.CONST_COLOR -> DecompilationResource.Token.Kind.CONSTANT;
      case ClangToken.PARAMETER_COLOR -> DecompilationResource.Token.Kind.PARAMETER;
      case ClangToken.GLOBAL_COLOR -> DecompilationResource.Token.Kind.GLOBAL;
      case ClangToken.ERROR_COLOR -> DecompilationResource.Token.Kind.ERROR;
      case ClangToken.SPECIAL_COLOR -> DecompilationResource.Token.Kind.SPECIAL;
      default -> DecompilationResource.Token.Kind.DEFAULT;
    };
  }
}
