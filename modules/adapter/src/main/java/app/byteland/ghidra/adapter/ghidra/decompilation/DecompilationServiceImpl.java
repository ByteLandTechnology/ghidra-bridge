package app.byteland.ghidra.adapter.ghidra.decompilation;

import app.byteland.ghidra.adapter.ghidra.AddressUtil;
import app.byteland.ghidra.adapter.ghidra.FieldProjections;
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
import java.util.Set;
import java.util.function.LongSupplier;

public final class DecompilationServiceImpl implements DecompilationService {
  private final GhidraSession context;
  private final DecompilerPool decompilerPool;
  private final LongSupplier nanoTime;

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

  /** Creates a decompilation service that shares {@code decompilerPool}. */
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
    return decompileFunction(rawAddress, format, timeoutMs, includeComments, null);
  }

  @Override
  public DecompilationResource decompileFunction(
      String rawAddress,
      DecompilationResource.Format format,
      Integer timeoutMs,
      boolean includeComments,
      Set<String> fields) {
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
    return decompile(function, timeout, format, includeComments, fields);
  }

  /** Closes and removes the decompiler pool for a closed program. */
  public void releaseProgram(Program program) {
    decompilerPool.releaseProgram(program);
  }

  @Override
  public void close() {
    decompilerPool.close();
  }

  private DecompilationResource decompile(
      Function function,
      int timeoutMs,
      DecompilationResource.Format format,
      boolean includeComments,
      Set<String> fields) {
    long startedAt = nanoTime.getAsLong();
    DecompileResults results = decompilerPool.decompile(function, timeoutMs, includeComments);
    boolean completed = results.decompileCompleted();
    boolean needName = FieldProjections.allows(fields, "name");
    boolean needC = FieldProjections.allows(fields, "c");
    boolean needTokens = FieldProjections.allows(fields, "tokens");
    boolean needLines = FieldProjections.allows(fields, "lines");
    boolean needLocalVariables = FieldProjections.allows(fields, "local_variables");
    boolean needComments = FieldProjections.allows(fields, "comments");
    boolean needCommentsComplete = FieldProjections.allows(fields, "comments_complete");
    boolean needWarnings = FieldProjections.allows(fields, "warnings");
    List<String> warnings = new ArrayList<>();
    if (needWarnings
        && !completed
        && results.getErrorMessage() != null
        && !results.getErrorMessage().isBlank()) {
      warnings.add(results.getErrorMessage());
    }
    DecompilationResource.Format effectiveFormat =
        format == null ? DecompilationResource.Format.TEXT : format;
    boolean needHighFunction =
        completed
            && (needLocalVariables
                || (effectiveFormat == DecompilationResource.Format.DOCUMENT && needLines));
    HighFunction highFunction = needHighFunction ? results.getHighFunction() : null;
    List<FunctionResource.LocalVariableResource> localVariables =
        !needLocalVariables || highFunction == null
            ? null
            : FunctionDescriptions.describeLocalVariables(function, highFunction, fields);
    String code = null;
    List<DecompilationResource.Token> tokens = null;
    List<DecompilationResource.Line> lines = null;
    if (effectiveFormat == DecompilationResource.Format.TEXT) {
      code = needC ? GuiDocument.renderText(function, results) : "";
    } else if (effectiveFormat == DecompilationResource.Format.TOKENS) {
      tokens = needTokens ? renderTokens(results.getCCodeMarkup()) : List.of();
    } else if (effectiveFormat == DecompilationResource.Format.DOCUMENT) {
      if (needC || needLines) {
        GuiDocument document =
            GuiDocument.render(
                function, results.getCCodeMarkup(), highFunction, needC, needLines);
        code = needC ? document.code() : "";
        lines = needLines ? document.lines() : List.of();
      } else {
        code = "";
        lines = List.of();
      }
    }
    FunctionComments comments =
        includeComments && (needComments || needCommentsComplete || needWarnings)
            ? FunctionComments.read(function, startedAt, timeoutMs, completed, warnings, nanoTime)
            : null;
    long elapsedMs =
        FieldProjections.allows(fields, "elapsed_ms")
            ? Math.max(0L, nanoTime.getAsLong() - startedAt) / 1_000_000L
            : 0L;
    return new DecompilationResource(
        AddressUtil.canonicalAddress(function.getEntryPoint()),
        needName ? function.getName() : "",
        effectiveFormat,
        completed,
        elapsedMs,
        code,
        tokens,
        lines,
        localVariables,
        comments == null || !needComments ? null : comments.items(),
        comments == null || !needCommentsComplete ? null : comments.complete(),
        needWarnings ? warnings : List.of());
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
