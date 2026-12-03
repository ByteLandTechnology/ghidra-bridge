package app.byteland.ghidra.agent;

import app.byteland.ghidra.api.ApiCatalog;
import app.byteland.ghidra.api.ApiRegistry;
import app.byteland.ghidra.network.NetworkBinding;
import app.byteland.ghidra.service.BridgeServices;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.function.LongSupplier;

/**
 * Dispatches API requests with concurrent shared reads, fair exclusive writes, and graceful
 * shutdown barriers.
 */
public final class AgentDispatcher implements AutoCloseable {
  private final String sessionId;
  private final BridgeServices services;
  private final ApiRegistry apiRegistry;
  private final DispatchBarrier dispatchBarrier = new DispatchBarrier();
  private volatile boolean shuttingDown;

  /**
   * Creates a dispatcher backed by the given bridge services and session identifier.
   *
   * @param services domain services for the active program
   * @param sessionId non-blank runtime session identifier
   */
  public AgentDispatcher(BridgeServices services, String sessionId) {
    this(services, sessionId, System::nanoTime);
  }

  /**
   * Creates a dispatcher with a custom monotonic clock source.
   *
   * @param services domain services for the active program
   * @param sessionId non-blank runtime session identifier
   * @param nanoTime monotonic nanosecond clock supplier
   */
  public AgentDispatcher(BridgeServices services, String sessionId, LongSupplier nanoTime) {
    this.services = Objects.requireNonNull(services, "services");
    this.sessionId = NetworkBinding.requiredText(sessionId, "session_id");
    Objects.requireNonNull(nanoTime, "nanoTime");
    this.apiRegistry =
        new ApiRegistry(
            services, this.sessionId, this::sessionInfo, this::markShuttingDown, nanoTime);
  }

  @Override
  public void close() {
    if (!dispatchBarrier.closeAndAwait()) return;
    services.close();
  }

  /**
   * Checked lifecycle operation that runs under the exclusive dispatcher write lock.
   *
   * @param <T> operation result type
   */
  @FunctionalInterface
  public interface ExclusiveOperation<T> {
    /**
     * Runs the exclusive operation.
     *
     * @return operation result
     * @throws Exception if the operation fails
     */
    T execute() throws Exception;
  }

  /**
   * Runs a lifecycle operation under the fair write lock while the dispatcher is open.
   *
   * @param operation exclusive operation to run
   * @param <T> operation result type
   * @return operation result
   * @throws Exception if the operation fails
   */
  public <T> T runExclusive(ExclusiveOperation<T> operation) throws Exception {
    Objects.requireNonNull(operation, "operation");
    return dispatchBarrier.run(() -> dispatchBarrier.runWrite(operation::execute));
  }

  /**
   * Dispatches one API method call under the shared-read or exclusive-write lock.
   *
   * @param method dotted API method name
   * @param params decoded request parameters
   * @return serialized response payload
   * @throws Exception if validation or method execution fails
   */
  public Object dispatch(String method, Map<String, Object> params) throws Exception {
    return dispatchBarrier.run(
        () -> {
          ApiRegistry.PreparedDispatch prepared = apiRegistry.prepareDispatch(method, params);
          Object rawResponse =
              prepared.readOnly()
                  ? dispatchBarrier.runRead(prepared::execute)
                  : dispatchBarrier.runWrite(prepared::execute);
          return prepared.encodeResponse(rawResponse);
        });
  }

  /**
   * Runs a lifecycle action under the fair write lock while the dispatcher is open.
   *
   * @param action exclusive action to run
   */
  public void runExclusive(Runnable action) {
    Objects.requireNonNull(action, "action");
    try {
      runExclusive(
          () -> {
            action.run();
            return null;
          });
    } catch (RuntimeException error) {
      throw error;
    } catch (Exception error) {
      throw new IllegalStateException("Exclusive dispatcher action failed", error);
    }
  }

  DispatchBarrier barrier() {
    return dispatchBarrier;
  }

  /**
   * Returns the registered API method catalog.
   *
   * @return API method catalog
   */
  public ApiCatalog methodCatalog() {
    return apiRegistry.methodCatalog();
  }

  /**
   * Reports whether session shutdown has started.
   *
   * @return {@code true} if shutdown was requested
   */
  public boolean isShuttingDown() {
    return shuttingDown;
  }

  /**
   * Returns the name of the active Ghidra program.
   *
   * @return program name
   */
  public String getProgramName() {
    return services.currentProgramName();
  }

  private Map<String, Object> sessionInfo() {
    Map<String, Object> info = new LinkedHashMap<>();
    info.put("id", sessionId);
    info.put("status", shuttingDown ? "shutting_down" : "active");
    info.put("program_name", services.currentProgramName());
    return info;
  }

  private void markShuttingDown() {
    shuttingDown = true;
  }
}
