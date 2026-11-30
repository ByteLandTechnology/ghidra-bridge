package app.byteland.ghidra.agent;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.WebSocket;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/**
 * Runs the WebSocket transport as an embedded server or an outbound client to ws_url.
 */
public final class AgentClient {
  private static final System.Logger LOGGER = System.getLogger(AgentClient.class.getName());

  private static final Duration DEFAULT_CONNECT_TIMEOUT = Duration.ofSeconds(30);

  private static final Duration HTTP_CLIENT_CLOSE_TIMEOUT = Duration.ofSeconds(2);

  private static final long CANCELLATION_POLL_INTERVAL_MILLIS = 100L;

  /** The interval of the keepalive pings to the host. */
  private static final Duration KEEPALIVE_INTERVAL = Duration.ofSeconds(5);

  /** The maximum time for the send of one keepalive ping. */
  private static final Duration KEEPALIVE_TIMEOUT = Duration.ofSeconds(10);

  /**
   * Receives lifecycle events from the WebSocket transport.
   */
  public interface LifecycleListener {
    /** Invoked when the embedded WebSocket server opens its listener socket. */
    default void onListening() {}

    /** Invoked when the outbound WebSocket client connects to the remote host. */
    default void onConnected() {}
  }

  private final AgentConfig config;
  private final AgentDispatcher dispatcher;
  private final LifecycleListener lifecycleListener;
  private final Duration connectTimeout;
  private final CountDownLatch disconnectLatch = new CountDownLatch(1);
  private final AtomicReference<AgentClientChannels.MessageChannel> channelRef =
      new AtomicReference<>();
  private final AtomicReference<AgentWebSocketServer> serverRef = new AtomicReference<>();

  /**
   * Creates a WebSocket transport runner with no-op lifecycle callbacks.
   *
   * @param config transport configuration
   * @param dispatcher bridge request dispatcher
   */
  public AgentClient(AgentConfig config, AgentDispatcher dispatcher) {
    this(config, dispatcher, new LifecycleListener() {});
  }

  /**
   * Creates a WebSocket transport runner with custom lifecycle callbacks.
   *
   * @param config transport configuration
   * @param dispatcher bridge request dispatcher
   * @param lifecycleListener listener notified on listen or connect events
   */
  public AgentClient(
      AgentConfig config, AgentDispatcher dispatcher, LifecycleListener lifecycleListener) {
    this(config, dispatcher, lifecycleListener, DEFAULT_CONNECT_TIMEOUT);
  }

  AgentClient(
      AgentConfig config,
      AgentDispatcher dispatcher,
      LifecycleListener lifecycleListener,
      Duration connectTimeout) {
    this.config = config;
    this.dispatcher = dispatcher;
    this.lifecycleListener = lifecycleListener;
    this.connectTimeout = connectTimeout;
  }

  /**
   * Runs the WebSocket transport until the session disconnects.
   *
   * @throws Exception if startup or connection fails
   */
  public void connect() throws Exception {
    connect(() -> false);
  }

  /**
   * Runs the WebSocket transport until the session disconnects or cancellation is requested.
   *
   * @param cancellationRequested supplier that reports external cancellation
   * @throws Exception if startup or connection fails
   */
  public void connect(BooleanSupplier cancellationRequested) throws Exception {
    try (ActiveSession session = openSession(cancellationRequested)) {
      if (session != null) {
        session.awaitDisconnect();
      }
    }
  }

  /**
   * Binds the embedded listener or completes the outbound handshake, then returns an active
   * session handle. Returns {@code null} if cancellation occurs during the outbound handshake.
   *
   * @param cancellationRequested supplier that reports external cancellation
   * @return active session handle, or {@code null} when handshake cancellation occurs
   * @throws Exception if listener bind or outbound connection fails
   */
  public ActiveSession openSession(BooleanSupplier cancellationRequested) throws Exception {
    if (config.isServerMode()) {
      try {
        startServer();
        return new ActiveSession(cancellationRequested, null, null);
      } catch (Exception | Error startFailure) {
        disconnect();
        throw startFailure;
      }
    }

    String wsUrl = config.wsUrl();
    String displayUrl = config.redactedWsUrl();
    URI uri = parseOutboundUri(wsUrl);
    AgentMessageHandler messageHandler =
        new AgentMessageHandler(config, dispatcher, this::disconnect);
    HttpClient client = HttpClient.newBuilder().connectTimeout(connectTimeout).build();
    try {
      WebSocket.Builder webSocketBuilder = client.newWebSocketBuilder();
      if (config.token() != null) {
        webSocketBuilder.header("Authorization", "Bearer " + config.token());
      }
      CompletableFuture<WebSocket> wsFuture =
          webSocketBuilder.buildAsync(
              uri, new AgentClientWebSocketListener(channelRef, disconnectLatch, messageHandler));

      WebSocket ws = awaitHandshake(wsFuture, displayUrl, connectTimeout, cancellationRequested);
      if (ws == null) {
        disconnect();
        closeHttpClient(client);
        return null;
      }
      AgentClientChannels.OutboundMessageChannel channel =
          activateOutbound(ws, channelRef, messageHandler::sendReady);
      lifecycleListener.onConnected();
      return new ActiveSession(cancellationRequested, channel, client);
    } catch (Exception | Error connectFailure) {
      try {
        disconnect();
      } finally {
        closeHttpClient(client);
      }
      throw connectFailure;
    }
  }

  /**
   * Handle for a bound embedded WebSocket server or connected outbound WebSocket session.
   */
  public final class ActiveSession implements AutoCloseable {
    private final BooleanSupplier cancellationRequested;
    private final AgentClientChannels.OutboundMessageChannel outboundChannel;
    private final HttpClient httpClient;

    private ActiveSession(
        BooleanSupplier cancellationRequested,
        AgentClientChannels.OutboundMessageChannel outboundChannel,
        HttpClient httpClient) {
      this.cancellationRequested = cancellationRequested;
      this.outboundChannel = outboundChannel;
      this.httpClient = httpClient;
    }

    /**
     * Waits until the WebSocket session disconnects or cancellation is requested.
     *
     * @throws InterruptedException if the caller thread is interrupted before disconnect
     */
    public void awaitDisconnect() throws InterruptedException {
      AgentClient.this.awaitDisconnect(cancellationRequested, outboundChannel);
    }

    /** Closes the WebSocket session and releases any outbound HTTP client resources. */
    @Override
    public void close() {
      try {
        disconnect();
      } finally {
        closeHttpClient(httpClient);
      }
    }
  }

  static URI parseOutboundUri(String wsUrl) {
    return AgentConfig.parseWsUri(wsUrl);
  }

  static AgentClientChannels.OutboundMessageChannel activateOutbound(
      WebSocket webSocket,
      AtomicReference<AgentClientChannels.MessageChannel> channelRef,
      Consumer<AgentClientChannels.MessageChannel> readySender) {
    AgentClientChannels.OutboundMessageChannel channel = AgentClientChannels.outbound(webSocket);
    channelRef.set(channel);
    readySender.accept(channel);
    webSocket.request(1);
    return channel;
  }

  static void logTransportError(String message, Throwable error) {
    LOGGER.log(System.Logger.Level.ERROR, message, error);
  }

  /**
   * Closes the active WebSocket channel or server and signals session completion.
   */
  public void disconnect() {
    RuntimeException failure = null;
    try {
      AgentClientChannels.MessageChannel channel = channelRef.getAndSet(null);
      if (channel != null) {
        try {
          channel.close();
        } catch (RuntimeException closeFailure) {
          failure = closeFailure;
        }
      }
      AgentWebSocketServer server = serverRef.getAndSet(null);
      if (server != null) {
        try {
          server.close();
        } catch (RuntimeException closeFailure) {
          if (failure == null) {
            failure = closeFailure;
          } else if (failure != closeFailure) {
            failure.addSuppressed(closeFailure);
          }
        }
      }
    } finally {
      disconnectLatch.countDown();
    }
    if (failure != null) throw failure;
  }

  private void startServer() throws IOException {
    AgentMessageHandler messageHandler =
        new AgentMessageHandler(config, dispatcher, this::disconnect);
    AgentWebSocketServer server =
        new AgentWebSocketServer(
            config, new AgentClientServerHandler(channelRef, disconnectLatch, messageHandler));
    serverRef.set(server);
    server.start();
    lifecycleListener.onListening();
  }

  /**
   * Waits until the session ends. With an outbound {@code channel}, it also sends keepalive pings.
   * The JDK WebSocket does not always report a connection that the host closed. For example, this
   * can occur after the host process stops. A ping to such a connection fails. Then the session
   * ends.
   */
  private void awaitDisconnect(
      BooleanSupplier cancellationRequested, AgentClientChannels.OutboundMessageChannel channel)
      throws InterruptedException {
    long nextPing = System.nanoTime() + KEEPALIVE_INTERVAL.toNanos();
    while (!disconnectLatch.await(CANCELLATION_POLL_INTERVAL_MILLIS, TimeUnit.MILLISECONDS)) {
      if (cancellationRequested.getAsBoolean()) {
        disconnect();
      } else if (channel != null && System.nanoTime() - nextPing >= 0) {
        try {
          channel.ping(KEEPALIVE_TIMEOUT);
        } catch (RuntimeException lost) {
          logTransportError("WebSocket keepalive failed; the host connection is lost", lost);
          channelRef.set(null);
          channel.abort();
          disconnectLatch.countDown();
        }
        nextPing = System.nanoTime() + KEEPALIVE_INTERVAL.toNanos();
      }
    }
  }

  private static WebSocket awaitHandshake(
      CompletableFuture<WebSocket> wsFuture,
      String wsUrl,
      Duration timeout,
      BooleanSupplier cancellationRequested)
      throws IOException, InterruptedException {
    long deadlineNanos = System.nanoTime() + timeout.toNanos();
    TimeoutException elapsedTimeout = new TimeoutException();
    while (true) {
      if (cancellationRequested.getAsBoolean()) {
        wsFuture.cancel(true);
        return null;
      }

      long remainingNanos = deadlineNanos - System.nanoTime();
      if (remainingNanos <= 0) {
        wsFuture.cancel(true);
        throw handshakeTimeout(wsUrl, timeout, elapsedTimeout);
      }

      long waitNanos =
          Math.min(
              remainingNanos, TimeUnit.MILLISECONDS.toNanos(CANCELLATION_POLL_INTERVAL_MILLIS));
      try {
        return wsFuture.get(waitNanos, TimeUnit.NANOSECONDS);
      } catch (TimeoutException timeoutException) {
        if (deadlineNanos - System.nanoTime() <= 0) {
          wsFuture.cancel(true);
          throw handshakeTimeout(wsUrl, timeout, timeoutException);
        }
      } catch (ExecutionException executionException) {
        Throwable cause = executionException.getCause();
        throw new IOException("Failed to connect to " + wsUrl, cause);
      }
    }
  }

  private static void closeHttpClient(HttpClient client) {
    if (client == null) {
      return;
    }
    client.shutdown();
    try {
      if (!client.awaitTermination(HTTP_CLIENT_CLOSE_TIMEOUT)) {
        client.shutdownNow();
      }
    } catch (InterruptedException interrupted) {
      client.shutdownNow();
      Thread.currentThread().interrupt();
    }
  }

  private static IOException handshakeTimeout(
      String wsUrl, Duration timeout, TimeoutException cause) {
    return new IOException(
        "Timed out connecting to "
            + wsUrl
            + " after "
            + timeout.toMillis()
            + "ms; is the server reachable and accepting WebSocket connections?",
        cause);
  }
}
