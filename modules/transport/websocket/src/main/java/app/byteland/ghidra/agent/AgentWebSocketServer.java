package app.byteland.ghidra.agent;

import java.io.IOException;
import java.io.InputStream;
import java.net.BindException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.LockSupport;

/**
 * Embedded WebSocket server for inbound JSON-RPC 2.0 connections.
 */
public final class AgentWebSocketServer implements AutoCloseable {
  /** Default HTTP path for inbound WebSocket requests. */
  public static final String DEFAULT_PATH = "/ws/agent";
  private static final int SERVER_SHUTDOWN_CLOSE_CODE = 1001;
  private static final int PENDING_CLOSE_DRAIN_TIMEOUT_MILLIS = 50;
  private static final int MAX_PENDING_DRAIN_BYTES = 64 * 1024;
  private static final long RUNNER_DRAIN_WAIT_NANOS = TimeUnit.MILLISECONDS.toNanos(500);
  static final Duration DEFAULT_HANDSHAKE_TIMEOUT = Duration.ofSeconds(10);
  static final int DEFAULT_MAX_PENDING_SOCKETS = 16;

  private final AgentConfig config;
  private final Handler handler;
  private final Duration handshakeTimeout;
  private final Duration keepaliveInterval;
  private final Duration pongTimeout;
  private final AtomicBoolean running = new AtomicBoolean(false);
  private final AtomicReference<AgentServerConnection> activeConnection = new AtomicReference<>();
  private final PendingSockets pendingSockets;
  private ServerSocket serverSocket;

  /**
   * Creates an embedded WebSocket server for the given configuration and handler.
   *
   * @param config WebSocket server configuration
   * @param handler connection and message event handler
   */
  public AgentWebSocketServer(AgentConfig config, Handler handler) {
    this(
        config,
        handler,
        DEFAULT_HANDSHAKE_TIMEOUT,
        DEFAULT_MAX_PENDING_SOCKETS,
        AgentWebSocketConnectionRunner.DEFAULT_KEEPALIVE_INTERVAL,
        AgentWebSocketConnectionRunner.DEFAULT_PONG_TIMEOUT);
  }

  AgentWebSocketServer(
      AgentConfig config, Handler handler, Duration handshakeTimeout, int maxPendingSockets) {
    this(
        config,
        handler,
        handshakeTimeout,
        maxPendingSockets,
        AgentWebSocketConnectionRunner.DEFAULT_KEEPALIVE_INTERVAL,
        AgentWebSocketConnectionRunner.DEFAULT_PONG_TIMEOUT);
  }

  AgentWebSocketServer(
      AgentConfig config,
      Handler handler,
      Duration handshakeTimeout,
      int maxPendingSockets,
      Duration keepaliveInterval,
      Duration pongTimeout) {
    this.config = Objects.requireNonNull(config, "config");
    this.handler = Objects.requireNonNull(handler, "handler");
    Objects.requireNonNull(handshakeTimeout, "handshakeTimeout");
    if (handshakeTimeout.isZero() || handshakeTimeout.isNegative()) {
      throw new IllegalArgumentException("handshakeTimeout must be positive");
    }
    if (maxPendingSockets < 1) {
      throw new IllegalArgumentException("maxPendingSockets must be positive");
    }
    Objects.requireNonNull(keepaliveInterval, "keepaliveInterval");
    if (keepaliveInterval.isZero() || keepaliveInterval.isNegative()) {
      throw new IllegalArgumentException("keepaliveInterval must be positive");
    }
    Objects.requireNonNull(pongTimeout, "pongTimeout");
    if (pongTimeout.isZero() || pongTimeout.isNegative()) {
      throw new IllegalArgumentException("pongTimeout must be positive");
    }
    this.handshakeTimeout = handshakeTimeout;
    this.keepaliveInterval = keepaliveInterval;
    this.pongTimeout = pongTimeout;
    this.pendingSockets = new PendingSockets(running, maxPendingSockets);
  }

  /**
   * Binds the listener socket and starts the background accept thread.
   *
   * @throws IOException if the server socket fails to bind
   */
  public void start() throws IOException {
    if (!running.compareAndSet(false, true)) {
      return;
    }
    ServerSocket socket = new ServerSocket();
    try {
      socket.bind(new InetSocketAddress(config.host(), config.port()));
      AgentWebSocketConnectionRunner connectionRunner =
          new AgentWebSocketConnectionRunner(
              config,
              handler,
              running,
              activeConnection,
              pendingSockets,
              handshakeTimeout,
              keepaliveInterval,
              pongTimeout);
      AgentWebSocketAcceptor acceptor =
          new AgentWebSocketAcceptor(socket, handler, running, pendingSockets, connectionRunner);
      Thread thread = new Thread(acceptor, "agent-ws-server");
      thread.setDaemon(true);
      serverSocket = socket;
      thread.start();
    } catch (BindException bindFailure) {
      running.set(false);
      BindException friendly =
          new BindException(
              "WebSocket endpoint "
                  + config.serverEndpoint()
                  + " is already in use. Stop the existing Bridge/GhidraMcp script, close the old"
                  + " Ghidra session, or pass a different port value.");
      friendly.initCause(bindFailure);
      closeAfterFailedStart(socket, friendly);
      throw friendly;
    } catch (IOException | RuntimeException startFailure) {
      running.set(false);
      closeAfterFailedStart(socket, startFailure);
      throw startFailure;
    }
  }

  private static void closeAfterFailedStart(ServerSocket socket, Throwable startFailure) {
    try {
      socket.close();
    } catch (IOException closeFailure) {
      if (closeFailure != startFailure) {
        startFailure.addSuppressed(closeFailure);
      }
    }
  }

  @Override
  public void close() {
    running.set(false);
    ServerSocket socket = serverSocket;
    if (socket != null && !socket.isClosed()) {
      try {
        socket.close();
      } catch (IOException failure) {
        handler.onServerError(failure);
      }
    }
    AgentServerConnection connection = activeConnection.getAndSet(null);
    if (connection != null) {
      try {
        connection.close(SERVER_SHUTDOWN_CLOSE_CODE, "server shutdown");
      } catch (RuntimeException failure) {
        handler.onConnectionError(connection, failure);
      }
    }
    List<Socket> runnerOwned = new ArrayList<>();
    for (DrainedSocket drained : pendingSockets.drain()) {
      if (drained.claimedByRunner()) {
        runnerOwned.add(drained.socket());
      } else {
        drainUnclaimedAndClose(drained.socket());
      }
    }
    awaitRunnerDrainAndClose(runnerOwned);
  }

  private void drainUnclaimedAndClose(Socket pending) {
    if (pending.isClosed()) {
      return;
    }
    try {
      if (!pending.isInputShutdown()) {
        pending.setSoTimeout(PENDING_CLOSE_DRAIN_TIMEOUT_MILLIS);
        InputStream input = pending.getInputStream();
        byte[] discard = new byte[1024];
        int drained = 0;
        int available = input.available();
        while (available > 0 && drained < MAX_PENDING_DRAIN_BYTES) {
          int step =
              Math.min(discard.length, Math.min(available, MAX_PENDING_DRAIN_BYTES - drained));
          int read = input.read(discard, 0, step);
          if (read <= 0) {
            break;
          }
          drained += read;
          available = input.available();
        }
      }
    } catch (IOException ignored) {
      // Ignore read errors when the server closes a socket.
    }
    closePendingSocketQuietly(pending);
  }

  private void awaitRunnerDrainAndClose(List<Socket> runnerSockets) {
    if (runnerSockets.isEmpty()) {
      return;
    }
    List<Socket> remaining = new ArrayList<>(runnerSockets);
    long deadlineNanos = System.nanoTime() + RUNNER_DRAIN_WAIT_NANOS;
    while (!remaining.isEmpty()) {
      Iterator<Socket> iterator = remaining.iterator();
      while (iterator.hasNext()) {
        Socket pending = iterator.next();
        if (isReadyToCloseWithoutReset(pending)) {
          closePendingSocketQuietly(pending);
          iterator.remove();
        }
      }
      if (remaining.isEmpty() || System.nanoTime() - deadlineNanos >= 0) {
        break;
      }
      LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(1));
      if (Thread.currentThread().isInterrupted()) {
        break;
      }
    }
    for (Socket pending : remaining) {
      closePendingSocketQuietly(pending);
    }
  }

  private static boolean isReadyToCloseWithoutReset(Socket pending) {
    if (pending.isClosed() || pending.isInputShutdown()) {
      return true;
    }
    try {
      return pending.getInputStream().available() == 0;
    } catch (IOException ignored) {
      return true;
    }
  }

  private void closePendingSocketQuietly(Socket pending) {
    if (pending.isClosed()) {
      return;
    }
    try {
      pending.close();
    } catch (IOException failure) {
      handler.onConnectionError(null, failure);
    }
  }

  record DrainedSocket(Socket socket, boolean claimedByRunner) {}

  static final class PendingSockets {
    private final Object lock = new Object();
    private final AtomicBoolean running;
    private final int maxSockets;
    private final Map<Socket, Boolean> sockets = new LinkedHashMap<>();
    private final Set<Socket> closedBeforeRead =
        Collections.newSetFromMap(new IdentityHashMap<>());

    PendingSockets(AtomicBoolean running, int maxSockets) {
      this.running = running;
      this.maxSockets = maxSockets;
    }

    boolean tryAdd(Socket socket) {
      synchronized (lock) {
        if (!running.get() || sockets.size() >= maxSockets || sockets.containsKey(socket)) {
          return false;
        }
        sockets.put(socket, Boolean.FALSE);
        return true;
      }
    }

    boolean claimForRead(Socket socket) {
      synchronized (lock) {
        Boolean reading = sockets.get(socket);
        if (reading != null) {
          if (!running.get()) {
            return false;
          }
          sockets.put(socket, Boolean.TRUE);
          return true;
        }
        return !closedBeforeRead.remove(socket);
      }
    }

    void remove(Socket socket) {
      synchronized (lock) {
        sockets.remove(socket);
      }
    }

    List<DrainedSocket> drain() {
      synchronized (lock) {
        List<DrainedSocket> snapshot = new ArrayList<>(sockets.size());
        for (Map.Entry<Socket, Boolean> entry : sockets.entrySet()) {
          if (!entry.getValue()) {
            closedBeforeRead.add(entry.getKey());
          }
          snapshot.add(new DrainedSocket(entry.getKey(), entry.getValue()));
        }
        sockets.clear();
        return List.copyOf(snapshot);
      }
    }
  }

  /**
   * Represents an active inbound WebSocket client connection.
   */
  public interface Connection {
    /**
     * Sends one UTF-8 text frame to the client.
     *
     * @param message UTF-8 JSON-RPC message text
     */
    void sendText(String message);

    /**
     * Sends a WebSocket close frame and closes the client socket.
     *
     * @param statusCode WebSocket close status code
     * @param reason close reason string
     */
    void close(int statusCode, String reason);
  }

  /**
   * Receives connection, frame, and error callbacks from the WebSocket server.
   */
  public interface Handler {
    /**
     * Invoked after a client completes the WebSocket upgrade handshake.
     *
     * @param connection accepted client connection
     */
    void onOpen(Connection connection);

    /**
     * Invoked when a complete UTF-8 text frame arrives from the client.
     *
     * @param connection source client connection
     * @param message decoded text frame payload
     */
    void onText(Connection connection, String message);

    /**
     * Invoked after a client connection closes.
     *
     * @param connection closed client connection
     * @param statusCode WebSocket close status code
     * @param reason close reason text
     */
    void onClose(Connection connection, int statusCode, String reason);

    /**
     * Invoked when a connection handshake or frame loop fails.
     *
     * @param connection affected client connection, or null before handshake completion
     * @param error failure cause
     */
    void onConnectionError(Connection connection, Throwable error);

    /**
     * Invoked when the server listener socket fails.
     *
     * @param error server socket error
     */
    void onServerError(Throwable error);
  }
}
