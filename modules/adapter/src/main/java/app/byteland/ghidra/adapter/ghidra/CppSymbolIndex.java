package app.byteland.ghidra.adapter.ghidra;

import app.byteland.ghidra.adapter.ghidra.CppSymbolNames.DecodedSymbol;
import ghidra.app.util.demangler.DemanglerUtil;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import java.io.Serial;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;

/**
 * Coordinates session-owned C++ symbol decoding, bounded caching, and background pre-warming.
 */
public final class CppSymbolIndex implements AutoCloseable {
  private final GhidraSession session;
  private final CppSymbolIndexConfig config;
  private final CppDemangler demangler;
  private final boolean shareStaticCache;
  private final CppSymbolCache cache;
  private final CppSymbolPrewarmer prewarmer;
  private final ConcurrentHashMap<String, CompletableFuture<DecodedSymbol>> inFlight =
      new ConcurrentHashMap<>();
  private volatile SymbolTableSnapshot symbolSnapshot;
  private volatile boolean closed;

  private final LongAdder hits = new LongAdder();
  private final LongAdder misses = new LongAdder();
  private final AtomicLong demangleCalls = new AtomicLong();
  private final AtomicLong invalidationEpoch = new AtomicLong();
  private final AtomicLong programEpoch = new AtomicLong();

  /**
   * Creates a C++ symbol index with default bounds and the standard Ghidra demangler.
   *
   * @param session owning Ghidra session
   */
  public CppSymbolIndex(GhidraSession session) {
    this(session, CppSymbolIndexConfig.defaults(), DemanglerUtil::demangle, true);
  }

  /**
   * Creates a C++ symbol index with explicit bounds and a custom demangler.
   *
   * @param session owning Ghidra session
   * @param config memory and batch bounds for the index
   * @param demangler C++ symbol demangler implementation
   */
  public CppSymbolIndex(
      GhidraSession session, CppSymbolIndexConfig config, CppDemangler demangler) {
    this(session, config, demangler, false);
  }

  private CppSymbolIndex(
      GhidraSession session,
      CppSymbolIndexConfig config,
      CppDemangler demangler,
      boolean shareStaticCache) {
    this.session = Objects.requireNonNull(session, "session");
    this.config = Objects.requireNonNull(config, "config");
    this.demangler = Objects.requireNonNull(demangler, "demangler");
    this.shareStaticCache = shareStaticCache;
    this.cache = new CppSymbolCache(config);
    this.prewarmer = new CppSymbolPrewarmer(session, config, cache, this);
  }

  /** Starts background pre-warming for the active session program. */
  public void startPrewarm() {
    prewarmer.start();
  }

  /**
   * Returns the demangled signature for {@code name}, or {@code null} when unsupported.
   *
   * @param program target Ghidra program, or {@code null} for the active session program
   * @param name raw symbol name
   * @param address symbol address, or {@code null}
   * @return demangled signature string, or {@code null}
   */
  public String demangled(Program program, String name, Address address) {
    return lookup(program, name, address).signature();
  }

  /**
   * Returns the decoded symbol entry for {@code name}, and decodes on demand on a cache miss.
   *
   * @param program target Ghidra program, or {@code null} for the active session program
   * @param name raw symbol name
   * @param address symbol address, or {@code null}
   * @return decoded symbol entry, or {@link DecodedSymbol#EMPTY}
   */
  public DecodedSymbol lookup(Program program, String name, Address address) {
    if (!CppSymbolNames.isMangled(name)) {
      return DecodedSymbol.EMPTY;
    }
    Program target = program != null ? program : session.currentProgramOrNull();
    if (target == null) {
      return DecodedSymbol.EMPTY;
    }
    prewarmer.observeProgramModification(target, cache.isEvictionActive());

    DecodedSymbol hit = closed ? null : cache.get(name);
    if (hit != null) {
      hits.increment();
      return hit;
    }
    long initialEpoch = programEpoch.get();
    if (!closed && shareStaticCache) {
      DecodedSymbol staticHit = CppSymbolNames.peekCached(target, name);
      if (staticHit != null) {
        if (programEpoch.get() == initialEpoch) {
          storeOnDemand(name, staticHit);
        }
        hits.increment();
        return staticHit;
      }
    }
    misses.increment();

    while (true) {
      if (closed) {
        demangleCalls.incrementAndGet();
        return CppSymbolNames.decodeWith(demangler, target, name, address);
      }
      DecodedSymbol recheck = cache.get(name);
      if (recheck != null) {
        return recheck;
      }
      long decodeEpoch = programEpoch.get();
      CompletableFuture<DecodedSymbol> ownFuture = new CompletableFuture<>();
      CompletableFuture<DecodedSymbol> existing = inFlight.putIfAbsent(name, ownFuture);
      if (existing == null) {
        try {
          demangleCalls.incrementAndGet();
          DecodedSymbol decoded = CppSymbolNames.decodeWith(demangler, target, name, address);
          if (closed
              || programEpoch.get() != decodeEpoch
              || (decoded == DecodedSymbol.EMPTY && Thread.currentThread().isInterrupted())) {
            ownFuture.completeExceptionally(new PrewarmAbortedException());
            return decoded;
          }
          storeOnDemand(name, decoded);
          ownFuture.complete(decoded);
          return decoded;
        } catch (Throwable failure) {
          ownFuture.completeExceptionally(failure);
          throw failure;
        } finally {
          inFlight.remove(name, ownFuture);
        }
      }
      try {
        return existing.join();
      } catch (CompletionException completion) {
        if (completion.getCause() instanceof PrewarmAbortedException) {
          continue;
        }
        if (completion.getCause() instanceof RuntimeException runtimeException) {
          throw runtimeException;
        }
        if (completion.getCause() instanceof Error error) {
          throw error;
        }
        throw completion;
      }
    }
  }

  /**
   * Decodes {@code name} into the index outside {@code executionLock} without a read hit count.
   *
   * @param program target Ghidra program, or {@code null} for the active session program
   * @param name raw symbol name
   * @param address symbol address, or {@code null}
   */
  public void warmOnDemand(Program program, String name, Address address) {
    if (!CppSymbolNames.isMangled(name) || closed) {
      return;
    }
    Program target = program != null ? program : session.currentProgramOrNull();
    if (target == null || cache.contains(name)) {
      return;
    }
    long decodeEpoch = programEpoch.get();
    if (shareStaticCache) {
      DecodedSymbol staticHit = CppSymbolNames.peekCached(target, name);
      if (staticHit != null) {
        if (programEpoch.get() == decodeEpoch) {
          storeOnDemand(name, staticHit);
        }
        return;
      }
    }
    CompletableFuture<DecodedSymbol> ownFuture = new CompletableFuture<>();
    CompletableFuture<DecodedSymbol> existing = inFlight.putIfAbsent(name, ownFuture);
    if (existing != null) {
      try {
        existing.join();
      } catch (CompletionException ignored) {
        // A subsequent lookup() retries if background pre-warming stopped early.
      }
      return;
    }
    try {
      DecodedSymbol existingHit = cache.get(name);
      if (existingHit == null) {
        demangleCalls.incrementAndGet();
        DecodedSymbol decoded = CppSymbolNames.decodeWith(demangler, target, name, address);
        if (closed
            || programEpoch.get() != decodeEpoch
            || (decoded == DecodedSymbol.EMPTY && Thread.currentThread().isInterrupted())) {
          ownFuture.completeExceptionally(new PrewarmAbortedException());
          return;
        }
        storeOnDemand(name, decoded);
        ownFuture.complete(decoded);
      } else {
        ownFuture.complete(existingHit);
      }
    } catch (Throwable failure) {
      ownFuture.completeExceptionally(failure);
      throw failure;
    } finally {
      inFlight.remove(name, ownFuture);
    }
  }

  /**
   * Reports if background pre-warming is synchronized with the given program state.
   *
   * @param program target Ghidra program
   * @return {@code true} if the index matches the current program modification number
   */
  public boolean isSyncedWithProgram(Program program) {
    return prewarmer.isSyncedWithProgram(program);
  }

  /**
   * Returns the cached symbol table snapshot if it matches the current program state.
   *
   * @param program target Ghidra program
   * @param iterationStart start address for symbol iteration
   * @return matching symbol table snapshot, or {@code null} when unavailable or stale
   */
  public SymbolTableSnapshot symbolSnapshotIfCurrent(Program program, Address iterationStart) {
    if (closed) {
      return null;
    }
    SymbolTableSnapshot current = symbolSnapshot;
    if (current != null && current.isCurrentFor(session, program, iterationStart)) {
      return current;
    }
    prewarmer.observeProgramModification(program, cache.isEvictionActive());
    return null;
  }

  /**
   * Waits until background pre-warming finishes or the timeout elapses.
   *
   * @param timeout maximum wait duration
   * @return {@code true} if pre-warming reached quiescence before the timeout
   * @throws InterruptedException if the thread is interrupted while it waits
   */
  public boolean awaitPrewarm(Duration timeout) throws InterruptedException {
    return prewarmer.awaitQuiescence(timeout);
  }

  /**
   * Reports if background pre-warming is currently active.
   *
   * @return {@code true} if background pre-warming is active
   */
  public boolean isPrewarming() {
    return prewarmer.isPrewarming();
  }

  /**
   * Reports if this index has been closed.
   *
   * @return {@code true} if closed
   */
  public boolean isClosed() {
    return closed;
  }

  /**
   * Returns the number of cache hits recorded by {@link #lookup}.
   *
   * @return cache hit count
   */
  public long hits() {
    return hits.sum();
  }

  /**
   * Returns the number of cache misses recorded by {@link #lookup}.
   *
   * @return cache miss count
   */
  public long misses() {
    return misses.sum();
  }

  /**
   * Returns the number of demangler invocations run by this index.
   *
   * @return demangler call count
   */
  public long demangleCalls() {
    return demangleCalls.get();
  }

  /**
   * Returns the current number of decoded symbol entries stored in the cache.
   *
   * @return cached entry count
   */
  public int entryCount() {
    return cache.entryCount();
  }

  /**
   * Returns the estimated heap usage in bytes for cached entries and snapshots.
   *
   * @return estimated byte usage
   */
  public long estimatedBytes() {
    return cache.estimatedBytes();
  }

  /**
   * Returns the memory and batch bounds configured for this index.
   *
   * @return index configuration
   */
  public CppSymbolIndexConfig config() {
    return config;
  }

  @Override
  public void close() {
    closed = true;
    invalidationEpoch.incrementAndGet();
    prewarmer.close();
    symbolSnapshot = null;
    cache.close();
    inFlight.clear();
  }

  long invalidationEpoch() {
    return invalidationEpoch.get();
  }

  long programEpoch() {
    return programEpoch.get();
  }

  boolean hasSymbolSnapshotFor(Program program, long expectedMod) {
    SymbolTableSnapshot current = symbolSnapshot;
    return current != null && current.isCurrentForModification(program, expectedMod);
  }

  void invalidateSnapshots() {
    invalidationEpoch.incrementAndGet();
    clearSnapshotOnly();
  }

  private void clearSnapshotOnly() {
    symbolSnapshot = null;
    cache.releaseSnapshotBytes();
  }

  void resetForProgramSwitch() {
    programEpoch.incrementAndGet();
    invalidationEpoch.incrementAndGet();
    symbolSnapshot = null;
    cache.reset();
    inFlight.clear();
    prewarmer.resetForProgramSwitch();
  }

  void onSessionStateChanged() {
    prewarmer.onStateChanged();
  }

  boolean prewarmSample(Program program, String name, Address address) {
    if (cache.contains(name)) {
      return true;
    }
    long decodeEpoch = programEpoch.get();
    if (shareStaticCache) {
      DecodedSymbol staticHit = CppSymbolNames.peekCached(program, name);
      if (staticHit != null) {
        return programEpoch.get() == decodeEpoch && cache.putFromPrewarm(name, staticHit);
      }
    }
    CompletableFuture<DecodedSymbol> ownFuture = new CompletableFuture<>();
    CompletableFuture<DecodedSymbol> existing = inFlight.putIfAbsent(name, ownFuture);
    if (existing != null) {
      return true;
    }
    boolean completed = false;
    try {
      DecodedSymbol alreadyCached = cache.get(name);
      if (alreadyCached != null) {
        ownFuture.complete(alreadyCached);
        completed = true;
        return true;
      }
      demangleCalls.incrementAndGet();
      DecodedSymbol decoded = CppSymbolNames.decodeWith(demangler, program, name, address);
      if (closed
          || Thread.currentThread().isInterrupted()
          || programEpoch.get() != decodeEpoch) {
        ownFuture.completeExceptionally(new PrewarmAbortedException());
        completed = true;
        return false;
      }
      boolean fitted = cache.putFromPrewarm(name, decoded);
      ownFuture.complete(decoded);
      completed = true;
      return fitted;
    } catch (Throwable failure) {
      if (!completed) {
        if (closed
            || Thread.currentThread().isInterrupted()
            || programEpoch.get() != decodeEpoch) {
          ownFuture.completeExceptionally(new PrewarmAbortedException());
        } else {
          ownFuture.completeExceptionally(failure);
        }
      }
      if (closed
          || Thread.currentThread().isInterrupted()
          || programEpoch.get() != decodeEpoch) {
        return false;
      }
      throw failure;
    } finally {
      inFlight.remove(name, ownFuture);
    }
  }

  SymbolTableSnapshot.Outcome refreshSymbolSnapshot(Program program, long expectedMod) {
    return SymbolTableSnapshot.build(
        session,
        program,
        expectedMod,
        invalidationEpoch::get,
        config,
        cache,
        () -> closed || Thread.currentThread().isInterrupted(),
        built -> symbolSnapshot = built,
        this::clearSnapshotOnly);
  }

  private void storeOnDemand(String name, DecodedSymbol symbol) {
    if (cache.putOnDemand(name, symbol, () -> symbolSnapshot = null)) {
      prewarmer.markAtCapacity();
    }
  }

  private static final class PrewarmAbortedException extends RuntimeException {
    @Serial private static final long serialVersionUID = 1L;

    @Override
    public Throwable fillInStackTrace() {
      return this;
    }
  }
}
