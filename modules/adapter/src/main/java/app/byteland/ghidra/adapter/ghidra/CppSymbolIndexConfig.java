package app.byteland.ghidra.adapter.ghidra;

/**
 * Memory and batch bounds for a session C++ symbol index.
 *
 * @param maxEntries maximum number of cached symbol entries
 * @param maxBytes maximum estimated heap budget in bytes
 * @param batchSize number of symbols scanned in one pre-warm lock batch
 */
public record CppSymbolIndexConfig(int maxEntries, long maxBytes, int batchSize) {
  /** Default maximum number of cached symbol entries. */
  public static final int DEFAULT_MAX_ENTRIES = 131_072;
  /** Default maximum estimated heap budget in bytes. */
  public static final long DEFAULT_MAX_BYTES = 64L * 1024L * 1024L;
  /** Default number of symbols scanned in one pre-warm lock batch. */
  public static final int DEFAULT_BATCH_SIZE = 128;
  /** System property that overrides the maximum entry count. */
  public static final String MAX_ENTRIES_PROPERTY = "ghidra.bridge.cppSymbolIndex.maxEntries";
  /** Alternate system property that overrides the maximum entry count. */
  public static final String ALT_MAX_ENTRIES_PROPERTY = "ghidra.bridge.cppIndex.maxEntries";
  /** System property that overrides the maximum byte budget. */
  public static final String MAX_BYTES_PROPERTY = "ghidra.bridge.cppSymbolIndex.maxBytes";
  /** Alternate system property that overrides the maximum byte budget. */
  public static final String ALT_MAX_BYTES_PROPERTY = "ghidra.bridge.cppIndex.maxBytes";

  /** Checks that entry, byte, and batch limits meet minimum bounds. */
  public CppSymbolIndexConfig {
    if (maxEntries < 1) {
      throw new IllegalArgumentException("maxEntries must be >= 1");
    }
    if (maxBytes < 256L) {
      throw new IllegalArgumentException("maxBytes must be >= 256");
    }
    if (batchSize < 1) {
      throw new IllegalArgumentException("batchSize must be >= 1");
    }
  }

  /**
   * Builds default index bounds with optional system property overrides.
   *
   * @return default session C++ symbol index configuration
   */
  public static CppSymbolIndexConfig defaults() {
    int configuredEntries =
        readPositiveInt(
            MAX_ENTRIES_PROPERTY,
            readPositiveInt(ALT_MAX_ENTRIES_PROPERTY, DEFAULT_MAX_ENTRIES));
    long configuredBytes =
        readPositiveLong(
            MAX_BYTES_PROPERTY,
            readPositiveLong(ALT_MAX_BYTES_PROPERTY, DEFAULT_MAX_BYTES));
    return new CppSymbolIndexConfig(
        configuredEntries, Math.max(256L, configuredBytes), DEFAULT_BATCH_SIZE);
  }

  private static int readPositiveInt(String property, int fallback) {
    String raw = System.getProperty(property);
    if (raw == null || raw.isBlank()) {
      return fallback;
    }
    try {
      int parsed = Integer.parseInt(raw.trim());
      return parsed >= 1 ? parsed : fallback;
    } catch (NumberFormatException ignored) {
      return fallback;
    }
  }

  private static long readPositiveLong(String property, long fallback) {
    String raw = System.getProperty(property);
    if (raw == null || raw.isBlank()) {
      return fallback;
    }
    try {
      long parsed = Long.parseLong(raw.trim());
      return parsed >= 1L ? parsed : fallback;
    } catch (NumberFormatException ignored) {
      return fallback;
    }
  }
}
