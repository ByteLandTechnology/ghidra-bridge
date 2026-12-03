package app.byteland.ghidra;

import java.io.IOException;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;

/**
 * Serializes objects to compact JSON and parses JSON text.
 */
public final class JsonUtil {
  /** Default maximum UTF-8 byte length permitted for serialized JSON output. */
  public static final int DEFAULT_MAX_UTF8_BYTES = JsonWriter.DEFAULT_MAX_UTF8_BYTES;

  private JsonUtil() {}

  /**
   * Serializes a JSON-compatible value to compact JSON text.
   *
   * @param value map, list, string, number, boolean, or {@code null}
   * @return compact JSON string
   */
  public static String toJson(Object value) {
    return JsonWriter.toJson(value);
  }

  /**
   * Serializes a JSON-compatible value to compact JSON text within a UTF-8 byte limit.
   *
   * @param value map, list, string, number, boolean, or {@code null}
   * @param maxUtf8Bytes maximum permitted UTF-8 byte length
   * @return compact JSON string
   */
  public static String toJson(Object value, int maxUtf8Bytes) {
    return JsonWriter.toJson(value, maxUtf8Bytes);
  }

  /**
   * Measures the UTF-8 byte length of compact JSON output within a maximum limit.
   *
   * @param value map, list, string, number, boolean, or {@code null}
   * @param maxUtf8Bytes maximum permitted UTF-8 byte length
   * @return UTF-8 byte length of the serialized JSON text
   */
  public static int utf8ByteLength(Object value, int maxUtf8Bytes) {
    return JsonWriter.utf8ByteLength(value, maxUtf8Bytes);
  }

  /**
   * Writes compact UTF-8 JSON bytes to an output stream within a maximum byte limit.
   *
   * @param value map, list, string, number, boolean, or {@code null}
   * @param output destination stream
   * @param maxUtf8Bytes maximum permitted UTF-8 byte length
   * @throws IOException if writing to {@code output} fails
   */
  public static void writeUtf8(Object value, OutputStream output, int maxUtf8Bytes)
      throws IOException {
    JsonWriter.writeUtf8(value, output, maxUtf8Bytes);
  }

  /**
   * Wraps pre-serialized JSON text so {@link #toJson(Object)} writes it without changes.
   *
   * @param json valid pre-serialized JSON fragment
   * @return raw JSON marker value
   */
  public static Object rawJson(String json) {
    return new JsonWriter.RawJson(Objects.requireNonNull(json, "json"));
  }

  /**
   * Parses a JSON text document into Java values.
   *
   * @param json JSON text to parse
   * @return parsed JSON value
   */
  public static Object parse(String json) {
    JsonParser parser = new JsonParser(json);
    Object value = parser.parseValue();
    parser.skipWhitespace();
    if (!parser.isAtEnd()) {
      throw new IllegalArgumentException(
          "Unexpected trailing content at index " + parser.currentIndex());
    }
    return value;
  }

  /**
   * Parses a JSON text document and requires the root value to be an object.
   *
   * @param json JSON object text
   * @return ordered map of object fields
   */
  public static Map<String, Object> parseObject(String json) {
    Object parsed = parse(json);
    if (!(parsed instanceof Map<?, ?> map)) {
      throw new IllegalArgumentException("Expected JSON object");
    }
    Map<String, Object> object = new LinkedHashMap<>(map.size());
    for (Map.Entry<?, ?> entry : map.entrySet()) {
      if (!(entry.getKey() instanceof String key)) {
        throw new IllegalArgumentException("Expected JSON object field name");
      }
      object.put(key, entry.getValue());
    }
    return object;
  }

  /**
   * Converts maps to sorted-key maps and iterables to lists recursively.
   *
   * @param value JSON-compatible value to normalize
   * @return value with sorted map keys and list collections
   */
  public static Object canonical(Object value) {
    if (value instanceof Map<?, ?> map) {
      Map<String, Object> sorted = new TreeMap<>();
      for (Map.Entry<?, ?> entry : map.entrySet()) {
        sorted.put(String.valueOf(entry.getKey()), canonical(entry.getValue()));
      }
      return sorted;
    }
    if (value instanceof Iterable<?> iterable) {
      List<Object> result = new ArrayList<>();
      for (Object item : iterable) {
        result.add(canonical(item));
      }
      return result;
    }
    return value;
  }
}
