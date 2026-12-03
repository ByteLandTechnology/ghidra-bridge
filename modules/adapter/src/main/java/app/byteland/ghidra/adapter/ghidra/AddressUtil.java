package app.byteland.ghidra.adapter.ghidra;

import ghidra.app.script.GhidraScript;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.address.AddressFormatException;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.SegmentedAddressSpace;
import ghidra.program.model.listing.Program;
import ghidra.program.util.AddressEvaluator;
import java.util.Locale;

/**
 * Utility methods that parse and format Ghidra addresses.
 */
public final class AddressUtil {
  private AddressUtil() {}

  /**
   * Parses an address string against the given Ghidra program.
   *
   * @param program target Ghidra program
   * @param rawAddress hex offset or space-qualified address text
   * @return resolved Ghidra {@link Address}
   */
  public static Address parseAddress(Program program, String rawAddress) {
    if (program == null) {
      throw new IllegalArgumentException("program is required");
    }
    if (rawAddress == null || rawAddress.isBlank()) {
      throw new IllegalArgumentException("address is required");
    }
    String value = rawAddress.trim();
    AddressFactory addressFactory = program.getAddressFactory();
    Address address = tryCanonicalSpaceAddress(addressFactory, value);
    if (address == null) {
      address = AddressEvaluator.evaluate(program, value);
    }
    if (address == null) {
      address = AddressEvaluator.evaluate(program, "0x" + value);
    }
    if (address == null) {
      address = tryAddressWithDefaultSpace(addressFactory, value);
    }
    if (address == null) {
      throw new IllegalArgumentException("unable to parse address: " + rawAddress);
    }
    return address;
  }

  /**
   * Parses an address string against the active Ghidra script program.
   *
   * @param script active Ghidra script handle
   * @param rawAddress hex offset or space-qualified address text
   * @return resolved Ghidra {@link Address}
   */
  public static Address parseAddress(GhidraScript script, String rawAddress) {
    if (script == null) {
      throw new IllegalArgumentException("script is required");
    }
    return parseAddress((FlatProgramAPI) script, rawAddress);
  }

  /**
   * Parses an address string against a flat program API instance.
   *
   * @param api flat program API handle
   * @param rawAddress hex offset or space-qualified address text
   * @return resolved Ghidra {@link Address}
   */
  public static Address parseAddress(FlatProgramAPI api, String rawAddress) {
    if (api == null) {
      throw new IllegalArgumentException("api is required");
    }
    Program program = api.getCurrentProgram();
    if (program != null) {
      return parseAddress(program, rawAddress);
    }
    if (rawAddress == null || rawAddress.isBlank()) {
      throw new IllegalArgumentException("address is required");
    }
    String value = rawAddress.trim();
    Address address = tryCanonicalSpaceAddress(api.getAddressFactory(), value);
    if (address == null) {
      address = toAddress(api, value);
    }
    if (address == null) {
      address = toAddress(api, "0x" + value);
    }
    if (address == null) {
      address = tryAddressWithDefaultSpace(api.getAddressFactory(), value);
    }
    if (address == null) {
      throw new IllegalArgumentException("unable to parse address: " + rawAddress);
    }
    return address;
  }

  private static Address tryCanonicalSpaceAddress(AddressFactory addressFactory, String value) {
    if (addressFactory == null) {
      return null;
    }
    int idx = value.indexOf(':');
    if (idx <= 0 || idx + 1 >= value.length()) {
      return null;
    }
    String offsetPart = normalizeOffset(value.substring(idx + 1));
    if (!isHexDigits(offsetPart)) {
      return null;
    }
    AddressSpace namedSpace = addressFactory.getAddressSpace(value.substring(0, idx));
    if (namedSpace == null || namedSpace instanceof SegmentedAddressSpace) {
      return null;
    }
    try {
      return namedSpace.getAddress(offsetPart);
    } catch (AddressFormatException ignored) {
      return null;
    }
  }

  private static boolean isHexDigits(String value) {
    if (value == null || value.isEmpty()) {
      return false;
    }
    for (int i = 0; i < value.length(); i++) {
      char ch = value.charAt(i);
      boolean hex =
          (ch >= '0' && ch <= '9')
              || (ch >= 'a' && ch <= 'f')
              || (ch >= 'A' && ch <= 'F');
      if (!hex) {
        return false;
      }
    }
    return true;
  }

  /**
   * Formats a Ghidra {@link Address} as {@code <space>:<lowercase_hex>}.
   *
   * @param address Ghidra address, or {@code null}
   * @return canonical address string, or {@code null}
   */
  public static String canonicalAddress(Address address) {
    if (address == null) {
      return null;
    }
    String fast = formatGenericAddress(address);
    if (fast != null) {
      return fast;
    }
    String space = address.getAddressSpace().getName();
    return canonicalAddress(space, address.toString());
  }

  /**
   * Formats an address space name and hex offset as {@code <space>:<lowercase_hex>}.
   *
   * @param addressSpace address space name
   * @param offsetHex hexadecimal offset string
   * @return canonical address string
   */
  public static String canonicalAddress(String addressSpace, String offsetHex) {
    return addressSpace + ":" + normalizeOffset(offsetHex);
  }

  private static String normalizeOffset(String offset) {
    if (offset == null) {
      return null;
    }
    String value = offset.trim();
    if (value.startsWith("0x") || value.startsWith("0X")) {
      value = value.substring(2);
    }
    return value.toLowerCase(Locale.ROOT);
  }

  private static Address tryAddressWithDefaultSpace(AddressFactory addressFactory, String value) {
    if (addressFactory == null) {
      return null;
    }
    AddressSpace addressSpace = addressFactory.getDefaultAddressSpace();
    if (addressSpace == null) {
      return null;
    }
    int idx = value.indexOf(':');
    if (idx <= 0) {
      try {
        return addressSpace.getAddress(normalizeOffset(value));
      } catch (AddressFormatException ignored) {
        return null;
      }
    }
    try {
      AddressSpace namedSpace = addressFactory.getAddressSpace(value.substring(0, idx));
      return namedSpace == null
          ? null
          : namedSpace.getAddress(normalizeOffset(value.substring(idx + 1)));
    } catch (AddressFormatException ignored) {
      return null;
    }
  }

  private static Address toAddress(FlatProgramAPI api, String value) {
    return api.toAddr(value);
  }

  private static final char[] HEX_DIGITS = "0123456789abcdef".toCharArray();

  private static String formatGenericAddress(Address address) {
    if (address.getClass() != ghidra.program.model.address.GenericAddress.class) {
      return null;
    }
    AddressSpace space = address.getAddressSpace();
    if (space == null
        || space.isStackSpace()
        || space.showSpaceName()
        || space.getAddressableUnitSize() != 1) {
      return null;
    }
    int spaceBits = space.getSize();
    if (spaceBits <= 0) {
      return null;
    }
    int minDigits = Math.min(8, ((spaceBits - 1) / 4) + 1);
    long offset = address.getOffset();
    int rawDigits = offset == 0L ? 1 : ((67 - Long.numberOfLeadingZeros(offset)) >>> 2);
    int digits = Math.max(minDigits, rawDigits);
    String spaceName = space.getName();
    int prefixLen = spaceName.length();
    char[] chars = new char[prefixLen + 1 + digits];
    spaceName.getChars(0, prefixLen, chars, 0);
    chars[prefixLen] = ':';
    long value = offset;
    for (int idx = chars.length - 1; idx > prefixLen; idx--) {
      chars[idx] = HEX_DIGITS[(int) (value & 0xFL)];
      value >>>= 4;
    }
    return new String(chars);
  }
}
