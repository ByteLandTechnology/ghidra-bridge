package app.byteland.ghidra.service.reference;

import app.byteland.ghidra.service.AddressScanOptions;
import app.byteland.ghidra.service.Page;
import app.byteland.ghidra.service.listing.FlowOverrideScope;

/**
 * Searches code and data references across the program.
 */
@FunctionalInterface
public interface ReferenceService {
  /**
   * Returns one page of references that match the filter and scan bounds.
   *
   * @param fromRaw optional source address filter
   * @param toRaw optional destination address filter
   * @param type optional reference type filter
   * @param direction reference direction ({@code "from"} or {@code "to"})
   * @param scope optional address, function, or range scope
   * @param scan address scan bounds and timeout options
   * @param limit maximum references to return
   * @param cursor optional pagination cursor
   * @return page of reference resources
   */
  Page<ReferenceResource> listReferences(
      String fromRaw,
      String toRaw,
      String type,
      String direction,
      FlowOverrideScope scope,
      AddressScanOptions scan,
      int limit,
      String cursor);

  /**
   * Returns one page of references for one address filter with default scan bounds.
   *
   * @param fromRaw optional source address filter
   * @param toRaw optional destination address filter
   * @param type optional reference type filter
   * @param direction reference direction ({@code "from"} or {@code "to"})
   * @param limit maximum references to return
   * @param cursor optional pagination cursor
   * @return page of reference resources
   */
  default Page<ReferenceResource> listReferences(
      String fromRaw, String toRaw, String type, String direction, int limit, String cursor) {
    return listReferences(
        fromRaw,
        toRaw,
        type,
        direction,
        null,
        new AddressScanOptions(null, null, AddressScanOptions.DEFAULT_TIMEOUT_MS),
        limit,
        cursor);
  }
}
