package app.byteland.ghidra.adapter.ghidra.listing;

import app.byteland.ghidra.adapter.ghidra.AddressUtil;
import app.byteland.ghidra.adapter.ghidra.GhidraSession;
import app.byteland.ghidra.adapter.ghidra.scan.AddressScanRanges;
import app.byteland.ghidra.adapter.ghidra.scan.AddressScopeResolver;
import app.byteland.ghidra.adapter.ghidra.scan.BoundedAddressScan;
import app.byteland.ghidra.service.AddressScanOptions;
import app.byteland.ghidra.service.Page;
import app.byteland.ghidra.service.listing.FlowOverrideScope;
import app.byteland.ghidra.service.listing.InstructionResource;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import java.util.NoSuchElementException;
import java.util.Set;

final class ListingInstructionQueries {
  private final GhidraSession context;
  private final AddressScopeResolver scopes;

  ListingInstructionQueries(GhidraSession context) {
    this(context, new AddressScopeResolver(context));
  }

  ListingInstructionQueries(GhidraSession context, AddressScopeResolver scopes) {
    this.context = context;
    this.scopes = scopes;
  }

  Page<InstructionResource> listInstructions(
      AddressScanOptions options, int limit, String cursorRaw) {
    return listInstructions(null, options, limit, cursorRaw, null);
  }

  Page<InstructionResource> listInstructions(
      AddressScanOptions options, int limit, String cursorRaw, Set<String> fields) {
    return listInstructions(null, options, limit, cursorRaw, fields);
  }

  Page<InstructionResource> listInstructions(
      FlowOverrideScope scope, AddressScanOptions options, int limit, String cursorRaw) {
    return listInstructions(scope, options, limit, cursorRaw, null);
  }

  Page<InstructionResource> listInstructions(
      FlowOverrideScope scope,
      AddressScanOptions options,
      int limit,
      String cursorRaw,
      Set<String> fields) {
    if (scope != null) {
      return listScopedInstructions(scope, options, limit, cursorRaw, fields);
    }
    int normalizedLimit = Page.clampLimit(limit);
    AddressScanRanges.Resolved range = AddressScanRanges.resolve(context, options, true);
    Address cursor = cursorRaw == null ? null : parseAddress(cursorRaw);
    Address iterationStart = iterationStart(range, cursor);

    BoundedAddressScan<InstructionResource> scan =
        BoundedAddressScan.start(
            normalizedLimit, options.timeoutMs(), range.startText(), range.endText());
    if (range.afterEnd(iterationStart)) {
      return scan.finish();
    }
    InstructionIterator instructions =
        context.currentProgram().getListing().getInstructions(iterationStart, true);
    while (instructions.hasNext()) {
      Instruction instruction = instructions.next();
      Address address = instruction.getAddress();
      if (atOrBeforeCursor(address, cursor)) continue;
      if (range.afterEnd(address)) break;
      String canonical = AddressUtil.canonicalAddress(address);
      scan.visit(
          canonical,
          canonical,
          ListingDescriptions.toInstructionItem(instruction, context, fields));
      if (scan.stopped()) break;
    }

    return scan.finish();
  }

  private Page<InstructionResource> listScopedInstructions(
      FlowOverrideScope selected,
      AddressScanOptions options,
      int limit,
      String cursorRaw,
      Set<String> fields) {
    int normalizedLimit = Page.clampLimit(limit);
    AddressSet scopedAddresses = new AddressSet(scopes.resolve(selected));
    if (options.start() != null || options.end() != null) {
      AddressScanRanges.Resolved clip = AddressScanRanges.resolve(context, options, true);
      scopedAddresses = scopedAddresses.intersect(new AddressSet(clip.start(), clip.end()));
    }
    String requestedStart =
        scopedAddresses.isEmpty()
            ? options.start()
            : AddressUtil.canonicalAddress(scopedAddresses.getMinAddress());
    String requestedEnd =
        scopedAddresses.isEmpty()
            ? options.end()
            : AddressUtil.canonicalAddress(scopedAddresses.getMaxAddress());
    Address cursor = cursorRaw == null ? null : parseAddress(cursorRaw);
    AddressSet iterationSet =
        cursor == null ? scopedAddresses : tailFrom(scopedAddresses, cursor);

    BoundedAddressScan<InstructionResource> scan =
        BoundedAddressScan.start(
            normalizedLimit, options.timeoutMs(), requestedStart, requestedEnd);
    for (Instruction instruction :
        context.currentProgram().getListing().getInstructions(iterationSet, true)) {
      if (cursor != null && instruction.getAddress().compareTo(cursor) <= 0) {
        continue;
      }
      String address = AddressUtil.canonicalAddress(instruction.getAddress());
      scan.visit(
          address,
          address,
          ListingDescriptions.toInstructionItem(instruction, context, fields));
      if (scan.stopped()) break;
    }
    return scan.finish();
  }

  private AddressSet tailFrom(AddressSet addresses, Address cursor) {
    if (addresses.isEmpty()) {
      return addresses;
    }
    Address max = addresses.getMaxAddress();
    if (cursor.compareTo(max) >= 0) {
      return new AddressSet();
    }
    if (cursor.getAddressSpace().equals(max.getAddressSpace())) {
      return addresses.intersect(new AddressSet(cursor, max));
    }
    return addresses.intersect(new AddressSet(context.currentProgram(), cursor, max));
  }

  InstructionResource getInstruction(String rawAddress) {
    return getInstruction(rawAddress, null);
  }

  InstructionResource getInstruction(String rawAddress, Set<String> fields) {
    Address address = parseAddress(rawAddress);
    Instruction instruction = context.currentProgram().getListing().getInstructionAt(address);
    if (instruction == null) {
      throw new NoSuchElementException("no instruction at address");
    }
    return ListingDescriptions.toInstructionItem(instruction, context, fields);
  }

  private Address parseAddress(String rawAddress) {
    return context.parseAddress(rawAddress);
  }

  static Address iterationStart(AddressScanRanges.Resolved range, Address cursor) {
    return cursor != null && cursor.compareTo(range.start()) > 0 ? cursor : range.start();
  }

  static boolean atOrBeforeCursor(Address address, Address cursor) {
    return cursor != null && address.compareTo(cursor) <= 0;
  }
}
