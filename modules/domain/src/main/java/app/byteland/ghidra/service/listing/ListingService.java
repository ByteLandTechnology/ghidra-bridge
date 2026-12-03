package app.byteland.ghidra.service.listing;

import app.byteland.ghidra.service.AddressScanOptions;
import app.byteland.ghidra.service.Page;
import java.util.List;

/**
 * Inspects and modifies code units, instructions, and flow overrides.
 */
public interface ListingService {
  /**
   * Returns one page of code units.
   */
  Page<CodeUnitResource> listCodeUnits(
      AddressScanOptions scan, int limit, String kind, String cursor);

  /**
   * Returns one page of instructions.
   */
  default Page<InstructionResource> listInstructions(
      AddressScanOptions scan, int limit, String cursor) {
    return listInstructions(null, scan, limit, cursor);
  }

  /**
   * Returns one page of instructions within an optional selector scope.
   */
  Page<InstructionResource> listInstructions(
      FlowOverrideScope scope, AddressScanOptions scan, int limit, String cursor);

  /**
   * Returns the metadata for one instruction by address.
   */
  InstructionResource getInstruction(String rawAddress);

  /**
   * Returns one page of defined data units.
   */
  Page<DataUnitResource> listDataUnits(AddressScanOptions scan, int limit, String cursor);

  /**
   * Returns instructions that have active flow overrides.
   */
  Page<InstructionResource> getFlowOverrides(
      FlowOverrideScope scope,
      List<FlowOverrideValue> flowOverrides,
      AddressScanOptions scan,
      int limit,
      String cursor);

  /**
   * Sets or clears instruction flow overrides.
   */
  void setFlowOverrides(
      FlowOverrideScope scope,
      List<FlowOverrideValue> expectedFlowOverrides,
      FlowOverrideValue flowOverride);

  /**
   * Assembles Sleigh instructions at one address.
   */
  List<InstructionResource> assembleInstructions(
      String rawAddress, List<String> instructions, boolean padNop);

  /**
   * Disassembles undefined bytes at an address or in a range.
   */
  List<InstructionResource> disassembleInstructions(AddressOrRangeScope scope, boolean followFlow);

  /**
   * Clears defined instructions and data at an address or in a range.
   */
  CodeUnitClearReceipt clearCodeUnits(AddressOrRangeScope scope, boolean clearContext);
}
