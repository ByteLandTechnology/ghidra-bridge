package app.byteland.ghidra.service.reference;

import app.byteland.ghidra.service.address.AddressResource;

/**
 * Describes a code or data cross-reference between two program addresses.
 *
 * @param from canonical source address
 * @param to canonical destination address
 * @param type Ghidra reference type name
 * @param operandIndex zero-based source operand index, or {@code -1} when not on an operand
 * @param primary {@code true} if marked as the primary reference on the operand
 * @param sourceType Ghidra reference source classification
 * @param fromFunction function that contains {@code from}, or {@code null}
 * @param toFunction function that contains {@code to}, or {@code null}
 */
public record ReferenceResource(
    String from,
    String to,
    String type,
    int operandIndex,
    boolean primary,
    String sourceType,
    AddressResource.FunctionSummary fromFunction,
    AddressResource.FunctionSummary toFunction) {
  /**
   * Creates a reference resource without source or destination function summaries.
   *
   * @param from canonical source address
   * @param to canonical destination address
   * @param type Ghidra reference type name
   * @param operandIndex zero-based source operand index, or {@code -1} when not on an operand
   * @param primary {@code true} if marked as the primary reference on the operand
   * @param sourceType Ghidra reference source classification
   */
  public ReferenceResource(
      String from, String to, String type, int operandIndex, boolean primary, String sourceType) {
    this(from, to, type, operandIndex, primary, sourceType, null, null);
  }
}
