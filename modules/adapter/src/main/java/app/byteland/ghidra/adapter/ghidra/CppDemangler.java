package app.byteland.ghidra.adapter.ghidra;

import ghidra.app.util.demangler.DemangledObject;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import java.util.List;

/** Decodes mangled C++ symbol names for a Ghidra program. */
@FunctionalInterface
public interface CppDemangler {
  /**
   * Demangles a raw C++ symbol name for the given program and address.
   *
   * @param program active Ghidra program
   * @param name mangled symbol name
   * @param address symbol address, or {@code null}
   * @return decoded demangler results, or {@code null} when unsupported
   */
  List<DemangledObject> demangle(Program program, String name, Address address);
}
