// Ghidra Headless pre-script: disable heavy whole-binary decompiler passes during initial import.
// We only need ELF symbols, ARM/Thumb-2 disassembly, function boundaries, strings, and xrefs;
// ExportFilteredFunctions.java runs the full Decompiler ONLY on the ~120-180 filtered functions!
// Cuts first-time import RAM & wall time by 3-5x on 12-20 MB Sony shared libraries.

import ghidra.app.script.GhidraScript;

import java.util.Map;

public class FastAnalysisOptions extends GhidraScript {

    private static final String[] DISABLE_ANALYZERS = new String[] {
        "Decompiler Parameter ID",
        "Decompiler Switch Analysis",
        "Aggressive Instruction Finder",
        "Non-Returning Functions - Discovered",
        "Stack",
        "Shared Return Calls"
    };

    @Override
    public void run() throws Exception {
        Map<String, String> opts = getCurrentAnalysisOptionsAndValues(currentProgram);
        int disabled = 0;
        for (String name : DISABLE_ANALYZERS) {
            if (opts.containsKey(name)) {
                setAnalysisOption(currentProgram, name, "false");
                disabled++;
            }
        }
        println(String.format("[FastAnalysisOptions] Disabled %d heavy analyzers for fast low-RAM import of %s",
                disabled, currentProgram.getName()));
    }
}
