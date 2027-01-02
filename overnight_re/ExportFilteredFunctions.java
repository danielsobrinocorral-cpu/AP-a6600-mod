// Ghidra Headless post-script: filter & decompile functions relevant to a target camera subsystem.
// Ground-truth addresses, 16-byte prologues, strings, and call graph are extracted directly from
// Ghidra so downstream local LLMs never have to guess or hallucinate hex addresses.
//
// Usage via analyzeHeadless:
//   -postScript ExportFilteredFunctions.java <out_jsonl> <kw1|kw2|...> <max_funcs> <hop_depth>

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public class ExportFilteredFunctions extends GhidraScript {

    private static final int MAX_C_CHARS = 6000;
    private static final int DECOMP_TIMEOUT_SEC = 30;

    private static String jsonEscape(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':  sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b");  break;
                case '\f': sb.append("\\f");  break;
                case '\n': sb.append("\\n");  break;
                case '\r': sb.append("\\r");  break;
                case '\t': sb.append("\\t");  break;
                default:
                    if (c < 0x20 || c > 0x7e) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        return sb.toString();
    }

    private static String jsonArray(List<String> items) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append('"').append(jsonEscape(items.get(i))).append('"');
        }
        sb.append(']');
        return sb.toString();
    }

    private String readPrologueHex(Memory mem, Address entry, int nBytes) {
        byte[] buf = new byte[nBytes];
        try {
            int got = mem.getBytes(entry, buf);
            StringBuilder sb = new StringBuilder(got * 2);
            for (int i = 0; i < got; i++) {
                sb.append(String.format("%02x", buf[i] & 0xff));
            }
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            printerr("Usage: ExportFilteredFunctions.java <out_jsonl> <kw1|kw2|...> [max_funcs] [hop_depth]");
            return;
        }
        File outFile = new File(args[0]);
        File kwFile = new File(args[1]);
        int maxFuncs = (args.length >= 3) ? Integer.parseInt(args[2]) : 200;
        int hopDepth = (args.length >= 4) ? Integer.parseInt(args[3]) : 1;

        List<String> keywords = new ArrayList<>();
        try (BufferedReader br = new BufferedReader(
                new InputStreamReader(new FileInputStream(kwFile), StandardCharsets.UTF_8))) {
            String ln;
            while ((ln = br.readLine()) != null) {
                String k = ln.trim().toLowerCase(Locale.ROOT);
                if (!k.isEmpty()) keywords.add(k);
            }
        }
        if (keywords.isEmpty()) {
            printerr("No keywords found in " + kwFile.getAbsolutePath());
            return;
        }

        FunctionManager fm = currentProgram.getFunctionManager();
        ReferenceManager rm = currentProgram.getReferenceManager();
        Memory mem = currentProgram.getMemory();
        Address imageBase = currentProgram.getImageBase();
        String binName = currentProgram.getName();

        Map<Address, Integer> scoreMap = new HashMap<>();
        Map<Address, LinkedHashSet<String>> hitStrings = new HashMap<>();

        // 1. Scan all defined strings and record functions referencing matching strings.
        int strScanned = 0;
        int strMatched = 0;
        DataIterator strIter = currentProgram.getListing().getDefinedData(true);
        while (strIter.hasNext()) {
            if (monitor.isCancelled()) break;
            Data d = strIter.next();
            Object val = d.getValue();
            if (!(val instanceof String)) continue;
            strScanned++;
            String s = (String) val;
            if (s.length() < 3 || s.length() > 240) continue;
            String low = s.toLowerCase(Locale.ROOT);
            boolean matched = false;
            for (String kw : keywords) {
                if (low.contains(kw)) {
                    matched = true;
                    break;
                }
            }
            if (!matched) continue;
            strMatched++;

            ReferenceIterator refs = rm.getReferencesTo(d.getAddress());
            while (refs.hasNext()) {
                Reference ref = refs.next();
                Function fn = fm.getFunctionContaining(ref.getFromAddress());
                if (fn == null || fn.isThunk() || fn.isExternal()) continue;
                Address ea = fn.getEntryPoint();
                scoreMap.put(ea, scoreMap.getOrDefault(ea, 0) + 10);
                hitStrings.computeIfAbsent(ea, k -> new LinkedHashSet<>());
                if (hitStrings.get(ea).size() < 16) {
                    hitStrings.get(ea).add(s.length() > 100 ? s.substring(0, 100) : s);
                }
            }
        }

        // 2. Scan all function names for keyword matches (catches C++ mangled / exported symbols).
        FunctionIterator fiter = fm.getFunctions(true);
        while (fiter.hasNext() && !monitor.isCancelled()) {
            Function fn = fiter.next();
            if (fn.isThunk() || fn.isExternal()) continue;
            String lowName = fn.getName(true).toLowerCase(Locale.ROOT);
            for (String kw : keywords) {
                if (lowName.contains(kw)) {
                    Address ea = fn.getEntryPoint();
                    scoreMap.put(ea, scoreMap.getOrDefault(ea, 0) + 15);
                    hitStrings.computeIfAbsent(ea, k -> new LinkedHashSet<>()).add("[SYM] " + fn.getName(true));
                    break;
                }
            }
        }

        // 3. Optionally expand 1-hop callers & callees of direct hits (with lower priority score).
        if (hopDepth >= 1 && !scoreMap.isEmpty()) {
            List<Address> directAddrs = new ArrayList<>(scoreMap.keySet());
            for (Address ea : directAddrs) {
                if (monitor.isCancelled()) break;
                Function fn = fm.getFunctionAt(ea);
                if (fn == null) continue;
                Set<Function> neighbors = new HashSet<>();
                neighbors.addAll(fn.getCallingFunctions(monitor));
                neighbors.addAll(fn.getCalledFunctions(monitor));
                for (Function nb : neighbors) {
                    if (nb == null || nb.isThunk() || nb.isExternal()) continue;
                    Address nea = nb.getEntryPoint();
                    if (!scoreMap.containsKey(nea)) {
                        scoreMap.put(nea, 3);
                        hitStrings.computeIfAbsent(nea, k -> new LinkedHashSet<>())
                                  .add("[1-HOP] via " + fn.getName() + " @ 0x" + ea.toString());
                    } else {
                        scoreMap.put(nea, scoreMap.get(nea) + 1);
                    }
                }
            }
        }

        List<Address> ranked = new ArrayList<>(scoreMap.keySet());
        ranked.sort(new Comparator<Address>() {
            @Override
            public int compare(Address a, Address b) {
                int c = Integer.compare(scoreMap.get(b), scoreMap.get(a));
                return (c != 0) ? c : a.compareTo(b);
            }
        });

        println(String.format("[ExportFilteredFunctions] %s: strings=%d matched=%d candidate_funcs=%d exporting_top=%d",
                binName, strScanned, strMatched, ranked.size(), Math.min(ranked.size(), maxFuncs)));

        if (outFile.getParentFile() != null) {
            outFile.getParentFile().mkdirs();
        }

        DecompInterface decomp = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        decomp.setOptions(opts);
        decomp.toggleCCode(true);
        decomp.toggleSyntaxTree(false);
        if (!decomp.openProgram(currentProgram)) {
            printerr("Failed to initialize DecompInterface!");
            return;
        }

        int exported = 0;
        try (BufferedWriter bw = new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(outFile), StandardCharsets.UTF_8))) {
            for (Address ea : ranked) {
                if (exported >= maxFuncs || monitor.isCancelled()) break;
                Function fn = fm.getFunctionAt(ea);
                if (fn == null) continue;

                DecompileResults res = decomp.decompileFunction(fn, DECOMP_TIMEOUT_SEC, monitor);
                if (res == null || !res.decompileCompleted() || res.getDecompiledFunction() == null) {
                    continue;
                }
                String cCode = res.getDecompiledFunction().getC();
                if (cCode == null || cCode.trim().isEmpty()) continue;
                boolean truncated = false;
                if (cCode.length() > MAX_C_CHARS) {
                    cCode = cCode.substring(0, MAX_C_CHARS) + "\n/* ... truncated at 6000 chars ... */\n";
                    truncated = true;
                }

                long relOff = ea.subtract(imageBase);
                long bodySize = fn.getBody().getNumAddresses();
                String prolHex = readPrologueHex(mem, ea, 16);

                List<String> callers = new ArrayList<>();
                for (Function cf : fn.getCallingFunctions(monitor)) {
                    if (callers.size() >= 12) break;
                    callers.add(cf.getName() + "@0x" + Long.toHexString(cf.getEntryPoint().subtract(imageBase)));
                }
                List<String> callees = new ArrayList<>();
                for (Function cf : fn.getCalledFunctions(monitor)) {
                    if (callees.size() >= 16) break;
                    callees.add(cf.getName() + "@0x" + Long.toHexString(cf.getEntryPoint().subtract(imageBase)));
                }
                List<String> matchedStrList = new ArrayList<>(
                        hitStrings.getOrDefault(ea, new LinkedHashSet<>()));

                StringBuilder line = new StringBuilder(cCode.length() + 512);
                line.append('{');
                line.append("\"binary\":\"").append(jsonEscape(binName)).append("\",");
                line.append("\"entry_va\":\"0x").append(ea.toString()).append("\",");
                line.append("\"offset_hex\":\"0x").append(Long.toHexString(relOff)).append("\",");
                line.append("\"size\":").append(bodySize).append(',');
                line.append("\"score\":").append(scoreMap.get(ea)).append(',');
                line.append("\"name\":\"").append(jsonEscape(fn.getName(true))).append("\",");
                line.append("\"prologue_hex\":\"").append(prolHex).append("\",");
                line.append("\"truncated\":").append(truncated ? "true" : "false").append(',');
                line.append("\"matched_strings\":").append(jsonArray(matchedStrList)).append(',');
                line.append("\"callers\":").append(jsonArray(callers)).append(',');
                line.append("\"callees\":").append(jsonArray(callees)).append(',');
                line.append("\"c_code\":\"").append(jsonEscape(cCode)).append("\"");
                line.append('}');
                bw.write(line.toString());
                bw.newLine();
                exported++;
            }
        } finally {
            decomp.dispose();
        }
        println(String.format("[ExportFilteredFunctions] DONE: wrote %d decompiled functions to %s",
                exported, outFile.getAbsolutePath()));
    }
}
