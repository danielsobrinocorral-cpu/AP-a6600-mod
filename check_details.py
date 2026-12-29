from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

root = Path(r"C:\Users\danie\Downloads\a6600-mod\firmware\unpacked_a6600")
vu = next(root.rglob("viewUnified2.so")).read_bytes()
veneer = bytes.fromhex("7847c046")
for name, off in [("setTextDirect", 0x14FF30), ("setMode", 0x1562F4)]:
    pre = vu[off - 4 : off]
    print(f"{name}: stub={off:#x} prev4={pre.hex()} is_thumb_veneer={pre == veneer}")

md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
print("--- viewUnified2 set_root (0x5ad024..0x5ad050) ---")
for ins in md.disasm(vu[0x5AD024:0x5AD050], 0x5AD024):
    print(f"  {ins.address:#x}: {ins.mnemonic:8s} {ins.op_str}")
print("--- viewUnified2 refresh (0x5ad450..0x5ad4a0) ---")
for ins in md.disasm(vu[0x5AD450:0x5AD4A0], 0x5AD450):
    print(f"  {ins.address:#x}: {ins.mnemonic:8s} {ins.op_str}")
print("--- viewUnified2 open_item (0x5ada14..0x5ada44) ---")
for ins in md.disasm(vu[0x5ADA14:0x5ADA44], 0x5ADA14):
    print(f"  {ins.address:#x}: {ins.mnemonic:8s} {ins.op_str}")
print("--- viewUnified2 open_item+0xcc (0x5adae0..0x5adb24) ---")
for ins in md.disasm(vu[0x5ADAE0:0x5ADB24], 0x5ADAE0):
    print(f"  {ins.address:#x}: {ins.mnemonic:8s} {ins.op_str}")

# Compare with ILCE-6400 PAS_MenuListTab field offsets referenced in refresh / open_item+0xcc
vu_hits = []
print("--- Checking refresh bl target to verify open_item+0xcc calls refresh ---")
for ins in md.disasm(vu[0x5ADAE0:0x5ADBF0], 0x5ADAE0):
    if ins.mnemonic in ("bl", "blx", "b.w") and "5ad450" in ins.op_str:
        print(f"  CALLS refresh at {ins.address:#x}: {ins.mnemonic} {ins.op_str}")
    if "0x1f0" in ins.op_str or "0x1f4" in ins.op_str or "0x1f8" in ins.op_str or "0x186a8" in ins.op_str or "0x9350" in ins.op_str:
        print(f"  FIELD {ins.address:#x}: {ins.mnemonic:8s} {ins.op_str}")

av = next(root.rglob("av-cam.bin")).read_bytes()
base = 0x635C6000
print("--- av-cam SyncRCCalc switch (0x639389c6..0x63938a30) ---")
for ins in md.disasm(av[0x639389C6 - base : 0x639389D6 - base], 0x639389C6):
    print(f"  {ins.address:#x}: {ins.mnemonic:8s} {ins.op_str}")
tbl = av[0x639389D6 - base : 0x639389DE - base]
print(f"  tbb table @0x639389d6: {tbl.hex()}")
print(f"  case 0 (stock 0x12) target = {0x639389d6 + 2 * tbl[0]:#x}")
print(f"  case 2 (3:2   0x0c) target = {0x639389d6 + 2 * tbl[2]:#x}")
for ins in md.disasm(av[0x639389EE - base : 0x63938A10 - base], 0x639389EE):
    print(f"  {ins.address:#x}: {ins.mnemonic:8s} {ins.op_str}")

# Also check ILCE-6600 viewUnified2.so PAS_MenuListTab field offsets against ILCE-6400 defaults
# Look inside set_root (0x5ad024..0x5ad180) and refresh (0x5ad450..0x5ad600) for field offsets
print("--- set_root/refresh PAS_MenuListTab offset check ---")
for label, start, end in [("set_root", 0x5AD024, 0x5AD0C0), ("refresh", 0x5AD450, 0x5AD560)]:
    found = []
    for ins in md.disasm(vu[start:end], start):
        if any(tok in ins.op_str for tok in ("#0x1f0", "#0x1f4", "#0x1f8", "#0x1d4", "#0x1d8", "#0x1dc", "#0x5470", "#0x542c", "#0x9350", "#0x9298", "#0x1118", "#0x10a8", "#0x7c8", "#0xb60", "#0x97c")):
            found.append(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
    print(f"  {label}: {found[:12]}")
