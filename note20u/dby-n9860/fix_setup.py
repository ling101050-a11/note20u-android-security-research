from pathlib import Path
p = Path("/root/dby-n9860/signal/setup_sig.cpp")
s = p.read_text(encoding="utf-8")
s = s.replace("#include <bits/types/stack_t.h>", "#include <signal.h>")
p.write_text(s, encoding="utf-8")
print("setup_sig include fixed")
