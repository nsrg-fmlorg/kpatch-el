"""Check that every ud2 in a livepatch module has a __bug_table entry.

usage: klpbugcheck.py <livepatch.ko>

WARN_ON() and BUG() are a ud2 plus an entry in __bug_table that names the
instruction.  The trap handler looks the address up there: with an entry
flagged as a warning it prints and continues; with none it is an invalid
opcode and an oops (report_bug() returns BUG_TRAP_TYPE_NONE).  klp-build
has to carry the entries over with the functions it copies, and on 10.0
and 10.1 it carried none: every WARN_ON() in a replaced function had
become an oops, and nothing in the build said so.

The same loss took the functions' __jump_table, .altinstructions and
__ex_table entries, which leave no instruction to look for.  The bug table
is the one of the four that can be counted from the module alone.

Exits non-zero, listing each ud2 without an entry.
"""
import re, subprocess, sys

ko = sys.argv[1]


def run(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout


# Section index -> name, and the address of each code section: the linker
# script gives .text one, objdump prints addresses that include it, and
# symbol values do not.
secname = {}
code = {}
for line in run('readelf', '-SW', ko).splitlines():
    m = re.match(r'^\s*\[\s*(\d+)\]\s+(\S+)\s+(\S+)\s+([0-9a-f]+)\s+[0-9a-f]+\s+[0-9a-f]+\s+[0-9a-f]+\s+(\S*)', line)
    if m:
        secname[int(m.group(1))] = m.group(2)
        if m.group(3) == 'PROGBITS' and 'X' in m.group(5):
            code[m.group(2)] = int(m.group(4), 16)

# Symbol index -> (section name, value).
syms = {}
for line in run('readelf', '-sW', ko).splitlines():
    f = line.split()
    if len(f) >= 7 and f[0].endswith(':') and f[0][:-1].isdigit() and f[6].isdigit():
        syms[int(f[0][:-1])] = (secname.get(int(f[6])), int(f[1], 16))

# Every place in code that __bug_table points at.
entries = set()
in_bug = False
for line in run('readelf', '-rW', ko).splitlines():
    if line.startswith('Relocation section '):
        in_bug = "'.rela__bug_table'" in line
        continue
    f = line.split()
    if not in_bug or len(f) < 3 or not re.fullmatch(r'[0-9a-f]{16}', f[0]):
        continue
    sec, value = syms.get(int(f[1], 16) >> 32, (None, 0))
    if sec not in code:
        continue    # the file name
    m = re.search(r' ([+-]) ?([0-9a-f]+)$', line)
    addend = int(m.group(2), 16) * (1 if m.group(1) == '+' else -1) if m else 0
    entries.add((sec, value + addend))

ud2 = []
sec = None
for line in run('objdump', '-d', '--no-show-raw-insn', ko).splitlines():
    m = re.match(r'^Disassembly of section (\S+):$', line)
    if m:
        sec = m.group(1)
        continue
    m = re.match(r'^\s*([0-9a-f]+):\s+ud2\b', line)
    if m:
        ud2.append((sec, int(m.group(1), 16) - code[sec]))

missing = [u for u in ud2 if u not in entries]
for sec, off in missing:
    print(f'MISSING {sec}+{off:#x}: ud2 without a __bug_table entry')
print(f'{len(ud2)} ud2, {len(entries)} __bug_table entries, {len(missing)} missing')
sys.exit(1 if missing else 0)
