"""Write a program ID into src/lib.rs (the vault checks its own ID when verifying PDAs).
Usage: python3 set_program_id.py <base58 program id>"""
import re, sys

B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
pid = sys.argv[1].strip()
n = 0
for ch in pid:
    n = n * 58 + B58.index(ch)
raw = n.to_bytes(32, 'big')
if len(pid) - len(pid.lstrip('1')) and raw[0]:
    sys.exit('unexpected leading zeros')

rows = [', '.join(f'0x{b:02x}' for b in raw[i:i + 16]) for i in (0, 16)]
body = 'pub const ID: Pubkey = [\n    ' + ',\n    '.join(rows) + ',\n];'
src = open('src/lib.rs').read()
src, count = re.subn(r'pub const ID: Pubkey = \[[^\]]*\];', body, src)
src = re.sub(r'^// \S+\n(?=pub const ID)', f'// {pid}\n', src, flags=re.M)
if count != 1:
    sys.exit('could not find the ID constant')
open('src/lib.rs', 'w').write(src)
print('program ID set to', pid)
