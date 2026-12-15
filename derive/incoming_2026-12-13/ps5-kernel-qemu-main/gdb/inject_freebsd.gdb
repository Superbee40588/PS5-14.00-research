set pagination off
set confirm off
set architecture i386:x86-64
target remote :1234
break *0xffffffff9e403819
printf "=== waiting for the IRETQ cave ===\n"
continue
python
import gdb, struct
path = '/home/bogdan/ps5-kernel-qemu/userland/real/rescue/echo'
data = open(path, 'rb').read()
DMAP = 0xffff8e7700000000
LOAD_BASE = 0x70000000
BASE_VA = 0x200000
inf = gdb.selected_inferior()
assert data[:4] == b'\x7fELF' and data[4] == 2 and data[7] == 9
phoff = struct.unpack_from('<Q', data, 0x20)[0]
phentsize = struct.unpack_from('<H', data, 0x36)[0]
phnum = struct.unpack_from('<H', data, 0x38)[0]
entry = struct.unpack_from('<Q', data, 0x18)[0]
print('ELF entry=0x%x, phnum=%d, inject to user VA 0x%x' % (
    entry, phnum, LOAD_BASE + entry - BASE_VA))
for i in range(phnum):
    o = phoff + i * phentsize
    p_type = struct.unpack_from('<I', data, o)[0]
    if p_type != 1:
        continue
    p_offset, p_vaddr = struct.unpack_from('<QQ', data, o + 8)
    p_filesz, p_memsz = struct.unpack_from('<QQ', data, o + 32)
    dest = LOAD_BASE + (p_vaddr - BASE_VA)
    print('PT_LOAD off=0x%x vaddr=0x%x filesz=0x%x memsz=0x%x -> phys 0x%x' % (
        p_offset, p_vaddr, p_filesz, p_memsz, dest))
    blob = data[p_offset:p_offset + p_filesz]
    for j in range(0, len(blob), 0x100000):
        inf.write_memory(DMAP + dest + j, blob[j:j + 0x100000])
    if p_memsz > p_filesz:
        zeros = b'\x00' * (p_memsz - p_filesz)
        for j in range(0, len(zeros), 0x100000):
            inf.write_memory(DMAP + dest + p_filesz + j, zeros[j:j + 0x100000])
print('injection done')
end
printf "before IRETQ: rip=0x%x\n", $rip
stepi
printf "after IRETQ: rip=0x%x cs=0x%x rsp=0x%x eflags=0x%x\n", $rip, $cs, $rsp, $eflags
detach
quit
