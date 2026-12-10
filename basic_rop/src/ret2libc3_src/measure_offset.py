from pwn import *
context.arch = "i386"
print("offset:", cyclic_find(0x62616163))
print("offset2:", cyclic_find(b"caab"))
