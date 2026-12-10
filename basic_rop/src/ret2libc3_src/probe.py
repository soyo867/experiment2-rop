from pwn import *
context.log_level = "error"
e = ELF("bin/ret2libc3", checksec=False)
print("puts@plt", hex(e.plt["puts"]), "puts@got", hex(e.got["puts"]),
      "main", hex(e.symbols["main"]), "vuln", hex(e.symbols["vuln"]))
print(e.checksec())
