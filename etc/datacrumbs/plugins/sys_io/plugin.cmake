# sys_io: syscall I/O events with the file name hash and the byte count.
datacrumbs_add_plugin(
  NAME
  sys_io
  BPF
  sysio.bpf.c
  DECODER
  sysio_decode.cpp
)
