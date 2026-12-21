# Smallest useful plugin: one kprobe program and its decoder. CI builds it through
# DATACRUMBS_PLUGIN_DIRS to check that a plugin from outside etc/ compiles, links into the BPF
# object and registers its decoder.
datacrumbs_add_plugin(
  NAME
  minimal
  BPF
  minimal.bpf.c
  DECODER
  minimal_decode.cpp
)
