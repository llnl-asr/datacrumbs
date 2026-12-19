// SPDX-License-Identifier: MIT
#ifndef DATACRUMBS_PLUGINS_SYS_IO_SYSIO_BPF_H
#define DATACRUMBS_PLUGINS_SYS_IO_SYSIO_BPF_H

/*
 * Event emitted by the sys_io plugin. It is shared by the BPF programs
 * (sysio.bpf.c) and the userspace decoder (sysio_decode.cpp), so it holds plain
 * C types only.
 *
 * Like every plugin event it starts with the fields of
 * struct datacrumbs_event_header_t (type, id, event_id, ts, dur); `type` is
 * DATACRUMBS_PLUGIN_TYPE_SYS_IO, assigned by the build.
 */
struct sysio_event_t {
  unsigned int type;
  unsigned long long id;
  unsigned long long event_id;
  unsigned long long ts;
  unsigned long long dur;
  unsigned int fhash;
  unsigned long long size;    // bytes the call returned (fread/fwrite: items x element size)
  unsigned long long offset;  // file offset, valid when has_offset
  unsigned long long buf;     // user buffer (the first iovec's for vector calls)
  unsigned long long req;     // bytes requested (summed over the iovecs for vector calls)
  // 0 for read/write/readv/writev/fread/fwrite, and preadv2/pwritev2 with offset -1.
  unsigned int has_offset;
};

#endif  // DATACRUMBS_PLUGINS_SYS_IO_SYSIO_BPF_H
