=======
Plugins
=======

A plugin adds BPF programs of its own, with their own event struct, to a
DataCrumbs build, together with the userspace code that turns those events into
trace records. Plugins can live outside the DataCrumbs source tree.

A plugin's programs do not choose where they attach. A custom probe in the
host configuration names the targets (see :doc:`composability`), and
``datacrumbs`` attaches the programs there when it starts, the same way it
attaches its generic probes.

Plugins work in TRACE mode only (``DATACRUMBS_MODE_STR=TRACE``, the default).

A plugin directory
==================

.. code-block:: text

    my_plugin/
      plugin.cmake          declares the plugin
      my_plugin.bpf.c       BPF programs
      my_plugin.bpf.h       the event struct, shared by BPF and decoder
      my_plugin_decode.cpp  decoder, compiled into the datacrumbs server only

``plugin.cmake`` calls ``datacrumbs_add_plugin``; paths are relative to its
directory:

.. code-block:: cmake

    datacrumbs_add_plugin(
      NAME my_plugin
      BPF my_plugin.bpf.c
      DECODER my_plugin_decode.cpp
    )

``datacrumbs_add_plugin(NAME <name> BPF <source>... [DECODER <source>...] [INCLUDE_DIRS <dir>...])``

- ``NAME``: lower-case letters, digits and ``_``, starting with a letter;
  unique within a build.
- ``BPF``: each source becomes its own BPF object, linked into
  ``datacrumbs.bpf.o`` with the core objects.
- ``DECODER``: C++ sources added to the ``datacrumbs`` executable. They never
  enter the BPF compile, so they may include any userspace header.
- ``INCLUDE_DIRS``: extra include directories; the plugin's own directory is
  always included.

Building with plugins
=====================

.. code-block:: bash

    cmake -S . -B build -DDATACRUMBS_PLUGIN_DIRS="/path/to/my_plugin;/path/to/other_plugin"

The in-tree example, ``etc/datacrumbs/plugins/sys_io``, is added with
``-DDATACRUMBS_PLUGIN_SYS_IO=ON``. ``tests/plugins/minimal`` is the smallest
working plugin; CI builds both.

Configure fails if a directory has no ``plugin.cmake``, if two plugins share a
name, or if a plugin is configured in PROFILE mode.

The build also writes the plugin manifest, installed as
``libexec/datacrumbs/objects/plugins.json``: each plugin with its event type
and its programs with their ``SEC()`` names. The signing service reads it to
check custom probes before it signs them.

Event types
===========

The build gives each plugin an event type and writes them to the generated
header ``<datacrumbs/plugins/plugin_types.h>`` (also installed):

.. code-block:: c

    #define DATACRUMBS_PLUGIN_TYPE_BASE 16
    #define DATACRUMBS_PLUGIN_TYPE_MY_PLUGIN 16

Types are numbered from ``DATACRUMBS_PLUGIN_TYPE_BASE`` in plugin-name order.
Generic probes use their probe kind (1-4) as type, so the two never overlap.
Refer to a type only by its macro; the number can change when plugins are added
or removed.

The event struct
================

Every event starts with the same fields as ``struct datacrumbs_event_header_t``
(``<datacrumbs/server/bpf/shared.h>``), in this order; the server reads them
before it knows which plugin the event belongs to:

.. code-block:: c

    struct my_plugin_event_t {
      unsigned int type;            /* DATACRUMBS_PLUGIN_TYPE_MY_PLUGIN */
      unsigned long long id;        /* bpf_get_current_pid_tgid(): pid << 32 | tid */
      unsigned long long event_id;  /* names the event in the trace */
      unsigned long long ts;
      unsigned long long dur;
      /* plugin fields */
      unsigned long long bytes;
    };

Keep the header that defines it free of kernel and userspace includes: both the
BPF code and the decoder include it.

BPF programs
============

Include ``<datacrumbs/server/bpf/common.h>`` for the shared maps (``output``,
``pid_map``, ``event_arg_config_map``, ...) and helpers (``need_tracing``,
``datacrumbs_cookie_event_id``, ``DATACRUMBS_RB_RESERVE``, ...). Programs run
in the same BPF object as the core programs, so program and map names must not
clash with theirs or with other plugins'. Custom probes refer to programs by
name.

Give each program a bare section, without a target: ``SEC("kprobe")``,
``SEC("kretprobe")``, ``SEC("ksyscall")``, ``SEC("kretsyscall")``,
``SEC("uprobe")`` or ``SEC("uretprobe")``. ``datacrumbs`` attaches it with an
attach cookie for the target's function; ``datacrumbs_cookie_event_id(ctx)``
returns that function's event id, or 0 when the program was attached some
other way, in which case it should report nothing. Programs with a full
section (``SEC("kprobe/vfs_read")``) are attached there at start without a
cookie, unless a custom probe names them.

.. code-block:: c

    #include "my_plugin.bpf.h"
    #include <datacrumbs/server/bpf/common.h>

    SEC("kprobe")
    int BPF_KPROBE(my_plugin_entry) {
      const u64 event_id = datacrumbs_cookie_event_id(ctx);
      if (event_id == 0) return 0;
      ...
      event->type = DATACRUMBS_PLUGIN_TYPE_MY_PLUGIN;
      event->event_id = event_id;
      ...
    }

An entry and an exit program targeting the same function share the cookie, so
they see the same event id; key per-call state on it, as ``sys_io`` does.

Decoders
========

.. code-block:: cpp

    #include <datacrumbs/server/process/plugin_decoder.h>
    #include "my_plugin.bpf.h"

    static datacrumbs::EventWithId* decode(const void* data, size_t size, uint64_t index) {
      if (size < sizeof(my_plugin_event_t)) return nullptr;
      const auto* event = static_cast<const my_plugin_event_t*>(data);
      auto* args = new DataCrumbsArgs();
      args->emplace("bytes", event->bytes);
      return datacrumbs::make_plugin_event(event, index, args);
    }
    DATACRUMBS_REGISTER_DECODER(my_plugin, decode);

``DATACRUMBS_REGISTER_DECODER`` takes the plugin name as written in
``plugin.cmake``; a name that is not a plugin of the build fails to compile. At
startup the server warns about plugins without a decoder (their events are
dropped) and about duplicate decoders.

The sys_io plugin
=================

``sys_io`` traces file I/O system calls (``open``, ``openat``, ``openat2``,
``read``, ``write``, ``pread64``, ``pwrite64``, the vector calls, ``lseek``,
``fsync`` and the other calls on a file descriptor) and the stdio calls
``fread`` and ``fwrite``, which are uprobes on libc (``binary:
"auto:libc.so.6"`` in its ``capture.yaml``; ``FILE->_fileno`` gives the file
descriptor). Each event is named after the function it traces and has these
args, each only when it is set:

``fhash``
    Hash of the file name, from the ``open`` call that returned the file
    descriptor. Descriptors are tracked per process, so a thread that reads a
    file another thread opened still gets its name.
``size``
    Bytes the call returned (``fread``/``fwrite``: items times element size).
``offset``
    File offset, for calls that take one (``pread64``, ``pwrite64``,
    ``preadv``, ``pwritev``, and ``preadv2``/``pwritev2`` unless the offset is
    -1). It is written even when it is 0.
``buf``
    User buffer; for vector calls, the first iovec's.
``req``
    Bytes requested; for vector calls, summed over the first 64 iovecs.
