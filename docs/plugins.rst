=======
Plugins
=======

A plugin adds BPF programs of its own, with their own event struct, to a
DataCrumbs build, together with the userspace code that turns those events into
trace records. Plugins can live outside the DataCrumbs source tree.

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
      unsigned long long id;        /* bpf_get_current_pid_tgid() */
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
``resolve_event_config``, ``DATACRUMBS_RB_RESERVE``, ...). Programs run in the
same BPF object as the core programs, so map names must not clash with theirs
or with other plugins'.

.. code-block:: c

    #include "my_plugin.bpf.h"
    #include <datacrumbs/server/bpf/common.h>

    SEC("kprobe")
    int BPF_KPROBE(my_plugin_entry) {
      const struct runtime_event_config_t* config =
          resolve_event_config(bpf_get_attach_cookie(ctx));
      if (config == NULL) return 0;
      ...
      event->type = DATACRUMBS_PLUGIN_TYPE_MY_PLUGIN;
      event->event_id = config->event_id;
      ...
    }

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
