// SPDX-License-Identifier: MIT
// One kprobe program that reports its first argument. It has no attach target of its own: the
// runtime attaches it with an attach cookie that selects the event's configuration.
#include "minimal.bpf.h"

#include <datacrumbs/server/bpf/common.h>

#if defined(DATACRUMBS_ENABLE) && (DATACRUMBS_ENABLE == 1)
SEC("kprobe")
int BPF_KPROBE(minimal_kprobe_entry) {
  const struct runtime_event_config_t* config = resolve_event_config(bpf_get_attach_cookie(ctx));
  if (config == NULL) return 0;
  const u64 event_id = config->event_id;
  struct fn_key_t key = {};
  key.event_id = event_id;
  u64 start_ts = 0;
  if (!need_tracing(&key, &start_ts)) return 0;
  struct minimal_event_t* event;
  DATACRUMBS_RB_RESERVE(output, struct minimal_event_t, event);
  event->type = DATACRUMBS_PLUGIN_TYPE_MINIMAL;
  event->id = key.id;
  event->event_id = event_id;
  event->ts = bpf_ktime_get_ns();
  event->dur = 0;
  event->arg0 = PT_REGS_PARM1(ctx);
  DATACRUMBS_EVENT_SUBMIT(event, key.id, event_id);
  return 0;
}
#endif
