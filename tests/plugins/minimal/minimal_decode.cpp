// SPDX-License-Identifier: MIT
#include <datacrumbs/server/process/plugin_decoder.h>

#include "minimal.bpf.h"

namespace {

datacrumbs::EventWithId* decode_minimal_event(const void* data, size_t size, uint64_t index) {
  if (size < sizeof(minimal_event_t)) {
    return nullptr;
  }
  const auto* event = static_cast<const minimal_event_t*>(data);
  auto* args = new DataCrumbsArgs();
  args->emplace("arg0", event->arg0);
  return datacrumbs::make_plugin_event(event, index, args);
}

}  // namespace

DATACRUMBS_REGISTER_DECODER(minimal, decode_minimal_event);
