// SPDX-License-Identifier: MIT
// Userspace decoder for sys_io events: adds the file hash, the byte count and, for data calls,
// the offset, user buffer and requested bytes. Each arg is emitted only when set.
#include <datacrumbs/server/process/plugin_decoder.h>

#include "sysio.bpf.h"

namespace {

datacrumbs::EventWithId* decode_sysio_event(const void* data, size_t size, uint64_t index) {
  if (size < sizeof(sysio_event_t)) {
    return nullptr;
  }
  const auto* event = static_cast<const sysio_event_t*>(data);
  auto* args = new DataCrumbsArgs();
  if (event->fhash != 0) {
    args->emplace("fhash", event->fhash);
  }
  if (event->size != 0) {
    args->emplace("size", event->size);
  }
  if (event->has_offset) {
    args->emplace("offset", event->offset);
  }
  if (event->buf != 0) {
    args->emplace("buf", event->buf);
  }
  if (event->req != 0) {
    args->emplace("req", event->req);
  }
  return datacrumbs::make_plugin_event(event, index, args);
}

}  // namespace

DATACRUMBS_REGISTER_DECODER(sys_io, decode_sysio_event);
